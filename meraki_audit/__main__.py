"""Command line: `python3 -m meraki_audit audit` collects, evaluates and writes one register per organization;
`python3 -m meraki_audit report <register.xlsx>` renders the client report from a reviewed register."""

import argparse
import re
import sys
import traceback
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

from prettytable import PrettyTable

from .checks import access, infrastructure, logging_alerts, mx, portal, vpn
from .client import Fetch, MerakiClient
from .model import Config, Row, Status, make_row_id
from .pqc import assess_pqc
from .register import manual_rows, output_dir, read_register, write_register
from .report import build_report, validate

# Checks that are evaluated per network. If the networks cannot be listed, or a network cannot be
# classified, these are reported as Not assessed instead of being left out.
MX_CHECKS = {
    "MX": ("mx_anti_malware", "mx_ips", "mx_ip_source_guard", "mx_port_forwards", "mx_outbound_deny_default"),
    "VPN": ("vpn_site_to_site", "vpn_auto_peer", "vpn_client_users"),
}
DEVICE_FAMILY_CHECKS = {
    "Switch": (
        "switch_rstp", "switch_bridge_priority", "switch_bpdu_guard", "switch_dot1x", "switch_multiple_macs",
        "switch_access_vlan1", "switch_trunk_native_vlan1", "switch_trunk_all_vlans", "switch_trunk_single_vlan",
        "switch_dhcp_policy", "switch_arp_inspection", "switch_lacp", "switch_qos", *access.RADIUS_CHECKS,
    ),
    "Wireless": ("wireless_ssid_security", "wireless_ssid_summary", "ssid_enterprise_auth"),
    "Camera": ("camera_external_rtsp", "camera_summary"),
}
CLASSIFIED_CHECKS = {
    **MX_CHECKS, **DEVICE_FAMILY_CHECKS,
    "Lifecycle": ("hardware_end_of_support", "firmware_version", "subscription_end"),
}
NETWORK_CHECKS = {**CLASSIFIED_CHECKS, "Logging": ("syslog_server", "alert_recipients")}


def parse_keys(text: str) -> tuple[list[tuple[str, str]], list[int]]:
    """`api_key,org_id` per line. Returns (pairs, 1-based numbers of lines that could not be read)."""
    pairs, bad = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        parts = [p.strip() for p in line.split(",")]
        # The org id goes into URL paths and messages. Requiring digits keeps a key that was
        # typed into the wrong column out of both.
        if len(parts) == 2 and parts[0] and re.fullmatch(r"[0-9]{1,30}", parts[1]):
            pairs.append((parts[0], parts[1]))
        else:
            bad.append(number)
    return pairs, bad


def _not_assessed_rows(org: dict, scope_id: str, scope: str, checks: dict, why: str) -> list[Row]:
    return [
        Row(make_row_id(str(org["id"]), scope_id, check_id), org["name"], scope, family, check_id,
            why, Status.NOT_ASSESSED, why)
        for family, check_ids in checks.items() for check_id in check_ids
    ]


def _networks_listing(fetch: Fetch) -> tuple[list[dict], str]:
    """(usable networks, problem text). The problem is empty only if every entry is usable."""
    if not fetch.ok:
        return [], f"could not read networks: {fetch.error}"
    if not isinstance(fetch.data, list):
        return [], "unexpected response for networks"
    valid = [n for n in fetch.data if isinstance(n, dict) and isinstance(n.get("id"), str) and n["id"]]
    skipped = len(fetch.data) - len(valid)
    # A network listed twice would be audited twice and reuse every one of its row ids.
    unique: dict[str, dict] = {}
    for n in valid:
        unique.setdefault(n["id"], {**n, "name": str(n.get("name") or n["id"])})
    usable = list(unique.values())
    return usable, f"id was not returned for {skipped} network(s)" if skipped else ""


_HARDWARE_FAMILIES = {mx.PRODUCT_TYPE: mx.FAMILY, **infrastructure.FAMILIES}

# Configuration checks that mean nothing until the network has a device of the product type.
_CONFIG_CHECKS = {
    mx.PRODUCT_TYPE: MX_CHECKS,
    "switch": {"Switch": DEVICE_FAMILY_CHECKS["Switch"]},
    "wireless": {"Wireless": (*DEVICE_FAMILY_CHECKS["Wireless"], *access.RADIUS_CHECKS)},
}


def _no_devices(devices: Fetch, network_id: str, product_type: str) -> bool:
    """True only if the inventory is readable and shows that the network has no device of this type.
    A device without a productType could be one, so it counts as present."""
    if mx._list_problem(devices, "device inventory"):
        return False
    return not any(
        d.get("productType") == product_type or not isinstance(d.get("productType"), str) or not d["productType"]
        for d in devices.data if d.get("networkId") == network_id)


def _no_device_rows(org: dict, network: dict, product_type: str) -> list[Row]:
    why = f"no {product_type} devices in inventory for this network"
    scope_id, scope = f"{network['id']}:{product_type}", f"{network['name']} ({product_type})"
    return [
        Row(make_row_id(str(org["id"]), scope_id, check_id), org["name"], scope, family, check_id,
            why, Status.NOT_APPLICABLE)
        for family, check_ids in _CONFIG_CHECKS[product_type].items() for check_id in check_ids
    ]


def _uncovered_hardware_rows(
    org: dict, devices: Fetch, networks: list[dict], net_names: dict[str, str], cfg: Config, now: datetime,
) -> list[Row]:
    """End-of-support rows for inventory devices that no network's lifecycle checks evaluate:
    unassigned devices, other product types, and devices in networks that were not classified."""
    if mx._list_problem(devices, "device inventory"):
        return []  # already reported as Not assessed
    covered = set()
    for network in networks:
        types = network.get("productTypes")
        if isinstance(types, list) and types and all(isinstance(t, str) for t in types):
            covered |= {(network["id"], t) for t in types if t in _HARDWARE_FAMILIES}

    rows: list[Row] = []
    seen: dict[str, int] = {}
    for dev in devices.data:
        network_id, product_type = dev.get("networkId"), dev.get("productType")
        assigned = isinstance(network_id, str) and network_id
        if assigned and isinstance(product_type, str) and (network_id, product_type) in covered:
            continue
        label = dev.get("name") or dev.get("serial") or "(unnamed device)"
        where = net_names.get(network_id, network_id) if assigned else "unassigned"
        key = str(dev.get("serial") or dev.get("mac") or f"inventory:{dev.get('name')}")
        seen[key] = seen.get(key, 0) + 1
        scope_id = f"device:{key}" if seen[key] == 1 else f"device:{key}#{seen[key]}"
        family = _HARDWARE_FAMILIES.get(product_type) if isinstance(product_type, str) else None
        for check_id, (status, evidence, reason) in mx._hardware(dev, cfg, now):
            rows.append(Row(make_row_id(str(org["id"]), scope_id, check_id), org["name"],
                            f"Organization inventory / {label} ({where})", family or "Inventory",
                            check_id, evidence, status, reason))
    return rows


def _auto_vpn(site_to_site: list[Fetch], complete: bool) -> bool | None:
    modes = [f.data.get("mode") if f.ok and isinstance(f.data, dict) else None for f in site_to_site]
    if any(m in ("hub", "spoke") for m in modes):
        return True
    if complete and all(m == "none" for m in modes):
        return False
    return None


def _inventory_rows(
    org: dict, devices: Fetch, net_names: dict[str, str], firmware: dict[str, Fetch], subs: Fetch,
) -> list[dict]:
    if not devices.ok or not isinstance(devices.data, list):
        why = devices.error if not devices.ok else "unexpected response"
        return [{"Organization": org["name"], "Model": f"Not assessed: could not read device inventory: {why}"}]

    def version(network_id, product_type) -> str:
        fetch = firmware.get(network_id) if isinstance(network_id, str) else None
        if fetch is None:
            return "not collected"
        if not fetch.ok:
            return f"Not assessed: {fetch.error}"
        data = fetch.data if isinstance(fetch.data, dict) else {}
        products = data.get("products")
        product = products.get(product_type) if isinstance(products, dict) and isinstance(product_type, str) else None
        current = product.get("currentVersion") if isinstance(product, dict) else None
        if not isinstance(current, dict):
            return "not returned"
        return str(current.get("shortName") or current.get("firmware") or "not returned")

    def subscription_end(product_type) -> str:
        if not subs.ok:
            return f"Not assessed: {subs.error}"
        ends = [mx._parse_date(s.get("endDate")) for s in (subs.data if isinstance(subs.data, list) else [])
                if isinstance(s, dict) and s.get("status") == "active"
                and product_type in (s.get("productTypes") or [])]
        known = [end for end in ends if end is not None]
        return min(known).isoformat() if known else "not returned"

    rows = []
    for dev in devices.data:
        if not isinstance(dev, dict):
            rows.append({"Organization": org["name"], "Model": "Not assessed: unexpected inventory entry"})
            continue
        eox = dev.get("eox") if isinstance(dev.get("eox"), dict) else {}
        network_id, product_type = dev.get("networkId"), dev.get("productType")
        rows.append({
            "Organization": org["name"],
            "Network": net_names.get(network_id, network_id) if isinstance(network_id, str) else "unassigned",
            "Name": dev.get("name") or "",
            "Model": dev.get("model") or "not returned",
            "Serial": dev.get("serial") or "not returned",
            "Product type": product_type or "not returned",
            "Firmware": version(network_id, product_type),
            "End of sale": str(mx._parse_date(eox.get("endOfSaleAt")) or "not returned"),
            "End of support": str(mx._parse_date(eox.get("endOfSupportAt")) or "not returned"),
            "EOX status": eox.get("status") or "not returned",
            "Subscription end": subscription_end(product_type),
        })
    return rows


def audit_organization(client, org: dict, org_info: Fetch, cfg: Config, now: datetime):
    """(finding rows, PQC rows, inventory rows) for one organization. GET requests only."""
    org_id = org["id"]
    base = f"/organizations/{org_id}"

    networks_fetch = client.get_all(f"{base}/networks", {"perPage": 1000})
    networks, networks_problem = _networks_listing(networks_fetch)
    networks.sort(key=lambda n: n["name"])
    net_names = {n["id"]: n["name"] for n in networks}
    devices = client.get_all(f"{base}/inventory/devices", {"perPage": 1000})
    subs = client.get_all("/administered/licensing/subscription/subscriptions", {"organizationIds[]": org_id})

    rows = portal.evaluate_portal(
        org, client.get(f"{base}/loginSecurity"), client.get(f"{base}/saml"), client.get(f"{base}/snmp"),
        org_info, client.get(f"{base}/admins"), cfg, now, net_names=net_names,
    )
    peers = client.get(f"{base}/appliance/vpn/thirdPartyVPNPeers")
    rows += vpn.evaluate_vpn_org(org, peers, client.get(f"{base}/appliance/vpn/vpnFirewallRules"))
    rows += logging_alerts.evaluate_logging_org(org)

    if networks_problem:
        rows += _not_assessed_rows(org, "networks", "All networks", NETWORK_CHECKS, networks_problem)
    if not devices.ok or not isinstance(devices.data, list):
        why = f"could not read device inventory: {devices.error}" if not devices.ok \
            else "unexpected response for device inventory"
        rows += _not_assessed_rows(org, "inventory", "Organization inventory",
                                   {"Lifecycle": ("hardware_end_of_support",)}, why)

    appliances = mx.mx_networks(
        [n for n in networks if isinstance(n.get("productTypes"), list)])
    # Meraki rejects large pages here with HTTP 400, and the limit drops as the hub count grows.
    statuses = client.get_all(f"{base}/appliance/vpn/statuses", {"perPage": 50}) if appliances else None
    ports = None
    firmware: dict[str, Fetch] = {}
    ssids_by_network: dict[str, Fetch] = {}
    site_to_site: list[Fetch] = []
    classified = not networks_problem

    for network in networks:
        types = network.get("productTypes")
        if not isinstance(types, list) or not types or not all(isinstance(t, str) for t in types):
            classified = False
            why = "productTypes was not returned or is malformed for this network"
            rows += _not_assessed_rows(org, str(network["id"]), network["name"], CLASSIFIED_CHECKS, why)
            ssids_by_network[network["id"]] = Fetch(data=None, ok=False, http_status=None, error=why)
            types = []

        if mx.PRODUCT_TYPE in types and _no_devices(devices, network["id"], mx.PRODUCT_TYPE):
            firmware[network["id"]] = client.get(f"/networks/{network['id']}/firmwareUpgrades")
            rows += mx.lifecycle_rows(org, network, mx.FAMILY, devices, firmware[network["id"]], subs,
                                      mx.PRODUCT_TYPE, cfg, now)
            rows += _no_device_rows(org, network, mx.PRODUCT_TYPE)
        elif mx.PRODUCT_TYPE in types:
            fetched = mx.collect_mx(client, org_id, network)
            firmware[network["id"]] = fetched["firmware"]
            rows += mx.evaluate_mx(org, network, fetched, devices, subs, cfg, now)
            rows += access.evaluate_outbound(org, network, access.collect_outbound(client, network))
            s2s = client.get(f"/networks/{network['id']}/appliance/vpn/siteToSiteVpn")
            site_to_site.append(s2s)
            rows += vpn.evaluate_vpn_network(
                org, network, s2s, statuses, client.get(f"/networks/{network['id']}/merakiAuthUsers"))

        families = set(types) & infrastructure.FAMILIES.keys()
        if families:
            fetched = infrastructure.collect_infrastructure(client, org_id, network, families)
            firmware[network["id"]] = fetched["firmware"]
            rows += infrastructure.evaluate_lifecycle(org, network, families, fetched, devices, subs, cfg, now)
            empty = {t for t in families & _CONFIG_CHECKS.keys() if _no_devices(devices, network["id"], t)}
            for product_type in sorted(empty):
                rows += _no_device_rows(org, network, product_type)
            configured = families - empty
            if "switch" in configured:
                if ports is None:
                    ports = client.get_all(f"{base}/switch/ports/bySwitch", {"perPage": 50})
                rows += infrastructure.evaluate_switching(org, network, fetched, ports, cfg)
            if "wireless" in configured:
                rows += infrastructure.evaluate_wireless(org, network, fetched["ssids"])
                ssids_by_network[network["id"]] = fetched["ssids"]
            if "camera" in families:
                rows += infrastructure.evaluate_cameras(
                    org, network, infrastructure.camera_video(fetched), cameras=fetched["cameras"])
            rows += access.evaluate_network_access(
                org, network, fetched.get("ssids") if "wireless" in configured else None,
                fetched.get("access_policies") if "switch" in configured else None)

        logs = logging_alerts.collect_logging(client, network)
        rows += logging_alerts.evaluate_logging(org, network, logs["syslog"], logs["alerts"])

    rows += _uncovered_hardware_rows(org, devices, networks, net_names, cfg, now)
    rows += manual_rows(org)

    pqc_names = dict(net_names)
    if networks_problem:
        ssids_by_network["networks"] = Fetch(data=None, ok=False, http_status=None, error=networks_problem)
        pqc_names["networks"] = "All networks"
    pqc = assess_pqc(org, peers, ssids_by_network, devices, _auto_vpn(site_to_site, classified),
                     cfg, now, network_names=pqc_names)
    return rows, pqc, _inventory_rows(org, devices, net_names, firmware, subs)


def _summary(rows: list[Row]) -> PrettyTable:
    counts = Counter(Status(r.status) for r in rows)
    table = PrettyTable(["Status", "Count"])
    for status in Status:
        table.add_row([status.value, counts[status]])
    return table


_THRESHOLDS = {
    "inactive_admin_days": "fail an admin inactive for more than N days",
    "idle_timeout_max": "fail a Dashboard idle timeout longer than N minutes",
    "lockout_max": "fail account lockout after more than N attempts",
    "min_password_length": "fail a minimum password length shorter than N characters",
    "eos_warning_days": "fail hardware whose support ends within N days",
    "subscription_warning_days": "fail a subscription that ends within N days",
}


def _count_arg(text: str) -> int:
    if not re.fullmatch(r"[0-9]+", text):
        raise argparse.ArgumentTypeError(f"expected a whole number of 0 or more, got {text!r}")
    return int(text)


def _firmware_arg(text: str) -> tuple[str, str]:
    product, _, version = text.partition("=")
    if product not in _HARDWARE_FAMILIES or not re.fullmatch(r"[0-9]+(\.[0-9]+)*", version):
        raise argparse.ArgumentTypeError(
            f"expected product=version, with product one of {', '.join(sorted(_HARDWARE_FAMILIES))} "
            f"and a dotted numeric version, got {text!r}")
    return product, version


def _audit_one(api_key: str, org_id: str, out: Path, client_factory, cfg: Config,
               now: datetime, run_date: date) -> bool:
    try:
        client = client_factory(api_key)
    except Exception as exc:
        # The exception text is not printed: a header-validation error quotes the key.
        print(f"Skipped organization {org_id}: the API client could not be created ({type(exc).__name__}). "
              "Check the API key on that line.")
        return False
    try:
        info = client.get(f"/organizations/{org_id}")
        if not info.ok:
            print(f"Skipped organization {org_id}: cannot read it ({info.error}). "
                  "Check the API key and the organization ID.")
            return False
        name = info.data.get("name") if isinstance(info.data, dict) else None
        org = {"id": org_id, "name": str(name) if name else f"Organization {org_id}"}
        print(f"Assessing {org['name']} ...")
        rows, pqc, inventory = audit_organization(client, org, info, cfg, now)
        path = write_register(output_dir(out, run_date, org["name"], org_id), rows, pqc, inventory)
        print(_summary(rows))
        print(f"Register: {path}")
        return True
    except Exception as exc:
        # Type and location only: exception text and a full traceback can carry request details.
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        print(f"Organization {org_id} failed: {type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}. "
              "No register was written for it.")
        return False


def _report(register: Path, logo: Path) -> int:
    try:
        rows, pqc, inventory = read_register(register)
    except ValueError as exc:
        print(f"Cannot use {register}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Cannot read the register {register} ({type(exc).__name__}).", file=sys.stderr)
        return 1
    errors = validate(rows)
    if errors:
        print(f"No report was written. Fix {register} and run again:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    try:
        path = build_report(rows, pqc, inventory, register.parent / "report.html", logo)
    except (ValueError, OSError) as exc:
        print(f"No report was written: {exc}", file=sys.stderr)
        return 1
    print(f"Report: {path}")
    return 0


def main(argv=None, *, client_factory=MerakiClient, now: datetime | None = None,
         run_date: date | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m meraki_audit", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="collect, evaluate and write the findings register (read-only)")
    audit.add_argument("--keys", type=Path, default=Path("api_keys_org_ids.txt"),
                       help="file with one `api_key,organization_id` per line")
    audit.add_argument("--out", type=Path, default=Path("output"), help="output root directory")
    defaults = Config()
    for name, text in _THRESHOLDS.items():
        audit.add_argument("--" + name.replace("_", "-"), type=_count_arg, default=getattr(defaults, name),
                           metavar="N", help=f"{text} (default: %(default)s)")
    audit.add_argument("--min-firmware", type=_firmware_arg, action="append", default=[], metavar="PRODUCT=VERSION",
                       help="minimum supported firmware for a product type, for example appliance=18.107; repeatable")
    report = commands.add_parser("report", help="write the client HTML report from a reviewed register (no API calls)")
    report.add_argument("register", type=Path, help="the reviewed register.xlsx")
    report.add_argument("--logo", type=Path, default=Path("assets/private/braden-logo.png"),
                        help="PNG or JPEG logo embedded in the report")
    args = parser.parse_args(argv)
    if args.command == "report":
        return _report(args.register, args.logo)

    try:
        text = args.keys.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        print(f"Cannot read the keys file {args.keys} ({type(exc).__name__}).", file=sys.stderr)
        return 1
    pairs, bad = parse_keys(text)
    for number in bad:
        print(f"Skipped line {number} of {args.keys}: expected `api_key,organization_id` "
              "with a numeric organization ID.")
    if not pairs:
        print(f"No usable lines in {args.keys}.", file=sys.stderr)
        return 1

    cfg = Config(**{name: getattr(args, name) for name in _THRESHOLDS},
                 min_supported_firmware=dict(args.min_firmware))
    now = now or datetime.now(timezone.utc)
    run_date = run_date or date.today()
    results = [_audit_one(key, org_id, args.out, client_factory, cfg, now, run_date) for key, org_id in pairs]
    return 0 if all(results) and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
