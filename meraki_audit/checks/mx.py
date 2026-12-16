"""MX protections and port forwards, plus the lifecycle checks shared by every device family."""

import re
from datetime import date, datetime, timezone

from ..client import UNSUPPORTED, Fetch
from ..model import Config, Row, Status, make_row_id

FAMILY = "MX"
PRODUCT_TYPE = "appliance"

# Subscription SKU suffix -> edition. Assumed mapping, carried over from the original script;
# the SKUs themselves are always printed next to it.
MX_SKU_EDITIONS = {"E": "Enterprise", "A": "Advanced Security"}
ANY_SOURCES = {"any", "0.0.0.0/0", "::/0"}

Result = tuple[Status, str, str]  # status, evidence, reason


def mx_networks(networks: list[dict]) -> list[dict]:
    return [n for n in networks if PRODUCT_TYPE in (n.get("productTypes") or [])]


def collect_mx(client, org_id: str, network: dict) -> dict[str, Fetch]:
    base = f"/networks/{network['id']}"
    return {
        "anti_malware": client.get(f"{base}/appliance/security/malware"),
        "intrusion": client.get(f"{base}/appliance/security/intrusion"),
        "firewall_settings": client.get(f"{base}/appliance/firewall/settings"),
        "port_forwards": client.get(f"{base}/appliance/firewall/portForwardingRules"),
        "firmware": client.get(f"{base}/firmwareUpgrades"),
    }


def evaluate_mx(
    org: dict, network: dict, fetched: dict[str, Fetch], devices: Fetch, subs: Fetch,
    cfg: Config, now: datetime,
) -> list[Row]:
    add, rows = _collector(org, FAMILY)
    where = (str(network["id"]), network["name"])

    add(*where, "mx_anti_malware", _protection(
        fetched["anti_malware"], "anti-malware", ("mode",), "enabled", ("disabled",)))
    add(*where, "mx_ips", _protection(
        fetched["intrusion"], "intrusion prevention", ("mode",), "prevention",
        ("detection", "disabled")))
    add(*where, "mx_ip_source_guard", _protection(
        fetched["firewall_settings"], "IP source guard",
        ("spoofingProtection", "ipSourceGuard", "mode"), "block", ("log",)))
    add(*where, "mx_port_forwards", _port_forwards(fetched["port_forwards"]))

    return rows + lifecycle_rows(
        org, network, FAMILY, devices, fetched["firmware"], subs, PRODUCT_TYPE, cfg, now)


def lifecycle_rows(
    org: dict, network: dict, family: str, devices: Fetch, firmware: Fetch, subs: Fetch,
    product_type: str, cfg: Config, now: datetime,
) -> list[Row]:
    add, rows = _collector(org, family)
    # A combined network has one set of lifecycle rows per product type.
    scope_id = f"{network['id']}:{product_type}"
    scope = f"{network['name']} ({product_type})"

    problem = _list_problem(devices, "device inventory")
    if problem:
        add(scope_id, scope, "hardware_end_of_support", problem)
    else:
        in_network = [d for d in devices.data if d.get("networkId") == network["id"]]
        mine = [d for d in in_network if d.get("productType") == product_type]
        untyped = [d for d in in_network
                   if not isinstance(d.get("productType"), str) or not d["productType"]]
        if untyped:
            add(scope_id, scope, "hardware_end_of_support", _not_assessed(
                f"productType was not returned for {len(untyped)} device(s) in this network"))
        elif not mine:
            add(scope_id, scope, "hardware_end_of_support",
                (Status.NOT_APPLICABLE, f"no {product_type} devices in inventory for this network", ""))
        for dev in mine:
            key = dev.get("serial") or dev.get("mac") or f"{scope_id}:{dev.get('name')}"
            label = dev.get("name") or dev.get("serial") or "(unnamed device)"
            for check_id, result in _hardware(dev, cfg, now):
                add(f"device:{key}", f"{network['name']} / {label}", check_id, result)

    add(scope_id, scope, "firmware_version", _firmware(firmware, product_type, cfg))
    add(scope_id, scope, "subscription_end", _subscription(subs, product_type, cfg, now))
    return rows


def _collector(org: dict, family: str):
    rows: list[Row] = []

    def add(scope_id: str, scope: str, check_id: str, result: Result):
        status, evidence, reason = result
        rows.append(Row(
            row_id=make_row_id(str(org["id"]), scope_id, check_id),
            org=org["name"], scope=scope, family=family, check_id=check_id,
            evidence=evidence, status=status, reason=reason,
        ))

    return add, rows


def _not_assessed(why: str) -> Result:
    return Status.NOT_ASSESSED, why, why


def _problem(fetch: Fetch, what: str) -> Result | None:
    if not fetch.ok:
        return _not_assessed(f"could not read {what}: {fetch.error}")
    if not isinstance(fetch.data, dict):
        return _not_assessed(f"unexpected response for {what}")
    return None


def _list_problem(fetch: Fetch, what: str) -> Result | None:
    if not fetch.ok:
        return _not_assessed(f"could not read {what}: {fetch.error}")
    if not isinstance(fetch.data, list) or not all(isinstance(x, dict) for x in fetch.data):
        return _not_assessed(f"unexpected response for {what}")
    return None


def _protection(fetch: Fetch, what: str, path: tuple[str, ...], good: str, bad: tuple[str, ...]) -> Result:
    if not fetch.ok and fetch.reason == UNSUPPORTED:
        return (Status.FAIL,
                f"{what}: reported as unsupported for this network (license or model), {fetch.error}",
                "license the feature or document a compensating control")
    problem = _problem(fetch, f"{what} settings")
    if problem:
        return problem
    value = fetch.data
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    if not isinstance(value, str):
        return _not_assessed(f"{'.'.join(path)} was not returned")
    evidence = f"{what}: {value}"
    if value == good:
        return Status.PASS, evidence, ""
    if value in bad:
        return Status.FAIL, evidence, f"mode is {value}, expected {good}"
    return _not_assessed(f"{evidence} (unrecognized mode)")


def _port_forwards(fetch: Fetch) -> Result:
    problem = _problem(fetch, "port forwarding rules")
    if problem:
        return problem
    rules = fetch.data.get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        return _not_assessed("port forwarding rules were not returned")
    exposed, unknown = [], 0
    for rule in rules:
        allowed = rule.get("allowedIps")
        if not isinstance(allowed, list) or not allowed:
            unknown += 1
        elif any(str(source).strip().lower() in ANY_SOURCES for source in allowed):
            exposed.append(
                f"public port {rule.get('publicPort', 'unknown')}/{rule.get('protocol', 'unknown')}"
                f" to {rule.get('lanIp', 'unknown')}:{rule.get('localPort', 'unknown')}"
                f" ({rule.get('name') or 'unnamed rule'})")
    note = f"; allowedIps was not returned or is empty for {unknown} rule(s)" if unknown else ""
    if exposed:
        return (Status.FAIL, f"{len(exposed)} open to any source: " + "; ".join(exposed) + note,
                "port forward accepts connections from any address")
    if unknown:
        return _not_assessed(f"allowedIps was not returned or is empty for {unknown} of {len(rules)} rule(s)")
    return Status.PASS, f"{len(rules)} port forwarding rule(s), none open to any source", ""


def _parse_date(value) -> date | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.date()


def _hardware(dev: dict, cfg: Config, now: datetime) -> list[tuple[str, Result]]:
    check = "hardware_end_of_support"
    eox = dev.get("eox") if isinstance(dev.get("eox"), dict) else {}
    detail = f"model {dev.get('model') or 'not returned'}; serial {dev.get('serial') or 'not returned'}"
    if eox.get("endOfSaleAt"):
        detail += f"; end of sale {_parse_date(eox['endOfSaleAt']) or 'unparseable'}"
    if eox.get("status"):
        detail += f"; EOX status {eox['status']}"

    raw = eox.get("endOfSupportAt")
    if not raw:
        if eox.get("status") == "endOfSupport":
            return [(check, (Status.FAIL, detail, "Meraki reports the model as past end of support"))]
        return [(check, (Status.INFO, f"{detail}; no end-of-support date returned", ""))]
    support = _parse_date(raw)
    if support is None:
        return [(check, _not_assessed(f"{detail}; endOfSupportAt could not be parsed"))]

    days = (support - now.astimezone(timezone.utc).date()).days
    detail += f"; end of support {support}"
    if days < 0:
        return [(check, (Status.FAIL, detail, f"support ended {-days} days ago"))]
    results = [(check, (Status.PASS, detail, ""))]
    if days <= cfg.eos_warning_days:
        results.append(("hardware_support_ending", (
            Status.FAIL, f"{detail} (threshold: {cfg.eos_warning_days} days)",
            f"support ends in {days} days")))
    return results


def _subscription(fetch: Fetch, product_type: str, cfg: Config, now: datetime) -> Result:
    problem = _list_problem(fetch, "subscriptions")
    if problem:
        return problem
    records = [s for s in fetch.data if product_type in (s.get("productTypes") or [])]
    if not records:
        return _not_assessed(
            f"no subscription records returned for {product_type} (co-term or per-device licensing is not read)")

    active = [s for s in records if s.get("status") == "active"]
    detail = "; ".join(sorted(
        f"{s.get('status') or 'unknown status'}, ends {_parse_date(s.get('endDate')) or 'not returned'}"
        for s in records))
    detail = f"organization subscriptions covering {product_type}: {detail}"
    skus = sorted({
        str(e["sku"]) for s in (active or records) for e in (s.get("entitlements") or [])
        if isinstance(e, dict) and e.get("sku")
    })
    if product_type == PRODUCT_TYPE:
        editions = sorted({MX_SKU_EDITIONS.get(sku.rsplit("-", 1)[-1], sku)
                           for sku in skus if sku.startswith("LIC-MX-")})
        if editions:
            detail += f"; license edition: {', '.join(editions)}"
    if skus:
        detail += f"; SKUs: {', '.join(skus)}"

    if any(s.get("status") == "out_of_compliance" for s in records):
        return Status.FAIL, detail, "a subscription is out of compliance"
    if not active:
        if any(s.get("status") == "expired" for s in records):
            return Status.FAIL, detail, "subscription has expired"
        return _not_assessed(f"{detail}; no active or expired subscription to evaluate")

    ends = [_parse_date(s.get("endDate")) for s in active]
    known = [end for end in ends if end is not None]
    if known:
        days = (min(known) - now.astimezone(timezone.utc).date()).days
        detail += f"; earliest active end {min(known)} (threshold: {cfg.subscription_warning_days} days)"
        if days < 0:
            return Status.FAIL, detail, "subscription has expired"
        if days <= cfg.subscription_warning_days:
            return Status.FAIL, detail, f"subscription ends in {days} days"
    if len(known) != len(ends):
        return _not_assessed(f"{detail}; an active subscription has no readable end date")
    return Status.PASS, detail, ""


def _version_key(version) -> tuple[int, ...] | None:
    if not isinstance(version, dict):
        return None
    for field, pattern in (("shortName", r"\d+(?:\.\d+)+"), ("firmware", r"\d+(?:-\d+)+")):
        match = re.search(pattern, str(version.get(field) or ""))
        if match:
            return _numbers(match.group())
    return None


def _numbers(text: str) -> tuple[int, ...]:
    numbers = [int(n) for n in re.findall(r"\d+", text)]
    while numbers and numbers[-1] == 0:  # 18.1 and 18.1.0 are the same release
        numbers.pop()
    return tuple(numbers)


def _version_name(version: dict) -> str:
    return str(version.get("shortName") or version.get("firmware"))


def _firmware(fetch: Fetch, product_type: str, cfg: Config) -> Result:
    problem = _problem(fetch, "firmware versions")
    if problem:
        return problem
    products = fetch.data.get("products")
    product = products.get(product_type) if isinstance(products, dict) else None
    current = product.get("currentVersion") if isinstance(product, dict) else None
    key = _version_key(current)
    if key is None:
        return _not_assessed(f"current {product_type} firmware version was not returned")
    release = current.get("releaseType") or "unknown"
    detail = f"current {_version_name(current)} ({release})"

    minimum = cfg.min_supported_firmware.get(product_type)
    if minimum is None:
        detail += "; no minimum supported version configured"
    else:
        if not re.fullmatch(r"\d+(\.\d+)*", str(minimum)):
            return _not_assessed(f"{detail}; configured minimum supported version could not be parsed")
        detail += f"; minimum supported {minimum}"
        if key < _numbers(str(minimum)):
            return Status.FAIL, detail, "firmware is below the minimum supported release"

    available = product.get("availableVersions")
    if not isinstance(available, list):
        return _not_assessed(f"{detail}; availableVersions was not returned")
    stable = [(k, v) for v in available
              if isinstance(v, dict) and v.get("releaseType") == "stable"
              and (k := _version_key(v)) is not None]
    if stable:
        latest_key, latest = max(stable, key=lambda pair: pair[0])
        if key < latest_key:
            return Status.INFO, f"{detail}; latest stable {_version_name(latest)}", "behind latest stable"
        return Status.PASS, f"{detail}; at or above latest stable {_version_name(latest)}", ""
    if product.get("isUpgradeAvailable") is True:
        return Status.INFO, f"{detail}; an upgrade is available, no stable version listed", "upgrade available"
    if release == "stable" and product.get("isUpgradeAvailable") is False:
        return Status.PASS, f"{detail}; no newer stable version offered", ""
    return _not_assessed(f"{detail}; no stable version to compare against")
