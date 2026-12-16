"""Switch, wireless and camera checks."""

from datetime import datetime

from ..client import Fetch
from ..model import Config, Row, Status
from .mx import (
    Result, _collector, _list_problem, _not_assessed, _problem, lifecycle_rows,
)

FAMILIES = {"switch": "Switch", "wireless": "Wireless", "camera": "Camera"}
VIDEO_KEY = "video:"

_NOT_COLLECTED = Fetch(data=None, ok=False, http_status=None, error="not collected")


def collect_infrastructure(client, org_id: str, network: dict, families: set[str]) -> dict[str, Fetch]:
    base = f"/networks/{network['id']}"
    fetched: dict[str, Fetch] = {}
    if families & FAMILIES.keys():
        fetched["firmware"] = client.get(f"{base}/firmwareUpgrades")
    if "switch" in families:
        fetched["stp"] = client.get(f"{base}/switch/stp")
        fetched["dhcp"] = client.get(f"{base}/switch/dhcpServerPolicy")
        fetched["access_policies"] = client.get(f"{base}/switch/accessPolicies")
        fetched["link_aggregations"] = client.get(f"{base}/switch/linkAggregations")
        fetched["qos"] = client.get(f"{base}/switch/qosRules")
        fetched["clients"] = client.get_all(f"{base}/clients", {"perPage": 1000, "timespan": 86400})
    if "wireless" in families:
        fetched["ssids"] = client.get(f"{base}/wireless/ssids")
    if "camera" in families:
        cameras = client.get_all(
            f"/organizations/{org_id}/inventory/devices",
            {"networkIds[]": network["id"], "productTypes[]": "camera", "perPage": 1000},
        )
        fetched["cameras"] = cameras
        for cam in cameras.data if cameras.ok else []:
            serial = cam.get("serial") if isinstance(cam, dict) else None
            if isinstance(serial, str) and serial:
                fetched[VIDEO_KEY + serial] = client.get(f"/devices/{serial}/camera/video/settings")
    return fetched


def camera_video(fetched: dict[str, Fetch]) -> dict[str, Fetch]:
    return {k[len(VIDEO_KEY):]: f for k, f in fetched.items() if k.startswith(VIDEO_KEY)}


def evaluate_lifecycle(
    org: dict, network: dict, families: set[str], fetched: dict[str, Fetch],
    devices: Fetch, subs: Fetch, cfg: Config, now: datetime,
) -> list[Row]:
    rows: list[Row] = []
    for product_type, family in FAMILIES.items():
        if product_type in families:
            rows += lifecycle_rows(org, network, family, devices,
                                   fetched.get("firmware", _NOT_COLLECTED), subs,
                                   product_type, cfg, now)
    return rows


def evaluate_switching(
    org: dict, network: dict, fetched: dict[str, Fetch], ports: Fetch, cfg: Config,
) -> list[Row]:
    add, rows = _collector(org, FAMILIES["switch"])
    where = (str(network["id"]), network["name"])

    add(*where, "switch_rstp", _rstp(fetched["stp"]))
    add(*where, "switch_bridge_priority", _bridge_priority(fetched["stp"]))
    add(*where, "switch_dhcp_policy", _dhcp_policy(fetched["dhcp"]))
    add(*where, "switch_arp_inspection", _arp_inspection(fetched["dhcp"]))
    add(*where, "switch_lacp", _count(fetched["link_aggregations"], "link aggregation groups",
                                      "LACP groups"))
    add(*where, "switch_qos", _count(fetched["qos"], "QoS rules", "QoS rules"))

    read = _read_ports(ports, network["id"])
    if isinstance(read, tuple):  # a Not assessed result covering every port-derived check
        for check_id in ("switch_bpdu_guard", "switch_dot1x", "switch_multiple_macs",
                         "switch_access_vlan1", "switch_trunk_native_vlan1",
                         "switch_trunk_all_vlans", "switch_trunk_single_vlan"):
            result = read
            if check_id == "switch_dot1x":
                result = _with_policy_note(read, fetched["access_policies"])
            add(*where, check_id, result)
        return rows

    access = [(where_, p) for where_, p in read if p["type"] == "access"]
    trunks = [(where_, p) for where_, p in read if p["type"] == "trunk"]
    add(*where, "switch_bpdu_guard", _ports_failing(
        access, "enabled access ports", "without BPDU guard", "stpGuard",
        lambda v: v != "BPDU guard" if isinstance(v, str) else None))
    add(*where, "switch_dot1x", _with_policy_note(_dot1x(access), fetched["access_policies"]))
    add(*where, "switch_multiple_macs", _multiple_macs(access, ports, network["id"], fetched["clients"]))
    add(*where, "switch_access_vlan1", _ports_failing(
        access, "enabled access ports", "on VLAN 1", "vlan", _is_vlan1))
    add(*where, "switch_trunk_native_vlan1", _ports_failing(
        trunks, "enabled trunk ports", "with native VLAN 1", "vlan", _is_vlan1))
    add(*where, "switch_trunk_all_vlans", _ports_failing(
        trunks, "enabled trunk ports", "allowing all VLANs", "allowedVlans",
        lambda v: v.strip().lower() == "all" if isinstance(v, str) and v.strip() else None))
    add(*where, "switch_trunk_single_vlan", _single_vlan_trunks(trunks))
    return rows


def _read_ports(fetch: Fetch, network_id) -> list[tuple[str, dict]] | Result:
    """Enabled ports of this network as (location, port), or a Not assessed result."""
    problem = _list_problem(fetch, "switch ports")
    if problem:
        return problem
    enabled: list[tuple[str, dict]] = []
    switches = 0
    for switch in fetch.data:
        net = switch.get("network")
        net_id = net.get("id") if isinstance(net, dict) else None
        if not isinstance(net_id, str) or not net_id:
            return _not_assessed("network id was not returned for a switch in the ports response")
        if net_id != network_id:
            continue
        switches += 1
        serial, ports = switch.get("serial"), switch.get("ports")
        if not isinstance(serial, str) or not serial:
            return _not_assessed("serial was not returned for a switch in this network")
        if not isinstance(ports, list) or not ports or not all(isinstance(p, dict) for p in ports):
            return _not_assessed(f"ports were not returned for switch {serial}")
        for port in ports:
            location = f"{serial} port {port.get('portId', 'unknown')}"
            if not isinstance(port.get("enabled"), bool):
                return _not_assessed(f"enabled was not returned for {location}")
            if not port["enabled"]:
                continue
            if not isinstance(port.get("type"), str) or not port["type"]:
                return _not_assessed(f"port type was not returned for {location}")
            enabled.append((location, port))
    if not switches:
        return _not_assessed("no switch port data was returned for this network")
    return enabled


def _is_vlan1(value) -> bool | None:
    if type(value) is not int:
        return None
    return value == 1


def _ports_failing(ports, population: str, condition: str, field: str, is_bad) -> Result:
    if not ports:
        return Status.NOT_APPLICABLE, f"no {population} in this network", ""
    bad, unknown = [], []
    for location, port in ports:
        verdict = is_bad(port.get(field))
        if verdict is None:
            unknown.append(location)
        elif verdict:
            bad.append(location)
    evidence = f"{len(bad)} of {len(ports)} {population} {condition}"
    if bad:
        evidence += ": " + "; ".join(bad)
    if unknown:
        evidence += f"; {field} missing or unreadable on: " + "; ".join(unknown)
    if bad:
        return Status.FAIL, evidence, f"{len(bad)} port(s) {condition}"
    if unknown:
        return _not_assessed(evidence)
    return Status.PASS, evidence, ""


def _with_policy_note(result: Result, policies: Fetch) -> Result:
    problem = _list_problem(policies, "access policies")
    note = problem[1] if problem else f"access policies configured: {len(policies.data)}"
    status, evidence, reason = result
    return status, f"{evidence}; {note}", reason


def _dot1x(access) -> Result:
    if not access:
        return Status.NOT_APPLICABLE, "no enabled access ports in this network", ""
    types = [port.get("accessPolicyType") for _, port in access]
    unknown = sum(1 for t in types if not isinstance(t, str) or not t)
    used = sorted(t for t in types if isinstance(t, str) and t and t != "Open")
    evidence = f"{len(used)} of {len(access)} enabled access ports use an access policy"
    if used:
        evidence += f" ({', '.join(sorted(set(used)))})"
    if used:
        return Status.PASS, evidence, ""
    if unknown:
        return _not_assessed(f"{evidence}; accessPolicyType was not returned for {unknown} port(s)")
    return Status.FAIL, evidence, "no access port uses an access policy"


def _multiple_macs(access, ports: Fetch, network_id, clients: Fetch) -> Result:
    problem = _list_problem(clients, "network clients (24h)")
    if problem:
        return problem
    serials = {s["serial"] for s in ports.data if s["network"]["id"] == network_id}
    access_locations = {location for location, _ in access}
    macs: dict[str, set[str]] = {}
    for c in clients.data:
        if "recentDeviceSerial" not in c:
            return _not_assessed("recentDeviceSerial was not returned for a client")
        serial = c["recentDeviceSerial"]
        if not isinstance(serial, str) or serial not in serials:
            continue
        connection = c.get("recentDeviceConnection")
        if not isinstance(connection, str):
            return _not_assessed(f"recentDeviceConnection was not returned for a client on {serial}")
        if connection != "Wired":
            continue
        port, mac = c.get("switchport"), c.get("mac")
        if not isinstance(port, (str, int)) or port == "" or not isinstance(mac, str) or not mac:
            return _not_assessed(f"switchport or mac was not returned for a wired client on {serial}")
        location = f"{serial} port {port}"
        if location in access_locations:
            macs.setdefault(location, set()).add(mac)
    multi = sorted((loc, len(v)) for loc, v in macs.items() if len(v) > 1)
    evidence = (f"{len(multi)} of {len(access)} enabled access ports saw more than one wired MAC in 24h"
                f"; max MACs on one port: {max((n for _, n in multi), default=0)}")
    if multi:
        evidence += "; " + "; ".join(f"{loc} ({n} MACs)" for loc, n in multi)
    return Status.INFO, evidence, ""


def _single_vlan_trunks(trunks) -> Result:
    if not trunks:
        return Status.NOT_APPLICABLE, "no enabled trunk ports in this network", ""
    single = []
    for location, port in trunks:
        allowed = port.get("allowedVlans")
        if not isinstance(allowed, str) or not allowed.strip():
            return _not_assessed(f"allowedVlans was not returned for {location}")
        if allowed.strip().isdigit():
            single.append(f"{location} (VLAN {allowed.strip()})")
    evidence = f"{len(single)} of {len(trunks)} enabled trunk ports allow a single VLAN"
    if single:
        evidence += ": " + "; ".join(single)
    return Status.INFO, evidence, ""


def _rstp(fetch: Fetch) -> Result:
    problem = _problem(fetch, "STP settings")
    if problem:
        return problem
    enabled = fetch.data.get("rstpEnabled")
    if enabled is True:
        return Status.PASS, "RSTP enabled: yes", ""
    if enabled is False:
        return Status.FAIL, "RSTP enabled: no", "RSTP is off"
    return _not_assessed("rstpEnabled was not returned")


def _bridge_priority(fetch: Fetch) -> Result:
    problem = _problem(fetch, "STP settings")
    if problem:
        return problem
    entries = fetch.data.get("stpBridgePriority")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return _not_assessed("stpBridgePriority was not returned")
    if not entries:
        return Status.INFO, "bridge priority set: no", ""
    detail = "; ".join(
        f"priority {e.get('stpPriority', 'not returned')} on "
        + (", ".join(str(t) for t in (e.get("switches") or e.get("stacks")
                                      or e.get("switchProfiles") or [])) or "unnamed targets")
        for e in entries)
    return Status.INFO, f"bridge priority set: yes; {detail}", ""


def _dhcp_policy(fetch: Fetch) -> Result:
    problem = _problem(fetch, "DHCP server policy")
    if problem:
        return problem
    policy = fetch.data.get("defaultPolicy")
    if policy not in ("allow", "block"):
        return _not_assessed("defaultPolicy was not returned or not recognized")
    allowed, blocked = fetch.data.get("allowedServers"), fetch.data.get("blockedServers")
    evidence = f"DHCP server default policy: {policy}"
    for label, servers in (("allowed", allowed), ("blocked", blocked)):
        if isinstance(servers, list):
            evidence += f"; {label} servers: {', '.join(map(str, servers)) or 'none'}"
    if policy == "block":
        return Status.PASS, evidence, ""
    if not isinstance(allowed, list) or not isinstance(blocked, list):
        return _not_assessed(f"{evidence}; allowedServers or blockedServers was not returned")
    if not allowed and not blocked:
        return Status.FAIL, evidence, "any DHCP server is allowed (no snooping)"
    return Status.INFO, evidence, "default is allow with an explicit server list; review"


def _arp_inspection(fetch: Fetch) -> Result:
    problem = _problem(fetch, "DHCP server policy")
    if problem:
        return problem
    arp = fetch.data.get("arpInspection")
    enabled = arp.get("enabled") if isinstance(arp, dict) else None
    if enabled is True:
        return Status.PASS, "dynamic ARP inspection enabled: yes", ""
    if enabled is False:
        return Status.FAIL, "dynamic ARP inspection enabled: no", "ARP inspection is off"
    return _not_assessed("arpInspection.enabled was not returned")


def _count(fetch: Fetch, what: str, label: str) -> Result:
    problem = _list_problem(fetch, what)
    if problem:
        return problem
    return Status.INFO, f"{label}: {len(fetch.data)}", ""


# Wireless

_OPEN_MODES = {"open", "open-with-radius", "open-with-nac"}
_WPA_AUTH_MODES = {
    "psk", "open-with-radius", "open-with-nac",
    "8021x-entra", "8021x-google", "8021x-localradius", "8021x-meraki", "8021x-nac", "8021x-radius",
    "ipsk-with-nac", "ipsk-with-radius", "ipsk-without-radius",
}
_WPA1 = {"wpa1 only", "wpa1 and wpa2"}
_WPA3 = {"wpa3 only", "wpa3 transition mode", "wpa3 192-bit security"}


def evaluate_wireless(org: dict, network: dict, ssids: Fetch) -> list[Row]:
    add, rows = _collector(org, FAMILIES["wireless"])
    where = (str(network["id"]), network["name"])

    problem = _list_problem(ssids, "SSIDs")
    if not problem and any(type(s.get("number")) is not int for s in ssids.data):
        problem = _not_assessed("number was not returned for an SSID")
    if problem:
        add(*where, "wireless_ssid_summary", problem)
        return rows

    enabled, unreadable = [], []
    for ssid in ssids.data:
        name = ssid.get("name") or f"SSID {ssid['number']}"
        state = ssid.get("enabled")
        if state is False:
            continue
        if state is True:
            enabled.append((name, ssid))
            result = _ssid_security(ssid)
        else:
            unreadable.append(name)
            result = _not_assessed("enabled was not returned for this SSID")
        add(f"{network['id']}:ssid:{ssid['number']}", f"{network['name']} / {name}",
            "wireless_ssid_security", result)

    if unreadable:
        summary = _not_assessed("enabled was not returned for: " + ", ".join(unreadable))
    else:
        open_names = [n for n, s in enabled if s.get("authMode") == "open"]
        wpa1 = [n for n, s in enabled
                if s.get("authMode") in _WPA_AUTH_MODES and _wpa_mode(s) in _WPA1]
        modes = sorted({
            f"{s.get('authMode') or 'not returned'}/"
            f"{s.get('wpaEncryptionMode') or s.get('encryptionMode') or '-'}"
            for _, s in enabled})
        summary = (Status.INFO,
                   f"{len(enabled)} enabled SSID(s); open: {', '.join(open_names) or 'none'}"
                   f"; WPA1 allowed: {', '.join(wpa1) or 'none'}"
                   f"; auth/encryption: {'; '.join(modes) or 'none'}", "")
    add(*where, "wireless_ssid_summary", summary)
    return rows


def _wpa_mode(ssid: dict) -> str:
    value = ssid.get("wpaEncryptionMode")
    return value.strip().lower() if isinstance(value, str) else ""


def _ssid_security(ssid: dict) -> Result:
    auth = ssid.get("authMode")
    if not isinstance(auth, str) or not auth:
        return _not_assessed("authMode was not returned")
    encryption = ssid.get("encryptionMode")
    wpa = _wpa_mode(ssid)
    evidence = f"auth {auth}; encryption {ssid.get('wpaEncryptionMode') or encryption or '-'}"

    if encryption == "wep":
        return Status.FAIL, evidence, "WEP is broken"
    if auth == "open-enhanced":
        return Status.MANUAL, evidence, "encrypted but unauthenticated (OWE); confirm it is a guest network"
    # authMode "open" is unencrypted by definition; the RADIUS/NAC open modes can also run WPA,
    # so for those the encryption mode has to be known.
    if auth != "open" and auth in _OPEN_MODES and not isinstance(encryption, str):
        return _not_assessed(f"{evidence}; encryptionMode was not returned")
    if auth == "open" and encryption != "wpa" or auth in _OPEN_MODES and encryption == "open":
        splash = ssid.get("splashPage")
        if not isinstance(splash, str) or not splash:
            return _not_assessed(f"{evidence}; splashPage was not returned")
        evidence += f"; splash page: {splash}"
        if splash == "None":
            return Status.FAIL, evidence, "SSID has no over-the-air encryption"
        return Status.MANUAL, evidence, "open SSID with a splash page; confirm it is an isolated guest network"
    if auth not in _WPA_AUTH_MODES:
        return _not_assessed(f"{evidence} (unrecognized authMode)")
    if wpa in _WPA1:
        return Status.FAIL, evidence, "WPA1 is allowed"
    if wpa == "wpa2 only":
        return Status.INFO, evidence, "WPA2 only; WPA3 is available as an improvement"
    if wpa in _WPA3:
        return Status.PASS, evidence, ""
    return _not_assessed(f"{evidence}; wpaEncryptionMode was not returned or not recognized")


# Cameras


def evaluate_cameras(
    org: dict, network: dict, video: dict[str, Fetch], cameras: Fetch | None = None,
) -> list[Row]:
    """`cameras` is the camera list the serials came from, so a failed listing is reported."""
    add, rows = _collector(org, FAMILIES["camera"])
    on = unread = 0
    for serial, fetch in sorted(video.items()):
        result = _rtsp(fetch)
        on += result[0] == Status.FAIL
        unread += result[0] == Status.NOT_ASSESSED
        add(f"device:{serial}", f"{network['name']} / camera {serial}", "camera_external_rtsp", result)

    problem = _list_problem(cameras, "camera inventory") if cameras is not None else None
    if not problem and cameras is not None:
        missing = sum(1 for c in cameras.data if not isinstance(c.get("serial"), str) or not c["serial"])
        if missing:
            problem = _not_assessed(f"serial was not returned for {missing} camera(s)")
    if problem:
        summary = problem
    elif cameras is not None and not cameras.data and not video:
        summary = Status.NOT_APPLICABLE, "no cameras in inventory for this network", ""
    elif not video:
        summary = _not_assessed("no camera video settings were collected for this network")
    elif unread:
        summary = _not_assessed(
            f"{len(video)} cameras; external RTSP enabled on {on}; settings not read for {unread}")
    else:
        summary = Status.INFO, f"{len(video)} cameras; external RTSP enabled on {on} of {len(video)}", ""
    add(str(network["id"]), network["name"], "camera_summary", summary)
    return rows


def _rtsp(fetch: Fetch) -> Result:
    problem = _problem(fetch, "camera video settings")
    if problem:
        return problem
    enabled = fetch.data.get("externalRtspEnabled")
    if enabled is True:
        return Status.FAIL, "external RTSP enabled: yes", "external RTSP serves video outside Dashboard"
    if enabled is False:
        return Status.PASS, "external RTSP enabled: no", ""
    return _not_assessed("externalRtspEnabled was not returned")
