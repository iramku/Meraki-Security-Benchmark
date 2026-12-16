"""802.1X and RADIUS settings per SSID and switch access policy, and MX outbound L3 rules.

Evidence is built from named fields only. SSIDs carry their PSK, and RADIUS server objects
can carry a shared secret, so none of these objects is ever formatted as a whole.

Field names checked on 2026-12-16 against:
- https://developer.cisco.com/meraki/api-v1/get-network-wireless-ssids/
- https://developer.cisco.com/meraki/api-v1/get-network-switch-access-policies/
- https://developer.cisco.com/meraki/api-v1/get-network-appliance-firewall-l-3-firewall-rules/
"""

from ..client import Fetch
from ..model import Row, Status
from .infrastructure import FAMILIES
from .mx import FAMILY as MX_FAMILY
from .mx import Result, _collector, _list_problem, _not_assessed, _problem
from .vpn import _allows_all, _denies_all, _rule_ok

RADIUS_CHECKS = ("radius_radsec", "radius_accounting", "radius_server_redundancy")
SSID_CHECKS = ("ssid_enterprise_auth",) + RADIUS_CHECKS

_ENTERPRISE_MODES = {
    "8021x-entra", "8021x-google", "8021x-localradius", "8021x-meraki", "8021x-nac", "8021x-radius",
}
_EXTERNAL_RADIUS_MODES = {
    "8021x-radius", "ipsk-with-radius", "ipsk-with-radius-easy-psk",
    "open-with-radius", "open-enhanced-with-radius",
}
_OTHER_MODES = {"psk", "ipsk-without-radius", "ipsk-with-nac", "open", "open-enhanced", "open-with-nac"}
# The full documented splashPage enum, split by whether it authenticates against a customer RADIUS server.
_EXTERNAL_RADIUS_SPLASH = {"Cisco ISE", "Password-protected with custom RADIUS"}
_NO_EXTERNAL_RADIUS_SPLASH = {
    "Billing", "Click-through splash page", "Facebook Wi-Fi", "Google OAuth", "Microsoft Entra ID", "None",
    "Password-protected with Active Directory", "Password-protected with LDAP",
    "Password-protected with Meraki RADIUS", "SMS authentication", "Sponsored guest", "Systems Manager Sentry",
}


def evaluate_network_access(
    org: dict, network: dict, ssids: Fetch | None, access_policies: Fetch | None,
) -> list[Row]:
    """Pass None for a Fetch that does not apply (no wireless, or no switch, in the network)."""
    rows: list[Row] = []
    if ssids is not None:
        rows += _ssid_rows(org, network, ssids)
    if access_policies is not None:
        rows += _policy_rows(org, network, access_policies)
    return rows


def _ssid_rows(org: dict, network: dict, fetch: Fetch) -> list[Row]:
    add, rows = _collector(org, FAMILIES["wireless"])
    net_id, name = str(network["id"]), network["name"]

    problem = _list_problem(fetch, "SSIDs")
    if not problem and any(type(s.get("number")) is not int for s in fetch.data):
        problem = _not_assessed("number was not returned for an SSID")
    if problem:
        for check_id in SSID_CHECKS:
            add(f"{net_id}:ssids", name, check_id, problem)
        return rows

    emitted = 0
    for ssid in fetch.data:
        if ssid.get("enabled") is False:
            continue
        emitted += 1
        if ssid.get("enabled") is True:
            results = _ssid_results(ssid)
        else:
            results = [_not_assessed("enabled was not returned for this SSID")] * len(SSID_CHECKS)
        label = ssid.get("name") or f"SSID {ssid['number']}"
        for check_id, result in zip(SSID_CHECKS, results, strict=True):
            add(f"{net_id}:ssid:{ssid['number']}", f"{name} / {label}", check_id, result)
    if not emitted:
        for check_id in SSID_CHECKS:
            add(f"{net_id}:ssids", name, check_id, (Status.NOT_APPLICABLE, "no enabled SSIDs", ""))
    return rows


def _ssid_results(ssid: dict) -> list[Result]:
    auth = ssid.get("authMode")
    if not isinstance(auth, str) or auth not in _ENTERPRISE_MODES | _EXTERNAL_RADIUS_MODES | _OTHER_MODES:
        why = "authMode was not returned or is unrecognized"
        return [_not_assessed(why)] * len(SSID_CHECKS)

    evidence = f"auth {auth}"
    if auth in _ENTERPRISE_MODES:
        enterprise = Status.PASS, evidence, ""
    else:
        enterprise = Status.MANUAL, evidence, "no 802.1X; confirm this is an intended guest or IoT network"

    if auth not in _EXTERNAL_RADIUS_MODES:
        # These modes have no RADIUS of their own, but a RADIUS splash page can add one.
        if auth in _OTHER_MODES:
            splash = ssid.get("splashPage")
            if not isinstance(splash, str) or splash not in _EXTERNAL_RADIUS_SPLASH | _NO_EXTERNAL_RADIUS_SPLASH:
                why = f"{evidence}; splashPage was not returned or is unrecognized, so RADIUS use is unknown"
                return [enterprise] + [_not_assessed(why)] * len(RADIUS_CHECKS)
            uses_radius = splash in _EXTERNAL_RADIUS_SPLASH
        else:
            uses_radius = False
        if not uses_radius:
            none = Status.NOT_APPLICABLE, f"{evidence}; no external RADIUS server in use", ""
            return [enterprise] + [none] * len(RADIUS_CHECKS)

    return [enterprise] + _radius_results(ssid, lambda server: server.get("radsecEnabled"))


def _policy_rows(org: dict, network: dict, fetch: Fetch) -> list[Row]:
    add, rows = _collector(org, FAMILIES["switch"])
    net_id, name = str(network["id"]), network["name"]

    problem = _list_problem(fetch, "access policies")
    if not problem and not fetch.data:
        problem = Status.NOT_APPLICABLE, "no switch access policies, so no wired RADIUS in use", ""
    if problem:
        for check_id in RADIUS_CHECKS:
            add(f"{net_id}:access-policies", name, check_id, problem)
        return rows

    emitted = set()
    for policy in fetch.data:
        key = str(policy.get("accessPolicyNumber") or policy.get("name") or "unidentified")
        scope_id, n = f"{net_id}:access-policy:{key}", 1
        while scope_id in emitted:
            n += 1
            scope_id = f"{net_id}:access-policy:{key}:{n}"
        emitted.add(scope_id)
        label = policy.get("name") or "(unnamed access policy)"
        for check_id, result in zip(RADIUS_CHECKS, _radius_results(policy, _policy_radsec), strict=True):
            add(scope_id, f"{name} / access policy {label}", check_id, result)
    return rows


def _policy_radsec(server: dict):
    radsec = server.get("radsec")
    return radsec.get("enabled") if isinstance(radsec, dict) else None


def _is_server_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(s, dict) for s in value)


def _radius_results(config: dict, radsec_of) -> list[Result]:
    """RadSec, accounting and redundancy for one SSID or access policy that uses RADIUS."""
    servers = config.get("radiusServers")
    if not _is_server_list(servers) or not servers:
        unread = _not_assessed("radiusServers was not returned, is empty or is malformed")
        radsec = redundancy = unread
    else:
        states = [radsec_of(s) for s in servers]
        off = sum(1 for s in states if s is False)
        unknown = sum(1 for s in states if type(s) is not bool)
        evidence = f"RadSec on for {states.count(True)} of {len(servers)} RADIUS server(s)"
        if off:
            radsec = Status.FAIL, evidence, f"RadSec is off for {off} RADIUS server(s)"
        elif unknown:
            radsec = _not_assessed(f"{evidence}; the RadSec setting was not returned for {unknown}")
        else:
            radsec = Status.PASS, evidence, ""
        count = f"{len(servers)} RADIUS server(s) configured"
        redundancy = ((Status.INFO, count, "a single RADIUS server is a single point of failure")
                      if len(servers) == 1 else (Status.PASS, count, ""))

    enabled = config.get("radiusAccountingEnabled")
    targets = config.get("radiusAccountingServers")
    if enabled is False:
        accounting = Status.FAIL, "RADIUS accounting: off", "RADIUS accounting is off"
    elif enabled is not True:
        accounting = _not_assessed("radiusAccountingEnabled was not returned")
    elif not _is_server_list(targets):
        accounting = _not_assessed("RADIUS accounting: on; radiusAccountingServers was not returned or is malformed")
    elif not targets:
        accounting = Status.FAIL, "RADIUS accounting: on; 0 servers", "no RADIUS accounting server is configured"
    else:
        accounting = Status.PASS, f"RADIUS accounting: on; {len(targets)} server(s)", ""
    return [radsec, accounting, redundancy]


def collect_outbound(client, network: dict) -> Fetch:
    return client.get(f"/networks/{network['id']}/appliance/firewall/l3FirewallRules")


def evaluate_outbound(org: dict, network: dict, l3_rules: Fetch) -> list[Row]:
    add, rows = _collector(org, MX_FAMILY)
    add(str(network["id"]), network["name"], "mx_outbound_deny_default", _outbound(l3_rules))
    return rows


def _outbound(fetch: Fetch) -> Result:
    problem = _problem(fetch, "outbound firewall rules")
    if problem:
        return problem
    rules = fetch.data.get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        return _not_assessed("outbound firewall rules were not returned")

    evidence = f"{len(rules)} outbound rule(s)"
    for number, rule in enumerate(rules, 1):
        if not _rule_ok(rule):
            return _not_assessed(f"{evidence}; rule {number} is missing fields or has an unrecognized policy")
        if _allows_all(rule):
            return (Status.FAIL,
                    f"{evidence}; rule {number} is allow {rule['protocol']} {rule['srcCidr']} to "
                    f"{rule['destCidr']} port {rule['destPort']}",
                    "outbound policy allows any source to any destination")
        if _denies_all(rule):
            return Status.PASS, f"{evidence}; rule {number} denies all remaining traffic", ""
    return Status.FAIL, evidence, "no deny any/any rule, so Meraki's default allow any/any applies"
