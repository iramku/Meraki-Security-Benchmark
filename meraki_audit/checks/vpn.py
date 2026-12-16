"""Site-to-site VPN, third-party IPsec peers, VPN firewall rules and Client VPN users.

Evidence is built from named fields only. A peer object also carries its pre-shared key
(`secret`) and may carry a BGP password, so peers are never formatted as a whole.
"""

import re
from ..client import Fetch
from ..model import Row, Status
from .mx import _collector, _list_problem, _not_assessed, _problem

FAMILY = "VPN"

# Preset name (ipsecPoliciesPreset) -> the ipsecPolicies it applies. Only values published by
# Meraki belong here. Empty on purpose: checked 2026-12-16, neither the API reference nor the
# configuration guides state the algorithms behind any preset (the guide shows screenshots).
# - https://developer.cisco.com/meraki/api-v1/get-organization-appliance-vpn-third-party-vpn-peers/
# - https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Site-to-site_VPN/Custom_IPsec_policies_with_Site-to-site_VPN
# - https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Site-to-site_VPN/IPsec_VPN_Configuration_Settings
PRESET_POLICIES: dict[str, dict] = {}

_WEAK_CIPHERS = {"des", "3des", "tripledes", "aes128", "null"}
_STRONG_CIPHERS = {"aes192", "aes256"}
_WEAK_AUTH = {"md5", "sha1"}
_STRONG_AUTH = {"sha256", "sha384", "sha512"}
_WEAK_PRF = {"prfmd5", "prfsha1"}
_STRONG_PRF = {"default", "prfsha256", "prfsha384", "prfsha512"}
_WEAK_GROUPS = {"group1", "group2", "group5"}
_STRONG_GROUPS = {f"group{n}" for n in (14, 15, 16, 17, 18, 19, 20, 21)}

# key, label, weak values, acceptable values, required
_PHASES = (
    ("phase 1", "ikeLifetime", (
        ("ikeCipherAlgo", "cipher", _WEAK_CIPHERS, _STRONG_CIPHERS, True),
        ("ikeAuthAlgo", "auth", _WEAK_AUTH, _STRONG_AUTH, True),
        ("ikePrfAlgo", "PRF", _WEAK_PRF, _STRONG_PRF, False),
        ("ikeDiffieHellmanGroup", "DH", _WEAK_GROUPS, _STRONG_GROUPS, True),
    )),
    ("phase 2", "childLifetime", (
        ("childCipherAlgo", "cipher", _WEAK_CIPHERS, _STRONG_CIPHERS, True),
        ("childAuthAlgo", "auth", _WEAK_AUTH, _STRONG_AUTH, True),
        ("childPfsGroup", "PFS", _WEAK_GROUPS | {"disabled"}, _STRONG_GROUPS, True),
    )),
)


def resolve_peer_policy(peer: dict) -> dict | None:
    """The IPsec policy to assess for a third-party peer, or None if there is none to read.

    With no preset, the peer's returned ipsecPolicies is used, reduced to the known algorithm keys
    (lists of lowercased strings, unusable items dropped) and the two lifetimes. Keys may be absent.
    A preset in PRESET_POLICIES supplies its own policy. For any other preset the result is None:
    Meraki ignores ipsecPolicies when a preset is set, so they are not read.
    """
    preset = peer.get("ipsecPoliciesPreset")
    if preset:
        source = PRESET_POLICIES.get(preset) if isinstance(preset, str) else None
    else:
        source = peer.get("ipsecPolicies")
    if not isinstance(source, dict):
        return None
    policy = {}
    for _, lifetime, fields in _PHASES:
        for key, *_ in fields:
            values = source.get(key)
            if isinstance(values, list):
                strings = [v.lower() for v in values if isinstance(v, str) and v]
                if strings:
                    policy[key] = strings
        if type(source.get(lifetime)) is int:
            policy[lifetime] = source[lifetime]
    return policy or None


def evaluate_vpn_org(org: dict, peers: Fetch, rules: Fetch) -> list[Row]:
    add, rows = _collector(org, FAMILY)

    problem = _problem(peers, "third-party VPN peers")
    listed = None if problem else peers.data.get("peers")
    if problem:
        add("org", "Organization", "vpn_peer_crypto", problem)
    elif not isinstance(listed, list) or not all(isinstance(p, dict) for p in listed):
        add("org", "Organization", "vpn_peer_crypto", _not_assessed("third-party VPN peers were not returned"))
    elif not listed:
        add("org", "Organization", "vpn_peer_crypto",
            (Status.NOT_APPLICABLE, "no third-party VPN peers configured", ""))
    else:
        emitted = set()
        for peer in listed:
            key = str(peer.get("peerId") or peer.get("name") or peer.get("publicIp") or "unidentified")
            scope_id, n = f"peer:{key}", 1
            while scope_id in emitted:
                n += 1
                scope_id = f"peer:{key}:{n}"
            emitted.add(scope_id)
            label = peer.get("name") or peer.get("publicIp") or "(unnamed peer)"
            add(scope_id, f"Third-party peer {label}", "vpn_peer_crypto", _peer_crypto(peer))

    for check_id, result in _firewall(rules):
        add("org", "Organization VPN firewall", check_id, result)
    return rows


def _peer_crypto(peer: dict) -> tuple[Status, str, str]:
    weak, unknown = [], []
    version = str(peer.get("ikeVersion"))
    if version == "1":
        weak.append("IKEv1")
    elif version != "2":
        unknown.append("ikeVersion was not returned or is unrecognized")

    parts = [
        f"peer {peer.get('name') or '(unnamed)'}",
        f"public IP {peer.get('publicIp') or 'not returned'}",
        f"IKEv{version}" if version in ("1", "2") else "IKE version not returned",
    ]
    preset = peer.get("ipsecPoliciesPreset")
    verified = isinstance(preset, str) and preset in PRESET_POLICIES
    if preset:
        parts.append(f"preset {preset}" if isinstance(preset, str) else "preset value unreadable")
        if not verified:
            unknown.append("a policy preset is configured and its algorithms are not published by Meraki; "
                           "Meraki ignores ipsecPolicies when a preset is set")

    policy = resolve_peer_policy(peer)
    if policy is None:
        if verified or not preset:
            unknown.append("no IPsec algorithms were returned")
    else:
        raw = PRESET_POLICIES[preset] if verified else peer["ipsecPolicies"]
        for phase, lifetime, fields in _PHASES:
            shown = []
            for key, label, bad, good, required in fields:
                values = policy.get(key, [])
                if values:
                    shown.append(f"{label} {'/'.join(values)}")
                if key not in raw and not required:
                    continue
                if not values or len(values) != len(raw[key]):
                    unknown.append(f"{key} was not returned or is malformed")
                for value in values:
                    if value in bad:
                        weak.append(f"{phase} {label} {value}")
                    elif value not in good:
                        unknown.append(f"{phase} {label} {value} is unrecognized")
            if lifetime in policy:
                shown.append(f"lifetime {policy[lifetime]}")
            if shown:
                parts.append(f"{phase}: {', '.join(shown)}")

    subnets = peer.get("privateSubnets")
    if isinstance(subnets, list):
        parts.append(f"remote subnets {', '.join(str(s) for s in subnets) or 'none'}")
    else:
        parts.append("remote subnets not returned")
    route_based = peer.get("isRouteBased")
    parts.append("route-based " + {True: "yes", False: "no"}.get(
        route_based if type(route_based) is bool else None, "not returned"))

    evidence = "; ".join(parts)
    if weak:
        note = f"; also not assessed: {'; '.join(unknown)}" if unknown else ""
        return Status.FAIL, evidence + note, "weak IPsec settings: " + ", ".join(weak)
    if unknown:
        why = "; ".join(unknown)
        return Status.NOT_ASSESSED, f"{evidence}; {why}", why
    return Status.PASS, evidence, ""


def _is_any(value: str) -> bool:
    return any(item.strip().lower() in ("any", "0.0.0.0/0", "::/0") for item in value.split(","))


def _allows_all(rule: dict) -> bool:
    """Any destination on any port over any protocol, TCP or UDP, from any source. Either IP version.

    Shared by the VPN firewall and MX outbound checks.
    """
    def items(key: str) -> set[str]:
        return {item.strip().lower() for item in rule[key].split(",")}

    everywhere = {"any", "0.0.0.0/0", "::/0"}
    return (rule["policy"] == "allow"
            and rule["protocol"].strip().lower() in ("any", "tcp", "udp")
            and bool(items("srcCidr") & everywhere) and bool(items("destCidr") & everywhere)
            and all(items(k) & {"any", "1-65535"} for k in ("srcPort", "destPort")))


def _denies_all(rule: dict) -> bool:
    """Stricter about addresses than _allows_all: a ::/0 deny leaves all IPv4 traffic to the default allow."""
    def has(key: str, value: str) -> bool:
        return value in (item.strip().lower() for item in rule[key].split(","))

    return (rule["policy"] == "deny"
            and all(_is_any(rule[k]) for k in ("protocol", "srcPort", "destPort"))
            and any(has("srcCidr", v) and has("destCidr", v) for v in ("any", "0.0.0.0/0")))


def _rule_ok(rule: dict) -> bool:
    return (rule.get("policy") in ("allow", "deny")
            and all(isinstance(rule.get(k), str) and rule[k]
                    for k in ("protocol", "srcPort", "srcCidr", "destPort", "destCidr")))


def _firewall(fetch: Fetch) -> list[tuple[str, tuple[Status, str, str]]]:
    problem = _problem(fetch, "VPN firewall rules")
    rules = None if problem else fetch.data.get("rules")
    if not problem and (not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules)):
        problem = _not_assessed("VPN firewall rules were not returned")
    if problem:
        return [("vpn_firewall_any_any", problem), ("vpn_firewall_logging", problem)]

    allows = sum(1 for r in rules if _rule_ok(r) and _allows_all(r))
    logging = sum(1 for r in rules if r.get("syslogEnabled") is True)
    last = (rules[-1].get("policy") or "not returned") if rules else "N/A"
    evidence = (f"{len(rules)} rule(s); last rule policy {last}; {allows} any-to-any allow rule(s); "
                f"{logging} logging to syslog")

    if logging:
        logged = Status.PASS, evidence, ""
    elif any(type(r.get("syslogEnabled")) is not bool for r in rules):
        why = "syslogEnabled was not returned for every rule"
        logged = Status.NOT_ASSESSED, f"{evidence}; {why}", why
    else:
        logged = Status.FAIL, evidence, "no VPN firewall rule logs to syslog"
    return [("vpn_firewall_any_any", _deny_by_default(rules, evidence)), ("vpn_firewall_logging", logged)]


def _deny_by_default(rules: list[dict], evidence: str) -> tuple[Status, str, str]:
    for number, rule in enumerate(rules, 1):
        if not _rule_ok(rule):
            why = f"rule {number} is missing fields or has an unrecognized policy"
            return Status.NOT_ASSESSED, f"{evidence}; {why}", why
        if _allows_all(rule):
            return Status.FAIL, evidence, f"rule {number} allows any source to any destination"
        if _denies_all(rule):
            return Status.PASS, f"{evidence}; rule {number} denies all remaining traffic", ""
    return Status.FAIL, evidence, "no deny any/any rule, so Meraki's default allow any/any applies"


def evaluate_vpn_network(
    org: dict, network: dict, s2s: Fetch, statuses: Fetch, auth_users: Fetch,
) -> list[Row]:
    add, rows = _collector(org, FAMILY)
    net_id, name = str(network["id"]), network["name"]
    mode = s2s.data.get("mode") if s2s.ok and isinstance(s2s.data, dict) else None

    peers, peers_problem, incomplete = _auto_peers(statuses, net_id, mode)
    summary = ""
    if peers or incomplete:
        states = [result[0] for _, _, result in peers]
        summary = (f"; Auto VPN peers: {states.count(Status.PASS)} reachable, "
                   f"{states.count(Status.FAIL)} unreachable, {states.count(Status.NOT_ASSESSED)} not assessed")
        if incomplete:
            summary += " (incomplete: merakiVpnPeers was not returned or contains unreadable entries)"

    add(net_id, name, "vpn_site_to_site", _site_to_site(s2s, summary))
    if peers_problem:
        add(net_id, name, "vpn_auto_peer", peers_problem)
    for peer_id, label, result in peers:
        add(f"{net_id}:autovpn-peer:{peer_id}", f"{name} / Auto VPN peer {label}", "vpn_auto_peer", result)
    add(net_id, name, "vpn_client_users", _client_users(auth_users))
    return rows


def _site_to_site(fetch: Fetch, peer_summary: str) -> tuple[Status, str, str]:
    problem = _problem(fetch, "site-to-site VPN settings")
    if problem:
        return problem
    data, unknown = fetch.data, []
    mode = data.get("mode")
    if mode not in ("none", "spoke", "hub"):
        unknown.append("mode was not returned or is unrecognized")
    parts = [f"mode {mode if isinstance(mode, str) and mode else 'not returned'}"]

    hubs = data.get("hubs")
    if isinstance(hubs, list) and all(isinstance(h, dict) and h.get("hubId") for h in hubs):
        ids = ", ".join(str(h["hubId"]) for h in hubs)
        parts.append(f"{len(hubs)} hub(s)" + (f": {ids}" if ids else ""))
        if mode == "spoke" and not hubs:
            unknown.append("spoke mode with no hubs returned")
    else:
        unknown.append("hubs were not returned or are malformed")

    subnets = data.get("subnets")
    if isinstance(subnets, list) and all(isinstance(s, dict) for s in subnets):
        used = [str(s.get("localSubnet") or "(subnet not returned)") for s in subnets if s.get("useVpn") is True]
        parts.append(f"subnets in VPN {len(used)} of {len(subnets)}" + (f": {', '.join(used)}" if used else ""))
        if not subnets:
            unknown.append("no local subnets were returned")
        elif any(type(s.get("useVpn")) is not bool or not s.get("localSubnet") for s in subnets):
            unknown.append("a subnet is missing localSubnet or useVpn")
    else:
        unknown.append("subnets were not returned or are malformed")

    nat = data.get("natTraversal")
    nat_mode = nat.get("mode") if isinstance(nat, dict) else None
    if isinstance(nat_mode, str) and nat_mode:
        parts.append(f"NAT traversal {nat_mode}")
    else:
        unknown.append("natTraversal.mode was not returned")

    evidence = "; ".join(parts) + peer_summary
    if mode == "none":
        return Status.NOT_APPLICABLE, evidence, ""
    if unknown:
        why = "; ".join(unknown)
        return Status.NOT_ASSESSED, f"{evidence}; {why}", why
    return Status.INFO, evidence, ""


def _auto_peers(fetch: Fetch, net_id: str, mode):
    """(per-peer results, network-level result or None, whether some peer entries were unreadable)."""
    problem = _list_problem(fetch, "Auto VPN statuses")
    if problem:
        return [], problem, False
    entries = [e for e in fetch.data if e.get("networkId") == net_id]
    if not entries:
        if mode == "none":
            return [], (Status.NOT_APPLICABLE, "site-to-site VPN mode is none", ""), False
        return [], _not_assessed("no Auto VPN status was returned for this network"), False

    found: dict[str, tuple[str, set]] = {}
    unreadable = False
    for entry in entries:
        listed = entry.get("merakiVpnPeers")
        if not isinstance(listed, list):
            unreadable = True
            continue
        for peer in listed:
            peer_id = peer.get("networkId") if isinstance(peer, dict) else None
            if not isinstance(peer_id, str) or not peer_id:
                unreadable = True
                continue
            label = str(peer.get("networkName") or peer_id)
            reach = peer.get("reachability")
            found.setdefault(peer_id, (label, set()))[1].add(
                reach if isinstance(reach, str) and reach else "not returned")

    results = []
    for peer_id, (label, values) in found.items():
        evidence = f"Auto VPN peer {label}: {', '.join(sorted(values))}"
        if "unreachable" in values:
            result = Status.FAIL, evidence, "Auto VPN peer is not reachable"
        elif values == {"reachable"}:
            result = Status.PASS, evidence, ""
        else:
            why = "reachability was not returned or is unrecognized"
            result = Status.NOT_ASSESSED, f"{evidence}; {why}", why
        results.append((peer_id, label, result))

    if unreadable:
        return results, _not_assessed("merakiVpnPeers was not returned or contains unreadable entries"), True
    if not results:
        return [], (Status.NOT_APPLICABLE, "no Auto VPN peers listed for this network", ""), False
    return results, None, False


def _client_users(fetch: Fetch) -> tuple[Status, str, str]:
    problem = _list_problem(fetch, "Meraki authentication users")
    if problem:
        return problem
    untyped = sum(1 for u in fetch.data if not isinstance(u.get("accountType"), str) or not u["accountType"])
    users = [u for u in fetch.data if u.get("accountType") == "Client VPN"]
    never, unreadable = [], 0
    for user in users:
        auths = user.get("authorizations")
        auths = auths if isinstance(auths, list) else []
        expiries = [a.get("expiresAt") if isinstance(a, dict) else None for a in auths]
        if "Never" in expiries:
            never.append(str(user.get("name") or user.get("email") or "(unnamed user)"))
        elif not expiries or not all(isinstance(e, str) and re.match(r"\d{4}-\d{2}-\d{2}", e) for e in expiries):
            unreadable += 1

    evidence = f"{len(users)} Client VPN user(s) (Meraki cloud auth); {len(never)} never-expiring"
    if never:
        evidence += ": " + ", ".join(sorted(never))
    notes = []
    if unreadable:
        notes.append(f"expiresAt was not returned or is unreadable for {unreadable} user(s)")
    if untyped:
        notes.append(f"accountType was not returned for {untyped} user(s)")
    if notes:
        evidence += "; " + "; ".join(notes)
    if never:
        return Status.FAIL, evidence, f"{len(never)} Client VPN user(s) have an authorization that never expires"
    if notes:
        return Status.NOT_ASSESSED, evidence, "; ".join(notes)
    if not users:
        return Status.NOT_APPLICABLE, evidence, ""
    return Status.PASS, evidence, ""
