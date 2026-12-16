import unittest
from unittest import mock

from meraki_audit.catalog import CATALOG
from meraki_audit.checks import vpn
from meraki_audit.checks.vpn import evaluate_vpn_network, evaluate_vpn_org, resolve_peer_policy
from meraki_audit.client import Fetch
from meraki_audit.model import Status, make_row_id

ORG = {"id": "1001", "name": "Example Org"}
NET = {"id": "N_1", "name": "HQ"}


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    error = f"HTTP {status}" if status else "Timeout"
    return Fetch(data=None, ok=False, http_status=status, error=error)


def policy(**overrides):
    data = {
        "ikeCipherAlgo": ["aes256"], "ikeAuthAlgo": ["sha256"], "ikePrfAlgo": ["prfsha256"],
        "ikeDiffieHellmanGroup": ["group14"], "ikeLifetime": 28800,
        "childCipherAlgo": ["aes256"], "childAuthAlgo": ["sha256"], "childPfsGroup": ["group14"],
        "childLifetime": 3600,
    }
    data.update(overrides)
    return data


def peer(pol=None, **overrides):
    data = {
        "peerId": "101", "name": "Branch ASA", "publicIp": "192.0.2.1", "secret": "placeholder",
        "ikeVersion": "2", "privateSubnets": ["198.51.100.0/24", "203.0.113.0/24"],
        "isRouteBased": False, "ipsecPolicies": policy() if pol is None else pol,
    }
    data.update(overrides)
    return data


def rule(policy_="allow", **overrides):
    data = {"comment": "", "policy": policy_, "protocol": "any", "srcPort": "Any", "srcCidr": "Any",
            "destPort": "Any", "destCidr": "Any", "syslogEnabled": False}
    data.update(overrides)
    return data


DEFAULT_RULE = rule(comment="Default rule")
DENY_ALL = rule("deny", syslogEnabled=True)


def peer_row(p):
    rows = evaluate_vpn_org(ORG, ok({"peers": [p]}), ok({"rules": [DENY_ALL]}))
    matches = [r for r in rows if r.check_id == "vpn_peer_crypto"]
    assert len(matches) == 1
    return matches[0]


def rules_rows(rules):
    fetch = rules if isinstance(rules, Fetch) else ok({"rules": rules})
    rows = evaluate_vpn_org(ORG, ok({"peers": []}), fetch)
    return {r.check_id: r for r in rows}


class PeerCryptoTest(unittest.TestCase):
    def test_strong_peer_passes_with_all_printed_values(self):
        row = peer_row(peer())
        self.assertEqual(row.status, Status.PASS)
        for value in ("Branch ASA", "IKEv2", "aes256", "sha256", "prfsha256", "group14",
                      "198.51.100.0/24", "203.0.113.0/24", "route-based no", "28800", "3600"):
            self.assertIn(value, row.evidence)

    def test_weak_values_fail(self):
        cases = [
            peer(ikeVersion="1"),
            peer(policy(ikeCipherAlgo=["3des"])),
            peer(policy(ikeCipherAlgo=["tripledes"])),
            peer(policy(ikeCipherAlgo=["des"])),
            peer(policy(ikeCipherAlgo=["aes128"])),
            peer(policy(childCipherAlgo=["aes128"])),
            peer(policy(childCipherAlgo=["null"])),
            peer(policy(ikeAuthAlgo=["md5"])),
            peer(policy(childAuthAlgo=["sha1"])),
            peer(policy(ikePrfAlgo=["prfsha1"])),
            peer(policy(ikePrfAlgo=["prfmd5"])),
            peer(policy(ikeDiffieHellmanGroup=["group5"])),
            peer(policy(ikeDiffieHellmanGroup=["group2"])),
            peer(policy(childPfsGroup=["disabled"])),
            peer(policy(childPfsGroup=["group1"])),
            peer(policy(ikeCipherAlgo=["aes256", "tripledes"])),
        ]
        for case in cases:
            with self.subTest(peer=case):
                self.assertEqual(peer_row(case).status, Status.FAIL)

    def test_default_prf_and_missing_prf_are_accepted(self):
        self.assertEqual(peer_row(peer(policy(ikePrfAlgo=["default"]))).status, Status.PASS)
        pol = policy()
        del pol["ikePrfAlgo"]
        self.assertEqual(peer_row(peer(pol)).status, Status.PASS)

    def test_unknown_preset_without_policies(self):
        p = peer(ipsecPoliciesPreset="aws_v2")
        del p["ipsecPolicies"]
        self.assertIsNone(resolve_peer_policy(p))
        row = peer_row(p)
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertIn("aws_v2", row.evidence)
        self.assertIn("198.51.100.0/24", row.evidence)

    def test_ikev1_fails_even_if_policy_unresolvable(self):
        p = peer(ikeVersion="1", ipsecPoliciesPreset="default (insecure)")
        del p["ipsecPolicies"]
        self.assertEqual(peer_row(p).status, Status.FAIL)

    def test_unknown_preset_with_clean_policies_is_not_a_pass(self):
        row = peer_row(peer(ipsecPoliciesPreset="secure"))
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertNotIn("aes256", row.evidence)

    def test_unknown_preset_ignores_leftover_policies(self):
        leftover = policy(ikeCipherAlgo=["3des"], ikeAuthAlgo=["md5"], ikeDiffieHellmanGroup=["group2"])
        for preset in ("aws", "default (insecure)", 7):
            with self.subTest(preset=preset):
                p = peer(leftover, ipsecPoliciesPreset=preset)
                self.assertIsNone(resolve_peer_policy(p))
                row = peer_row(p)
                self.assertEqual(row.status, Status.NOT_ASSESSED)
                text = row.evidence + row.reason
                for hidden in ("3des", "md5", "group2", "28800", "phase 1", "no IPsec algorithms"):
                    self.assertNotIn(hidden, text)

    def test_ikev1_with_unknown_preset_fails_on_the_version_only(self):
        row = peer_row(peer(policy(ikeCipherAlgo=["3des"]), ikeVersion="1", ipsecPoliciesPreset="aws"))
        self.assertEqual(row.status, Status.FAIL)
        self.assertEqual(row.reason, "weak IPsec settings: IKEv1")
        self.assertNotIn("3des", row.evidence)

    def test_verified_preset_is_resolved(self):
        with mock.patch.dict(vpn.PRESET_POLICIES, {"test-preset": policy(ikeCipherAlgo=["aes128"])}):
            row = peer_row(peer(ipsecPoliciesPreset="test-preset"))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("aes128", row.evidence)

    def test_missing_malformed_or_unrecognized_fields(self):
        incomplete = policy()
        del incomplete["childPfsGroup"]
        cases = [
            peer(incomplete),
            peer(policy(ikeAuthAlgo=[])),
            peer(policy(ikeAuthAlgo="sha256")),
            peer(policy(ikeAuthAlgo=["sha256", 5])),
            peer(policy(ikeCipherAlgo=["rot13"])),
            peer(policy(ikeDiffieHellmanGroup=["banana"])),
            peer(ikeVersion=None),
            peer(ipsecPolicies="nope"),
            peer(ipsecPolicies={}),
            peer(ipsecPoliciesPreset=7),
        ]
        for case in cases:
            with self.subTest(peer=case):
                self.assertEqual(peer_row(case).status, Status.NOT_ASSESSED)

    def test_weak_value_beside_a_malformed_one_still_fails(self):
        row = peer_row(peer(policy(ikeAuthAlgo=["md5", 5])))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("md5", row.evidence)

    def test_no_peers_is_not_applicable(self):
        self.assertEqual(rules_rows([DENY_ALL])["vpn_peer_crypto"].status, Status.NOT_APPLICABLE)

    def test_peers_unreadable_or_malformed(self):
        for fetch in (failed(), failed(None), ok({}), ok([]), ok({"peers": None}), ok({"peers": ["x"]})):
            with self.subTest(fetch=fetch):
                rows = evaluate_vpn_org(ORG, fetch, ok({"rules": [DENY_ALL]}))
                row = next(r for r in rows if r.check_id == "vpn_peer_crypto")
                self.assertEqual(row.status, Status.NOT_ASSESSED)

    def test_row_ids_are_per_peer_and_stable(self):
        a, b = peer(), peer(peerId="102", name="DR")
        first = evaluate_vpn_org(ORG, ok({"peers": [a, b]}), ok({"rules": []}))
        second = evaluate_vpn_org(ORG, ok({"peers": [b, a]}), ok({"rules": []}))
        ids = {r.row_id for r in first if r.check_id == "vpn_peer_crypto"}
        self.assertEqual(ids, {make_row_id("1001", f"peer:{i}", "vpn_peer_crypto") for i in ("101", "102")})
        self.assertEqual(ids, {r.row_id for r in second if r.check_id == "vpn_peer_crypto"})

    def test_duplicate_peer_identifiers_get_distinct_rows(self):
        rows = evaluate_vpn_org(ORG, ok({"peers": [peer(), peer()]}), ok({"rules": []}))
        ids = [r.row_id for r in rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_dedupe_suffix_does_not_collide_with_a_real_key(self):
        for names in (["A", "A", "A:2"], ["A:2", "A", "A"]):
            with self.subTest(names=names):
                peers = [peer(peerId=None, name=n) for n in names]
                rows = evaluate_vpn_org(ORG, ok({"peers": peers}), ok({"rules": []}))
                ids = [r.row_id for r in rows if r.check_id == "vpn_peer_crypto"]
                self.assertEqual(len(set(ids)), 3)

    def test_secret_never_appears_in_any_row(self):
        marker = "PSK-MUST-NOT-LEAK"
        pol_missing = peer(secret=marker, peerId="2")
        del pol_missing["ipsecPolicies"]
        peers = [
            peer(secret=marker), pol_missing,
            peer(policy(ikeCipherAlgo=["des"]), secret=marker, peerId="3", ikeVersion="1"),
            peer(secret=marker, peerId=None, name=None, publicIp=None),
            peer({"secret": marker}, secret=marker, peerId="4",
                 ebgpNeighbor={"authentication": {"password": marker}}),
        ]
        rows = evaluate_vpn_org(ORG, ok({"peers": peers}), ok({"rules": []}))
        for row in rows:
            self.assertNotIn(marker, repr(row))
        for p in peers:
            self.assertNotIn(marker, repr(resolve_peer_policy(p)))


class ResolvePeerPolicyTest(unittest.TestCase):
    def test_returns_normalized_algorithm_lists(self):
        resolved = resolve_peer_policy(peer(policy(ikeCipherAlgo=["AES256"])))
        self.assertEqual(resolved["ikeCipherAlgo"], ["aes256"])
        self.assertEqual(resolved["childPfsGroup"], ["group14"])
        self.assertEqual(resolved["ikeLifetime"], 28800)

    def test_unresolvable(self):
        for p in ({}, {"ipsecPolicies": None}, {"ipsecPolicies": {}}, {"ipsecPolicies": []}):
            self.assertIsNone(resolve_peer_policy(p))


class VpnFirewallTest(unittest.TestCase):
    def test_only_default_allow_fails(self):
        row = rules_rows([DEFAULT_RULE])["vpn_firewall_any_any"]
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("1 rule(s)", row.evidence)

    def test_empty_rule_list_fails_on_implicit_default(self):
        self.assertEqual(rules_rows([])["vpn_firewall_any_any"].status, Status.FAIL)

    def test_no_terminal_deny_fails(self):
        rules = [rule(destPort="443", destCidr="192.0.2.0/24")]
        self.assertEqual(rules_rows(rules)["vpn_firewall_any_any"].status, Status.FAIL)

    def test_deny_all_shadows_default(self):
        row = rules_rows([DENY_ALL, DEFAULT_RULE])["vpn_firewall_any_any"]
        self.assertEqual(row.status, Status.PASS)
        for value in ("2 rule(s)", "last rule policy allow", "1 any-to-any allow", "1 logging to syslog"):
            self.assertIn(value, row.evidence)

    def test_allow_any_before_deny_all_fails(self):
        row = rules_rows([rule(), DENY_ALL])["vpn_firewall_any_any"]
        self.assertEqual(row.status, Status.FAIL)

    def test_allow_tcp_all_ports_before_deny_all_fails(self):
        for protocol in ("tcp", "udp"):
            with self.subTest(protocol=protocol):
                rows = rules_rows([rule(protocol=protocol, destPort="1-65535"), DENY_ALL])
                row = rows["vpn_firewall_any_any"]
                self.assertEqual(row.status, Status.FAIL)
                self.assertIn("1 any-to-any allow rule(s)", row.evidence)

    def test_icmp_or_source_port_limited_allow_before_deny_all_is_not_allow_all(self):
        for allow in (rule(protocol="icmp"), rule(protocol="tcp", srcPort="443")):
            with self.subTest(allow=allow):
                row = rules_rows([allow, DENY_ALL])["vpn_firewall_any_any"]
                self.assertEqual(row.status, Status.PASS)
                self.assertIn("0 any-to-any allow rule(s)", row.evidence)

    def test_vpn_and_outbound_share_one_predicate(self):
        from meraki_audit.checks import access
        self.assertIs(access._allows_all, vpn._allows_all)

    def test_narrow_deny_is_not_deny_all(self):
        rules = [rule("deny", protocol="tcp"), DEFAULT_RULE]
        self.assertEqual(rules_rows(rules)["vpn_firewall_any_any"].status, Status.FAIL)

    def test_only_ipv4_or_literal_any_deny_is_deny_all(self):
        cases = [
            ("::/0", "::/0", Status.FAIL),
            ("0.0.0.0/0", "::/0", Status.FAIL),
            ("::/0", "0.0.0.0/0", Status.FAIL),
            ("Any", "::/0", Status.FAIL),
            ("0.0.0.0/0", "0.0.0.0/0", Status.PASS),
            ("any", "Any", Status.PASS),
        ]
        for src, dest, expected in cases:
            with self.subTest(src=src, dest=dest):
                rules = [rule("deny", srcCidr=src, destCidr=dest), DEFAULT_RULE]
                self.assertEqual(rules_rows(rules)["vpn_firewall_any_any"].status, expected)

    def test_ipv6_allow_any_is_still_detected(self):
        rules = [rule(srcCidr="::/0", destCidr="::/0"), DENY_ALL]
        self.assertEqual(rules_rows(rules)["vpn_firewall_any_any"].status, Status.FAIL)

    def test_malformed_rule_before_conclusion(self):
        rows = rules_rows([{"policy": "allow"}, DENY_ALL])
        row = rows["vpn_firewall_any_any"]
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertIn("2 rule(s)", row.evidence)

    def test_unreadable_or_malformed(self):
        for fetch in (failed(), failed(None), ok({}), ok([]), ok({"rules": None}), ok({"rules": [1]})):
            with self.subTest(fetch=fetch):
                rows = rules_rows(fetch)
                self.assertEqual(rows["vpn_firewall_any_any"].status, Status.NOT_ASSESSED)
                self.assertEqual(rows["vpn_firewall_logging"].status, Status.NOT_ASSESSED)

    def test_no_syslog_rule_fails(self):
        self.assertEqual(rules_rows([DEFAULT_RULE])["vpn_firewall_logging"].status, Status.FAIL)
        self.assertEqual(rules_rows([])["vpn_firewall_logging"].status, Status.FAIL)

    def test_syslog_rule_passes(self):
        row = rules_rows([DENY_ALL, DEFAULT_RULE])["vpn_firewall_logging"]
        self.assertEqual(row.status, Status.PASS)
        self.assertIn("1 logging to syslog", row.evidence)

    def test_syslog_field_missing(self):
        bare = rule()
        del bare["syslogEnabled"]
        self.assertEqual(rules_rows([bare])["vpn_firewall_logging"].status, Status.NOT_ASSESSED)


def s2s(**overrides):
    data = {
        "mode": "spoke", "hubs": [{"hubId": "N_2"}, {"hubId": "N_3"}],
        "subnets": [{"localSubnet": "192.0.2.0/25", "useVpn": True},
                    {"localSubnet": "192.0.2.128/25", "useVpn": False}],
        "natTraversal": {"mode": "automatic"},
    }
    data.update(overrides)
    return ok(data)


def status_entry(*peers, network="N_1"):
    return {"networkId": network, "merakiVpnPeers": list(peers)}


def auto_peer(nid="N_2", reach="reachable", name="DC"):
    return {"networkId": nid, "networkName": name, "reachability": reach}


def user(expires="2027-01-01T00:00:00Z", name="Pat", account="Client VPN", **overrides):
    data = {"id": "u1", "name": name, "email": "pat@example.com", "accountType": account,
            "authorizations": [{"expiresAt": expires}]}
    data.update(overrides)
    return data


def network_rows(s=None, statuses=None, users=None):
    rows = evaluate_vpn_network(
        ORG, NET, s2s() if s is None else s,
        ok([status_entry(auto_peer())]) if statuses is None else statuses,
        ok([user()]) if users is None else users)
    out = {}
    for row in rows:
        out.setdefault(row.check_id, []).append(row)
    return out


class SiteToSiteTest(unittest.TestCase):
    def test_info_with_all_printed_values(self):
        [row] = network_rows()["vpn_site_to_site"]
        self.assertEqual(row.status, Status.INFO)
        for value in ("mode spoke", "2 hub(s)", "N_2", "N_3", "1 of 2", "192.0.2.0/25",
                      "NAT traversal automatic", "Auto VPN peers: 1 reachable, 0 unreachable, 0 not assessed"):
            self.assertIn(value, row.evidence)

    def test_mode_none_is_not_applicable(self):
        rows = network_rows(s2s(mode="none", hubs=[], subnets=[]), ok([]))
        self.assertEqual(rows["vpn_site_to_site"][0].status, Status.NOT_APPLICABLE)
        self.assertEqual(rows["vpn_auto_peer"][0].status, Status.NOT_APPLICABLE)

    def test_hub_with_no_upstream_hubs_is_fine(self):
        [row] = network_rows(s2s(mode="hub", hubs=[]))["vpn_site_to_site"]
        self.assertEqual(row.status, Status.INFO)

    def test_missing_or_malformed_keeps_fetched_values(self):
        cases = [
            s2s(hubs=None), s2s(hubs=[]), s2s(subnets=None), s2s(subnets=[]),
            s2s(subnets=[{"localSubnet": "192.0.2.0/25"}]), s2s(natTraversal=None), s2s(mode="weird"),
        ]
        for case in cases:
            with self.subTest(data=case.data):
                [row] = network_rows(case)["vpn_site_to_site"]
                self.assertEqual(row.status, Status.NOT_ASSESSED)
                self.assertIn(case.data["mode"], row.evidence)

    def test_unreadable(self):
        for fetch in (failed(), failed(None), ok(None), ok({})):
            [row] = network_rows(fetch)["vpn_site_to_site"]
            self.assertEqual(row.status, Status.NOT_ASSESSED)


class AutoPeerTest(unittest.TestCase):
    def test_unreachable_fails(self):
        rows = network_rows(statuses=ok([status_entry(auto_peer(), auto_peer("N_3", "unreachable", "DR"))]))
        by_status = {r.status: r for r in rows["vpn_auto_peer"]}
        self.assertEqual(set(by_status), {Status.PASS, Status.FAIL})
        self.assertIn("DR", by_status[Status.FAIL].evidence)
        self.assertEqual(by_status[Status.FAIL].row_id,
                         make_row_id("1001", "N_1:autovpn-peer:N_3", "vpn_auto_peer"))
        self.assertIn("Auto VPN peers: 1 reachable, 1 unreachable, 0 not assessed",
                      rows["vpn_site_to_site"][0].evidence)

    def test_summary_counts_unknown_reachability_separately(self):
        rows = network_rows(statuses=ok([status_entry(auto_peer(reach=None), auto_peer("N_3", "perhaps"))]))
        evidence = rows["vpn_site_to_site"][0].evidence
        self.assertIn("Auto VPN peers: 0 reachable, 0 unreachable, 2 not assessed", evidence)
        self.assertNotIn("incomplete", evidence)

    def test_summary_is_flagged_incomplete_on_unreadable_entries(self):
        for entries in ([status_entry(auto_peer(), {"reachability": "reachable"})],
                        [status_entry(auto_peer()), {"networkId": "N_1"}],
                        [{"networkId": "N_1"}]):
            with self.subTest(entries=entries):
                rows = network_rows(statuses=ok(entries))
                self.assertIn("incomplete: merakiVpnPeers", rows["vpn_site_to_site"][0].evidence)

    def test_same_peer_in_two_status_entries_is_one_row_with_worst_result(self):
        rows = network_rows(statuses=ok([status_entry(auto_peer()), status_entry(auto_peer(reach="unreachable"))]))
        self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.FAIL])

    def test_missing_or_unknown_reachability(self):
        for reach in (None, "perhaps"):
            rows = network_rows(statuses=ok([status_entry(auto_peer(reach=reach))]))
            self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.NOT_ASSESSED])

    def test_peer_without_network_id(self):
        rows = network_rows(statuses=ok([status_entry({"reachability": "reachable"})]))
        self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.NOT_ASSESSED])

    def test_no_peers_listed_is_not_applicable(self):
        rows = network_rows(statuses=ok([status_entry()]))
        self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.NOT_APPLICABLE])

    def test_vpn_on_but_no_status_entry(self):
        rows = network_rows(statuses=ok([status_entry(auto_peer(), network="N_9")]))
        self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.NOT_ASSESSED])

    def test_unreadable_or_malformed(self):
        for fetch in (failed(), failed(None), ok({}), ok([{"networkId": "N_1"}]), ok([1])):
            rows = network_rows(statuses=fetch)
            self.assertEqual([r.status for r in rows["vpn_auto_peer"]], [Status.NOT_ASSESSED])


class ClientVpnUsersTest(unittest.TestCase):
    def check(self, fetch):
        [row] = network_rows(users=fetch)["vpn_client_users"]
        return row

    def test_never_expiring_fails(self):
        row = self.check(ok([user("Never", name="Sam"), user()]))
        self.assertEqual(row.status, Status.FAIL)
        for value in ("2 Client VPN user(s)", "1 never-expiring", "Sam"):
            self.assertIn(value, row.evidence)

    def test_dated_passes(self):
        row = self.check(ok([user()]))
        self.assertEqual(row.status, Status.PASS)
        self.assertIn("0 never-expiring", row.evidence)

    def test_other_account_types_are_ignored(self):
        self.assertEqual(self.check(ok([user("Never", account="802.1X")])).status, Status.NOT_APPLICABLE)

    def test_no_users_is_not_applicable(self):
        self.assertEqual(self.check(ok([])).status, Status.NOT_APPLICABLE)

    def test_missing_or_malformed(self):
        cases = [
            user(authorizations=None), user(authorizations=[]), user(authorizations=[{}]),
            user(authorizations=["Never"]), user(""), user(account=None),
        ]
        for case in cases:
            with self.subTest(user=case):
                self.assertEqual(self.check(ok([case])).status, Status.NOT_ASSESSED)

    def test_never_beside_malformed_still_fails(self):
        self.assertEqual(self.check(ok([user("Never"), user(authorizations=None)])).status, Status.FAIL)

    def test_unreadable(self):
        for fetch in (failed(), failed(None), ok({}), ok(["x"])):
            self.assertEqual(self.check(fetch).status, Status.NOT_ASSESSED)


class CatalogCoverageTest(unittest.TestCase):
    def test_every_vpn_check_is_in_the_catalog(self):
        for check_id in ("vpn_peer_crypto", "vpn_firewall_any_any", "vpn_firewall_logging",
                         "vpn_site_to_site", "vpn_auto_peer", "vpn_client_users"):
            self.assertIn(check_id, CATALOG)


if __name__ == "__main__":
    unittest.main()
