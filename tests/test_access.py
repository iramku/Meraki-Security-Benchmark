import unittest
from unittest import mock

from meraki_audit.catalog import CATALOG
from meraki_audit.checks.access import collect_outbound, evaluate_network_access, evaluate_outbound
from meraki_audit.client import Fetch
from meraki_audit.model import Status, make_row_id

ORG = {"id": "1001", "name": "Example Org"}
NET = {"id": "N_1", "name": "HQ"}
RADIUS_CHECKS = ("radius_radsec", "radius_accounting", "radius_server_redundancy")


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    error = f"HTTP {status}" if status else "Timeout"
    return Fetch(data=None, ok=False, http_status=status, error=error)


def server(radsec=True):
    return {"host": "192.0.2.10", "port": 2083, "radsecEnabled": radsec}


def ssid(number=0, auth="8021x-radius", **overrides):
    data = {
        "number": number, "name": f"Corp {number}", "enabled": True, "authMode": auth,
        "splashPage": "None", "radiusServers": [server(), server()],
        "radiusAccountingEnabled": True, "radiusAccountingServers": [{"host": "192.0.2.10"}],
    }
    data.update(overrides)
    return data


def policy(number="1", radsec=True, **overrides):
    srv = {"host": "192.0.2.10", "port": 2083, "radsec": {"enabled": radsec}}
    data = {
        "accessPolicyNumber": number, "name": "Wired", "accessPolicyType": "802.1x",
        "radiusServers": [srv, srv], "radiusAccountingEnabled": True,
        "radiusAccountingServers": [srv],
    }
    data.update(overrides)
    return data


def wireless(*ssids):
    return evaluate_network_access(ORG, NET, ok(list(ssids)), None)


def switching(*policies):
    return evaluate_network_access(ORG, NET, None, ok(list(policies)))


class NetworkAccessTest(unittest.TestCase):
    def status(self, rows, check_id):
        matches = [r for r in rows if r.check_id == check_id]
        self.assertEqual(len(matches), 1, matches)
        return matches[0].status

    def test_enterprise_auth_passes(self):
        self.assertEqual(self.status(wireless(ssid()), "ssid_enterprise_auth"), Status.PASS)

    def test_psk_is_manual_and_has_no_radius(self):
        rows = wireless(ssid(auth="psk"))
        self.assertEqual(self.status(rows, "ssid_enterprise_auth"), Status.MANUAL)
        for check_id in RADIUS_CHECKS:
            self.assertEqual(self.status(rows, check_id), Status.NOT_APPLICABLE)

    def test_unknown_or_missing_auth_mode(self):
        for auth in ("future-mode", None, 4):
            rows = wireless(ssid(auth=auth))
            for check_id in ("ssid_enterprise_auth",) + RADIUS_CHECKS:
                self.assertEqual(self.status(rows, check_id), Status.NOT_ASSESSED)

    def test_radius_splash_counts_as_radius(self):
        rows = wireless(ssid(auth="open", splashPage="Password-protected with custom RADIUS",
                             radiusAccountingEnabled=False))
        self.assertEqual(self.status(rows, "radius_accounting"), Status.FAIL)

    def test_cisco_ise_splash_uses_external_radius(self):
        rows = wireless(ssid(auth="open", splashPage="Cisco ISE", radiusServers=[server(False)],
                             radiusAccountingEnabled=False))
        self.assertEqual(self.status(rows, "radius_radsec"), Status.FAIL)
        self.assertEqual(self.status(rows, "radius_accounting"), Status.FAIL)
        self.assertEqual(self.status(rows, "radius_server_redundancy"), Status.INFO)

    def test_meraki_radius_splash_has_no_external_radius(self):
        rows = wireless(ssid(auth="open", splashPage="Password-protected with Meraki RADIUS",
                             radiusAccountingEnabled=False, radiusServers=None))
        for check_id in RADIUS_CHECKS:
            self.assertEqual(self.status(rows, check_id), Status.NOT_APPLICABLE)

    def test_other_documented_splash_values_have_no_external_radius(self):
        for splash in ("Billing", "Click-through splash page", "Facebook Wi-Fi", "Google OAuth",
                       "Microsoft Entra ID", "None", "Password-protected with Active Directory",
                       "Password-protected with LDAP", "SMS authentication", "Sponsored guest",
                       "Systems Manager Sentry"):
            rows = wireless(ssid(auth="psk", splashPage=splash))
            for check_id in RADIUS_CHECKS:
                with self.subTest(splash=splash, check=check_id):
                    self.assertEqual(self.status(rows, check_id), Status.NOT_APPLICABLE)

    def test_unknown_splash_value_is_not_assessed(self):
        for splash in ("Future splash", "Future RADIUS thing", "cisco ise"):
            rows = wireless(ssid(auth="open", splashPage=splash))
            for check_id in RADIUS_CHECKS:
                with self.subTest(splash=splash, check=check_id):
                    self.assertEqual(self.status(rows, check_id), Status.NOT_ASSESSED)

    def test_open_without_splash_field_cannot_rule_out_radius(self):
        rows = wireless(ssid(auth="open", splashPage=None))
        self.assertEqual(self.status(rows, "radius_accounting"), Status.NOT_ASSESSED)

    def test_radsec(self):
        cases = (
            ([server(), server()], Status.PASS),
            ([server(), server(False)], Status.FAIL),
            ([{"host": "192.0.2.10"}], Status.NOT_ASSESSED),
            ([server(False), {"host": "192.0.2.11"}], Status.FAIL),
            ([], Status.NOT_ASSESSED),
            (None, Status.NOT_ASSESSED),
            (["bad"], Status.NOT_ASSESSED),
        )
        for servers, expected in cases:
            with self.subTest(servers=servers):
                self.assertEqual(self.status(wireless(ssid(radiusServers=servers)), "radius_radsec"), expected)

    def test_accounting(self):
        cases = (
            ({}, Status.PASS),
            ({"radiusAccountingEnabled": False}, Status.FAIL),
            ({"radiusAccountingEnabled": None}, Status.NOT_ASSESSED),
            ({"radiusAccountingServers": []}, Status.FAIL),
            ({"radiusAccountingServers": None}, Status.NOT_ASSESSED),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                self.assertEqual(self.status(wireless(ssid(**overrides)), "radius_accounting"), expected)

    def test_redundancy(self):
        cases = (([server()], Status.INFO), ([server(), server()], Status.PASS),
                 ([], Status.NOT_ASSESSED), (None, Status.NOT_ASSESSED))
        for servers, expected in cases:
            self.assertEqual(
                self.status(wireless(ssid(radiusServers=servers)), "radius_server_redundancy"), expected)

    def test_each_ssid_has_its_own_rows(self):
        rows = wireless(ssid(0), ssid(1, auth="psk"))
        self.assertEqual(len(rows), 8)
        self.assertEqual(len({r.row_id for r in rows}), 8)
        self.assertIn(make_row_id("1001", "N_1:ssid:1", "ssid_enterprise_auth"), {r.row_id for r in rows})
        self.assertIn("HQ / Corp 1", {r.scope for r in rows})

    def test_disabled_ssid_is_skipped(self):
        rows = wireless(ssid(enabled=False))
        self.assertEqual({r.status for r in rows}, {Status.NOT_APPLICABLE})
        self.assertEqual(len(rows), 4)

    def test_ssid_without_enabled_or_number(self):
        for bad in (ssid(enabled=None), ssid(number=None)):
            rows = wireless(bad)
            self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_failed_ssids(self):
        for fetch in (failed(), failed(None), ok({}), ok(["x"])):
            rows = evaluate_network_access(ORG, NET, fetch, None)
            self.assertEqual({r.check_id for r in rows}, {"ssid_enterprise_auth", *RADIUS_CHECKS})
            self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_access_policy(self):
        rows = switching(policy())
        self.assertEqual({r.check_id for r in rows}, set(RADIUS_CHECKS))
        self.assertEqual({r.status for r in rows}, {Status.PASS})

    def test_access_policy_radsec_off_and_missing(self):
        self.assertEqual(self.status(switching(policy(radsec=False)), "radius_radsec"), Status.FAIL)
        missing = policy(radiusServers=[{"host": "192.0.2.10"}])
        self.assertEqual(self.status(switching(missing), "radius_radsec"), Status.NOT_ASSESSED)

    def test_access_policy_accounting_off(self):
        self.assertEqual(
            self.status(switching(policy(radiusAccountingEnabled=False)), "radius_accounting"), Status.FAIL)

    def test_no_access_policies(self):
        rows = switching()
        self.assertEqual(len(rows), 3)
        self.assertEqual({r.status for r in rows}, {Status.NOT_APPLICABLE})

    def test_failed_access_policies(self):
        for fetch in (failed(), failed(None), ok({}), ok(["x"])):
            rows = evaluate_network_access(ORG, NET, None, fetch)
            self.assertEqual({r.check_id for r in rows}, set(RADIUS_CHECKS))
            self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_policies_get_distinct_row_ids(self):
        rows = switching(policy("1"), policy("2"), policy("2"), policy(None))
        self.assertEqual(len({r.row_id for r in rows}), 12)

    def test_secrets_never_appear(self):
        srv = {**server(False), "secret": "radius-shared-value",
               "radsec": {"enabled": False, "secret": "radsec-value"}}
        rows = evaluate_network_access(
            ORG, NET,
            ok([ssid(psk="psk-value", radiusServers=[srv], radiusAccountingServers=[srv], secret="top-value"),
                ssid(1, auth="psk", psk="psk-value")]),
            ok([policy(radiusServers=[srv], radiusAccountingServers=[srv], secret="top-value")]),
        )
        text = repr(rows)
        for value in ("radius-shared-value", "radsec-value", "psk-value", "top-value"):
            self.assertNotIn(value, text)

    def test_check_ids_are_in_catalog(self):
        for check_id in ("ssid_enterprise_auth", "mx_outbound_deny_default", *RADIUS_CHECKS):
            self.assertIn(check_id, CATALOG)


def rule(policy="allow", protocol="any", src="any", dest="any", dport="any", sport="any"):
    return {"policy": policy, "protocol": protocol, "srcCidr": src, "srcPort": sport,
            "destCidr": dest, "destPort": dport}


DENY = rule("deny")
DEFAULT = rule()


class OutboundTest(unittest.TestCase):
    def status(self, *rules):
        rows = evaluate_outbound(ORG, NET, ok({"rules": list(rules)}))
        self.assertEqual([r.check_id for r in rows], ["mx_outbound_deny_default"])
        return rows[0].status

    def test_ends_in_allow_any_any(self):
        self.assertEqual(self.status(DEFAULT), Status.FAIL)

    def test_default_rule_not_returned(self):
        self.assertEqual(self.status(), Status.FAIL)
        self.assertEqual(self.status(rule(protocol="tcp", dport="443")), Status.FAIL)

    def test_ends_in_deny_any_any(self):
        self.assertEqual(self.status(rule(protocol="tcp", dport="443"), DENY), Status.PASS)
        self.assertEqual(self.status(DENY, DEFAULT), Status.PASS)

    def test_allow_all_above_deny(self):
        self.assertEqual(self.status(DEFAULT, DENY), Status.FAIL)
        self.assertEqual(self.status(rule(protocol="tcp", dport="1-65535"), DENY), Status.FAIL)
        self.assertEqual(self.status(rule(src="::/0", dest="::/0"), DENY), Status.FAIL)

    def test_icmp_allow_above_deny_is_not_allow_all(self):
        self.assertEqual(self.status(rule(protocol="icmp"), DENY), Status.PASS)

    def test_ipv6_only_deny_is_not_deny_all(self):
        self.assertEqual(self.status(rule("deny", src="::/0", dest="::/0"), DEFAULT), Status.FAIL)

    def test_scoped_deny_is_not_deny_all(self):
        self.assertEqual(self.status(rule("deny", protocol="tcp"), DEFAULT), Status.FAIL)

    def test_malformed_rule(self):
        self.assertEqual(self.status({"policy": "allow"}, DENY), Status.NOT_ASSESSED)

    def test_failed_or_malformed_fetch(self):
        for fetch in (failed(), failed(None), ok([]), ok({}), ok({"rules": ["x"]})):
            rows = evaluate_outbound(ORG, NET, fetch)
            self.assertEqual([r.status for r in rows], [Status.NOT_ASSESSED])

    def test_collect_path(self):
        client = mock.Mock()
        collect_outbound(client, NET)
        client.get.assert_called_once_with("/networks/N_1/appliance/firewall/l3FirewallRules")


if __name__ == "__main__":
    unittest.main()
