import unittest
from datetime import datetime, timedelta, timezone

from meraki_audit.catalog import _PORTAL, CATALOG
from meraki_audit.checks.portal import evaluate_portal
from meraki_audit.client import Fetch
from meraki_audit.model import Config, Status

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
ORG = {"id": "1001", "name": "Example Org"}


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    error = f"HTTP {status}" if status else "Timeout"
    return Fetch(data=None, ok=False, http_status=status, error=error)


def admin(admin_id="a1", name="Alex Example", days_ago=1, **overrides):
    data = {
        "id": admin_id,
        "name": name,
        "email": f"{admin_id}@example.com",
        "orgAccess": "full",
        "twoFactorAuthEnabled": True,
        "authenticationMethod": "Email",
        "hasApiKey": False,
        "accountStatus": "ok",
        "lastActive": (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    data.update(overrides)
    return data


def login(**overrides):
    data = {
        "enforcePasswordExpiration": False,
        "passwordExpirationDays": 90,
        "enforceDifferentPasswords": True,
        "numDifferentPasswords": 5,
        "enforceStrongPasswords": True,
        "minimumPasswordLength": 15,
        "enforceAccountLockout": True,
        "accountLockoutAttempts": 5,
        "enforceIdleTimeout": True,
        "idleTimeoutMinutes": 15,
        "enforceTwoFactorAuth": True,
        "enforceLoginIpRanges": True,
        "loginIpRanges": ["192.0.2.0/24"],
        "apiAuthentication": {"ipRestrictionsForKeys": {"enabled": True, "ranges": ["192.0.2.0/24"]}},
    }
    data.update(overrides)
    return ok(data)


def run(login_f=None, saml=None, snmp=None, org_info=None, admins=None, cfg=None):
    return evaluate_portal(
        ORG,
        login_f or login(),
        saml or ok({"enabled": False}),
        snmp or ok({"v2cEnabled": False, "v3Enabled": True}),
        org_info or ok({"api": {"enabled": True}}),
        admins or ok([admin()]),
        cfg or Config(),
        NOW,
    )


class PortalTest(unittest.TestCase):
    def one(self, rows, check_id):
        found = [r for r in rows if r.check_id == check_id]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def login_status(self, check_id, **fields):
        return self.one(run(login_f=login(**fields)), check_id).status

    def test_idle_timeout(self):
        self.assertEqual(self.login_status("idle_timeout", idleTimeoutMinutes=15), Status.PASS)
        self.assertEqual(self.login_status("idle_timeout", idleTimeoutMinutes=16), Status.FAIL)
        self.assertEqual(self.login_status("idle_timeout", enforceIdleTimeout=False), Status.FAIL)

    def test_lockout(self):
        self.assertEqual(self.login_status("lockout", accountLockoutAttempts=5), Status.PASS)
        self.assertEqual(self.login_status("lockout", accountLockoutAttempts=6), Status.FAIL)
        self.assertEqual(self.login_status("lockout", enforceAccountLockout=False), Status.FAIL)

    def test_password_length(self):
        self.assertEqual(self.login_status("password_length", minimumPasswordLength=15), Status.PASS)
        self.assertEqual(self.login_status("password_length", minimumPasswordLength=14), Status.FAIL)

    def test_config_overrides_threshold_and_is_printed(self):
        row = self.one(run(cfg=Config(min_password_length=20)), "password_length")
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("20", row.evidence)

    def test_password_expiry_is_info(self):
        for enforced in (True, False):
            self.assertEqual(self.login_status("password_expiry", enforcePasswordExpiration=enforced), Status.INFO)

    def test_password_reuse_is_info(self):
        for enforced in (True, False):
            self.assertEqual(self.login_status("password_reuse", enforceDifferentPasswords=enforced), Status.INFO)

    def test_boolean_enforcement_checks(self):
        for check_id, field in (
            ("two_factor_enforced", "enforceTwoFactorAuth"),
            ("login_ip_ranges", "enforceLoginIpRanges"),
        ):
            self.assertEqual(self.login_status(check_id, **{field: True}), Status.PASS)
            self.assertEqual(self.login_status(check_id, **{field: False}), Status.FAIL)
            self.assertEqual(self.login_status(check_id, **{field: None}), Status.NOT_ASSESSED)

    def test_strong_passwords_is_info_whatever_the_deprecated_field_says(self):
        for value in (True, False, None):
            rows = run(login_f=login(enforceStrongPasswords=value))
            row = self.one(rows, "strong_passwords")
            self.assertEqual(row.status, Status.INFO)
            self.assertEqual(row.evidence,
                             "enforced by Meraki for all organizations; the API field is deprecated and always true")
        row = self.one(run(login_f=failed()), "strong_passwords")
        self.assertEqual(row.status, Status.NOT_ASSESSED)

    def test_api_key_ip_restriction(self):
        for enabled, expected in ((True, Status.PASS), (False, Status.FAIL)):
            api = {"ipRestrictionsForKeys": {"enabled": enabled, "ranges": ["192.0.2.0/24"]}}
            self.assertEqual(self.login_status("api_ip_restrictions", apiAuthentication=api), expected)
        self.assertEqual(self.login_status("api_ip_restrictions", apiAuthentication=None), Status.NOT_ASSESSED)

    def test_enabled_ip_restriction_with_any_address_range_fails(self):
        cases = (
            (["0.0.0.0/0"], Status.FAIL),
            (["::/0"], Status.FAIL),
            (["192.0.2.0/24", " 0.0.0.0/0 "], Status.FAIL),
            (["0.0.0.0-255.255.255.255"], Status.FAIL),
            (["0.0.0.0/1", "128.0.0.0/1"], Status.FAIL),
            (["unreadable", "::/0"], Status.FAIL),
            (["192.0.2.0/24", "198.51.100.7", "203.0.113.1-203.0.113.9"], Status.PASS),
            (["192.0.2.0/24", "unreadable"], Status.NOT_ASSESSED),
            ([], Status.NOT_ASSESSED),
            (None, Status.NOT_ASSESSED),
            ([5], Status.NOT_ASSESSED),
        )
        for ranges, expected in cases:
            api = {"ipRestrictionsForKeys": {"enabled": True, "ranges": ranges}}
            for check_id, overrides in (("login_ip_ranges", {"loginIpRanges": ranges}),
                                        ("api_ip_restrictions", {"apiAuthentication": api})):
                with self.subTest(check=check_id, ranges=ranges):
                    row = self.one(run(login_f=login(**overrides)), check_id)
                    self.assertEqual(row.status, expected)
                    if expected == Status.FAIL:
                        for value in ranges:
                            self.assertIn(value.strip(), row.evidence)

    def test_missing_numeric_value_is_not_assessed(self):
        self.assertEqual(self.login_status("idle_timeout", idleTimeoutMinutes=None), Status.NOT_ASSESSED)
        self.assertEqual(self.login_status("lockout", accountLockoutAttempts=None), Status.NOT_ASSESSED)
        self.assertEqual(self.login_status("password_length", minimumPasswordLength=None), Status.NOT_ASSESSED)

    def test_info_checks(self):
        rows = run()
        for check_id in ("saml", "api_enabled", "full_admin_count", "admin_api_keys"):
            self.assertEqual(self.one(rows, check_id).status, Status.INFO)

    def test_admin_api_keys_lists_names(self):
        rows = run(admins=ok([admin(hasApiKey=True), admin("a2", "Blair Example")]))
        evidence = self.one(rows, "admin_api_keys").evidence
        self.assertIn("Alex Example", evidence)
        self.assertNotIn("Blair Example", evidence)

    def test_snmp_v2c(self):
        rows = run(snmp=ok({"v2cEnabled": True, "v3Enabled": False}))
        self.assertEqual(self.one(rows, "snmp_v2c").status, Status.FAIL)
        self.assertEqual(self.one(run(), "snmp_v2c").status, Status.PASS)

    def test_snmp_community_string_is_not_in_output(self):
        rows = run(snmp=ok({"v2cEnabled": True, "v2CommunityString": "s3cret"}))
        self.assertNotIn("s3cret", repr(rows))

    def test_admin_without_2fa(self):
        row = self.one(run(admins=ok([admin(twoFactorAuthEnabled=False)])), "admin_2fa")
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("Alex Example", row.evidence)

    def test_securex_admin_not_flagged(self):
        rows = run(admins=ok([admin(twoFactorAuthEnabled=False, authenticationMethod="Cisco SecureX Sign-On")]))
        self.assertEqual(self.one(rows, "admin_2fa").status, Status.INFO)

    def test_admin_missing_2fa_field_is_not_assessed(self):
        rows = run(admins=ok([admin(twoFactorAuthEnabled=None)]))
        self.assertEqual(self.one(rows, "admin_2fa").status, Status.NOT_ASSESSED)

    def test_inactive_admin(self):
        for days, expected in ((90, Status.PASS), (91, Status.FAIL)):
            self.assertEqual(self.one(run(admins=ok([admin(days_ago=days)])), "inactive_admin").status, expected)
        for value in (None, ""):
            self.assertEqual(self.one(run(admins=ok([admin(lastActive=value)])), "inactive_admin").status, Status.FAIL)
        a = admin()
        del a["lastActive"]
        self.assertEqual(self.one(run(admins=ok([a])), "inactive_admin").status, Status.FAIL)

    def test_unparseable_last_active_is_not_assessed(self):
        rows = run(admins=ok([admin(lastActive="yesterday")]))
        self.assertEqual(self.one(rows, "inactive_admin").status, Status.NOT_ASSESSED)

    def test_admins_403(self):
        rows = run(admins=failed(403))
        for check_id in ("admin_2fa", "inactive_admin", "full_admin_count", "admin_api_keys"):
            row = self.one(rows, check_id)
            self.assertEqual(row.status, Status.NOT_ASSESSED)
            self.assertIn("403", row.evidence)

    def test_empty_or_malformed_admin_list_is_not_assessed(self):
        for data in ([], {}, ["x"], None):
            rows = run(admins=Fetch(data=data, ok=True, http_status=200, error=""))
            for check_id in ("admin_2fa", "inactive_admin", "full_admin_count", "admin_api_keys"):
                self.assertEqual(self.one(rows, check_id).status, Status.NOT_ASSESSED)

    def test_every_fetch_failing_yields_only_not_assessed(self):
        f = failed(None)
        rows = evaluate_portal(ORG, f, f, f, f, f, Config(), NOW)
        self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})
        self.assertEqual({r.check_id for r in rows}, {r.check_id for r in run()})
        self.assertTrue(all("Timeout" in r.evidence for r in rows))

    def test_malformed_success_bodies_are_not_assessed(self):
        bad = ok([])
        rows = run(login_f=bad, saml=bad, snmp=bad, org_info=bad, admins=ok(None))
        self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_row_ids_unique_across_admins(self):
        rows = run(admins=ok([admin(), admin("a2"), admin("a3"), admin("a3")]))
        ids = [r.row_id for r in rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_row_ids_stable_when_admin_order_changes(self):
        a, b = admin(), admin("a2", "Blair Example")
        first = {(r.row_id, r.scope) for r in run(admins=ok([a, b]))}
        self.assertEqual(first, {(r.row_id, r.scope) for r in run(admins=ok([b, a]))})

    def test_network_and_tag_grants_are_listed_in_full(self):
        networks = [{"id": f"N_{i}", "access": "read-only"} for i in range(1, 6)]
        scoped = admin(orgAccess="none", networks=networks, tags=[{"tag": "branch", "access": "full"}])
        for net_names, first in ((None, "N_1"), ({"N_1": "Head Office"}, "Head Office")):
            rows = evaluate_portal(
                ORG, login(), ok({"enabled": False}), ok({"v2cEnabled": False}),
                ok({"api": {"enabled": True}}), ok([scoped]), Config(), NOW, net_names=net_names,
            )
            for check_id in ("admin_2fa", "inactive_admin"):
                evidence = self.one(rows, check_id).evidence
                self.assertIn(f"{first} (read-only)", evidence)
                for i in range(2, 6):
                    self.assertIn(f"N_{i} (read-only)", evidence)
                self.assertIn("tag branch (full)", evidence)
                self.assertNotIn("grant(s)", evidence)

    def test_every_check_id_is_in_catalog(self):
        self.assertEqual({r.check_id for r in run()}, {c.id for c in _PORTAL})


if __name__ == "__main__":
    unittest.main()
