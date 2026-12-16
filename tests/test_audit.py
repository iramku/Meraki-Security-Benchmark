import contextlib
import io
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock

from meraki_audit.__main__ import main, parse_keys
from meraki_audit.client import Fetch
from meraki_audit.model import Config, Status
from meraki_audit.register import read_register

KEY_A = "fakekeyaaaa1111"
KEY_B = "fakekeybbbb2222"
NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=404):
    return Fetch(data=None, ok=False, http_status=status, error=f"HTTP {status}")


def network(net_id, name, *types):
    return {"id": net_id, "name": name, "productTypes": list(types)}


NETWORKS = [
    network("N_all", "HQ", "appliance", "switch", "wireless", "camera"),
    network("N_sw", "Closet", "switch"),
    network("N_sensor", "Sensors", "sensor"),
]


HQ_DEVICES = [
    {"serial": f"Q2HQ-{t}", "name": t, "model": "test", "productType": t, "networkId": "N_all"}
    for t in ("appliance", "switch", "wireless", "camera")
]


class FakeClient:
    def __init__(self, responses, default=None):
        self.responses = responses
        self.default = default or failed()
        self.calls = []

    def get(self, path, params=None):
        self.calls.append(path)
        return self.responses.get(path, self.default)

    get_all = get


def responses(org_id="456", **overrides):
    base = f"/organizations/{org_id}"
    data = {
        base: ok({"id": org_id, "name": "Good Org", "api": {"enabled": True}}),
        f"{base}/networks": ok(NETWORKS),
        f"{base}/inventory/devices": ok([
            {"serial": "Q2XX-1", "name": "core", "model": "MS225", "productType": "switch", "networkId": "N_sw"},
            *HQ_DEVICES,
        ]),
        "/administered/licensing/subscription/subscriptions": ok([]),
        f"{base}/switch/ports/bySwitch": ok([]),
        f"{base}/appliance/vpn/thirdPartyVPNPeers": ok({"peers": []}),
        f"{base}/appliance/vpn/statuses": ok([]),
        "/networks/N_all/appliance/vpn/siteToSiteVpn": ok({"mode": "hub"}),
    }
    data.update(overrides)
    return data


class ParseKeysTest(unittest.TestCase):
    def test_pairs_and_bad_line_numbers(self):
        self.assertEqual(parse_keys("k1,123\ngarbage\nk2,456"), ([("k1", "123"), ("k2", "456")], [2]))

    def test_blank_lines_and_spaces(self):
        self.assertEqual(parse_keys("\n k1 , 123 \n\n"), ([("k1", "123")], []))

    def test_non_numeric_org_id_is_a_bad_line(self):
        # Swapped columns would otherwise put the key into a URL path and a skip message.
        self.assertEqual(parse_keys(f"123,{KEY_A}\nk,1/2\nk,\n,5\na,b,c"), ([], [1, 2, 3, 4, 5]))


class AuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.keys = self.root / "keys.txt"
        self.out = self.root / "out"
        self.clients = {}

    def run_audit(self, lines, factory):
        self.keys.write_text("\n".join(lines), encoding="utf-8")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["audit", "--keys", str(self.keys), "--out", str(self.out)],
                        client_factory=factory, now=NOW, run_date=date(2026, 12, 16))
        output = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(KEY_A, output)
        self.assertNotIn(KEY_B, output)
        return code, output

    def audit_one(self, data):
        self.client = FakeClient(data)
        code, output = self.run_audit([f"{KEY_B},456"], lambda key: self.client)
        self.assertEqual(code, 0, output)
        paths = list(self.out.rglob("register.xlsx"))
        self.assertEqual(len(paths), 1)
        register = read_register(paths[0])
        self.assertNotIn(KEY_B, repr(register))
        return register

    def test_one_org_401_the_other_still_produces_a_register(self):
        clients = {KEY_A: FakeClient({}, failed(401)), KEY_B: FakeClient(responses())}
        code, output = self.run_audit([f"{KEY_A},123", f"{KEY_B},456"], clients.__getitem__)
        self.assertEqual(code, 1)
        self.assertIn("Skipped organization 123", output)
        self.assertIn("HTTP 401", output)
        paths = list(self.out.rglob("*.xlsx"))
        self.assertEqual(len(paths), 1)
        self.assertIn(str(paths[0]), output)
        self.assertIn("Not assessed", output)
        self.assertEqual(clients[KEY_A].calls, ["/organizations/123"])

    def test_client_that_raises_on_the_key_skips_only_that_org(self):
        def factory(key):
            if key == KEY_A:
                raise ValueError(f"invalid header value {key}")
            return FakeClient(responses())
        code, output = self.run_audit([f"{KEY_A},123", f"{KEY_B},456"], factory)
        self.assertEqual(code, 1)
        self.assertIn("Skipped organization 123", output)
        self.assertEqual(len(list(self.out.rglob("*.xlsx"))), 1)

    def test_unexpected_exception_in_one_org(self):
        class Exploding(FakeClient):
            def get_all(self, path, params=None):
                raise RuntimeError(f"boom {KEY_A}")
        clients = {KEY_A: Exploding(responses("123")), KEY_B: FakeClient(responses())}
        code, output = self.run_audit([f"{KEY_A},123", f"{KEY_B},456"], clients.__getitem__)
        self.assertEqual(code, 1)
        self.assertIn("Organization 123 failed: RuntimeError", output)
        self.assertNotIn("boom", output)
        self.assertEqual(len(list(self.out.rglob("*.xlsx"))), 1)

    def test_bad_lines_are_reported_by_number_only(self):
        code, output = self.run_audit([KEY_A, f"{KEY_B},456"], lambda key: FakeClient(responses()))
        self.assertEqual(code, 1)
        self.assertIn("line 1", output)

    def test_missing_keys_file(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(["audit", "--keys", str(self.root / "nope.txt"), "--out", str(self.out)])
        self.assertEqual(code, 1)
        self.assertIn("nope.txt", err.getvalue())

    def test_output_location(self):
        self.audit_one(responses())
        path = next(self.out.rglob("register.xlsx"))
        self.assertEqual(path.parent, self.out / "2026-12-16" / "Good Org-456")

    def test_wiring_of_network_checks(self):
        rows, _, _ = self.audit_one(responses())
        calls = self.client.calls
        self.assertEqual(calls.count("/organizations/456/switch/ports/bySwitch"), 1)
        for net_id in ("N_all", "N_sw", "N_sensor"):
            self.assertEqual(calls.count(f"/networks/{net_id}/syslogServers"), 1)
            self.assertEqual(calls.count(f"/networks/{net_id}/alerts/settings"), 1)
        self.assertEqual([p for p in calls if p.endswith("/l3FirewallRules")],
                         ["/networks/N_all/appliance/firewall/l3FirewallRules"])

        ids = [r.check_id for r in rows]
        self.assertEqual(ids.count("syslog_server"), 3)
        self.assertEqual(ids.count("change_log_review"), 1)
        self.assertEqual(ids.count("mx_outbound_deny_default"), 1)
        self.assertEqual(ids.count("vpn_site_to_site"), 1)
        self.assertEqual(ids.count("switch_rstp"), 2)
        self.assertIn("camera_summary", ids)
        self.assertIn("gv_policy", ids)
        firmware = sorted(r.scope for r in rows if r.check_id == "firmware_version")
        self.assertEqual(firmware, ["Closet (switch)", "HQ (appliance)", "HQ (camera)", "HQ (switch)",
                                    "HQ (wireless)"])
        row_ids = [r.row_id for r in rows]
        self.assertEqual(len(row_ids), len(set(row_ids)))

    def test_network_access_only_for_families_present(self):
        rows, _, _ = self.audit_one(responses())
        self.assertFalse([r for r in rows if r.check_id == "ssid_enterprise_auth" and "Closet" in r.scope])
        self.assertTrue([r for r in rows if r.check_id == "radius_radsec" and r.scope == "Closet"])
        self.assertFalse([r for r in rows if r.check_id.startswith("radius") and "Sensors" in r.scope])

    def audit_hq(self, devices):
        ssids = ok([{"number": 0, "name": "Default", "enabled": True, "authMode": "open", "splashPage": "None"}])
        return self.audit_one(responses(**{
            "/organizations/456/networks": ok(NETWORKS[:1]),
            "/organizations/456/inventory/devices": devices,
            "/networks/N_all/wireless/ssids": ssids,
            "/networks/N_all/switch/stp": ok({"rstpEnabled": True}),
        }))

    def test_families_without_devices_are_not_applicable(self):
        camera = [d for d in HQ_DEVICES if d["productType"] == "camera"]
        rows, pqc, _ = self.audit_hq(ok(camera))
        expected = [
            ("appliance", ("mx_anti_malware", "mx_ips", "mx_ip_source_guard", "mx_port_forwards",
                           "mx_outbound_deny_default", "vpn_site_to_site", "vpn_auto_peer", "vpn_client_users")),
            ("switch", ("switch_rstp", "switch_dhcp_policy", "switch_arp_inspection", "switch_dot1x",
                        "radius_radsec")),
            ("wireless", ("wireless_ssid_security", "wireless_ssid_summary", "ssid_enterprise_auth",
                          "radius_radsec")),
        ]
        for product_type, check_ids in expected:
            for check_id in check_ids:
                mine = [r for r in rows if r.check_id == check_id and r.scope == f"HQ ({product_type})"]
                self.assertEqual([r.status for r in mine], [Status.NOT_APPLICABLE], (product_type, check_id))
        self.assertFalse([r for r in rows if "Default" in r.scope])
        self.assertFalse([p for p in pqc if p.crypto_use == "Wireless SSID"])
        self.assertFalse([p for p in pqc if p.crypto_use == "Auto VPN"])
        self.assertIn("camera_summary", [r.check_id for r in rows])
        row_ids = [r.row_id for r in rows]
        self.assertEqual(len(row_ids), len(set(row_ids)))

    def test_only_the_family_without_devices_is_skipped(self):
        rows, pqc, _ = self.audit_hq(ok([d for d in HQ_DEVICES if d["productType"] != "wireless"]))
        self.assertEqual([r.status for r in rows if r.check_id == "switch_rstp"], [Status.PASS])
        self.assertEqual({r.status for r in rows if r.check_id == "wireless_ssid_security"},
                         {Status.NOT_APPLICABLE})
        self.assertFalse([p for p in pqc if p.crypto_use == "Wireless SSID"])

    def test_untyped_device_keeps_every_family_assessed(self):
        rows, pqc, _ = self.audit_hq(ok([{"serial": "Q2XX-?", "networkId": "N_all"}]))
        self.assert_hq_assessed(rows, pqc)

    def test_unreadable_inventory_keeps_every_family_assessed(self):
        for fetch in (failed(403), ok({"unexpected": True})):
            with self.subTest(fetch=fetch):
                self.out = self.root / f"out-{fetch.ok}"
                rows, pqc, _ = self.audit_hq(fetch)
                self.assert_hq_assessed(rows, pqc)

    def assert_hq_assessed(self, rows, pqc):
        self.assertIn("/networks/N_all/appliance/firewall/l3FirewallRules", self.client.calls)
        self.assertEqual([r.status for r in rows if r.check_id == "switch_rstp"], [Status.PASS])
        self.assertEqual([r.status for r in rows if r.check_id == "wireless_ssid_security"], [Status.FAIL])
        self.assertIn("HQ / Default", [r.scope for r in rows if r.check_id == "ssid_enterprise_auth"])
        self.assertIn("HQ / Default", [p.scope for p in pqc])

    def test_threshold_flags_reach_the_evaluators(self):
        seen = []

        def capture(client, org, info, cfg, now):
            seen.append(cfg)
            return [], [], []

        self.keys.write_text(f"{KEY_B},456", encoding="utf-8")
        argv = ["audit", "--keys", str(self.keys), "--out", str(self.out)]
        flags = ["--inactive-admin-days", "30", "--idle-timeout-max", "10", "--lockout-max", "3",
                 "--min-password-length", "20", "--eos-warning-days", "180", "--subscription-warning-days", "45",
                 "--min-firmware", "appliance=18.107", "--min-firmware", "switch=16.2"]
        with mock.patch("meraki_audit.__main__.audit_organization", capture), \
                contextlib.redirect_stdout(io.StringIO()):
            for extra in (flags, []):
                main(argv + extra, client_factory=lambda key: FakeClient(responses()), now=NOW,
                     run_date=date(2026, 12, 16))
        self.assertEqual(seen, [
            Config(30, 10, 3, 20, 180, 45, {"appliance": "18.107", "switch": "16.2"}), Config()])

    def test_bad_threshold_flags_are_rejected(self):
        for extra in (["--min-firmware", "appliance"], ["--min-firmware", "appliance=latest"],
                      ["--min-firmware", "toaster=1.2"], ["--lockout-max", "-1"],
                      ["--eos-warning-days", "soon"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as raised:
                    main(["audit", "--keys", str(self.keys), *extra])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(extra[0], err.getvalue())

    def test_admin_network_names(self):
        admins = ok([{"id": "1", "name": "Pat", "networks": [{"id": "N_sw", "access": "full"}]}])
        rows, _, _ = self.audit_one(responses(**{"/organizations/456/admins": admins}))
        evidence = [r.evidence for r in rows if r.check_id == "admin_2fa"]
        self.assertIn("Closet (full)", evidence[0])

    def test_failed_networks_listing_is_not_assessed(self):
        rows, pqc, _ = self.audit_one(responses(**{"/organizations/456/networks": failed(500)}))
        by_check = {r.check_id: r for r in rows if r.scope == "All networks"}
        self.assertIn("Organization inventory / core (N_sw)",
                      [r.scope for r in rows if r.check_id == "hardware_end_of_support"])
        for check_id in ("mx_ips", "mx_port_forwards", "mx_outbound_deny_default", "switch_rstp", "switch_dot1x",
                         "wireless_ssid_security", "ssid_enterprise_auth", "radius_radsec", "camera_external_rtsp",
                         "vpn_site_to_site", "vpn_auto_peer", "vpn_client_users", "syslog_server",
                         "alert_recipients", "firmware_version", "subscription_end", "hardware_end_of_support"):
            self.assertEqual(by_check[check_id].status, Status.NOT_ASSESSED, check_id)
            self.assertIn("HTTP 500", by_check[check_id].evidence, check_id)
        ssid = [p for p in pqc if p.crypto_use == "Wireless SSID"]
        self.assertEqual([p.bucket for p in ssid], ["Not assessed"])
        auto = [p for p in pqc if p.crypto_use == "Auto VPN"]
        self.assertEqual([p.bucket for p in auto], ["Not assessed"])

    def test_malformed_networks_listing_is_not_assessed(self):
        rows, _, _ = self.audit_one(responses(**{"/organizations/456/networks": ok([{"name": "no id"}])}))
        self.assertEqual({r.status for r in rows if r.check_id == "syslog_server"}, {Status.NOT_ASSESSED})

    def test_network_without_product_types_is_not_assessed(self):
        rows, _, _ = self.audit_one(responses(**{
            "/organizations/456/networks": ok([{"id": "N_x", "name": "Mystery"}])}))
        mine = {r.check_id for r in rows if r.scope == "Mystery" and r.status is Status.NOT_ASSESSED}
        self.assertTrue({"mx_ips", "switch_rstp", "wireless_ssid_security", "camera_summary"} <= mine)

    def test_failed_inventory_is_not_assessed(self):
        rows, pqc, inventory = self.audit_one(responses(**{"/organizations/456/inventory/devices": failed(403)}))
        hardware = [r for r in rows if r.check_id == "hardware_end_of_support"]
        self.assertTrue(hardware)
        self.assertEqual({r.status for r in hardware}, {Status.NOT_ASSESSED})
        self.assertEqual([p.bucket for p in pqc if p.crypto_use == "Hardware lifecycle"], ["Not assessed"])
        self.assertEqual(len(inventory), 1)
        self.assertIn("HTTP 403", inventory[0]["Model"])

    def test_failed_inventory_without_device_networks_is_not_assessed(self):
        rows, _, _ = self.audit_one(responses(**{
            "/organizations/456/inventory/devices": failed(403), "/organizations/456/networks": ok([])}))
        hardware = [r for r in rows if r.check_id == "hardware_end_of_support"]
        self.assertEqual([r.status for r in hardware], [Status.NOT_ASSESSED])

    def test_end_of_support_outside_the_device_families_is_a_finding(self):
        eox = {"status": "endOfSupport", "endOfSupportAt": "2020-01-01T00:00:00Z"}
        rows, _, _ = self.audit_one(responses(**{
            "/organizations/456/networks": ok(NETWORKS + [network("N_mg", "Truck", "cellularGateway")]),
            "/organizations/456/inventory/devices": ok([
                {"serial": "Q2XX-MG", "name": "mg", "model": "MG21", "productType": "cellularGateway",
                 "networkId": "N_mg", "eox": eox},
                {"serial": "Q2XX-SPARE", "name": "spare", "model": "MX64", "productType": "appliance",
                 "networkId": None, "eox": eox},
                {"serial": "Q2XX-SW", "name": "core", "model": "MS220", "productType": "switch",
                 "networkId": "N_sw", "eox": eox},
            ])}))
        hardware = {r.scope: r for r in rows
                    if r.check_id == "hardware_end_of_support" and r.status is Status.FAIL}
        self.assertEqual(set(hardware), {
            "Organization inventory / mg (Truck)", "Organization inventory / spare (unassigned)", "Closet / core"})
        self.assertIn("MG21", hardware["Organization inventory / mg (Truck)"].evidence)
        self.assertIn("MX64", hardware["Organization inventory / spare (unassigned)"].evidence)

    def test_uncovered_devices_without_serials_get_distinct_ids(self):
        device = {"name": "spare", "model": "MX64", "productType": "appliance"}
        rows, _, _ = self.audit_one(responses(**{
            "/organizations/456/inventory/devices": ok([device, dict(device)])}))
        ids = [r.row_id for r in rows if r.scope == "Organization inventory / spare (unassigned)"]
        self.assertEqual(len(set(ids)), 2)

    def test_network_listed_twice_is_audited_once(self):
        rows, _, _ = self.audit_one(responses(**{
            "/organizations/456/networks": ok(NETWORKS + [dict(NETWORKS[0])])}))
        self.assertEqual(self.client.calls.count("/networks/N_all/syslogServers"), 1)
        ids = [r.row_id for r in rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_pqc_uses_network_names(self):
        ssids = ok([{"number": 0, "name": "Staff", "enabled": True, "authMode": "psk",
                     "encryptionMode": "wpa", "wpaEncryptionMode": "WPA2 only"}])
        _, pqc, _ = self.audit_one(responses(**{"/networks/N_all/wireless/ssids": ssids}))
        self.assertIn("HQ / Staff", [p.scope for p in pqc])

    def test_auto_vpn_detected(self):
        _, pqc, _ = self.audit_one(responses())
        self.assertEqual([p.bucket for p in pqc if p.crypto_use == "Auto VPN"], ["Waiting on vendor"])

    def test_auto_vpn_off(self):
        _, pqc, _ = self.audit_one(responses(**{"/networks/N_all/appliance/vpn/siteToSiteVpn": ok({"mode": "none"})}))
        self.assertFalse([p for p in pqc if p.crypto_use == "Auto VPN"])

    def test_auto_vpn_unknown(self):
        _, pqc, _ = self.audit_one(responses(**{"/networks/N_all/appliance/vpn/siteToSiteVpn": failed(500)}))
        self.assertEqual([p.bucket for p in pqc if p.crypto_use == "Auto VPN"], ["Not assessed"])

    def test_inventory_sheet(self):
        firmware = ok({"products": {"switch": {"currentVersion": {"shortName": "MS 16.1"}}}})
        subs = ok([{"status": "active", "productTypes": ["switch"], "endDate": "2027-06-01T00:00:00Z"},
                   {"status": "active", "productTypes": ["switch"], "endDate": "2027-03-01T00:00:00Z"}])
        _, _, inventory = self.audit_one(responses(**{
            "/organizations/456/inventory/devices": ok([
                {"serial": "Q2XX-1", "name": "core", "model": "MS225", "productType": "switch",
                 "networkId": "N_sw"}]),
            "/networks/N_sw/firmwareUpgrades": firmware,
            "/administered/licensing/subscription/subscriptions": subs}))
        self.assertEqual(inventory, [{
            "Organization": "Good Org", "Network": "Closet", "Name": "core", "Model": "MS225", "Serial": "Q2XX-1",
            "Product type": "switch", "Firmware": "MS 16.1", "End of sale": "not returned",
            "End of support": "not returned", "EOX status": "not returned", "Subscription end": "2027-03-01"}])


if __name__ == "__main__":
    unittest.main()
