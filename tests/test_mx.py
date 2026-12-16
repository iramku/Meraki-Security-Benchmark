import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests

from meraki_audit.catalog import CATALOG
from meraki_audit.checks.mx import collect_mx, evaluate_mx, lifecycle_rows, mx_networks
from meraki_audit.client import Fetch, MerakiClient
from meraki_audit.model import Config, Status

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
ORG = {"id": "1001", "name": "Example Org"}
NET = {"id": "N_1", "name": "HQ", "productTypes": ["appliance", "switch"]}


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403, reason=""):
    error = f"HTTP {status}" if status else "Timeout"
    return Fetch(data=None, ok=False, http_status=status, error=error, reason=reason)


def day(offset):
    return (NOW + timedelta(days=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def device(support_in=2000, serial="Q2AA-0000-0001", **overrides):
    data = {
        "serial": serial, "name": "HQ-MX", "model": "MX68", "networkId": "N_1",
        "productType": "appliance",
        "eox": {"status": "endOfSale", "endOfSaleAt": "2025-01-15T00:00:00Z",
                "endOfSupportAt": day(support_in)},
    }
    data.update(overrides)
    return data


def sub(end_in=400, status="active", **overrides):
    data = {
        "status": status, "endDate": day(end_in), "productTypes": ["appliance"],
        "entitlements": [{"sku": "LIC-MX-S-A"}],
    }
    data.update(overrides)
    return data


def version(short, release="stable"):
    return {"shortName": short, "releaseType": release}


def firmware(current=version("MX 19.1.4"), available=(), upgrade=False, product="appliance"):
    return ok({"products": {product: {
        "currentVersion": current, "availableVersions": list(available),
        "isUpgradeAvailable": upgrade,
    }}})


def forward(allowed, port="3389", **overrides):
    data = {"name": "RDP", "protocol": "tcp", "publicPort": port, "localPort": "3389",
            "lanIp": "192.0.2.10", "allowedIps": allowed}
    data.update(overrides)
    return data


def fetched(**overrides):
    data = {
        "anti_malware": ok({"mode": "enabled"}),
        "intrusion": ok({"mode": "prevention"}),
        "firewall_settings": ok({"spoofingProtection": {"ipSourceGuard": {"mode": "block"}}}),
        "port_forwards": ok({"rules": []}),
        "firmware": firmware(),
    }
    data.update(overrides)
    return data


def evaluate(devices=None, subs=None, cfg=None, **overrides):
    return evaluate_mx(ORG, NET, fetched(**overrides),
                       devices if devices is not None else ok([device()]),
                       subs if subs is not None else ok([sub()]),
                       cfg or Config(), NOW)


class Base(unittest.TestCase):
    def row(self, rows, check_id):
        found = [r for r in rows if r.check_id == check_id]
        self.assertEqual(len(found), 1, check_id)
        return found[0]


class NetworksTest(unittest.TestCase):
    def test_appliance_anywhere_in_product_types(self):
        nets = [{"id": "a", "productTypes": ["switch", "appliance"]},
                {"id": "b", "productTypes": ["appliance"]},
                {"id": "c", "productTypes": ["wireless"]},
                {"id": "d"}]
        self.assertEqual([n["id"] for n in mx_networks(nets)], ["a", "b"])


class CollectTest(unittest.TestCase):
    def test_endpoints(self):
        client = mock.Mock()
        client.get.return_value = ok({})
        result = collect_mx(client, "1001", NET)
        self.assertEqual(set(result), set(fetched()))
        self.assertEqual(sorted(c.args[0] for c in client.get.call_args_list), sorted([
            "/networks/N_1/appliance/security/malware",
            "/networks/N_1/appliance/security/intrusion",
            "/networks/N_1/appliance/firewall/settings",
            "/networks/N_1/appliance/firewall/portForwardingRules",
            "/networks/N_1/firmwareUpgrades",
        ]))


class ProtectionTest(Base):
    def test_intrusion_modes(self):
        for mode, status in (("prevention", Status.PASS), ("detection", Status.FAIL),
                             ("disabled", Status.FAIL), ("surprise", Status.NOT_ASSESSED)):
            with self.subTest(mode=mode):
                row = self.row(evaluate(intrusion=ok({"mode": mode})), "mx_ips")
                self.assertEqual(row.status, status)
                self.assertIn(mode, row.evidence)

    def test_anti_malware_modes(self):
        for mode, status in (("enabled", Status.PASS), ("disabled", Status.FAIL)):
            with self.subTest(mode=mode):
                row = self.row(evaluate(anti_malware=ok({"mode": mode})), "mx_anti_malware")
                self.assertEqual(row.status, status)

    def test_source_guard_modes(self):
        for mode, status in (("block", Status.PASS), ("log", Status.FAIL)):
            with self.subTest(mode=mode):
                data = {"spoofingProtection": {"ipSourceGuard": {"mode": mode}}}
                row = self.row(evaluate(firewall_settings=ok(data)), "mx_ip_source_guard")
                self.assertEqual(row.status, status)

    def test_missing_fields_are_not_assessed(self):
        for data in ({}, {"mode": None}, {"mode": []}, [], None):
            with self.subTest(data=data):
                rows = evaluate(anti_malware=ok(data), intrusion=ok(data),
                                firewall_settings=ok(data))
                for check in ("mx_anti_malware", "mx_ips", "mx_ip_source_guard"):
                    self.assertEqual(self.row(rows, check).status, Status.NOT_ASSESSED)

    def test_unsupported_response_end_to_end(self):
        response = requests.Response()
        response.status_code = 400
        response._content = json.dumps(
            {"errors": ["Intrusion detection is not supported by this network"]}).encode()
        session = mock.Mock()
        session.get.return_value = response
        fetch = MerakiClient("FAKEKEY123", session=session).get("/x")
        row = self.row(evaluate(intrusion=fetch), "mx_ips")
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("license", row.evidence)

    def test_unsupported_applies_to_each_protection(self):
        f = failed(400, "unsupported")
        rows = evaluate(anti_malware=f, intrusion=f, firewall_settings=f)
        for check in ("mx_anti_malware", "mx_ips", "mx_ip_source_guard"):
            self.assertEqual(self.row(rows, check).status, Status.FAIL)
            self.assertIn("license", self.row(rows, check).evidence)

    def test_errors_are_not_assessed(self):
        for f in (failed(500), failed(400), failed(403), failed(None)):
            with self.subTest(error=f.error):
                rows = evaluate(anti_malware=f, intrusion=f, firewall_settings=f, port_forwards=f)
                for check in ("mx_anti_malware", "mx_ips", "mx_ip_source_guard",
                              "mx_port_forwards"):
                    row = self.row(rows, check)
                    self.assertEqual(row.status, Status.NOT_ASSESSED)
                    self.assertIn(f.error, row.evidence)


class PortForwardTest(Base):
    def check(self, data):
        return self.row(evaluate(port_forwards=ok(data)), "mx_port_forwards")

    def test_open_to_any(self):
        row = self.check({"rules": [forward(["any"])]})
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("3389", row.evidence)

    def test_every_open_port_listed(self):
        row = self.check({"rules": [forward(["any"]), forward(["any"], "8100-8101"),
                                    forward(["198.51.100.0/24"], "2222")]})
        self.assertIn("3389", row.evidence)
        self.assertIn("8100-8101", row.evidence)
        self.assertNotIn("2222", row.evidence)

    def test_default_route_is_any(self):
        for allowed in (["0.0.0.0/0"], ["::/0"], ["ANY"], ["198.51.100.1", "any"]):
            with self.subTest(allowed=allowed):
                self.assertEqual(self.check({"rules": [forward(allowed)]}).status, Status.FAIL)

    def test_restricted_passes(self):
        row = self.check({"rules": [forward(["198.51.100.0/24"])]})
        self.assertEqual(row.status, Status.PASS)

    def test_no_rules_passes(self):
        self.assertEqual(self.check({"rules": []}).status, Status.PASS)

    def test_rules_not_returned(self):
        for data in ({}, {"rules": None}, [], {"rules": ["x"]}):
            with self.subTest(data=data):
                self.assertEqual(self.check(data).status, Status.NOT_ASSESSED)

    def test_allowed_ips_missing(self):
        rule = forward(["any"])
        del rule["allowedIps"]
        self.assertEqual(self.check({"rules": [rule]}).status, Status.NOT_ASSESSED)
        row = self.check({"rules": [rule, forward(["any"], "22")]})
        self.assertEqual(row.status, Status.FAIL)


    def test_empty_allowed_ips_is_unknown(self):
        row = self.check({"rules": [forward([])]})
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        row = self.check({"rules": [forward([]), forward(["198.51.100.0/24"], "2222")]})
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        row = self.check({"rules": [forward([]), forward(["any"], "22")]})
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("allowedIps was not returned or is empty for 1 rule(s)", row.evidence)


class HardwareTest(Base):
    def rows(self, *devices):
        return evaluate(devices=ok(list(devices)))

    def test_no_eox(self):
        dev = device()
        del dev["eox"]
        row = self.row(self.rows(dev), "hardware_end_of_support")
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("no end-of-support date returned", row.evidence)
        self.assertIn("MX68", row.evidence)

    def test_sale_date_only(self):
        row = self.row(self.rows(device(eox={"endOfSaleAt": "2025-01-15T00:00:00Z"})),
                       "hardware_end_of_support")
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("2025-01-15", row.evidence)

    def test_support_ended_yesterday(self):
        rows = self.rows(device(support_in=-1))
        self.assertEqual(self.row(rows, "hardware_end_of_support").status, Status.FAIL)
        self.assertFalse([r for r in rows if r.check_id == "hardware_support_ending"])

    def test_status_end_of_support_without_date(self):
        row = self.row(self.rows(device(eox={"status": "endOfSupport"})), "hardware_end_of_support")
        self.assertEqual(row.status, Status.FAIL)

    def test_support_ends_in_364_days(self):
        rows = self.rows(device(support_in=364))
        row = self.row(rows, "hardware_support_ending")
        self.assertEqual(row.status, Status.FAIL)
        self.assertEqual(self.row(rows, "hardware_end_of_support").status, Status.PASS)
        self.assertEqual(CATALOG["hardware_support_ending"].severity, "Medium")
        self.assertEqual(CATALOG["hardware_end_of_support"].severity, "High")

    def test_window_boundaries(self):
        self.assertTrue([r for r in self.rows(device(support_in=365))
                         if r.check_id == "hardware_support_ending"])
        rows = self.rows(device(support_in=366))
        self.assertFalse([r for r in rows if r.check_id == "hardware_support_ending"])
        self.assertEqual(self.row(rows, "hardware_end_of_support").status, Status.PASS)

    def test_unparseable_date(self):
        row = self.row(self.rows(device(eox={"endOfSupportAt": "soon"})), "hardware_end_of_support")
        self.assertEqual(row.status, Status.NOT_ASSESSED)

    def test_evidence_has_model_and_both_dates(self):
        row = self.row(self.rows(device(eox={"endOfSaleAt": "2025-01-15T00:00:00Z",
                                             "endOfSupportAt": "2032-07-29T02:00:00Z"})),
                       "hardware_end_of_support")
        for value in ("MX68", "Q2AA-0000-0001", "2025-01-15", "2032-07-29"):
            self.assertIn(value, row.evidence)

    def test_one_row_per_device(self):
        rows = [r for r in self.rows(device(), device(serial="Q2AA-0000-0002"))
                if r.check_id == "hardware_end_of_support"]
        self.assertEqual(len({r.row_id for r in rows}), 2)

    def test_other_networks_and_product_types_ignored(self):
        rows = self.rows(device(), device(serial="B", networkId="N_2"),
                         device(serial="C", productType="switch"))
        self.assertEqual(len([r for r in rows if r.check_id == "hardware_end_of_support"]), 1)

    def test_unusable_product_type_is_not_assessed(self):
        absent = device()
        del absent["productType"]
        for shape, dev in (("absent", absent), ("null", device(productType=None))):
            with self.subTest(shape=shape):
                row = self.row(self.rows(dev), "hardware_end_of_support")
                self.assertEqual(row.status, Status.NOT_ASSESSED)
                self.assertIn("productType", row.evidence)

    def test_unusable_product_type_beside_a_usable_device(self):
        absent = device(serial="Q2AA-0000-0009")
        del absent["productType"]
        for dev in (absent, device(serial="Q2AA-0000-0009", productType=None)):
            rows = [r for r in self.rows(device(), dev) if r.check_id == "hardware_end_of_support"]
            self.assertEqual(sorted(r.status.value for r in rows), ["Not assessed", "Pass"])
            passed = next(r for r in rows if r.status == Status.PASS)
            self.assertNotIn("Q2AA-0000-0009", passed.evidence)

    def test_unusable_product_type_rows_do_not_collide_across_families(self):
        for dev in (device(productType=None), {"serial": "X", "networkId": "N_1"}):
            args = (ok([dev]), failed(500), failed(500))
            a = lifecycle_rows(ORG, NET, "MX", *args, "appliance", Config(), NOW)
            b = lifecycle_rows(ORG, NET, "Switch", *args, "switch", Config(), NOW)
            self.assertFalse({r.row_id for r in a} & {r.row_id for r in b})

    def test_no_devices_is_not_applicable(self):
        row = self.row(self.rows(), "hardware_end_of_support")
        self.assertEqual(row.status, Status.NOT_APPLICABLE)

    def test_inventory_failed(self):
        for f in (failed(403), Fetch(data={}, ok=True, http_status=200, error=""), ok(["x"])):
            with self.subTest(fetch=f):
                row = self.row(evaluate(devices=f), "hardware_end_of_support")
                self.assertEqual(row.status, Status.NOT_ASSESSED)


class SubscriptionTest(Base):
    def check(self, *subs, cfg=None):
        return self.row(evaluate(subs=ok(list(subs)), cfg=cfg), "subscription_end")

    def test_no_records(self):
        self.assertEqual(self.check().status, Status.NOT_ASSESSED)

    def test_only_other_product_types(self):
        self.assertEqual(self.check(sub(productTypes=["switch"])).status, Status.NOT_ASSESSED)

    def test_fetch_failed(self):
        row = self.row(evaluate(subs=failed(403)), "subscription_end")
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertIn("403", row.evidence)

    def test_ending_in_89_days(self):
        self.assertEqual(self.check(sub(89)).status, Status.FAIL)

    def test_boundaries(self):
        self.assertEqual(self.check(sub(90)).status, Status.FAIL)
        self.assertEqual(self.check(sub(91)).status, Status.PASS)

    def test_earliest_active_end_is_used(self):
        row = self.check(sub(400), sub(30))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn(day(30)[:10], row.evidence)

    def test_expired_without_active(self):
        self.assertEqual(self.check(sub(-10, "expired")).status, Status.FAIL)

    def test_historical_expired_beside_active(self):
        self.assertEqual(self.check(sub(-10, "expired"), sub(400)).status, Status.PASS)

    def test_active_but_end_date_passed(self):
        self.assertEqual(self.check(sub(-1)).status, Status.FAIL)

    def test_out_of_compliance(self):
        self.assertEqual(self.check(sub(400), sub(400, "out_of_compliance")).status, Status.FAIL)

    def test_only_inactive(self):
        self.assertEqual(self.check(sub(400, "inactive")).status, Status.NOT_ASSESSED)

    def test_active_without_end_date(self):
        self.assertEqual(self.check(sub(400), sub(endDate=None)).status, Status.NOT_ASSESSED)
        self.assertEqual(self.check(sub(30), sub(endDate=None)).status, Status.FAIL)

    def test_license_edition_in_evidence(self):
        row = self.check(sub(), sub(entitlements=[{"sku": "LIC-MX-S-E"}]))
        for value in ("Advanced Security", "Enterprise", "LIC-MX-S-A", "LIC-MX-S-E"):
            self.assertIn(value, row.evidence)


class FirmwareTest(Base):
    def check(self, fetch, minimum=None):
        cfg = Config(min_supported_firmware={"appliance": minimum} if minimum else {})
        return self.row(evaluate(firmware=fetch, cfg=cfg), "firmware_version")

    def test_below_minimum(self):
        row = self.check(firmware(version("MX 17.10.2")), minimum="18.1")
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("17.10.2", row.evidence)

    def test_below_minimum_without_available_versions(self):
        f = ok({"products": {"appliance": {"currentVersion": version("MX 17.10.2")}}})
        self.assertEqual(self.check(f, minimum="18.1").status, Status.FAIL)

    def test_behind_latest_stable(self):
        row = self.check(firmware(available=[version("MX 19.2.1")], upgrade=True))
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("19.2.1", row.evidence)

    def test_comparison_is_numeric(self):
        f = firmware(version("MX 18.9"), available=[version("MX 18.107.2")])
        self.assertEqual(self.check(f).status, Status.INFO)

    def test_at_or_above_latest_stable(self):
        for available in ([version("MX 19.1.4")], [version("MX 18.2")],
                          [version("MX 26.1", "beta"), version("MX 19.1.4")], []):
            with self.subTest(available=available):
                self.assertEqual(self.check(firmware(available=available)).status, Status.PASS)

    def test_beta_with_no_stable_to_compare(self):
        f = firmware(version("MX 26.1", "beta"), available=[])
        self.assertEqual(self.check(f).status, Status.NOT_ASSESSED)

    def test_upgrade_available_but_unidentified(self):
        self.assertEqual(self.check(firmware(upgrade=True)).status, Status.INFO)

    def test_unavailable(self):
        for f in (failed(500), ok({}), ok({"products": {}}), firmware(current=None),
                  firmware(current={"shortName": "unknown"}),
                  ok({"products": {"appliance": {"currentVersion": version("MX 19.1.4")}}})):
            with self.subTest(fetch=f):
                self.assertEqual(self.check(f).status, Status.NOT_ASSESSED)

    def test_unparseable_minimum(self):
        self.assertEqual(self.check(firmware(), minimum="latest").status, Status.NOT_ASSESSED)

    def test_firmware_field_fallback(self):
        f = firmware({"firmware": "wired-17-10-2", "releaseType": "stable"})
        self.assertEqual(self.check(f, minimum="18.1").status, Status.FAIL)


class RowShapeTest(Base):
    def test_unique_and_catalogued(self):
        rows = evaluate()
        self.assertEqual(len({r.row_id for r in rows}), len(rows))
        for row in rows:
            self.assertIn(row.check_id, CATALOG)
            self.assertEqual((row.org, row.family), ("Example Org", "MX"))
            self.assertNotIn("N_1", row.scope)
            self.assertIn("HQ", row.scope)

    def test_lifecycle_ids_differ_by_product_type(self):
        args = (ok([]), failed(500), failed(500))
        a = lifecycle_rows(ORG, NET, "MX", *args, "appliance", Config(), NOW)
        b = lifecycle_rows(ORG, NET, "Switch", *args, "switch", Config(), NOW)
        self.assertFalse({r.row_id for r in a} & {r.row_id for r in b})

    def test_lifecycle_for_switch(self):
        rows = lifecycle_rows(
            ORG, NET, "Switch", ok([device(productType="switch", model="MS120")]),
            firmware(version("MS 17.1"), product="switch"),
            ok([sub(productTypes=["switch"], entitlements=[{"sku": "LIC-MS-S-E"}])]),
            "switch", Config(), NOW)
        self.assertEqual({r.family for r in rows}, {"Switch"})
        self.assertEqual(self.row(rows, "subscription_end").status, Status.PASS)
        self.assertIn("LIC-MS-S-E", self.row(rows, "subscription_end").evidence)
        self.assertIn("MS120", self.row(rows, "hardware_end_of_support").evidence)


if __name__ == "__main__":
    unittest.main()
