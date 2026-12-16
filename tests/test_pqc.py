import unittest
from dataclasses import astuple
from datetime import datetime, timezone
from unittest import mock

from meraki_audit.checks import vpn
from meraki_audit.client import Fetch
from meraki_audit.model import Config
from meraki_audit.pqc import BUCKETS, assess_pqc

ORG = {"id": "1001", "name": "Example Org"}
NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)
FIX, HARDWARE, VENDOR, MANUAL, NOT_ASSESSED = (
    "Fix now by config", "Needs firmware or hardware", "Waiting on vendor", "Verify manually",
    "Not assessed")


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    return Fetch(data=None, ok=False, http_status=status, error=f"HTTP {status}")


def peer(pol=None, **overrides):
    policy = {
        "ikeCipherAlgo": ["aes256"], "ikeAuthAlgo": ["sha256"], "ikeDiffieHellmanGroup": ["group14"],
        "childCipherAlgo": ["aes256"], "childAuthAlgo": ["sha256"], "childPfsGroup": ["group14"],
    }
    policy.update(pol or {})
    data = {"peerId": "101", "name": "Branch ASA", "publicIp": "192.0.2.1",
            "secret": "do-not-print", "ikeVersion": "2", "ipsecPolicies": policy}
    data.update(overrides)
    return data


def ssid(number=0, **overrides):
    data = {"number": number, "name": f"Wifi {number}", "enabled": True, "authMode": "psk",
            "encryptionMode": "wpa", "wpaEncryptionMode": "WPA2 only", "psk": "do-not-print"}
    data.update(overrides)
    return data


def device(**overrides):
    data = {"serial": "Q2AA-BBBB-CCCC", "name": "HQ MX", "model": "MX64", "productType": "appliance",
            "eox": {"endOfSupportAt": "2024-07-26T00:00:00Z"}}
    data.update(overrides)
    return data


def assess(peers=None, ssids=None, devices=None, auto=False, names=None):
    return assess_pqc(
        ORG, ok({"peers": []}) if peers is None else peers, ssids or {},
        ok([]) if devices is None else devices, auto, Config(), NOW, network_names=names)


def use(rows, crypto_use):
    return [r for r in rows if r.crypto_use == crypto_use]


class PeerTest(unittest.TestCase):
    def one(self, p):
        rows = use(assess(ok({"peers": [p]})), "Third-party IPsec VPN")
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_strong_classical_peer_still_yields_a_row(self):
        row = self.one(peer())
        self.assertEqual((row.bucket, row.hndl_exposure), (VENDOR, "High"))
        self.assertIn("not quantum resistant", row.action)
        self.assertIn("group14", row.current)
        self.assertIn("Branch ASA", row.scope)

    def test_ikev1_is_fix_now(self):
        row = self.one(peer(ikeVersion="1"))
        self.assertEqual((row.bucket, row.hndl_exposure), (FIX, "High"))
        self.assertIn("IKEv1", row.action)
        self.assertIn("not quantum resistant", row.action)

    def test_weak_algorithms_are_fix_now(self):
        for pol in ({"ikeCipherAlgo": ["3des"]}, {"childCipherAlgo": ["aes128"]},
                    {"ikeAuthAlgo": ["sha1"]}, {"childAuthAlgo": ["md5"]},
                    {"ikeDiffieHellmanGroup": ["group2"]}, {"childPfsGroup": ["disabled"]}):
            with self.subTest(pol):
                self.assertEqual(self.one(peer(pol)).bucket, FIX)

    def test_unverified_preset_does_not_present_algorithms(self):
        for pol in ({}, {"ikeCipherAlgo": ["3des"]}):
            row = self.one(peer(pol, ipsecPoliciesPreset="aws"))
            self.assertEqual(row.bucket, NOT_ASSESSED)
            text = " ".join(astuple(row)[2:])
            for value in ("aes256", "3des", "sha256", "group14"):
                self.assertNotIn(value, text)
            self.assertIn("aws", row.current)

    def test_ikev1_with_unverified_preset_is_fix_now(self):
        row = self.one(peer({"ikeCipherAlgo": ["3des"]}, ikeVersion="1", ipsecPoliciesPreset="aws"))
        self.assertEqual(row.bucket, FIX)
        self.assertNotIn("3des", " ".join(astuple(row)))

    def test_zscaler_preset_is_flagged_as_possibly_unencrypted(self):
        for preset in ("zscaler", "Zscaler", "zscaler (insecure)"):
            for version, bucket in (("2", MANUAL), (None, MANUAL), ("1", FIX)):
                with self.subTest(preset=preset, version=version):
                    row = self.one(peer(ipsecPoliciesPreset=preset, ikeVersion=version))
                    self.assertEqual((row.bucket, row.hndl_exposure), (bucket, "High"))
                    self.assertIn("null encryption (no encryption)", row.current)
                    self.assertIn("Confirm whether this tunnel is encrypted", row.action)
                    self.assertIn("what traffic it carries", row.action)
                    self.assertNotIn("stronger", row.action)
                    self.assertIn("Insecure_Cipher_Deprecation", row.source)

    def test_zscaler_v2_is_an_ordinary_unverified_preset(self):
        row = self.one(peer(ipsecPoliciesPreset="zscaler_v2"))
        self.assertEqual(row.bucket, NOT_ASSESSED)
        self.assertNotIn("null", row.current.lower())

    def test_published_preset_is_assessed(self):
        published = {"aws": peer({"ikeCipherAlgo": ["3des"]})["ipsecPolicies"]}
        with mock.patch.dict(vpn.PRESET_POLICIES, published):
            row = self.one(peer(ipsecPoliciesPreset="aws"))
        self.assertEqual(row.bucket, FIX)
        self.assertIn("3des", row.current)

    def test_missing_or_malformed_policy_is_not_assessed(self):
        for overrides in ({"ipsecPolicies": None}, {"ipsecPolicies": "x"}, {"ikeVersion": None},
                          {"ipsecPolicies": {"ikeCipherAlgo": ["aes256"]}}):
            with self.subTest(overrides):
                self.assertEqual(self.one(peer(**overrides)).bucket, NOT_ASSESSED)

    def test_peers_fetch_failed(self):
        for fetch in (failed(), ok(None), ok({}), ok({"peers": "x"}), ok({"peers": ["x"]})):
            with self.subTest(fetch):
                rows = use(assess(fetch), "Third-party IPsec VPN")
                self.assertEqual([r.bucket for r in rows], [NOT_ASSESSED])

    def test_no_peers_no_row(self):
        self.assertEqual(use(assess(), "Third-party IPsec VPN"), [])

    def test_duplicate_peers_get_unique_row_ids(self):
        rows = use(assess(ok({"peers": [peer(), peer()]})), "Third-party IPsec VPN")
        self.assertEqual(len({r.row_id for r in rows}), 2)


class AutoVpnTest(unittest.TestCase):
    def test_present(self):
        rows = use(assess(auto=True), "Auto VPN")
        self.assertEqual([(r.bucket, r.hndl_exposure) for r in rows], [(VENDOR, "High")])
        self.assertIn("27.1", rows[0].action)
        self.assertIn("https://blogs.cisco.com/", rows[0].source)
        self.assertIn("2026-12-16", rows[0].source)

    def test_ios_xe_sentence_claims_only_what_the_source_supports(self):
        action = use(assess(auto=True), "Auto VPN")[0].action
        self.assertIn("The Meraki page documenting ML-KEM for IOS XE secure routers does not describe "
                      "MX appliances.", action)
        self.assertNotIn("does not apply to MX", action)

    def test_absent(self):
        self.assertEqual(use(assess(auto=False), "Auto VPN"), [])

    def test_unknown(self):
        self.assertEqual([r.bucket for r in use(assess(auto=None), "Auto VPN")], [NOT_ASSESSED])


class SsidTest(unittest.TestCase):
    def one(self, s):
        rows = use(assess(ssids={"N_1": ok([s])}), "Wireless SSID")
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_wpa2_is_fix_now_and_wpa3_is_not_pqc(self):
        row = self.one(ssid())
        self.assertEqual((row.bucket, row.hndl_exposure), (FIX, "Lower"))
        self.assertIn("WPA3 is not PQC", row.action)

    def test_buckets(self):
        cases = [
            ({"wpaEncryptionMode": "WPA1 and WPA2"}, FIX),
            ({"encryptionMode": "wep"}, FIX),
            ({"authMode": "open", "encryptionMode": "open", "splashPage": "None"}, FIX),
            ({"authMode": "open", "encryptionMode": "open", "splashPage": "Click-through"}, FIX),
            ({"wpaEncryptionMode": "WPA3 Transition Mode"}, FIX),
            ({"wpaEncryptionMode": "WPA3 only"}, VENDOR),
            ({"wpaEncryptionMode": "WPA3 192-bit Security"}, VENDOR),
            ({"authMode": "open-enhanced"}, MANUAL),
            ({"authMode": None}, NOT_ASSESSED),
            ({"wpaEncryptionMode": None}, NOT_ASSESSED),
            ({"enabled": None}, NOT_ASSESSED),
        ]
        for overrides, bucket in cases:
            with self.subTest(overrides):
                row = self.one(ssid(**overrides))
                self.assertEqual(row.bucket, bucket)
                self.assertIn("WPA3 is not PQC", row.action)

    def test_disabled_ssid_has_no_row(self):
        self.assertEqual(use(assess(ssids={"N_1": ok([ssid(enabled=False)])}), "Wireless SSID"), [])

    def test_failed_or_malformed_fetch(self):
        for fetch in (failed(), ok({}), ok(["x"]), ok([{"enabled": True}])):
            with self.subTest(fetch):
                rows = use(assess(ssids={"N_1": fetch}), "Wireless SSID")
                self.assertEqual([r.bucket for r in rows], [NOT_ASSESSED])

    def test_scope_uses_network_name_and_ids_are_unique(self):
        fetches = {"N_1": ok([ssid(), ssid(1), ssid(1)]), "N_2": ok([ssid()])}
        rows = use(assess(ssids=fetches, names={"N_1": "HQ", "N_2": "Branch"}), "Wireless SSID")
        self.assertEqual(rows[0].scope, "HQ / Wifi 0")
        self.assertEqual(len({r.row_id for r in rows}), 4)


class DeviceTest(unittest.TestCase):
    def rows(self, devices):
        return use(assess(devices=devices), "Hardware lifecycle")

    def test_past_end_of_support_names_the_model(self):
        rows = self.rows(ok([device()]))
        self.assertEqual([(r.bucket, r.hndl_exposure) for r in rows], [(HARDWARE, "High")])
        self.assertIn("MX64", rows[0].current)
        self.assertIn("2024-07-26", rows[0].current)

    def test_non_appliance_is_lower(self):
        rows = self.rows(ok([device(productType="switch", model="MS220-8")]))
        self.assertEqual(rows[0].hndl_exposure, "Lower")

    def test_status_without_date(self):
        rows = self.rows(ok([device(eox={"status": "endOfSupport"})]))
        self.assertEqual([r.bucket for r in rows], [HARDWARE])

    def test_support_ending_within_threshold(self):
        rows = self.rows(ok([device(eox={"endOfSupportAt": "2027-06-01"})]))
        self.assertEqual([r.bucket for r in rows], [HARDWARE])
        self.assertIn("2027-06-01", rows[0].current)

    def test_supported_device_has_no_row(self):
        self.assertEqual(self.rows(ok([device(eox={"endOfSupportAt": "2035-01-01"})])), [])

    def test_no_date_returned_is_not_assessed(self):
        rows = self.rows(ok([device(eox=None), device(serial="B", model="MR46", eox={})]))
        self.assertEqual([r.bucket for r in rows], [NOT_ASSESSED])
        self.assertIn("MR46", rows[0].current)

    def test_unparseable_date(self):
        rows = self.rows(ok([device(eox={"endOfSupportAt": "soon"})]))
        self.assertEqual([r.bucket for r in rows], [NOT_ASSESSED])

    def test_failed_or_malformed_fetch(self):
        for fetch in (failed(), ok({}), ok(["x"])):
            with self.subTest(fetch):
                self.assertEqual([r.bucket for r in self.rows(fetch)], [NOT_ASSESSED])

    def test_unique_ids(self):
        rows = self.rows(ok([device(), device()]))
        self.assertEqual(len({r.row_id for r in rows}), 2)


class OrgRowsTest(unittest.TestCase):
    def test_manual_rows(self):
        rows = assess()
        for crypto_use, exposure in (("Client VPN policy", "High"), ("RADIUS transport", "Lower"),
                                     ("Certificates", "Lower")):
            self.assertEqual([(r.bucket, r.hndl_exposure) for r in use(rows, crypto_use)],
                             [(MANUAL, exposure)])

    def test_dashboard_tls_waits_on_vendor(self):
        self.assertEqual([r.bucket for r in use(assess(), "Dashboard TLS")], [VENDOR])


class OutputTest(unittest.TestCase):
    def rows(self):
        return assess(
            ok({"peers": [peer(), peer(ikeVersion="1"), peer(ipsecPoliciesPreset="aws")]}),
            {"N_1": ok([ssid(), ssid(1, wpaEncryptionMode="WPA3 only")]), "N_2": failed()},
            ok([device(), device(eox=None)]), auto=True)

    def test_no_row_says_quantum_safe_or_leaks_secrets(self):
        for row in self.rows():
            text = " ".join(astuple(row)).lower()
            self.assertNotIn("quantum safe", text)
            self.assertNotIn("quantum-safe", text)
            self.assertNotIn("compliant with", text)
            self.assertNotIn("do-not-print", text)

    def test_every_row_is_well_formed(self):
        rows = self.rows()
        self.assertEqual(len({r.row_id for r in rows}), len(rows))
        for row in rows:
            self.assertIn(row.bucket, BUCKETS)
            self.assertIn(row.hndl_exposure, ("High", "Lower"))
            self.assertEqual(row.org, "Example Org")
            self.assertTrue(row.action and row.source and row.current)


if __name__ == "__main__":
    unittest.main()
