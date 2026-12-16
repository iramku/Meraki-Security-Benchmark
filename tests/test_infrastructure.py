import unittest
from datetime import datetime, timezone
from unittest import mock

from meraki_audit.catalog import CATALOG
from meraki_audit.checks.infrastructure import (
    camera_video, collect_infrastructure, evaluate_cameras, evaluate_lifecycle,
    evaluate_switching, evaluate_wireless,
)
from meraki_audit.client import Fetch
from meraki_audit.model import Config, Status

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
ORG = {"id": "1001", "name": "Example Org"}
NET = {"id": "N_1", "name": "HQ", "productTypes": ["switch", "wireless", "camera"]}
SW = "Q2SW-0000-0001"

PORT_CHECKS = (
    "switch_bpdu_guard", "switch_dot1x", "switch_multiple_macs", "switch_access_vlan1",
    "switch_trunk_native_vlan1", "switch_trunk_all_vlans", "switch_trunk_single_vlan",
)


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    return Fetch(data=None, ok=False, http_status=status, error=f"HTTP {status}")


def access(port="1", **overrides):
    data = {"portId": port, "enabled": True, "type": "access", "vlan": 20,
            "stpGuard": "BPDU guard", "accessPolicyType": "Custom access policy"}
    data.update(overrides)
    return data


def trunk(port="24", **overrides):
    data = {"portId": port, "enabled": True, "type": "trunk", "vlan": 99,
            "allowedVlans": "10,20"}
    data.update(overrides)
    return data


def switch_ports(*ports, network="N_1", serial=SW):
    return {"serial": serial, "network": {"id": network}, "ports": list(ports)}


def client(mac, port="1", **overrides):
    data = {"mac": mac, "switchport": port, "recentDeviceSerial": SW,
            "recentDeviceConnection": "Wired"}
    data.update(overrides)
    return data


def fetched(**overrides):
    data = {
        "stp": ok({"rstpEnabled": True, "stpBridgePriority": []}),
        "dhcp": ok({"defaultPolicy": "block", "allowedServers": [], "blockedServers": [],
                    "arpInspection": {"enabled": True}}),
        "access_policies": ok([{"name": "Corp"}]),
        "link_aggregations": ok([]),
        "qos": ok([]),
        "clients": ok([]),
    }
    data.update(overrides)
    return data


class Base(unittest.TestCase):
    def row(self, rows, check_id):
        found = [r for r in rows if r.check_id == check_id]
        self.assertEqual(len(found), 1, check_id)
        return found[0]


class SwitchBase(Base):
    def check(self, check_id, *ports, **overrides):
        rows = evaluate_switching(ORG, NET, fetched(**overrides),
                                  ok([switch_ports(*(ports or (access(), trunk())))]), Config())
        return self.row(rows, check_id)


class StpTest(SwitchBase):
    def test_rstp(self):
        for value, status in ((True, Status.PASS), (False, Status.FAIL),
                              (None, Status.NOT_ASSESSED), ("yes", Status.NOT_ASSESSED)):
            with self.subTest(value=value):
                row = self.check("switch_rstp", stp=ok({"rstpEnabled": value}))
                self.assertEqual(row.status, status)

    def test_fetch_failed(self):
        for check in ("switch_rstp", "switch_bridge_priority"):
            row = self.check(check, stp=failed())
            self.assertEqual(row.status, Status.NOT_ASSESSED)
            self.assertIn("403", row.evidence)

    def test_bridge_priority_is_info(self):
        row = self.check("switch_bridge_priority")
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("no", row.evidence)
        row = self.check("switch_bridge_priority", stp=ok(
            {"stpBridgePriority": [{"stpPriority": 4096, "switches": [SW]}]}))
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("4096", row.evidence)

    def test_bridge_priority_missing(self):
        row = self.check("switch_bridge_priority", stp=ok({"rstpEnabled": True}))
        self.assertEqual(row.status, Status.NOT_ASSESSED)


class BpduTest(SwitchBase):
    def test_one_port_without_guard(self):
        row = self.check("switch_bpdu_guard", access("1"), access("2", stpGuard="disabled"))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("1 of 2", row.evidence)
        self.assertIn(f"{SW} port 2", row.evidence)

    def test_all_guarded(self):
        row = self.check("switch_bpdu_guard", access(), trunk())
        self.assertEqual(row.status, Status.PASS)
        self.assertIn("0 of 1", row.evidence)

    def test_field_missing(self):
        port = access("2")
        del port["stpGuard"]
        self.assertEqual(self.check("switch_bpdu_guard", access(), port).status,
                         Status.NOT_ASSESSED)
        self.assertEqual(self.check("switch_bpdu_guard", access(stpGuard="disabled"), port).status,
                         Status.FAIL)

    def test_disabled_ports_ignored(self):
        row = self.check("switch_bpdu_guard", access(), access("2", enabled=False, stpGuard="x"))
        self.assertEqual(row.status, Status.PASS)

    def test_no_access_ports(self):
        for check in ("switch_bpdu_guard", "switch_dot1x", "switch_access_vlan1"):
            self.assertEqual(self.check(check, trunk()).status, Status.NOT_APPLICABLE)


class Dot1xTest(SwitchBase):
    def test_no_policy(self):
        row = self.check("switch_dot1x", access(accessPolicyType="Open"),
                         access("2", accessPolicyType="Open"))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("0 of 2", row.evidence)

    def test_one_policy(self):
        row = self.check("switch_dot1x", access(accessPolicyType="Open"), access("2"))
        self.assertEqual(row.status, Status.PASS)
        self.assertIn("1 of 2", row.evidence)
        self.assertIn("access policies configured: 1", row.evidence)

    def test_missing_type_is_not_open(self):
        port = access()
        del port["accessPolicyType"]
        self.assertEqual(self.check("switch_dot1x", port).status, Status.NOT_ASSESSED)

    def test_policy_count_unreadable(self):
        row = self.check("switch_dot1x", access(), access_policies=failed())
        self.assertIn("could not read access policies: HTTP 403", row.evidence)


class Dot1xPolicyCountTest(Base):
    def dot1x(self, ports, policies=ok([{"name": "Corp"}, {"name": "Lab"}])):
        rows = evaluate_switching(ORG, NET, fetched(access_policies=policies), ports, Config())
        return self.row(rows, "switch_dot1x")

    def test_trunk_only_network(self):
        row = self.dot1x(ok([switch_ports(trunk())]))
        self.assertEqual(row.status, Status.NOT_APPLICABLE)
        self.assertIn("access policies configured: 2", row.evidence)

    def test_ports_failed(self):
        row = self.dot1x(failed())
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertIn("could not read switch ports: HTTP 403", row.evidence)
        self.assertIn("access policies configured: 2", row.evidence)

    def test_ports_and_policies_failed(self):
        row = self.dot1x(failed(), failed(500))
        self.assertIn("could not read switch ports: HTTP 403", row.evidence)
        self.assertIn("could not read access policies: HTTP 500", row.evidence)

    def test_access_port_outcomes(self):
        unknown = access()
        del unknown["accessPolicyType"]
        for port in (access(), access(accessPolicyType="Open"), unknown):
            row = self.dot1x(ok([switch_ports(port)]))
            self.assertIn("access policies configured: 2", row.evidence)


class VlanTest(SwitchBase):
    def test_access_vlan1(self):
        row = self.check("switch_access_vlan1", access(vlan=1), access("2"))
        self.assertEqual(row.status, Status.FAIL)
        self.assertIn("1 of 2", row.evidence)

    def test_native_vlan1(self):
        row = self.check("switch_trunk_native_vlan1", trunk(vlan=1))
        self.assertEqual(row.status, Status.FAIL)

    def test_trunk_all(self):
        row = self.check("switch_trunk_all_vlans", trunk(allowedVlans="all"))
        self.assertEqual(row.status, Status.FAIL)

    def test_low_severity(self):
        for check in ("switch_access_vlan1", "switch_trunk_native_vlan1", "switch_trunk_all_vlans"):
            self.assertEqual(CATALOG[check].severity, "Low")

    def test_clean(self):
        for check in ("switch_access_vlan1", "switch_trunk_native_vlan1", "switch_trunk_all_vlans"):
            self.assertEqual(self.check(check).status, Status.PASS)

    def test_malformed_values(self):
        self.assertEqual(self.check("switch_access_vlan1", access(vlan=None)).status,
                         Status.NOT_ASSESSED)
        self.assertEqual(self.check("switch_trunk_native_vlan1", trunk(vlan="1")).status,
                         Status.NOT_ASSESSED)
        self.assertEqual(self.check("switch_trunk_all_vlans", trunk(allowedVlans=None)).status,
                         Status.NOT_ASSESSED)

    def test_single_vlan_is_info(self):
        row = self.check("switch_trunk_single_vlan", trunk(allowedVlans="10"), trunk("23"))
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("1 of 2", row.evidence)

    def test_no_trunks(self):
        for check in ("switch_trunk_native_vlan1", "switch_trunk_all_vlans",
                      "switch_trunk_single_vlan"):
            self.assertEqual(self.check(check, access()).status, Status.NOT_APPLICABLE)


class PortsFetchTest(Base):
    def assess(self, ports):
        return evaluate_switching(ORG, NET, fetched(), ports, Config())

    def test_failed(self):
        rows = self.assess(failed())
        for check in PORT_CHECKS:
            row = self.row(rows, check)
            self.assertEqual(row.status, Status.NOT_ASSESSED, check)
            self.assertIn("403", row.evidence)
        self.assertEqual(self.row(rows, "switch_rstp").status, Status.PASS)

    def test_malformed_shapes(self):
        for data in ({}, ["x"], [], [switch_ports(access(), network="N_2")],
                     [{"serial": SW, "ports": []}],
                     [{"serial": SW, "network": {"id": "N_1"}}],
                     [switch_ports("x")], [switch_ports()],
                     [switch_ports(access(), trunk()), switch_ports(serial="Q2SW-0000-0002")]):
            with self.subTest(data=data):
                rows = self.assess(ok(data))
                for check in PORT_CHECKS:
                    self.assertEqual(self.row(rows, check).status, Status.NOT_ASSESSED, check)

    def test_empty_ports_beside_a_clean_switch(self):
        rows = self.assess(ok([switch_ports(access(), trunk()),
                               switch_ports(serial="Q2SW-0000-0002")]))
        for check in PORT_CHECKS:
            row = self.row(rows, check)
            self.assertEqual(row.status, Status.NOT_ASSESSED, check)
            self.assertIn("Q2SW-0000-0002", row.evidence)

    def test_unknown_enabled_or_type(self):
        for bad in (access("2", enabled=None), access("2", type=None)):
            rows = self.assess(ok([switch_ports(access(), trunk(), bad)]))
            for check in PORT_CHECKS:
                self.assertEqual(self.row(rows, check).status, Status.NOT_ASSESSED, check)

    def test_other_networks_ignored(self):
        rows = self.assess(ok([switch_ports(access()),
                               switch_ports(access(vlan=1), network="N_2", serial="OTHER")]))
        self.assertEqual(self.row(rows, "switch_access_vlan1").status, Status.PASS)


class MultipleMacTest(SwitchBase):
    def test_two_macs(self):
        row = self.check("switch_multiple_macs", access(), access("2"), clients=ok([
            client("aa"), client("bb"), client("cc", "2"),
            client("dd", recentDeviceConnection="Wireless"),
            client("ee", recentDeviceSerial="OTHER"), client("ff", recentDeviceSerial=None),
        ]))
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("1 of 2", row.evidence)
        self.assertIn("max MACs on one port: 2", row.evidence)

    def test_trunk_ports_not_counted(self):
        row = self.check("switch_multiple_macs", access(), trunk(), clients=ok([
            client("aa", "24"), client("bb", "24")]))
        self.assertIn("0 of 1", row.evidence)

    def test_clients_failed(self):
        row = self.check("switch_multiple_macs", clients=failed(500))
        self.assertEqual(row.status, Status.NOT_ASSESSED)
        self.assertIn("500", row.evidence)

    def test_malformed_clients(self):
        no_serial = client("aa")
        del no_serial["recentDeviceSerial"]
        for bad in (no_serial, client(None), client("aa", None),
                    client("aa", recentDeviceConnection=None)):
            with self.subTest(client=bad):
                row = self.check("switch_multiple_macs", clients=ok([bad]))
                self.assertEqual(row.status, Status.NOT_ASSESSED)


class DhcpArpTest(SwitchBase):
    def dhcp(self, **data):
        return ok(data)

    def test_allow_without_servers(self):
        row = self.check("switch_dhcp_policy", dhcp=self.dhcp(
            defaultPolicy="allow", allowedServers=[], blockedServers=[]))
        self.assertEqual(row.status, Status.FAIL)

    def test_allow_with_block_list(self):
        row = self.check("switch_dhcp_policy", dhcp=self.dhcp(
            defaultPolicy="allow", allowedServers=[], blockedServers=["00:11:22:33:44:55"]))
        self.assertEqual(row.status, Status.INFO)
        self.assertIn("00:11:22:33:44:55", row.evidence)

    def test_block(self):
        self.assertEqual(self.check("switch_dhcp_policy").status, Status.PASS)

    def test_dhcp_malformed(self):
        for data in ({}, {"defaultPolicy": "allow"}, {"defaultPolicy": "surprise"}):
            row = self.check("switch_dhcp_policy", dhcp=ok(data))
            self.assertEqual(row.status, Status.NOT_ASSESSED)

    def test_arp(self):
        for value, status in ((True, Status.PASS), (False, Status.FAIL),
                              (None, Status.NOT_ASSESSED)):
            row = self.check("switch_arp_inspection", dhcp=ok({"arpInspection": {"enabled": value}}))
            self.assertEqual(row.status, status)
        self.assertEqual(self.check("switch_arp_inspection", dhcp=ok({})).status,
                         Status.NOT_ASSESSED)

    def test_fetch_failed(self):
        for check in ("switch_dhcp_policy", "switch_arp_inspection"):
            self.assertEqual(self.check(check, dhcp=failed()).status, Status.NOT_ASSESSED)


class LacpQosTest(SwitchBase):
    def test_info_counts(self):
        row = self.check("switch_lacp", link_aggregations=ok([{"id": "a"}, {"id": "b"}]))
        self.assertEqual((row.status, "2" in row.evidence), (Status.INFO, True))
        row = self.check("switch_qos", qos=ok([{"id": "a"}]))
        self.assertEqual((row.status, "1" in row.evidence), (Status.INFO, True))

    def test_failures(self):
        for f in (failed(), ok({}), ok(None), ok(["x"])):
            self.assertEqual(self.check("switch_lacp", link_aggregations=f).status,
                             Status.NOT_ASSESSED)
            self.assertEqual(self.check("switch_qos", qos=f).status, Status.NOT_ASSESSED)


def ssid(auth="psk", wpa="WPA2 only", number=0, name="Corp", **overrides):
    data = {"number": number, "name": name, "enabled": True, "authMode": auth,
            "encryptionMode": "wpa", "wpaEncryptionMode": wpa, "splashPage": "None"}
    data.update(overrides)
    return data


def open_ssid(splash="None", auth="open", **overrides):
    data = {"number": 0, "name": "Guest", "enabled": True, "authMode": auth, "splashPage": splash}
    data.update(overrides)
    return data


class WirelessTest(Base):
    def check(self, data):
        return self.row(evaluate_wireless(ORG, NET, ok([data])), "wireless_ssid_security")

    def assert_status(self, data, status):
        self.assertEqual(self.check(data).status, status, data)

    def test_open(self):
        self.assert_status(open_ssid(), Status.FAIL)

    def test_open_with_splash(self):
        self.assert_status(open_ssid("Click-through splash page"), Status.MANUAL)

    def test_open_splash_not_returned(self):
        data = open_ssid()
        del data["splashPage"]
        self.assert_status(data, Status.NOT_ASSESSED)

    def test_open_with_radius_unencrypted(self):
        self.assert_status(open_ssid(auth="open-with-radius", encryptionMode="open"), Status.FAIL)

    def test_open_with_radius_encryption_unknown(self):
        self.assert_status(open_ssid(auth="open-with-radius"), Status.NOT_ASSESSED)
        self.assert_status(ssid("open-with-radius", wpa=None), Status.NOT_ASSESSED)

    def test_owe(self):
        self.assert_status(open_ssid(auth="open-enhanced"), Status.MANUAL)

    def test_wep(self):
        self.assert_status(ssid(encryptionMode="wep", wpa=None), Status.FAIL)
        self.assert_status(open_ssid(encryptionMode="wep"), Status.FAIL)

    def test_wpa1_allowed(self):
        for auth in ("psk", "8021x-radius", "ipsk-with-radius", "ipsk-without-radius",
                     "ipsk-with-nac", "open-with-radius"):
            for wpa in ("WPA1 and WPA2", "WPA1 only"):
                self.assert_status(ssid(auth, wpa), Status.FAIL)

    def test_wpa2_only(self):
        self.assert_status(ssid(), Status.INFO)

    def test_wpa3(self):
        for wpa in ("WPA3 only", "WPA3 Transition Mode", "WPA3 192-bit Security"):
            self.assert_status(ssid(wpa=wpa), Status.PASS)

    def test_malformed(self):
        for data in (ssid(wpa=None), ssid(wpa="WPA9"), ssid(auth=None), ssid(enabled=None),
                     ssid(auth="surprise", wpa=None)):
            self.assert_status(data, Status.NOT_ASSESSED)

    def test_fetch_problems(self):
        for f in (failed(), ok({}), ok(["x"]), ok([ssid(number=None)])):
            rows = evaluate_wireless(ORG, NET, f)
            self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_summary(self):
        rows = evaluate_wireless(ORG, NET, ok([
            ssid(number=0), ssid(wpa="WPA1 and WPA2", number=1, name="Legacy"),
            open_ssid(number=2), ssid(number=3, name="Off", enabled=False),
        ]))
        summary = self.row(rows, "wireless_ssid_summary")
        self.assertEqual(summary.status, Status.INFO)
        for value in ("3 enabled", "open: Guest", "WPA1 allowed: Legacy", "psk/WPA2 only",
                      "psk/WPA1 and WPA2", "open/-"):
            self.assertIn(value, summary.evidence)
        per_ssid = [r for r in rows if r.check_id == "wireless_ssid_security"]
        self.assertEqual(len({r.row_id for r in per_ssid}), 3)

    def test_summary_not_counted_when_an_ssid_is_unreadable(self):
        rows = evaluate_wireless(ORG, NET, ok([ssid(), ssid(number=1, enabled=None)]))
        self.assertEqual(self.row(rows, "wireless_ssid_summary").status, Status.NOT_ASSESSED)

    def test_no_enabled_ssids(self):
        rows = evaluate_wireless(ORG, NET, ok([ssid(enabled=False)]))
        self.assertEqual([r.check_id for r in rows], ["wireless_ssid_summary"])
        self.assertIn("0 enabled", rows[0].evidence)


class CameraTest(Base):
    def rows(self, video):
        return evaluate_cameras(ORG, NET, video)

    def test_rtsp(self):
        for value, status in ((True, Status.FAIL), (False, Status.PASS),
                              (None, Status.NOT_ASSESSED)):
            rows = self.rows({"CAM1": ok({"externalRtspEnabled": value})})
            self.assertEqual(self.row(rows, "camera_external_rtsp").status, status)

    def test_one_403(self):
        rows = self.rows({"CAM1": failed(), "CAM2": ok({"externalRtspEnabled": False})})
        per = {r.scope: r for r in rows if r.check_id == "camera_external_rtsp"}
        self.assertEqual(per["HQ / camera CAM1"].status, Status.NOT_ASSESSED)
        self.assertIn("403", per["HQ / camera CAM1"].evidence)
        self.assertEqual(per["HQ / camera CAM2"].status, Status.PASS)
        self.assertEqual(self.row(rows, "camera_summary").status, Status.NOT_ASSESSED)

    def test_summary(self):
        rows = self.rows({"CAM1": ok({"externalRtspEnabled": True}),
                          "CAM2": ok({"externalRtspEnabled": False})})
        summary = self.row(rows, "camera_summary")
        self.assertEqual(summary.status, Status.INFO)
        self.assertIn("2 cameras; external RTSP enabled on 1 of 2", summary.evidence)

    def test_nothing_collected(self):
        rows = self.rows({})
        self.assertEqual({r.status for r in rows}, {Status.NOT_ASSESSED})

    def test_known_empty_inventory(self):
        rows = evaluate_cameras(ORG, NET, {}, cameras=ok([]))
        row = self.row(rows, "camera_summary")
        self.assertEqual(row.status, Status.NOT_APPLICABLE)
        self.assertIn("no cameras in inventory for this network", row.evidence)

    def test_no_inventory_given(self):
        rows = evaluate_cameras(ORG, NET, {}, cameras=None)
        self.assertEqual(self.row(rows, "camera_summary").status, Status.NOT_ASSESSED)

    def test_camera_list_failed(self):
        rows = evaluate_cameras(ORG, NET, {}, cameras=failed(429))
        self.assertIn("429", self.row(rows, "camera_summary").evidence)

    def test_camera_without_serial(self):
        rows = evaluate_cameras(ORG, NET, {"CAM1": ok({"externalRtspEnabled": False})},
                                cameras=ok([{"serial": "CAM1"}, {"model": "MV12"}]))
        self.assertEqual(self.row(rows, "camera_summary").status, Status.NOT_ASSESSED)


class CollectTest(unittest.TestCase):
    def client(self, cameras=()):
        c = mock.Mock()
        c.get.return_value = ok({})
        c.get_all.side_effect = lambda path, params=None: ok(
            list(cameras) if path.endswith("/inventory/devices") else [])
        return c

    def test_switch(self):
        c = self.client()
        result = collect_infrastructure(c, "1001", NET, {"switch"})
        self.assertEqual(set(result), set(fetched()) | {"firmware"})
        c.get_all.assert_called_once_with("/networks/N_1/clients",
                                          {"perPage": 1000, "timespan": 86400})
        self.assertEqual(sorted(x.args[0] for x in c.get.call_args_list), sorted([
            "/networks/N_1/firmwareUpgrades", "/networks/N_1/switch/stp",
            "/networks/N_1/switch/dhcpServerPolicy", "/networks/N_1/switch/accessPolicies",
            "/networks/N_1/switch/linkAggregations", "/networks/N_1/switch/qosRules",
        ]))

    def test_wireless(self):
        result = collect_infrastructure(self.client(), "1001", NET, {"wireless"})
        self.assertEqual(set(result), {"firmware", "ssids"})

    def test_camera(self):
        c = self.client([{"serial": "CAM1"}, {"serial": "CAM2"}])
        result = collect_infrastructure(c, "1001", NET, {"camera"})
        c.get_all.assert_called_once_with("/organizations/1001/inventory/devices", {
            "networkIds[]": "N_1", "productTypes[]": "camera", "perPage": 1000})
        self.assertEqual(set(camera_video(result)), {"CAM1", "CAM2"})
        paths = [x.args[0] for x in c.get.call_args_list]
        self.assertIn("/devices/CAM1/camera/video/settings", paths)

    def test_no_families(self):
        self.assertEqual(collect_infrastructure(self.client(), "1001", NET, set()), {})


class LifecycleAndShapeTest(Base):
    def test_lifecycle_per_family(self):
        devices = ok([
            {"serial": "A", "model": "MS120", "networkId": "N_1", "productType": "switch"},
            {"serial": "B", "model": "MR46", "networkId": "N_1", "productType": "wireless"},
            {"serial": "C", "model": "MV12", "networkId": "N_1", "productType": "camera"},
        ])
        rows = evaluate_lifecycle(ORG, NET, {"switch", "wireless", "camera"},
                                  {"firmware": failed()}, devices, ok([]), Config(), NOW)
        self.assertEqual({r.family for r in rows}, {"Switch", "Wireless", "Camera"})
        evidence = " ".join(r.evidence for r in rows)
        for model in ("MS120", "MR46", "MV12"):
            self.assertIn(model, evidence)
        self.assertEqual(len({r.row_id for r in rows}), len(rows))

    def test_firmware_not_collected(self):
        rows = evaluate_lifecycle(ORG, NET, {"switch"}, {}, ok([]), ok([]), Config(), NOW)
        self.assertEqual(self.row(rows, "firmware_version").status, Status.NOT_ASSESSED)

    def test_rows_unique_catalogued_and_readable(self):
        rows = evaluate_switching(ORG, NET, fetched(), ok([switch_ports(access(), trunk())]), Config())
        rows += evaluate_wireless(ORG, NET, ok([ssid()]))
        rows += evaluate_cameras(ORG, NET, {"CAM1": ok({"externalRtspEnabled": False})})
        self.assertEqual(len({r.row_id for r in rows}), len(rows))
        for row in rows:
            self.assertIn(row.check_id, CATALOG)
            self.assertIn("HQ", row.scope)
            self.assertNotIn("N_1", row.scope)
        self.assertFalse([r for r in rows if "syslog" in r.check_id])


if __name__ == "__main__":
    unittest.main()
