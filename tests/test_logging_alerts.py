import unittest
from unittest import mock

from meraki_audit.catalog import CATALOG
from meraki_audit.checks.logging_alerts import (
    collect_logging,
    evaluate_logging,
    evaluate_logging_org,
)
from meraki_audit.client import Fetch
from meraki_audit.model import Status

ORG = {"id": "1001", "name": "Example Org"}


def net(*types):
    return {"id": "N_1", "name": "HQ", "productTypes": list(types)}


def ok(data):
    return Fetch(data=data, ok=True, http_status=200, error="")


def failed(status=403):
    error = f"HTTP {status}" if status else "Timeout"
    return Fetch(data=None, ok=False, http_status=status, error=error)


SYSLOG = ok({"servers": [{"host": "192.0.2.20", "port": 514, "roles": ["Flows"]}]})


def alerts(default=None, per_alert=None, enabled=True):
    return ok({
        "defaultDestinations": {"emails": [], "allAdmins": False, "snmp": False, "httpServerIds": [],
                                **(default or {})},
        "alerts": [{"type": "gatewayDown", "enabled": enabled, "alertDestinations": {
            "emails": [], "smsNumbers": [], "allAdmins": False, "snmp": False, "httpServerIds": [],
            **(per_alert or {})}}],
    })


class LoggingTest(unittest.TestCase):
    def status(self, check_id, syslog=SYSLOG, alert=None, network=None):
        rows = evaluate_logging(ORG, network or net("appliance"), syslog,
                                alert or alerts({"allAdmins": True}))
        self.assertEqual(sorted(r.check_id for r in rows), ["alert_recipients", "syslog_server"])
        return next(r.status for r in rows if r.check_id == check_id)

    def test_no_syslog_server_fails_on_every_network_type(self):
        for kind in ("appliance", "switch", "wireless", "camera"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    self.status("syslog_server", ok({"servers": []}), network=net(kind)), Status.FAIL)
                self.assertEqual(self.status("syslog_server", network=net(kind)), Status.PASS)

    def test_types_without_documented_syslog_support(self):
        for types in (("cellularGateway",), ("sensor",), ("systemsManager",), ("sensor", "cellularGateway")):
            for syslog in (ok({"servers": []}), failed(400)):
                with self.subTest(types=types, syslog=syslog):
                    network = net(*types)
                    self.assertEqual(self.status("syslog_server", syslog, network=network), Status.NOT_APPLICABLE)

    def test_alerts_are_evaluated_without_syslog_support(self):
        for kind in ("cellularGateway", "sensor", "systemsManager"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    self.status("alert_recipients", alert=alerts(), network=net(kind)), Status.FAIL)
                self.assertEqual(
                    self.status("alert_recipients", alert=failed(), network=net(kind)), Status.NOT_ASSESSED)

    def test_malformed_mixed_or_unknown_product_types_do_not_suppress_syslog(self):
        for types in ([5], [], None, "sensor", ["sensor", 5], ["sensor", "switch"], ["futureProduct"], [[]]):
            with self.subTest(types=types):
                network = {"id": "N_1", "name": "HQ", "productTypes": types}
                self.assertEqual(
                    self.status("syslog_server", ok({"servers": []}), network=network), Status.FAIL)
                self.assertEqual(
                    self.status("syslog_server", failed(), network=network), Status.NOT_ASSESSED)

    def test_missing_product_types_is_still_assessed(self):
        self.assertEqual(self.status("syslog_server", network={"id": "N_1", "name": "HQ"}), Status.PASS)

    def test_malformed_syslog(self):
        for data in ([], {}, {"servers": None}, {"servers": ["x"]}, {"servers": [{"port": 514}]}):
            self.assertEqual(self.status("syslog_server", ok(data)), Status.NOT_ASSESSED)

    def test_no_alert_recipient(self):
        self.assertEqual(self.status("alert_recipients", alert=alerts()), Status.FAIL)

    def test_each_recipient_kind(self):
        for default in ({"emails": ["noc@example.com"]}, {"allAdmins": True}, {"snmp": True},
                        {"httpServerIds": ["abc"]}):
            self.assertEqual(self.status("alert_recipients", alert=alerts(default)), Status.PASS)
        self.assertEqual(
            self.status("alert_recipients", alert=alerts(per_alert={"smsNumbers": ["example"]})), Status.PASS)

    def test_blank_or_null_entries_are_not_recipients(self):
        for value in ([""], [None], ["   "], [5]):
            for key in ("emails", "httpServerIds"):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.status("alert_recipients", alert=alerts({key: value})), Status.FAIL)
            with self.subTest(sms=value):
                self.assertEqual(
                    self.status("alert_recipients", alert=alerts(per_alert={"smsNumbers": value})), Status.FAIL)
        self.assertEqual(
            self.status("alert_recipients", alert=alerts({"emails": ["", "noc@example.com"]})), Status.PASS)

    def test_recipients_but_no_enabled_alert(self):
        self.assertEqual(
            self.status("alert_recipients", alert=alerts({"allAdmins": True}, enabled=False)), Status.FAIL)

    def test_recipient_only_on_disabled_alert(self):
        data = alerts(per_alert={"allAdmins": True}, enabled=False).data
        data["alerts"].append(alerts().data["alerts"][0])
        self.assertEqual(self.status("alert_recipients", alert=ok(data)), Status.FAIL)

    def test_addresses_are_not_in_evidence(self):
        rows = evaluate_logging(ORG, net("switch"), SYSLOG, alerts({"emails": ["noc@example.com"]}))
        self.assertNotIn("noc@example.com", repr(rows))

    def test_malformed_alerts(self):
        no_enabled = alerts().data
        del no_enabled["alerts"][0]["enabled"]
        no_dest = alerts().data
        no_dest["alerts"][0]["alertDestinations"] = None
        for data in ([], {}, {"alerts": []}, {"defaultDestinations": {}, "alerts": None}, no_enabled, no_dest,
                     {"defaultDestinations": {}, "alerts": [{"enabled": True, "alertDestinations": {}}]}):
            with self.subTest(data=data):
                self.assertEqual(self.status("alert_recipients", alert=ok(data)), Status.NOT_ASSESSED)

    def test_failed_fetches(self):
        for fetch in (failed(), failed(None)):
            self.assertEqual(self.status("syslog_server", fetch), Status.NOT_ASSESSED)
            self.assertEqual(self.status("alert_recipients", alert=fetch), Status.NOT_ASSESSED)

    def test_secret_fields_never_appear(self):
        syslog = ok({"servers": [{"host": "192.0.2.20", "port": 514, "roles": [], "secret": "syslog-value"}]})
        rows = evaluate_logging(ORG, net("wireless"), syslog, alerts())
        self.assertNotIn("syslog-value", repr(rows))

    def test_change_log_review_is_manual(self):
        rows = evaluate_logging_org(ORG)
        self.assertEqual([(r.check_id, r.status) for r in rows], [("change_log_review", Status.MANUAL)])

    def test_check_ids_are_in_catalog(self):
        for check_id in ("syslog_server", "alert_recipients", "change_log_review"):
            self.assertIn(check_id, CATALOG)

    def test_collect_paths(self):
        for types in (["switch"], ["cellularGateway"], ["sensor"], [5]):
            with self.subTest(types=types):
                client = mock.Mock()
                self.assertEqual(set(collect_logging(client, net(*types))), {"syslog", "alerts"})
                self.assertEqual([c.args for c in client.get.call_args_list],
                                 [("/networks/N_1/syslogServers",), ("/networks/N_1/alerts/settings",)])


if __name__ == "__main__":
    unittest.main()
