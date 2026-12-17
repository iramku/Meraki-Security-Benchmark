import base64
import io
import random
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html import escape
from pathlib import Path
from unittest import mock

from openpyxl import load_workbook

from meraki_audit.__main__ import main
from meraki_audit.catalog import CATALOG
from meraki_audit.model import Row, Status
from meraki_audit.pqc import PqcRow
from meraki_audit.register import INVENTORY_COLUMNS, read_register, write_register
from meraki_audit.report import build_report, cards, validate

AREAS = (
    "Org Settings", "Admins & Authentication", "802.1X & Network Access", "Firewall & Threat Protection",
    "Switching", "Wireless", "VPN", "Cameras", "Logging & Alerting", "Lifecycle & Patching", "Governance",
)


def row(row_id="r1", check_id="mx_ips", status=Status.FAIL, scope="HQ", evidence="mode: disabled", reason="",
        accepted=""):
    return Row(row_id, "Acme Corp", scope, "MX", check_id, evidence, status, reason, accepted)


def pqc(row_id="p1", bucket="Fix now by config"):
    return PqcRow(row_id, "Acme Corp", "Third-party peer DC", "Third-party IPsec VPN", "IKEv1", bucket, "High",
                  "Move to IKEv2.", "https://example.test/source")


def device(serial, end="2028-01-31"):
    return {**dict.fromkeys(INVENTORY_COLUMNS, ""), "Organization": "Acme Corp", "Network": "HQ",
            "Model": "MX67", "Serial": serial, "Product type": "appliance", "Subscription end": end}


def anchor_section(html, anchor):
    """The <section id=anchor> element's HTML (sections are not nested)."""
    return re.search(rf'<section[^>]* id="{re.escape(anchor)}".*?</section>', html, re.S).group(0)


def nav_link(html, label):
    nav = re.search(r"<nav.*?</nav>", html, re.S).group(0)
    for link in re.findall(r"<a .*?</a>", nav, re.S):
        if f">{escape(label)}<" in link:
            return link
    raise AssertionError(f"no nav link for {label}")


class TmpTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.logo = self.dir / "logo.png"
        self.logo.write_bytes(b"\x89PNG\r\n\x1a\nnot really")

    def render(self, rows=(), pqc_rows=(), inventory=(), name="report.html", logo=None):
        path = build_report(list(rows), list(pqc_rows), list(inventory), self.dir / name, logo or self.logo)
        return path.read_text(encoding="utf-8")


class CatalogTextTest(unittest.TestCase):
    def test_every_check_has_report_fields(self):
        for check in CATALOG.values():
            with self.subTest(check=check.id):
                self.assertRegex(check.display_id, r"^[A-Z0-9]+(-[A-Z0-9]+)*-\d{2}$")
                self.assertIn(check.area, AREAS)
                self.assertTrue(check.description)
                self.assertEqual(set(check.csf_text), set(check.csf))
                self.assertEqual(set(check.control_text), set(check.controls))
                for title, text in check.control_text.values():
                    self.assertTrue(title)

    def test_display_ids_are_unique(self):
        ids = [c.display_id for c in CATALOG.values()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(CATALOG["mx_ips"].display_id, "MX-IPS-01")

    def test_areas(self):
        for check_id, area in {
            "firmware_version": "Lifecycle & Patching", "gv_policy": "Governance", "client_vpn_logging": "VPN",
            "switch_dot1x": "802.1X & Network Access", "radius_radsec": "802.1X & Network Access",
            "ssid_enterprise_auth": "802.1X & Network Access", "wireless_ssid_security": "Wireless",
            "syslog_server": "Logging & Alerting", "alert_recipients": "Logging & Alerting",
            "vpn_firewall_logging": "Logging & Alerting",
        }.items():
            self.assertEqual(CATALOG[check_id].area, area, check_id)


class ValidateTest(unittest.TestCase):
    def test_risk_accepted_needs_a_reason(self):
        for reason in ("", "   "):
            errors = validate([row("abc123", status=Status.RISK_ACCEPTED, reason="mode is disabled", accepted=reason)])
            self.assertEqual(len(errors), 1)
            self.assertIn("abc123", errors[0])
            self.assertIn("Acceptance reason", errors[0])

    def test_unknown_status(self):
        errors = validate([row("abc123", status="Pasd")])
        self.assertEqual(len(errors), 1)
        self.assertIn("abc123", errors[0])

    def test_risk_accepted_with_a_reason(self):
        self.assertEqual(validate([row(status="risk accepted", accepted="compensating ACL")]), [])

    def test_two_organizations(self):
        other = row("r2")
        other.org = "Other Co"
        self.assertTrue(validate([row(), other]))


class CardsTest(unittest.TestCase):
    def by_label(self, rows=(), pqc_rows=(), inventory=()):
        return {c.label: c for c in cards(list(rows), list(pqc_rows), list(inventory))}

    def test_all_cards_present(self):
        self.assertLessEqual({
            "Critical / high findings", "Total findings", "Admins without 2FA", "Internet-exposed ports",
            "Hardware past end of support", "PQC: fix now", "Networks assessed", "Devices", "Passed",
            "Not assessed", "Open manual items", "Next subscription end",
        }, set(self.by_label()))

    def test_nothing_collected_is_never_zero(self):
        got = self.by_label()
        for label in ("Total findings", "Critical / high findings", "Admins without 2FA", "Internet-exposed ports",
                      "Hardware past end of support", "PQC: fix now", "Networks assessed", "Devices", "Passed",
                      "Next subscription end"):
            self.assertEqual((got[label].value, got[label].tone), ("Not assessed", "unknown"), label)

    def test_admin_2fa_not_assessed(self):
        rows = [row(f"a{i}", "admin_2fa", Status.NOT_ASSESSED) for i in range(3)]
        card = self.by_label(rows)["Admins without 2FA"]
        self.assertEqual((card.value, card.tone), ("Not assessed", "unknown"))

    def test_partial_data_is_labelled(self):
        rows = [row("a1", "admin_2fa"), row("a2", "admin_2fa", Status.NOT_ASSESSED)]
        self.assertEqual(self.by_label(rows)["Admins without 2FA"].value, "1 (1 not assessed)")
        rows = [row("a1", "admin_2fa", Status.PASS), row("a2", "admin_2fa", Status.NOT_ASSESSED)]
        self.assertEqual(self.by_label(rows)["Admins without 2FA"].value, "Not assessed")

    def test_securex_admins_count_as_not_assessed(self):
        def securex(row_id):
            return row(row_id, "admin_2fa", Status.INFO, evidence="sign-in: Cisco SecureX Sign-On",
                       reason="MFA is handled by Cisco SecureX Sign-On and is not reported by Dashboard")
        rows = [row("a1", "admin_2fa", Status.PASS), securex("a2")]
        card = self.by_label(rows)["Admins without 2FA"]
        self.assertEqual((card.value, card.tone), ("Not assessed", "unknown"))
        rows = [row("a1", "admin_2fa"), securex("a2"), securex("a3")]
        self.assertEqual(self.by_label(rows)["Admins without 2FA"].value, "1 (2 not assessed)")

    def test_partly_read_port_forwards_are_flagged(self):
        for wording in ("not returned", "not returned or is empty"):
            evidence = f"2 open to any source: a; b; allowedIps was {wording} for 3 rule(s)"
            with self.subTest(wording=wording):
                rows = [row("a1", "mx_port_forwards", evidence=evidence),
                        row("a2", "mx_port_forwards", Status.PASS, "Branch", "0 rules")]
                card = self.by_label(rows)["Internet-exposed ports"]
                self.assertEqual((card.value, card.tone), ("2 (partly not assessed)", "alert"))
                rows[0].status = Status.RISK_ACCEPTED
                card = self.by_label(rows)["Internet-exposed ports"]
                self.assertEqual((card.value, card.tone), ("Not assessed", "unknown"))

    def test_exposed_ports_counts_forwards(self):
        rows = [row("a1", "mx_port_forwards", evidence="3 open to any source: a; b; c"),
                row("a2", "mx_port_forwards", Status.PASS, "Branch", "0 rules")]
        card = self.by_label(rows)["Internet-exposed ports"]
        self.assertEqual((card.value, card.tone), ("3", "alert"))

    def test_hardware_without_a_date_is_not_zero(self):
        rows = [row("h1", "hardware_end_of_support", Status.INFO, evidence="no end-of-support date returned")]
        self.assertEqual(self.by_label(rows)["Hardware past end of support"].tone, "unknown")

    def test_counts(self):
        rows = [row("a"), row("b", "switch_qos"), row("c", status=Status.PASS),
                row("d", status=Status.RISK_ACCEPTED, accepted="ok"), row("e", "gv_risk", Status.MANUAL),
                row("f", "syslog_server", Status.NOT_ASSESSED, "Branch")]
        got = self.by_label(rows, [pqc(), pqc("p2", "Waiting on vendor")],
                            [device("Q1", "2027-06-30"), device("Q2", "2027-03-01")])
        self.assertEqual(got["Total findings"].value, "2 (1 not assessed)")
        self.assertEqual(got["Critical / high findings"].value, "1 (1 not assessed)")
        self.assertEqual(got["Passed"].value, "1")
        self.assertEqual(got["Not assessed"].value, "1")
        self.assertEqual(got["Open manual items"].value, "1")
        self.assertEqual(got["PQC: fix now"].value, "1")
        self.assertEqual(got["Networks assessed"].value, "Not assessed")
        self.assertTrue(got["Devices"].value.startswith("2"))
        self.assertEqual(got["Next subscription end"].value, "2027-03-01")

    def test_networks_where_nothing_could_be_read_are_not_counted(self):
        def rows(readable):
            out = []
            for i, name in enumerate(("North", "South", "West")):
                status = Status.PASS if i < readable else Status.NOT_ASSESSED
                out.append(row(f"s{i}", "syslog_server", status, name))
                out.append(row(f"a{i}", "alert_recipients", Status.NOT_ASSESSED, name))
            return out
        for readable, value, tone in ((0, "Not assessed", "unknown"), (2, "2 (1 not assessed)", "unknown"),
                                      (3, "3", "info")):
            card = self.by_label(rows(readable))["Networks assessed"]
            self.assertEqual((card.value, card.tone), (value, tone))
        # A device-level result in the network counts as having assessed something there.
        device_row = row("d", "hardware_end_of_support", Status.PASS, "West / MX-1")
        self.assertEqual(self.by_label(rows(2) + [device_row])["Networks assessed"].value, "3")


class ReportTest(TmpTest):
    def test_shuffled_rows_are_byte_identical(self):
        ids = sorted(CATALOG)
        statuses = list(Status)
        rows = [row(f"r{i}", c, statuses[i % len(statuses)], f"Net {i % 3}", f"e{i}", "why", "accepted")
                for i, c in enumerate(ids + ids)]
        p = [pqc(f"p{i}") for i in range(6)]
        inv = [device(f"Q{i}") for i in range(6)]
        first = self.render(rows, p, inv, "one.html")
        rng = random.Random(4)
        for items in (rows, p, inv):
            rng.shuffle(items)
        self.assertEqual(first, self.render(rows, p, inv, "two.html"))

    def test_finding_block(self):
        html = self.render([row(scope="HQ", evidence="mode: detection")])
        block = anchor_section(html, "area-firewall-threat-protection")
        check = CATALOG["mx_ips"]
        title, text = check.control_text["SI-4"]
        for expected in ("MX-IPS-01", check.name, check.severity, check.description, "HQ", "mode: detection",
                         "DE.CM-01", check.csf_text["DE.CM-01"], "SI-4", title, text, check.remediation,
                         "What it is", "Where found", "CSF 2.0", "800-53 Mod", "Resolution"):
            self.assertTrue(expected)
            self.assertIn(escape(expected), block)

    def test_two_locations(self):
        html = self.render([row("a", scope="North"), row("b", scope="South")])
        block = anchor_section(html, "area-firewall-threat-protection")
        self.assertIn("North", block)
        self.assertIn("South", block)

    def test_lifecycle_locations_are_grouped_by_family(self):
        def item(row_id, family, scope, check_id="hardware_end_of_support"):
            return Row(row_id, "Acme Corp", scope, family, check_id, "end of support 2020-01-01", Status.FAIL, "", "")
        html = self.render([item("r1", "Wireless", "HQ / ap-1"), item("r2", "MX", "HQ / fw-1"),
                            item("r3", "Switch", "HQ / sw-1"), item("r4", "Wireless", "HQ / ap-2"),
                            item("r5", "Camera", "HQ / cam-1"), item("r6", "Inventory", "spare-1")])
        section = anchor_section(html, "area-lifecycle-patching")
        self.assertEqual(re.findall(r"<h5>(.*?)</h5>", section),
                         ["Firewalls (1)", "Switches (1)", "Access points (2)", "Cameras (1)", "Other devices (1)"])
        points = section.split("<h5>Access points (2)</h5>")[1].split("<h5>")[0]
        self.assertIn("ap-1", points)
        self.assertIn("ap-2", points)
        self.assertNotIn("sw-1", points)

    def test_other_areas_are_not_grouped_by_family(self):
        self.assertNotIn("<h5>", self.render([row()]))

    def test_tables_are_sorted_by_severity(self):
        ranked = {}
        for check in CATALOG.values():
            ranked.setdefault(check.severity, check.id)
        order = [s for s in ("Critical", "High", "Medium", "Low") if s in ranked]
        self.assertGreater(len(order), 2)
        for status, anchor in ((Status.RISK_ACCEPTED, "risk-accepted"), (Status.MANUAL, "risk-accepted"),
                               (Status.NOT_ASSESSED, "scope")):
            with self.subTest(status=status):
                rows = [row(s, ranked[s], status, scope=f"site-{9 - i}-{s}", accepted="ok")
                        for i, s in enumerate(order)]
                section = anchor_section(self.render(rows, name=f"{status.name}.html"), anchor)
                self.assertEqual(re.findall(r"site-\d-(\w+)", section), order)

    def test_pqc_tables_are_sorted_by_exposure(self):
        def item(scope, exposure):
            return PqcRow(scope, "Acme Corp", scope, "IPsec", "IKEv1", "Fix now by config", exposure, "Fix.", "src")
        section = anchor_section(self.render(pqc_rows=[item("aaa", "Lower"), item("zzz", "High")]), "post-quantum")
        self.assertLess(section.index("zzz"), section.index("aaa"))

    def test_values_are_escaped(self):
        evil = "<script>alert(1)</script>"
        p = pqc()
        p.scope = evil
        html = self.render([row(check_id="wireless_ssid_security", scope=evil, evidence=evil),
                            row("x", evil, Status.RISK_ACCEPTED, accepted=evil)], [p], [device(evil)])
        self.assertNotIn("<script", html)
        self.assertIn(escape(evil), html)

    def test_risk_accepted_section(self):
        html = self.render([row(status=Status.RISK_ACCEPTED, scope="Lab", reason="mode is disabled",
                                accepted="isolated lab, review in June")])
        section = anchor_section(html, "risk-accepted")
        self.assertIn("isolated lab, review in June", section)
        self.assertIn("MX-IPS-01", section)
        self.assertNotIn("mode is disabled", section)
        self.assertNotIn("Lab", anchor_section(html, "area-firewall-threat-protection"))
        got = {c.label: c.value for c in cards([row(status=Status.RISK_ACCEPTED, accepted="x")], [], [])}
        self.assertIn(got["Passed"], ("0", "Not assessed"))

    def test_manual_answers(self):
        html = self.render([row("m1", "gv_policy", Status.FAIL), row("m2", "gv_roles", Status.PASS),
                            row("m3", "gv_risk", Status.MANUAL)])
        self.assertIn(">1<", nav_link(html, "Governance"))
        self.assertIn("GV-POL-01", anchor_section(html, "area-governance"))
        self.assertIn("GV-RM-01", anchor_section(html, "risk-accepted"))

    def test_unknown_check_id_still_renders(self):
        for status in Status:
            with self.subTest(status=status):
                html = self.render([row(check_id="retired_check", status=status, evidence="still here",
                                        reason="kept", accepted="kept")], name=f"{status.name}.html")
                self.assertIn("retired_check", anchor_section(html, "area-other"))
                self.assertIn("still here", html)
                nav_link(html, "Other rows")

    def test_logo_data_uri(self):
        html = self.render()
        encoded = base64.b64encode(self.logo.read_bytes()).decode()
        self.assertIn(f'src="data:image/png;base64,{encoded}"', html)

    def test_missing_logo(self):
        err = io.StringIO()
        with redirect_stderr(err):
            html = self.render(logo=self.dir / "nope.png")
        self.assertIn(">BRADEN<", html)
        self.assertIn("warning", err.getvalue().lower())

    def test_self_contained_and_printable(self):
        html = self.render([row()], [pqc()], [device("Q1")])
        for banned in ('src="http', 'href="http', "<link", "@import", "url(http", "<script"):
            self.assertNotIn(banned, html)
        self.assertIn("@media print", html)

    def test_claims(self):
        html = self.render([row(), row("p", "gv_risk", Status.PASS)], [pqc()]).lower()
        self.assertIn("best-fit", html)
        self.assertNotIn("compliant with 800-53", html)
        self.assertNotIn("quantum safe", html)

    def test_header(self):
        day = self.dir / "2026-12-16" / "Acme Corp-1"
        day.mkdir(parents=True)
        html = self.render([row()], name="2026-12-16/Acme Corp-1/report.html")
        for expected in ("MERAKI SECURITY ASSESSMENT", "Acme Corp", "December 16, 2026"):
            self.assertIn(expected, html)

    def test_nav_links_and_anchors(self):
        html = self.render()
        for label in ("Summary", "Executive summary", "Findings", *AREAS, "Action plan",
                      "Post-quantum readiness", "Risk accepted & open items", "Scope and limitations"):
            nav_link(html, label)
        nav = re.search(r"<nav.*?</nav>", html, re.S).group(0)
        anchors = re.findall(r'href="#([^"]+)"', nav)
        self.assertEqual(len(anchors), len(set(anchors)))
        for anchor in anchors:
            self.assertIn(f'id="{anchor}"', html)

    def test_badges(self):
        rows = [row("a", scope="A"), row("b", scope="B"), row("c", scope="C"),
                row("d", "switch_rstp"), row("e", "switch_rstp", scope="B"),
                row("f", "switch_rstp", Status.RISK_ACCEPTED, "C", accepted="ok")]
        html = self.render(rows)
        self.assertIn('<span class="badge">3</span>', nav_link(html, "Firewall & Threat Protection"))
        self.assertIn('<span class="badge">2</span>', nav_link(html, "Switching"))
        self.assertIn('<span class="badge">5</span>', nav_link(html, "Findings"))
        self.assertNotIn("badge", nav_link(html, "Cameras"))

    def test_pqc_badge(self):
        html = self.render(pqc_rows=[pqc("1"), pqc("2"), pqc("3", "Verify manually")])
        self.assertIn('<span class="badge">2</span>', nav_link(html, "Post-quantum readiness"))
        html = self.render(pqc_rows=[pqc("3", "Verify manually")], name="b.html")
        self.assertNotIn("badge", nav_link(html, "Post-quantum readiness"))

    def test_grouped_and_severity_ordered(self):
        rows = [row("a", "mx_ip_source_guard"), row("b", "mx_port_forwards"), row("c", "mx_ips"),
                row("d", "switch_rstp")]
        html = self.render(rows)
        block = anchor_section(html, "area-firewall-threat-protection")
        positions = [block.index(CATALOG[c].display_id) for c in ("mx_port_forwards", "mx_ips", "mx_ip_source_guard")]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn(CATALOG["switch_rstp"].display_id, block)
        self.assertIn(CATALOG["switch_rstp"].display_id, anchor_section(html, "area-switching"))

    def test_print_hides_nav(self):
        html = self.render()
        printed = html[html.index("@media print"):html.index("</style>")]
        self.assertRegex(printed, r"nav\s*\{[^}]*display:\s*none")

    def test_never_overwrites(self):
        (self.dir / "report.html").write_text("edited", encoding="utf-8")
        first = build_report([row()], [], [], self.dir / "report.html", self.logo)
        second = build_report([row()], [], [], self.dir / "report.html", self.logo)
        self.assertEqual((first.name, second.name), ("report-2.html", "report-3.html"))
        self.assertEqual((self.dir / "report.html").read_text(encoding="utf-8"), "edited")

    def test_invalid_rows_write_nothing(self):
        with self.assertRaises(ValueError):
            build_report([row(status=Status.RISK_ACCEPTED)], [], [], self.dir / "report.html", self.logo)
        self.assertFalse((self.dir / "report.html").exists())


class CliTest(TmpTest):
    def setUp(self):
        super().setUp()
        self.register = write_register(self.dir, [row()], [pqc()], [device("Q1")])

    def edit(self, status, accepted=None):
        book = load_workbook(self.register)
        sheet = book["Findings"]
        header = [c.value for c in sheet[1]]
        sheet.cell(row=2, column=header.index("Status") + 1, value=status)
        if accepted is not None:
            sheet.cell(row=2, column=header.index("Acceptance reason") + 1, value=accepted)
        book.save(self.register)

    def run_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), \
                mock.patch("meraki_audit.client.MerakiClient", side_effect=AssertionError("no API calls")):
            code = main(["report", str(self.register), "--logo", str(self.logo)],
                        client_factory=mock.Mock(side_effect=AssertionError("no API calls")))
        return code, out.getvalue() + err.getvalue()

    def reports(self):
        return sorted(p.name for p in self.dir.glob("report*.html"))

    def test_writes_beside_the_register_then_numbers(self):
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.reports(), ["report-2.html", "report.html"])

    def test_risk_accepted_without_reason(self):
        self.edit("Risk accepted")
        code, output = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("r1", output)
        self.assertEqual(self.reports(), [])

    def test_prefilled_failure_reason_is_not_an_acceptance_reason(self):
        self.register.unlink()
        self.register = write_register(self.dir, [row(reason="mode is disabled, expected prevention")], [], [])
        self.edit("Risk accepted")
        self.assertEqual(read_register(self.register)[0][0].reason, "mode is disabled, expected prevention")
        code, output = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("r1", output)
        self.assertIn("Acceptance reason", output)
        self.assertEqual(self.reports(), [])

    def test_misspelled_status_names_the_row_id(self):
        self.edit("Pasd")
        code, output = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("r1", output)
        self.assertEqual(self.reports(), [])

    def test_status_case_is_forgiven(self):
        self.edit("risk accepted", "approved in CR 42")
        self.assertIs(read_register(self.register)[0][0].status, Status.RISK_ACCEPTED)
        self.assertEqual(self.run_cli()[0], 0)

    def test_unreadable_register(self):
        self.register.write_bytes(b"not a workbook")
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(self.reports(), [])


if __name__ == "__main__":
    unittest.main()
