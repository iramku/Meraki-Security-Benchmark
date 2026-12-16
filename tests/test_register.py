import tempfile
import unittest
from datetime import date
from pathlib import Path

from openpyxl import load_workbook

from meraki_audit.catalog import CATALOG
from meraki_audit.model import Row, Status
from meraki_audit.pqc import PqcRow
from meraki_audit.register import (
    INVENTORY_COLUMNS,
    manual_rows,
    output_dir,
    read_register,
    write_register,
)

ORG = {"id": "1001", "name": "Example Org"}
FORMULA = '=HYPERLINK("http://x")'


def row(row_id="a1", check_id="admin_2fa", status=Status.FAIL, scope="Organization", evidence="2FA off",
        reason="no 2FA"):
    return Row(row_id, "Example Org", scope, "Dashboard", check_id, evidence, status, reason)


ROWS = [
    row(),
    row("a2", "wireless_ssid_security", Status.PASS, FORMULA, FORMULA, ""),
    row("a3", "change_log_review", Status.MANUAL, "Organization", "not observable", "confirm"),
]
PQC = [PqcRow("p1", "Example Org", "Organization", "Dashboard TLS", FORMULA, "Waiting on vendor", "High",
              "Ask Cisco.", "https://example.test")]
INVENTORY = [{**dict.fromkeys(INVENTORY_COLUMNS, ""), "Organization": "Example Org", "Network": FORMULA,
              "Model": "MX67"}]


class RegisterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = write_register(self.dir, ROWS, PQC, INVENTORY)
        self.book = load_workbook(self.path)

    def test_sheets_frozen_and_filtered(self):
        self.assertEqual(self.book.sheetnames, ["Findings", "PQC", "Manual checks", "Inventory"])
        for sheet in self.book:
            self.assertEqual(sheet.freeze_panes, "A2", sheet.title)
            self.assertTrue(sheet.auto_filter.ref, sheet.title)

    def test_findings_columns(self):
        header = [c.value for c in self.book["Findings"][1]]
        self.assertEqual(header, [
            "ID", "Organization", "Scope", "Device family", "Check ID", "Check", "Evidence", "Status",
            "Severity", "800-53", "CSF 2.0", "Remediation", "Reason", "Acceptance reason"])

    def test_catalog_columns_and_best_fit_label(self):
        cells = [c.value for c in self.book["Findings"][2]]
        check = CATALOG["admin_2fa"]
        self.assertEqual(cells[5], check.name)
        self.assertEqual(cells[8], check.severity)
        self.assertEqual(cells[9], "IA-2(1) (best-fit)")
        self.assertEqual(cells[10], "PR.AA-03 (best-fit)")
        self.assertEqual(cells[11], check.remediation)

    def test_manual_rows_go_to_manual_sheet(self):
        self.assertEqual([r[0].value for r in self.book["Findings"].iter_rows(min_row=2)], ["a1", "a2"])
        self.assertEqual([r[0].value for r in self.book["Manual checks"].iter_rows(min_row=2)], ["a3"])

    def test_api_strings_are_text_not_formulas(self):
        for sheet, ref in (("Findings", "C3"), ("Findings", "G3"), ("PQC", "E2"), ("Inventory", "B2")):
            cell = self.book[sheet][ref]
            self.assertEqual(cell.value, FORMULA, (sheet, ref))
            self.assertEqual(cell.data_type, "s", (sheet, ref))
        for sheet in self.book:
            for cells in sheet.iter_rows():
                self.assertFalse([c for c in cells if c.data_type == "f"])

    def test_status_validation(self):
        for name in ("Findings", "Manual checks"):
            validations = self.book[name].data_validations.dataValidation
            self.assertEqual(len(validations), 1)
            self.assertEqual(validations[0].type, "list")
            self.assertEqual(validations[0].formula1,
                             '"Pass,Fail,Manual,Not assessed,Not applicable,Info,Risk accepted"')
            self.assertIn("H2", validations[0].sqref)

    def test_second_write_does_not_overwrite(self):
        self.assertEqual(self.path.name, "register.xlsx")
        before = self.path.read_bytes()
        second = write_register(self.dir, ROWS, PQC, INVENTORY)
        self.assertEqual(second.name, "register-2.xlsx")
        self.assertEqual(write_register(self.dir, ROWS, PQC, INVENTORY).name, "register-3.xlsx")
        self.assertEqual(self.path.read_bytes(), before)

    def test_round_trip(self):
        rows, pqc, inventory = read_register(self.path)
        self.assertEqual(rows, ROWS)
        self.assertEqual(pqc, PQC)
        self.assertEqual(inventory, INVENTORY)

    def test_read_picks_up_engineer_edits(self):
        sheet = self.book["Findings"]
        sheet["H2"] = "Risk accepted"
        sheet["M2"] = "break-glass account"
        self.book.save(self.path)
        rows, _, _ = read_register(self.path)
        self.assertEqual((rows[0].status, rows[0].reason), (Status.RISK_ACCEPTED, "break-glass account"))

    def test_read_rejects_unknown_status(self):
        self.book["Findings"]["H2"] = "Fine"
        self.book.save(self.path)
        with self.assertRaisesRegex(ValueError, "Findings row 2"):
            read_register(self.path)

    def test_write_refuses_duplicate_ids_and_creates_nothing(self):
        target = self.dir / "fresh"
        for rows, pqc in (([row(), row()], []),
                          ([row(), row(check_id="change_log_review", status=Status.MANUAL)], []),
                          ([], PQC + PQC)):
            with self.assertRaisesRegex(ValueError, "duplicate row ID"):
                write_register(target, rows, pqc, [])
            self.assertFalse(target.exists())

    def test_read_rejects_a_repeated_id(self):
        for sheet, ref, value, message in (
            ("Findings", "A3", "a1", "Findings row 3"),
            ("Manual checks", "A2", "a2", "Manual checks row 2"),
        ):
            book = load_workbook(self.path)
            book[sheet][ref] = value
            edited = self.dir / "edited.xlsx"
            book.save(edited)
            with self.assertRaisesRegex(ValueError, message + ": duplicate ID"):
                read_register(edited)

    def test_read_rejects_a_repeated_pqc_id(self):
        sheet = self.book["PQC"]
        sheet.append([c.value for c in sheet[2]])
        self.book.save(self.path)
        with self.assertRaisesRegex(ValueError, "PQC row 3: duplicate ID"):
            read_register(self.path)

    def test_illegal_characters_and_long_values(self):
        rows = [row(evidence="bad\x07name" + "x" * 40000)]
        read, _, _ = read_register(write_register(self.dir, rows, [], []))
        self.assertTrue(read[0].evidence.startswith("badname"))
        self.assertTrue(read[0].evidence.endswith("[truncated]"))


class OutputDirTest(unittest.TestCase):
    day = date(2026, 12, 16)

    def test_same_name_different_ids(self):
        root = Path("output")
        self.assertNotEqual(output_dir(root, self.day, "Acme", "1"), output_dir(root, self.day, "Acme", "2"))

    def test_under_run_date(self):
        self.assertEqual(output_dir(Path("o"), self.day, "Acme", "1").parent, Path("o") / "2026-12-16")

    def test_hostile_names_do_not_nest_or_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("A/B", "..", "../../x", "A\\B", "", "a\x00b"):
                path = output_dir(root, self.day, name, "1")
                self.assertEqual(path.parent, root / "2026-12-16", name)
                self.assertNotIn(path.name, ("", ".", ".."))
            write_register(output_dir(root, self.day, "A/B", "1"), ROWS, PQC, INVENTORY)
            day = root / "2026-12-16"
            self.assertEqual(len(list(day.iterdir())), 1)
            self.assertFalse((day / "A").exists())


class ManualRowsTest(unittest.TestCase):
    def test_govern_categories(self):
        csf = {c for r in manual_rows(ORG) for c in CATALOG[r.check_id].csf}
        self.assertTrue({"GV.PO", "GV.RR", "GV.RM", "GV.SC", "GV.OV"} <= csf)

    def test_the_eight_manual_checks(self):
        names = [CATALOG[r.check_id].name for r in manual_rows(ORG)]
        for expected in (
            "Client VPN: enabled only on networks that need it",
            "Client VPN: authentication type is Active Directory or RADIUS with MFA, not Meraki cloud accounts",
            "Client VPN: AD/RADIUS server reachable, uses LDAPS or RADSEC where offered, and no shared secrets reused",
            "Client VPN: IPsec/Cisco Secure Client policy uses no legacy L2TP or weak ciphers",
            "Client VPN: DNS servers and client subnet are set and the subnet is not overlapping with LAN",
            "Client VPN: group policy or firewall rules restrict VPN users to required resources only",
            "Client VPN: logs go to syslog and VPN login failures raise an alert",
            "Third-party IPsec: pre-shared keys are strong and unique per peer (the API masks them)",
        ):
            self.assertIn(expected, names)
        self.assertEqual(len(names), 13)

    def test_rows_are_manual_with_stable_unique_ids(self):
        rows = manual_rows(ORG)
        self.assertEqual({r.status for r in rows}, {Status.MANUAL})
        self.assertEqual(len({r.row_id for r in rows}), len(rows))
        self.assertEqual(rows, manual_rows(ORG))
        self.assertFalse({r.row_id for r in rows} & {r.row_id for r in manual_rows({"id": "2", "name": "B"})})


if __name__ == "__main__":
    unittest.main()
