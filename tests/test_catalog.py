import unittest

from meraki_audit.catalog import CATALOG, Check


class CatalogTest(unittest.TestCase):
    def test_entries_are_complete(self):
        self.assertTrue(CATALOG)
        for key, check in CATALOG.items():
            with self.subTest(check=key):
                self.assertEqual(key, check.id)
                self.assertTrue(check.name)
                self.assertTrue(check.controls)
                self.assertTrue(check.csf)
                self.assertTrue(check.remediation.strip())
                self.assertIn(check.severity, ("Critical", "High", "Medium", "Low"))

    def test_mappings_are_tuples_of_ids(self):
        for check in CATALOG.values():
            self.assertIsInstance(check.controls, tuple)
            self.assertIsInstance(check.csf, tuple)

    def test_later_task_fields_default_empty(self):
        check = Check("x", "X", ("AC-2",), ("PR.AA-01",), "Low", "Do it.")
        self.assertEqual((check.display_id, check.area), ("", ""))
        self.assertEqual((check.csf_text, check.control_text), ({}, {}))


if __name__ == "__main__":
    unittest.main()
