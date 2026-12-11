import unittest

from squatscope.crtsh import names_from_rows
from squatscope.generator import collect_candidates, lookalike_names, registered_domain, typo_candidates


class GeneratorTest(unittest.TestCase):
    def test_lookalike_tricks(self):
        names = lookalike_names("acme")
        self.assertIn("acrne", names)       # rn looks like m
        self.assertIn("acm", names)         # missing letter
        self.assertIn("amce", names)        # swapped neighbours
        self.assertIn("acme-login", names)
        self.assertNotIn("acme", names)

    def test_candidates_skip_official_domain(self):
        domains = typo_candidates("acme")
        self.assertNotIn("acme.com", domains)
        self.assertIn("acme.net", domains)
        self.assertEqual(len(domains), len(set(domains)))

    def test_registered_domain(self):
        self.assertEqual(registered_domain("*.mail.Acme-Login.com"), "acme-login.com")

    def test_collect_puts_real_names_ahead_of_guesses(self):
        rows = collect_candidates("acme", ["tracked-example.com"], ["from-cert.com"])
        domains = [row["domain"] for row in rows]
        self.assertEqual(domains[0], "tracked-example.com")
        self.assertEqual(domains[1], "from-cert.com")
        self.assertNotIn("acme.com", domains)
        cert = next(row for row in rows if row["domain"] == "from-cert.com")
        self.assertEqual(cert["sources"], ["cert"])

    def test_a_name_can_come_from_more_than_one_place(self):
        rows = collect_candidates("acme", ["acme-login.com"], ["acme-login.com"])
        row = next(item for item in rows if item["domain"] == "acme-login.com")
        self.assertEqual(row["sources"], ["tracked", "cert", "typo"])


class CrtshParseTest(unittest.TestCase):
    def test_names_from_rows(self):
        rows = [
            {"name_value": "*.mail.acme-login.com\nnot-the-brand.com"},
            {"name_value": "acme-secure.com"},
            {"name_value": "garbage"},
        ]
        found = names_from_rows("acme", rows, limit=10)
        self.assertEqual(found[0], "acme-login.com")
        self.assertIn("acme-secure.com", found)
        self.assertNotIn("not-the-brand.com", found)

    def test_bad_payload_is_empty(self):
        self.assertEqual(names_from_rows("acme", {"error": "nope"}), [])


if __name__ == "__main__":
    unittest.main()
