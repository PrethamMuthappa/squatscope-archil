import unittest

from squatscope.diff import diff_snapshots


def finding(domain, score, **facts):
    item = {
        "domain": domain,
        "score": score,
        "risk": "high" if score >= 70 else "medium" if score >= 40 else "low",
        "reasons": ["uses lookalike characters to imitate 'acme'"],
        "resolves": False,
        "has_mail": False,
        "has_cert": False,
        "registered_at": "2024-01-15T00:00:00Z",
        "sources": ["typo"],
    }
    item.update(facts)
    return item


def snapshot(date, findings, demo=False):
    return {
        "brand": "acme",
        "date": date,
        "demo": demo,
        "findings": findings,
        "errors": [],
    }


class DiffTest(unittest.TestCase):
    def test_first_day_is_all_new(self):
        today = snapshot("2026-12-10", [finding("acrne.com", 45)])
        doc = diff_snapshots(today, None)
        self.assertIsNone(doc["previous"])
        self.assertEqual([item["domain"] for item in doc["new"]], ["acrne.com"])
        self.assertEqual(doc["changed"], [])
        self.assertEqual(doc["unchanged"], 0)

    def test_gaining_a_certificate_and_mail_is_a_change(self):
        before = finding("acrne.com", 45)
        after = finding(
            "acrne.com", 90, risk="high", resolves=True, has_mail=True, has_cert=True,
            sources=["typo", "cert"],
            reasons=before["reasons"] + [
                "registered 12 days ago",
                "can send email (has mail servers)",
                "has an HTTPS certificate",
                "points to a server",
            ],
        )
        quiet = finding("acme-login.com", 45, reasons=["contains the brand name 'acme'"])
        doc = diff_snapshots(
            snapshot("2026-12-10", [quiet, after], demo=True),
            snapshot("2026-12-09", [quiet, before], demo=True),
        )
        self.assertEqual(doc["previous"], "2026-12-09")
        self.assertTrue(doc["demo"])
        self.assertEqual(doc["unchanged"], 1)
        self.assertEqual(len(doc["changed"]), 1)
        change = doc["changed"][0]
        self.assertEqual(change["domain"], "acrne.com")
        self.assertIn("gained a certificate", change["changes"])
        self.assertIn("gained mail servers", change["changes"])
        self.assertIn("now points to a server", change["changes"])
        self.assertIn("risk rose from 45 to 90", change["changes"])

    def test_same_facts_are_unchanged(self):
        item = finding("acrne.com", 45)
        doc = diff_snapshots(
            snapshot("2026-12-10", [item]),
            snapshot("2026-12-09", [item]),
        )
        self.assertEqual(doc["changed"], [])
        self.assertEqual(doc["unchanged"], 1)
        self.assertEqual(doc["new"], [])

    def test_a_missing_domain_is_dropped(self):
        doc = diff_snapshots(
            snapshot("2026-12-10", []),
            snapshot("2026-12-09", [finding("acrne.com", 45)]),
        )
        self.assertEqual(doc["dropped"], ["acrne.com"])


if __name__ == "__main__":
    unittest.main()
