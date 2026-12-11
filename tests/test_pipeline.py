import tempfile
import unittest
from datetime import datetime, timezone

from squatscope.layout import diff_key
from squatscope.pipeline import add_brand, run_diff, run_enrich, run_generate
from squatscope.store import LocalStore

DAY1 = "2026-12-09"
DAY2 = "2026-12-10"
NOW = {
    DAY1: datetime(2026, 12, 9, 12, tzinfo=timezone.utc),
    DAY2: datetime(2026, 12, 10, 12, tzinfo=timezone.utc),
}


class PipelineTest(unittest.TestCase):
    def test_second_day_shows_a_new_certificate_and_mail(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            add_brand(store, "acme")
            current = {"date": DAY1}

            def certs(brand):
                self.assertEqual(brand, "acme")
                if current["date"] == DAY2:
                    return ["acrne.com"], None
                return [], None

            def lookup(domain):
                if domain != "acrne.com":
                    return None
                if current["date"] == DAY1:
                    return {
                        "resolves": False,
                        "has_mail": False,
                        "registered_at": "2024-01-15T00:00:00Z",
                    }
                return {
                    "resolves": True,
                    "has_mail": True,
                    "registered_at": "2026-11-28T00:00:00Z",
                }

            run_generate(store, DAY1, certs=certs)
            run_enrich(store, DAY1, lookup=lookup, now=NOW[DAY1])
            run_diff(store, DAY1)

            current["date"] = DAY2
            run_generate(store, DAY2, certs=certs)
            run_enrich(store, DAY2, lookup=lookup, now=NOW[DAY2])
            run_diff(store, DAY2)

            diff = store.read_json(diff_key("acme", DAY2))
            self.assertEqual(diff["previous"], DAY1)
            self.assertEqual(len(diff["changed"]), 1)
            changes = diff["changed"][0]["changes"]
            self.assertIn("gained a certificate", changes)
            self.assertIn("gained mail servers", changes)
            self.assertFalse(diff["demo"])


if __name__ == "__main__":
    unittest.main()
