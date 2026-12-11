import unittest
from datetime import datetime, timezone

from squatscope.scoring import apply_observations, score_domain

NOW = datetime(2026, 11, 3, tzinfo=timezone.utc)
PARKED = {"resolves": False, "has_mail": False, "has_cert": False, "registered_at": "2020-01-01T00:00:00Z"}


class ScoreDomainTest(unittest.TestCase):
    def test_lookalike_phishing_domain_is_high_risk(self):
        result = score_domain("paypa1-secure-login.com")
        self.assertEqual(result["risk"], "high")

    def test_official_domain_is_low_risk(self):
        self.assertEqual(score_domain("www.paypal.com")["score"], 0)

    def test_misspelling_is_flagged(self):
        result = score_domain("gooogle.com")
        self.assertGreaterEqual(result["score"], 40)

    def test_unrelated_domain_is_low_risk(self):
        self.assertEqual(score_domain("example.org")["risk"], "low")

    def test_url_input_is_cleaned(self):
        self.assertEqual(score_domain("https://PayPa1.com/login")["domain"], "paypa1.com")

    def test_custom_brand_is_detected(self):
        result = score_domain("acme-login.com", ["acme"])
        self.assertIn("contains the brand name 'acme'", result["reasons"])

    def test_a_scan_does_not_blame_another_brand(self):
        for domain in ("came.com", "came.net"):
            result = score_domain(domain, ["acme"])
            text = " ".join(result["reasons"])
            self.assertNotIn("chase", text)
            self.assertIn("acme", text)

    def test_custom_brand_official_domain_is_low_risk(self):
        self.assertEqual(score_domain("acme.com", ["acme"])["score"], 0)

    def test_invalid_domain_raises(self):
        with self.assertRaises(ValueError):
            score_domain("not a domain")


class ObservationTest(unittest.TestCase):
    def test_mail_cert_and_a_young_registration_add_points(self):
        base = score_domain("acrne.com", ["acme"])
        facts = dict(PARKED, has_mail=True, has_cert=True, resolves=True,
                     registered_at="2026-10-25T00:00:00Z")
        scored = apply_observations(base, facts, NOW)
        self.assertIn("can send email (has mail servers)", scored["reasons"])
        self.assertIn("has an HTTPS certificate", scored["reasons"])
        self.assertIn("registered 9 days ago", scored["reasons"])
        self.assertGreater(scored["score"], base["score"])
        self.assertLessEqual(scored["score"], 100)

    def test_official_domain_stays_at_zero(self):
        base = score_domain("acme.com", ["acme"])
        scored = apply_observations(base, dict(PARKED, has_mail=True, has_cert=True), NOW)
        self.assertEqual(scored["score"], 0)


if __name__ == "__main__":
    unittest.main()
