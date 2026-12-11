import io
import json
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

import squatscope.enrich as enrich
from squatscope.enrich import finding_from_facts, registration_date

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
REGISTERED = {
    "events": [{"eventAction": "registration", "eventDate": "2026-11-28T00:00:00Z"}],
}


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def http_error(code):
    return urllib.error.HTTPError("https://rdap.org/domain/acrne.com", code, "no", {}, None)


class RegistrationDateTest(unittest.TestCase):
    def setUp(self):
        self._saved = enrich._bootstrap
        # Empty table: no IANA fetch, and .com falls back to rdap.org.
        enrich._bootstrap = {}

    def tearDown(self):
        enrich._bootstrap = self._saved

    def test_a_known_tld_asks_its_own_registry(self):
        enrich._bootstrap = {"com": "https://rdap.verisign.com/com/v1/"}
        seen = {}

        def urlopen(req, timeout=0):
            seen["url"] = req.full_url
            return Response(json.dumps(REGISTERED).encode())

        with mock.patch("squatscope.enrich.urllib.request.urlopen", urlopen):
            date, err = registration_date("acrne.com")
        self.assertEqual(date, "2026-11-28T00:00:00Z")
        self.assertIsNone(err)
        self.assertEqual(seen["url"], "https://rdap.verisign.com/com/v1/domain/acrne.com")

    def test_a_429_is_retried_and_the_date_is_kept(self):
        calls = {"n": 0}
        seen = {}

        def urlopen(req, timeout=0):
            calls["n"] += 1
            seen["ua"] = req.get_header("User-agent")
            seen["timeout"] = timeout
            if calls["n"] < 3:
                raise http_error(429)
            return Response(json.dumps(REGISTERED).encode())

        with mock.patch("squatscope.enrich.urllib.request.urlopen", urlopen):
            with mock.patch("squatscope.enrich.time.sleep") as sleep:
                date, err = registration_date("acrne.com")
        self.assertEqual(date, "2026-11-28T00:00:00Z")
        self.assertIsNone(err)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(seen["ua"], "squatscope")
        self.assertEqual(seen["timeout"], 4)
        self.assertEqual(sleep.call_args_list, [mock.call(0.5), mock.call(1.0)])

    def test_404_and_403_are_not_retried(self):
        for code in (404, 403):
            calls = {"n": 0}

            def urlopen(req, timeout=0, code=code):
                calls["n"] += 1
                raise http_error(code)

            with mock.patch("squatscope.enrich.urllib.request.urlopen", urlopen):
                with mock.patch("squatscope.enrich.time.sleep") as sleep:
                    date, err = registration_date("acrne.com")
            self.assertIsNone(date)
            self.assertEqual(err, f"HTTP {code}")
            self.assertEqual(calls["n"], 1)
            sleep.assert_not_called()

    def test_timeouts_stop_after_three_tries(self):
        calls = {"n": 0}

        def urlopen(req, timeout=0):
            calls["n"] += 1
            raise TimeoutError("timed out")

        with mock.patch("squatscope.enrich.urllib.request.urlopen", urlopen):
            with mock.patch("squatscope.enrich.time.sleep") as sleep:
                date, err = registration_date("acrne.com")
        self.assertIsNone(date)
        self.assertIn("timed out", err)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(sleep.call_count, 2)

    def test_rdap_error_is_stored_on_the_finding(self):
        item = finding_from_facts(
            "acrne.com",
            "acme",
            {
                "resolves": True,
                "has_mail": True,
                "has_cert": True,
                "registered_at": None,
                "rdap_error": "HTTP 429",
            },
            NOW,
            ["typo", "cert"],
        )
        self.assertIsNone(item["registered_at"])
        self.assertEqual(item["rdap_error"], "HTTP 429")
        self.assertNotIn("registered", " ".join(item["reasons"]))


if __name__ == "__main__":
    unittest.main()
