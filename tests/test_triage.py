import json
import os
import tempfile
import unittest
from unittest import mock

from squatscope.store import LocalStore
from squatscope.triage import compact_summary, dispatch, llm_settings, triage


class TriageTest(unittest.TestCase):
    def test_agent_reads_the_diff_and_writes_a_report(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "date": "2026-12-10",
                "demo": True,
                "changed": [{
                    "domain": "acrne.com",
                    "changes": ["gained a certificate", "gained mail servers"],
                }],
            })

            def complete(messages, tools):
                names = [tool["function"]["name"] for tool in tools]
                self.assertIn("read_file", names)
                # The last assistant turn, if any, is the previous tool round.
                pending = messages[-1]
                if pending["role"] == "user":
                    return {"content": "", "tool_calls": [{
                        "id": "1",
                        "type": "function",
                        "function": {"name": "list_files", "arguments": json.dumps({"prefix": "diffs"})},
                    }]}
                if pending["role"] == "tool" and pending["tool_call_id"] == "1":
                    return {"content": "", "tool_calls": [{
                        "id": "2",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": json.dumps({"path": "diffs/acme/2026-12-10.json"}),
                        },
                    }]}
                self.assertIn("acrne.com", pending["content"])
                return {"content": "", "tool_calls": [{
                    "id": "3",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": json.dumps({
                            "path": "reports/2026-12-10.md",
                            "content": "Demo data. acrne[.]com gained a certificate and mail.\n",
                        }),
                    },
                }]}

            # One more round so the loop sees the write and then stops.
            calls = {"n": 0}
            real = complete

            def wrapped(messages, tools):
                calls["n"] += 1
                if calls["n"] > 3:
                    return {"content": "done"}
                return real(messages, tools)

            path = triage(store, "2026-12-10", wrapped)
            text = store.read_text(path)
            self.assertIn("acrne[.]com", text)
            self.assertIn("Demo data", text)

    def test_writes_are_limited_to_reports_and_notes(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            self.assertTrue(dispatch(store, "write_file", {
                "path": "brands.json", "content": "nope",
            }).startswith("error:"))
            self.assertTrue(dispatch(store, "read_file", {"path": "_code/squatscope/cli.py"}).startswith("error:"))
            self.assertTrue(dispatch(store, "write_file", {
                "path": "notes/look.txt", "content": "parked, check tomorrow",
            }).startswith("wrote "))

    def test_final_text_is_saved_when_the_model_does_not_write(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)

            def complete(messages, tools):
                return {"content": "Nothing changed today.\n"}

            triage(store, "2026-12-10", complete)
            self.assertIn("Nothing changed", store.read_text("reports/2026-12-10.md"))

    def test_a_model_error_still_leaves_a_summary(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "previous": "2026-12-09",
                "new": [],
                "changed": [],
                "dropped": [],
            })

            def complete(messages, tools, remaining=None):
                raise RuntimeError("model request failed")

            path = triage(store, "2026-12-10", complete)
            self.assertEqual(path, "reports/2026-12-10.md")
            text = store.read_text(path)
            self.assertIn("Triage summary for 2026-12-10", text)
            self.assertIn("time limit", text)
            self.assertIn("diffs/acme/2026-12-10.json", text)

    def test_summary_says_which_snapshot_is_demo(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-11.json", {
                "brand": "acme",
                "date": "2026-12-11",
                "previous": "2026-12-10",
                # The diff ORs the two days, which is what misled the model.
                "demo": True,
                "new": [],
                "changed": [],
                "dropped": [],
            })
            store.write_json("snapshots/acme/2026-12-11.json", {
                "brand": "acme",
                "date": "2026-12-11",
                "demo": False,
                "findings": [],
            })
            store.write_json("snapshots/acme/2026-12-10.json", {
                "brand": "acme",
                "date": "2026-12-10",
                "demo": True,
                "findings": [],
            })
            text = compact_summary(store, "2026-12-11", ["diffs/acme/2026-12-11.json"])
        self.assertIn("today's snapshot: live scan", text)
        self.assertIn("previous snapshot: demo (seeded)", text)
        self.assertNotIn("today's snapshot: demo", text)

    def test_compact_summary_lists_cert_error_and_the_top_new_domains(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "previous": "2026-12-09",
                "demo": True,
                "unchanged": 1,
                "changed": [],
                "dropped": [],
                "new": [
                    {"domain": "acme-shop.xyz", "score": 20, "risk": "low"},
                    {
                        "domain": "acrne.com",
                        "score": 90,
                        "risk": "high",
                        "has_cert": True,
                        "has_mail": True,
                        "resolves": True,
                        "registered_at": "2026-11-28T00:00:00Z",
                    },
                    {"domain": "acme-login.com", "score": 40, "has_cert": True, "has_mail": False},
                    {"domain": "acme-mail.com", "score": 30, "has_cert": False, "has_mail": True},
                ],
            })
            store.write_json("candidates/acme/2026-12-10.json", {
                "cert_error": "crt.sh timed out",
            })
            text = compact_summary(store, "2026-12-10", ["diffs/acme/2026-12-10.json"])
        self.assertIn("certificate log search failed: crt.sh timed out", text)
        self.assertIn("cert+mail acrne.com: score 90, registered 2026-11-28", text)
        self.assertIn("other new domains: 1 cert only, 1 mail only, 1 neither", text)
        self.assertNotIn("acme-shop.xyz", text)
        self.assertNotIn("acme-login.com", text)

    def test_every_cert_and_mail_finding_is_listed(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            new = [
                {
                    "domain": f"acme{i}.com",
                    "score": i,
                    "has_cert": True,
                    "has_mail": True,
                    "registered_at": "2026-01-02T00:00:00Z",
                }
                for i in range(20)
            ]
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "previous": None,
                "new": new,
                "changed": [],
                "dropped": [],
            })
            text = compact_summary(store, "2026-12-10", ["diffs/acme/2026-12-10.json"])
        for i in range(20):
            self.assertIn(f"cert+mail acme{i}.com", text)
        # Highest score first.
        self.assertLess(text.index("acme19.com"), text.index("acme0.com"))

    def test_summary_cuts_the_lowest_scores_to_stay_short(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            new = [
                {
                    "domain": f"{'a' * 40}{i}.com",
                    "score": i,
                    "has_cert": True,
                    "has_mail": True,
                    "registered_at": "2020-01-01T00:00:00Z",
                }
                for i in range(200)
            ]
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "new": new,
                "changed": [],
                "dropped": [],
            })
            text = compact_summary(store, "2026-12-10", ["diffs/acme/2026-12-10.json"])
        self.assertLessEqual(len(text), 8000)
        self.assertIn("cert+mail findings left out, lowest scores", text)
        self.assertIn(f"{'a' * 40}199.com", text)
        self.assertNotIn(f"{'a' * 40}0.com", text)

    def test_dropped_domains_say_why(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "previous": "2026-12-09",
                "new": [],
                "changed": [],
                "dropped": ["old-typo.com", "gone.com", "mystery.com"],
            })
            store.write_json("candidates/acme/2026-12-10.json", {
                "domains": [{"domain": "gone.com", "sources": ["tracked"]}],
            })
            store.write_json("snapshots/acme/2026-12-10.json", {
                "brand": "acme",
                "date": "2026-12-10",
                "demo": False,
                "findings": [],
                "errors": [],
            })
            text = compact_summary(store, "2026-12-10", ["diffs/acme/2026-12-10.json"])
        self.assertIn("dropped old-typo.com: not in today's candidates", text)
        self.assertIn("dropped gone.com: NXDOMAIN", text)
        # mystery.com is also absent from the candidate list.
        self.assertIn("dropped mystery.com: not in today's candidates", text)

    def test_a_drop_with_no_candidate_file_is_just_not_seen(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("diffs/acme/2026-12-10.json", {
                "brand": "acme",
                "new": [],
                "changed": [],
                "dropped": ["vanished.com"],
            })
            text = compact_summary(store, "2026-12-10", ["diffs/acme/2026-12-10.json"])
        self.assertIn("dropped vanished.com: not seen in today's scan", text)

    def test_github_token_fills_in_the_models_url(self):
        env = {
            "GITHUB_TOKEN": "gh-token",
            "SQUATSCOPE_LLM_MODEL": "openai/gpt-4o-mini",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            settings = llm_settings()
        self.assertEqual(settings["base_url"], "https://models.github.ai/inference")
        self.assertEqual(settings["api_key"], "gh-token")
        self.assertEqual(settings["model"], "openai/gpt-4o-mini")


if __name__ == "__main__":
    unittest.main()
