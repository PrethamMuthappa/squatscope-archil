import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from squatscope.cli import main
from squatscope.layout import diff_key
from squatscope.store import LocalStore
from tests import force_local_backend


class CliTest(unittest.TestCase):
    def test_seed_history_shows_the_demo_change(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(main(["seed", "--root", root]), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["history", "acme", "--root", root])
            self.assertEqual(code, 0)
            text = buf.getvalue()
            self.assertIn("gained a certificate", text)
            self.assertIn("gained mail servers", text)
            self.assertIn("demo", text)
            store = LocalStore(root)
            # The diff file is marked demo, and the note says so too.
            diffs = store.list_prefix("diffs/acme")
            self.assertEqual(len(diffs), 1)
            doc = store.read_json(diffs[0])
            self.assertTrue(doc["demo"])
            self.assertTrue(store.read_text("notes/demo.txt"))
            self.assertEqual(diffs[0], diff_key("acme", doc["date"]))

    def test_brands_add_and_bad_name(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(main(["brands", "--root", root, "Acme"]), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["brands", "--root", root])
            self.assertEqual(buf.getvalue().strip(), "acme")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                code = main(["brands", "--root", root, "nope!"])
            self.assertEqual(code, 1)

    def test_an_archil_environment_is_cleared_before_the_test(self):
        # run() already did this. Checked again so a shell with
        # SQUATSCOPE_BACKEND=archil cannot point history at a disk.
        self.assertEqual(os.environ.get("SQUATSCOPE_BACKEND"), "local")
        self.assertFalse(any(key.startswith("ARCHIL_") for key in os.environ))
        os.environ["SQUATSCOPE_BACKEND"] = "archil"
        os.environ["ARCHIL_API_KEY"] = "not-a-real-key"
        os.environ["ARCHIL_REGION"] = "us-east-1"
        force_local_backend()
        with tempfile.TemporaryDirectory() as root:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["history", "missing", "--root", root])
        self.assertEqual(code, 0)
        self.assertIn("no snapshots", buf.getvalue())

    def test_run_without_brands_fails(self):
        with tempfile.TemporaryDirectory() as root:
            code = main(["run", "--root", root, "--no-report", "--date", "2026-12-10"])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
