import tempfile
import unittest
from types import SimpleNamespace

from squatscope.archil_store import ArchilStore
from squatscope.store import LocalStore


class Missing(Exception):
    def __init__(self):
        super().__init__("missing")
        self.status = 404
        self.code = "NoSuchKey"


class FakeDisk:
    def __init__(self):
        self.objects = {}

    def put_object(self, key, body, content_type=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.objects[key] = bytes(body)
        self.content_type = content_type

    def get_object(self, key):
        if key not in self.objects:
            raise Missing()
        return self.objects[key]

    def list_objects(self, prefix=None, recursive=False):
        keys = []
        for key in self.objects:
            if prefix and not key.startswith(prefix):
                continue
            keys.append(SimpleNamespace(key=key, size=len(self.objects[key])))
        return SimpleNamespace(objects=keys)


class LocalStoreTest(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_json("snapshots/acme/2026-12-10.json", {"brand": "acme"})
            self.assertEqual(store.read_json("snapshots/acme/2026-12-10.json"), {"brand": "acme"})
            self.assertIsNone(store.read_json("snapshots/acme/missing.json"))
            self.assertIn(
                "snapshots/acme/2026-12-10.json",
                store.list_prefix("snapshots/acme"),
            )

    def test_listing_skips_runtime_code(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            store.write_text("notes/a.txt", "hello")
            store.write_text("_code/squatscope/cli.py", "print(1)\n")
            listed = store.list_prefix("")
            self.assertEqual(listed, ["notes/a.txt"])

    def test_rejects_path_escape(self):
        with tempfile.TemporaryDirectory() as root:
            store = LocalStore(root)
            with self.assertRaises(ValueError):
                store.read_text("../secret")
            with self.assertRaises(ValueError):
                store.write_text("notes/../../etc/passwd", "nope")


class ArchilStoreTest(unittest.TestCase):
    def test_round_trip_and_missing_key(self):
        disk = FakeDisk()
        store = ArchilStore(disk)
        store.write_json("diffs/acme/2026-12-10.json", {"changed": []})
        self.assertEqual(store.read_json("diffs/acme/2026-12-10.json"), {"changed": []})
        self.assertIsNone(store.read_text("diffs/acme/nope.json"))
        self.assertEqual(disk.content_type, "application/json")

    def test_listing_skips_runtime_code(self):
        disk = FakeDisk()
        store = ArchilStore(disk)
        store.write_text("reports/2026-12-10.md", "hi")
        disk.objects["_code/squatscope/cli.py"] = b"x"
        self.assertEqual(store.list_prefix(""), ["reports/2026-12-10.md"])
        self.assertEqual(store.list_prefix("reports"), ["reports/2026-12-10.md"])


if __name__ == "__main__":
    unittest.main()
