"""Read and write the scan history.

LocalStore is a directory on this machine. The Archil disk uses the same
methods, in archil_store.py, so the scan code does not care which one it has.
"""

import json
from pathlib import Path


def _safe_key(key):
    key = str(key).strip().strip("/")
    if not key or "\\" in key:
        raise ValueError(f"bad key: {key}")
    parts = key.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"bad key: {key}")
    return key


class LocalStore:
    """A directory with the same layout as the disk."""

    def __init__(self, root):
        self.root = Path(root)

    def _path(self, key):
        key = _safe_key(key)
        path = (self.root / key).resolve()
        root = self.root.resolve()
        if path != root and root not in path.parents:
            raise ValueError(f"bad key: {key}")
        return path

    def read_bytes(self, key):
        path = self._path(key)
        if not path.is_file():
            return None
        return path.read_bytes()

    def write_bytes(self, key, data):
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def read_text(self, key):
        data = self.read_bytes(key)
        if data is None:
            return None
        return data.decode("utf-8")

    def write_text(self, key, text):
        if not str(text).endswith("\n"):
            text = str(text) + "\n"
        self.write_bytes(key, str(text).encode("utf-8"))

    def read_json(self, key):
        text = self.read_text(key)
        if text is None:
            return None
        return json.loads(text)

    def write_json(self, key, obj):
        self.write_text(key, json.dumps(obj, indent=2) + "\n")

    def exists(self, key):
        return self._path(key).is_file()

    def list_prefix(self, prefix=""):
        """Files under prefix, relative to the store root. Skips _code/."""
        prefix = str(prefix).strip().strip("/")
        root = self.root.resolve()
        if prefix:
            base = self._path(prefix)
        else:
            base = root
        if not base.exists():
            return []
        if base.is_file():
            return [base.relative_to(root).as_posix()]
        found = []
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel == "_code" or rel.startswith("_code/"):
                continue
            found.append(rel)
        return sorted(found)
