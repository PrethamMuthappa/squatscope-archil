"""The same store methods, backed by an Archil disk's object API.

These calls read and write files by key. They are not serverless tool calls.
disk.grep is a tool call, so listing and reading go through list_objects and
get_object instead.
"""

import json

from .store import _safe_key


def _is_missing(err):
    return getattr(err, "status", None) == 404 or getattr(err, "code", None) == "NoSuchKey"


def _content_type(key):
    if key.endswith(".json"):
        return "application/json"
    if key.endswith(".md"):
        return "text/markdown"
    return "text/plain"


class ArchilStore:
    def __init__(self, disk):
        self.disk = disk

    def read_bytes(self, key):
        key = _safe_key(key)
        try:
            data = self.disk.get_object(key)
        except Exception as err:
            if _is_missing(err):
                return None
            raise
        if isinstance(data, str):
            return data.encode("utf-8")
        return bytes(data)

    def write_bytes(self, key, data):
        key = _safe_key(key)
        self.disk.put_object(key, data, _content_type(key))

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
        return self.read_bytes(key) is not None

    def list_prefix(self, prefix=""):
        prefix = str(prefix).strip().strip("/")
        if prefix:
            _safe_key(prefix)
            listing = self.disk.list_objects(prefix + "/", recursive=True)
        else:
            listing = self.disk.list_objects(recursive=True)
        found = []
        for obj in listing.objects:
            key = obj.key.strip("/")
            if not key or key.endswith("/"):
                continue
            if key == "_code" or key.startswith("_code/"):
                continue
            if prefix and key != prefix and not key.startswith(prefix + "/"):
                continue
            found.append(key)
        return sorted(found)
