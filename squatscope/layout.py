"""Paths on the disk.

    brands.json                         brands to watch
    candidates/<brand>/<date>.json      names considered for that run
    snapshots/<brand>/<date>.json       what the lookups found
    diffs/<brand>/<date>.json           today compared with the previous snapshot
    reports/<date>.md                   triage write-up
    notes/                              notes kept next to the scans
    _code/                              a copy of this package, so an exec can run it

_code is runtime, not part of the history. Listing files skips it.
"""

import re

BRAND_RE = re.compile(r"^[a-z0-9]{3,30}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

BRANDS_KEY = "brands.json"


def check_brand(brand):
    brand = str(brand).strip().lower()
    if not BRAND_RE.match(brand):
        raise ValueError("brand names are 3-30 letters or digits")
    return brand


def check_date(date):
    date = str(date).strip()
    if not DATE_RE.match(date):
        raise ValueError("date must be YYYY-MM-DD")
    return date


def candidates_key(brand, date):
    return f"candidates/{check_brand(brand)}/{check_date(date)}.json"


def snapshot_key(brand, date):
    return f"snapshots/{check_brand(brand)}/{check_date(date)}.json"


def diff_key(brand, date):
    return f"diffs/{check_brand(brand)}/{check_date(date)}.json"


def report_key(date):
    return f"reports/{check_date(date)}.md"


def snapshot_prefix(brand):
    return f"snapshots/{check_brand(brand)}/"


def diff_prefix(brand):
    return f"diffs/{check_brand(brand)}/"
