"""One scan: build the candidate list, look the names up, write the diff.

Each function reads and writes the store and does not know whether that
store is a local directory or an Archil disk.
"""

from datetime import datetime, timezone

from .crtsh import cert_log_candidates
from .diff import diff_snapshots
from .enrich import enrich_candidates
from .generator import collect_candidates
from .layout import (
    BRANDS_KEY,
    candidates_key,
    check_brand,
    check_date,
    diff_key,
    snapshot_key,
    snapshot_prefix,
)


def utc_today():
    return datetime.now(timezone.utc).date().isoformat()


def load_brands(store):
    doc = store.read_json(BRANDS_KEY) or {}
    names = []
    for item in doc.get("brands") or []:
        name = item.get("name") if isinstance(item, dict) else item
        names.append(check_brand(name))
    return list(dict.fromkeys(names))


def add_brand(store, name, demo=False):
    name = check_brand(name)
    doc = store.read_json(BRANDS_KEY) or {"brands": []}
    brands = list(doc.get("brands") or [])
    for item in brands:
        current = item.get("name") if isinstance(item, dict) else item
        if current == name:
            return False
    entry = {
        "name": name,
        "added_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if demo:
        entry["demo"] = True
    brands.append(entry)
    doc["brands"] = brands
    store.write_json(BRANDS_KEY, doc)
    return True


def previous_snapshot(store, brand, date):
    """The latest snapshot strictly before date, or None."""
    earlier = []
    for key in store.list_prefix(snapshot_prefix(brand)):
        if not key.endswith(".json"):
            continue
        stamp = key.rsplit("/", 1)[-1][:-5]
        if len(stamp) == 10 and stamp < date:
            earlier.append((stamp, key))
    if not earlier:
        return None
    earlier.sort()
    return store.read_json(earlier[-1][1])


def run_generate(store, date, certs=None):
    date = check_date(date)
    brands = load_brands(store)
    if not brands:
        raise RuntimeError("no brands yet. add one, or run squatscope seed")
    certs = certs or cert_log_candidates
    summaries = []
    for brand in brands:
        prev = previous_snapshot(store, brand, date)
        tracked = [item["domain"] for item in (prev or {}).get("findings") or [] if item.get("domain")]
        found, err = certs(brand)
        rows = collect_candidates(brand, tracked, found)
        store.write_json(candidates_key(brand, date), {
            "brand": brand,
            "date": date,
            "demo": False,
            "cert_error": err,
            "domains": rows,
        })
        summaries.append({
            "brand": brand,
            "candidates": len(rows),
            "tracked": sum("tracked" in row["sources"] for row in rows),
            "from_cert_logs": sum("cert" in row["sources"] for row in rows),
            "cert_error": err,
        })
    return {"date": date, "brands": summaries}


def run_enrich(store, date, lookup=None, now=None):
    date = check_date(date)
    if lookup is None:
        from .enrich import lookup_domain
        lookup = lookup_domain
    now = now or datetime.now(timezone.utc)
    brands = load_brands(store)
    if not brands:
        raise RuntimeError("no brands yet. add one, or run squatscope seed")
    summaries = []
    for brand in brands:
        doc = store.read_json(candidates_key(brand, date)) or {}
        rows = doc.get("domains") or []
        prev = previous_snapshot(store, brand, date)
        prev_by_domain = {item["domain"]: item for item in (prev or {}).get("findings") or []}
        findings, errors = enrich_candidates(brand, rows, lookup, now, prev_by_domain)
        store.write_json(snapshot_key(brand, date), {
            "brand": brand,
            "date": date,
            "demo": False,
            "checked_at": now.isoformat(timespec="seconds"),
            "findings": findings,
            "errors": errors,
        })
        summaries.append({"brand": brand, "findings": len(findings), "errors": len(errors)})
    return {"date": date, "brands": summaries}


def run_diff(store, date):
    date = check_date(date)
    brands = load_brands(store)
    if not brands:
        raise RuntimeError("no brands yet. add one, or run squatscope seed")
    summaries = []
    for brand in brands:
        today = store.read_json(snapshot_key(brand, date))
        if today is None:
            summaries.append({"brand": brand, "skipped": "no snapshot"})
            continue
        yesterday = previous_snapshot(store, brand, date)
        doc = diff_snapshots(today, yesterday)
        store.write_json(diff_key(brand, date), doc)
        summaries.append({
            "brand": brand,
            "previous": doc["previous"],
            "new": len(doc["new"]),
            "changed": len(doc["changed"]),
            "dropped": len(doc["dropped"]),
            "unchanged": doc["unchanged"],
        })
    return {"date": date, "brands": summaries}
