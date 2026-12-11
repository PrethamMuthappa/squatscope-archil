"""Write two days of demo history so the diff shows a real change.

Day one: acrne.com is parked. No mail, no certificate, nothing answering.
Day two: the same domain has a certificate, MX records and an address.
acme-login.com sits there both days and does not change, so the diff is
not just a single row.

Every file is marked demo. This is not a live scan and not a real lookalike.
"""

import argparse
from datetime import datetime, time, timedelta, timezone

from .diff import diff_snapshots
from .enrich import finding_from_facts
from .layout import diff_key, snapshot_key
from .pipeline import add_brand
from .store import LocalStore

NOTE = """\
This folder is for notes kept next to the scans.

The acme history from `squatscope seed` is demo data. It was written so the
diff has a domain that gains a certificate and mail servers. It is not a
live lookalike and not something to act on.
"""


def _noon(day):
    return datetime.combine(day, time(12, 0), tzinfo=timezone.utc)


def _stamp(day):
    return datetime.combine(day, time(0, 0), tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def demo_days(today=None):
    today = today or datetime.now(timezone.utc).date()
    return today - timedelta(days=2), today - timedelta(days=1)


def _finding(domain, brand, facts, day, sources):
    return finding_from_facts(domain, brand, facts, _noon(day), sources)


def build_history(today=None):
    """Return (day1, day2, snap1, snap2) without writing."""
    day1, day2 = demo_days(today)
    old = "2024-01-15T00:00:00Z"
    parked = {
        "resolves": False,
        "has_mail": False,
        "has_cert": False,
        "registered_at": old,
    }
    quiet = _finding("acme-login.com", "acme", parked, day1, ["typo"])
    parked_lookalike = _finding("acrne.com", "acme", parked, day1, ["typo"])
    armed = {
        "resolves": True,
        "has_mail": True,
        "has_cert": True,
        "registered_at": _stamp(day2 - timedelta(days=12)),
    }
    quiet_again = _finding("acme-login.com", "acme", parked, day2, ["typo"])
    armed_lookalike = _finding("acrne.com", "acme", armed, day2, ["typo", "cert"])

    def snapshot(day, findings):
        return {
            "brand": "acme",
            "date": day.isoformat(),
            "demo": True,
            "checked_at": _noon(day).isoformat(timespec="seconds"),
            "findings": sorted(findings, key=lambda item: item["domain"]),
            "errors": [],
        }

    snap1 = snapshot(day1, [quiet, parked_lookalike])
    snap2 = snapshot(day2, [quiet_again, armed_lookalike])
    return day1, day2, snap1, snap2


def seed_demo(store, today=None):
    """Write brands, two snapshots, the diff, and a note. Returns the diff date."""
    add_brand(store, "acme", demo=True)
    day1, day2, snap1, snap2 = build_history(today)
    store.write_json(snapshot_key("acme", day1.isoformat()), snap1)
    store.write_json(snapshot_key("acme", day2.isoformat()), snap2)
    diff = diff_snapshots(snap2, snap1)
    store.write_json(diff_key("acme", day2.isoformat()), diff)
    store.write_text("notes/demo.txt", NOTE)
    return {
        "brand": "acme",
        "dates": [day1.isoformat(), day2.isoformat()],
        "diff": day2.isoformat(),
        "demo": True,
        "changed": [item["domain"] for item in diff["changed"]],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write two days of demo scan history.")
    parser.add_argument("--root", default=None, help="directory to write (default: ./data, or the Archil disk)")
    args = parser.parse_args(argv)
    if (os_backend()) == "archil":
        from .archil_run import ensure_disk, open_client
        from .archil_store import ArchilStore
        store = ArchilStore(ensure_disk(open_client()))
    else:
        root = args.root or "data"
        store = LocalStore(root)
    summary = seed_demo(store)
    print(
        f"wrote demo history for {summary['brand']} on {summary['dates'][0]} and {summary['dates'][1]}\n"
        f"diff {summary['diff']} changed: {', '.join(summary['changed']) or 'nothing'}\n"
        "marked demo. not a live scan."
    )
    return 0


def os_backend():
    import os
    return (os.environ.get("SQUATSCOPE_BACKEND") or "local").strip().lower()


if __name__ == "__main__":
    raise SystemExit(main())
