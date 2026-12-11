"""Entry point used inside one disk exec.

The disk is mounted at /mnt/archil and this package is on it under _code/.
Nothing here imports the Archil SDK. The same functions run in-process when
the backend is a local directory.
"""

import argparse
import json
import os

from .layout import check_date
from .pipeline import run_diff, run_enrich, run_generate, utc_today
from .store import LocalStore


def default_root():
    env = os.environ.get("SQUATSCOPE_ROOT")
    if env:
        return env
    if os.path.isdir("/mnt/archil"):
        return "/mnt/archil"
    return "data"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="squatscope.steps")
    parser.add_argument("step", choices=["generate", "enrich", "diff", "report"])
    parser.add_argument("--date", default=None)
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    date = check_date(args.date) if args.date else utc_today()
    store = LocalStore(args.root or default_root())
    if args.step == "generate":
        summary = run_generate(store, date)
    elif args.step == "enrich":
        summary = run_enrich(store, date)
    elif args.step == "diff":
        summary = run_diff(store, date)
    else:
        from .triage import run_report
        summary = {"date": date, "report": run_report(store, date)}
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
