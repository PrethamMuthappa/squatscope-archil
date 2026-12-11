"""squatscope run, squatscope report, squatscope history.

SQUATSCOPE_BACKEND=local (the default) uses a directory.
SQUATSCOPE_BACKEND=archil uses one disk and one exec per pipeline step.
"""

import argparse
import json
import os
import sys

from .layout import check_brand, check_date, diff_key, snapshot_prefix
from .pipeline import add_brand, load_brands, run_diff, run_enrich, run_generate, utc_today
from .store import LocalStore
from .triage import llm_env, llm_settings, run_report


def backend_name():
    name = (os.environ.get("SQUATSCOPE_BACKEND") or "local").strip().lower()
    if name not in ("local", "archil"):
        raise RuntimeError("SQUATSCOPE_BACKEND must be local or archil")
    return name


def local_root(args):
    return args.root or os.environ.get("SQUATSCOPE_DATA") or "data"


def open_store(args, create=False):
    if backend_name() == "local":
        return LocalStore(local_root(args))
    from .archil_run import ensure_disk, get_disk, open_client
    from .archil_store import ArchilStore
    client = open_client()
    disk = ensure_disk(client) if create else get_disk(client)
    return ArchilStore(disk)


def parse_date(value):
    if not value:
        return utc_today()
    return check_date(value)


def show(summary):
    print(json.dumps(summary, indent=2))


def cmd_run(args):
    date = parse_date(args.date)
    if backend_name() == "archil":
        from .archil_run import ensure_disk, open_client, run_steps
        steps = ["generate", "enrich", "diff"]
        if not args.no_report:
            steps.append("report")
        disk = ensure_disk(open_client())
        outputs = run_steps(disk, steps, date, report_env=None if args.no_report else llm_env())
        show({"date": date, "disk": getattr(disk, "id", None), "steps": outputs})
        return 0
    store = open_store(args, create=True)
    summary = {
        "date": date,
        "generate": run_generate(store, date),
        "enrich": run_enrich(store, date),
        "diff": run_diff(store, date),
    }
    if args.no_report:
        summary["report"] = {"skipped": True}
    elif llm_settings() is None:
        summary["report"] = {
            "skipped": "set SQUATSCOPE_LLM_BASE_URL, SQUATSCOPE_LLM_API_KEY and SQUATSCOPE_LLM_MODEL",
        }
    else:
        summary["report"] = run_report(store, date)
    show(summary)
    return 0


def cmd_report(args):
    date = parse_date(args.date)
    if llm_settings() is None:
        raise RuntimeError(
            "no model configured. set SQUATSCOPE_LLM_BASE_URL, "
            "SQUATSCOPE_LLM_API_KEY and SQUATSCOPE_LLM_MODEL"
        )
    if backend_name() == "archil":
        from .archil_run import get_disk, open_client, run_steps
        disk = get_disk(open_client())
        outputs = run_steps(disk, ["report"], date, report_env=llm_env())
        show({"date": date, "steps": outputs})
        return 0
    path = run_report(open_store(args), date)
    print(path)
    return 0


def render_history(store, brand):
    brand = check_brand(brand)
    snaps = []
    for key in store.list_prefix(snapshot_prefix(brand)):
        if not key.endswith(".json"):
            continue
        doc = store.read_json(key)
        if doc:
            snaps.append(doc)
    snaps.sort(key=lambda doc: doc.get("date") or "")
    lines = [brand]
    if not snaps:
        lines.append("  no snapshots")
        return "\n".join(lines) + "\n"
    for snap in snaps:
        date = snap.get("date") or ""
        findings = snap.get("findings") or []
        counts = {}
        for item in findings:
            level = item.get("risk") or "?"
            counts[level] = counts.get(level, 0) + 1
        risk = "  ".join(f"{level} {counts[level]}" for level in ("high", "medium", "low") if counts.get(level))
        extra = ""
        diff = store.read_json(diff_key(brand, date)) if len(date) == 10 else None
        if diff:
            bits = []
            if diff.get("new"):
                bits.append(f"{len(diff['new'])} new")
            if diff.get("changed"):
                described = []
                for item in diff["changed"]:
                    described.append(item["domain"] + ": " + ", ".join(item["changes"]))
                bits.append("changed " + "; ".join(described))
            if diff.get("dropped"):
                bits.append("dropped " + ", ".join(diff["dropped"]))
            if bits:
                extra = "  " + "; ".join(bits)
        demo = "  demo" if snap.get("demo") else ""
        lines.append(f"  {date}  {len(findings)} findings  {risk}{extra}{demo}")
    return "\n".join(lines) + "\n"


def cmd_history(args):
    text = render_history(open_store(args, create=False), args.brand)
    sys.stdout.write(text)
    return 0


def cmd_seed(args):
    from .seed import seed_demo
    summary = seed_demo(open_store(args, create=True))
    print(
        f"wrote demo history for {summary['brand']} on {summary['dates'][0]} and {summary['dates'][1]}\n"
        f"diff {summary['diff']} changed: {', '.join(summary['changed']) or 'nothing'}\n"
        "marked demo. not a live scan."
    )
    return 0


def cmd_brands(args):
    store = open_store(args, create=bool(args.name))
    if args.name:
        added = add_brand(store, args.name)
        print(f"added {check_brand(args.name)}" if added else f"{check_brand(args.name)} is already watched")
        return 0
    names = load_brands(store)
    if not names:
        print("no brands yet")
        return 0
    for name in names:
        print(name)
    return 0


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", help="local data directory (default: ./data or SQUATSCOPE_DATA)")
    parser = argparse.ArgumentParser(prog="squatscope", description="Watch for phishing lookalike domains.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", parents=[common], help="generate candidates, look them up, write the diff")
    run.add_argument("--date", help="UTC date YYYY-MM-DD (default: today)")
    run.add_argument("--no-report", action="store_true", help="skip the triage report")
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", parents=[common], help="write a triage report for a scan date")
    report.add_argument("--date", help="UTC date YYYY-MM-DD (default: today)")
    report.set_defaults(func=cmd_report)

    history = sub.add_parser("history", parents=[common], help="show saved snapshots and diffs for a brand")
    history.add_argument("brand")
    history.set_defaults(func=cmd_history)

    seed = sub.add_parser("seed", parents=[common], help="write two days of demo history")
    seed.set_defaults(func=cmd_seed)

    brands = sub.add_parser("brands", parents=[common], help="list watched brands, or add one")
    brands.add_argument("name", nargs="?", help="brand to add")
    brands.set_defaults(func=cmd_brands)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, RuntimeError, OSError) as err:
        print(str(err), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
