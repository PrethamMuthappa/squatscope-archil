"""Compare today's snapshot with the previous one for the same brand.

A domain that was parked and now has a certificate and mail servers is the
change this is here to catch. The sites themselves are not contacted; both
sides of the comparison are files already on the disk.
"""


def brief(finding):
    return {
        "score": finding.get("score"),
        "risk": finding.get("risk"),
        "has_mail": bool(finding.get("has_mail")),
        "has_cert": bool(finding.get("has_cert")),
        "resolves": bool(finding.get("resolves")),
        "reasons": list(finding.get("reasons") or []),
    }


def _score(finding):
    try:
        return int(finding.get("score", 0))
    except (TypeError, ValueError):
        return 0


def changes_between(before, after):
    """What changed, in a stable order. Empty when the two days agree."""
    changes = []
    if after.get("has_cert") and not before.get("has_cert"):
        changes.append("gained a certificate")
    elif before.get("has_cert") and not after.get("has_cert"):
        changes.append("certificate no longer seen")
    if after.get("has_mail") and not before.get("has_mail"):
        changes.append("gained mail servers")
    elif before.get("has_mail") and not after.get("has_mail"):
        changes.append("lost mail servers")
    if after.get("resolves") and not before.get("resolves"):
        changes.append("now points to a server")
    elif before.get("resolves") and not after.get("resolves"):
        changes.append("no longer points to a server")
    old, new = _score(before), _score(after)
    if new - old >= 10:
        changes.append(f"risk rose from {old} to {new}")
    elif old - new >= 10:
        changes.append(f"risk fell from {old} to {new}")
    return changes


def diff_snapshots(today, yesterday):
    """yesterday may be None on the first day a brand is scanned."""
    new_findings = {item["domain"]: item for item in today.get("findings") or []}
    if yesterday is None:
        old_findings = {}
        previous = None
    else:
        old_findings = {item["domain"]: item for item in yesterday.get("findings") or []}
        previous = yesterday.get("date")

    added, changed = [], []
    for domain in sorted(new_findings):
        if domain not in old_findings:
            added.append(new_findings[domain])
            continue
        delta = changes_between(old_findings[domain], new_findings[domain])
        if delta:
            changed.append({
                "domain": domain,
                "changes": delta,
                "before": brief(old_findings[domain]),
                "after": brief(new_findings[domain]),
            })
    dropped = sorted(domain for domain in old_findings if domain not in new_findings)
    unchanged = len(new_findings) - len(added) - len(changed)
    return {
        "brand": today["brand"],
        "date": today["date"],
        "previous": previous,
        "demo": bool(today.get("demo") or (yesterday or {}).get("demo")),
        "new": added,
        "changed": changed,
        "dropped": dropped,
        "unchanged": unchanged,
    }
