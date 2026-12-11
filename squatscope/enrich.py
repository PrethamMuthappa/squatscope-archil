"""Look up each candidate without visiting it.

DNS-over-HTTPS says whether the name exists, whether it points at a server,
and whether it has mail. RDAP says when it was registered. The suspicious
site itself is never requested.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .scoring import apply_observations, score_domain

DOH_URL = "https://cloudflare-dns.com/dns-query"
RDAP_URL = "https://rdap.org/domain/"
NXDOMAIN = 3
WORKERS = 8


def dns_query(name, rtype, timeout=5):
    """(status, answers) from DNS-over-HTTPS. Network errors raise."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    return data.get("Status"), data.get("Answer") or []


def registration_date(domain, timeout=8):
    """When the domain was registered, from RDAP. None if RDAP doesn't know."""
    try:
        req = urllib.request.Request(
            RDAP_URL + urllib.parse.quote(domain),
            headers={"accept": "application/rdap+json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
        return None
    for event in data.get("events") or []:
        if event.get("eventAction") == "registration":
            return event.get("eventDate")
    return None


def lookup_domain(domain):
    """Facts about a domain, or None if DNS says it isn't registered.

    Raises when DNS itself fails, so the caller can keep yesterday's row
    instead of treating a blip as "this domain disappeared".
    """
    status, a_records = dns_query(domain, "A")
    if status == NXDOMAIN:
        return None
    _, mx_records = dns_query(domain, "MX")
    return {
        "resolves": any(record.get("type") == 1 for record in a_records),
        "has_mail": any(record.get("type") == 15 for record in mx_records),
        "registered_at": registration_date(domain),
    }


def finding_from_facts(domain, brand, facts, now, sources):
    """Score a registered domain. has_cert is a fact the caller already knows."""
    base = score_domain(domain, [brand])
    scored = apply_observations(base, facts, now)
    return {
        "domain": scored["domain"],
        "score": scored["score"],
        "risk": scored["risk"],
        "reasons": scored["reasons"],
        "resolves": bool(facts.get("resolves")),
        "has_mail": bool(facts.get("has_mail")),
        "has_cert": bool(facts.get("has_cert")),
        "registered_at": facts.get("registered_at"),
        "sources": list(sources or []),
    }


def enrich_candidates(brand, rows, lookup, now, previous):
    """Check every candidate in one batch. Returns (findings, errors)."""
    previous = previous or {}

    def one(row):
        try:
            return lookup(row["domain"])
        except Exception as err:
            return err

    workers = min(WORKERS, max(len(rows), 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = list(pool.map(one, rows))

    findings, errors = [], []
    for row, outcome in zip(rows, outcomes):
        domain = row["domain"]
        if isinstance(outcome, Exception):
            old = previous.get(domain)
            if old:
                carried = dict(old)
                carried["stale"] = True
                carried["lookup_error"] = str(outcome)
                findings.append(carried)
            else:
                errors.append({"domain": domain, "error": str(outcome)})
            continue
        if outcome is None:
            continue
        facts = dict(outcome)
        # The certificate search already ran, once, for the whole brand.
        facts["has_cert"] = "cert" in (row.get("sources") or [])
        findings.append(finding_from_facts(domain, brand, facts, now, row.get("sources")))
    findings.sort(key=lambda item: item["domain"])
    return findings, errors
