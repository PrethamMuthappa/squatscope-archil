"""Look up each candidate without visiting it.

DNS-over-HTTPS says whether the name exists, whether it points at a server,
and whether it has mail. RDAP says when it was registered. The suspicious
site itself is never requested.
"""

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .scoring import apply_observations, score_domain

DOH_URL = "https://cloudflare-dns.com/dns-query"
RDAP_URL = "https://rdap.org/domain/"
NXDOMAIN = 3
WORKERS = 8

# rdap.org drops or stalls a burst. Four at a time, three tries, 4s each.
# If all 80 names time out that is about 80/4 * (4 + 0.5 + 4 + 1 + 4) seconds,
# under the five-minute exec limit. A normal answer is much shorter.
RDAP_WORKERS = 4
RDAP_ATTEMPTS = 3
RDAP_BACKOFF = 0.5
RDAP_TIMEOUT = 4
_rdap_slots = threading.Semaphore(RDAP_WORKERS)


def dns_query(name, rtype, timeout=5):
    """(status, answers) from DNS-over-HTTPS. Network errors raise."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    return data.get("Status"), data.get("Answer") or []


def registration_date(domain, timeout=RDAP_TIMEOUT):
    """(date, error). date is None when RDAP has no registration event.

    error is None when the request itself succeeded. A timeout or a 429 is
    tried again. 403 and 404 are a final answer, so they are not retried.
    """
    with _rdap_slots:
        data = None
        last_error = None
        for attempt in range(RDAP_ATTEMPTS):
            try:
                req = urllib.request.Request(
                    RDAP_URL + urllib.parse.quote(domain),
                    headers={"accept": "application/rdap+json", "user-agent": "squatscope"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.load(resp)
                break
            except urllib.error.HTTPError as err:
                err.close()
                last_error = f"HTTP {err.code}"
                if err.code in (403, 404) or attempt == RDAP_ATTEMPTS - 1:
                    return None, last_error
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError) as err:
                last_error = str(err) or err.__class__.__name__
                if attempt == RDAP_ATTEMPTS - 1:
                    return None, last_error
            time.sleep(RDAP_BACKOFF * (attempt + 1))
    if not isinstance(data, dict):
        return None, last_error or "rdap returned nothing"
    for event in data.get("events") or []:
        if event.get("eventAction") == "registration":
            return event.get("eventDate"), None
    return None, None


def lookup_domain(domain):
    """Facts about a domain, or None if DNS says it isn't registered.

    Raises when DNS itself fails, so the caller can keep yesterday's row
    instead of treating a blip as "this domain disappeared". An RDAP failure
    does not raise: the date is left empty and rdap_error says why.
    """
    status, a_records = dns_query(domain, "A")
    if status == NXDOMAIN:
        return None
    _, mx_records = dns_query(domain, "MX")
    registered_at, rdap_error = registration_date(domain)
    facts = {
        "resolves": any(record.get("type") == 1 for record in a_records),
        "has_mail": any(record.get("type") == 15 for record in mx_records),
        "registered_at": registered_at,
    }
    if rdap_error:
        facts["rdap_error"] = rdap_error
    return facts


def finding_from_facts(domain, brand, facts, now, sources):
    """Score a registered domain. has_cert is a fact the caller already knows."""
    base = score_domain(domain, [brand])
    scored = apply_observations(base, facts, now)
    found = {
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
    if facts.get("rdap_error"):
        found["rdap_error"] = facts["rdap_error"]
    return found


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
