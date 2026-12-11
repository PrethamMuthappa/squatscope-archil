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
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
NXDOMAIN = 3
WORKERS = 8

# Ask each TLD's own registry RDAP server, found through the IANA bootstrap
# file, instead of rdap.org. rdap.org answers a burst with HTTP 429, and from
# the Archil exec most lookups came back 429 even with retries. Going direct
# also spreads the lookups over several registries. rdap.org is kept as the
# fallback when the bootstrap file cannot be read or has no server for a TLD.
RDAP_WORKERS = 4
RDAP_ATTEMPTS = 3
RDAP_BACKOFF = 0.5
RDAP_TIMEOUT = 4
RDAP_MAX_WAIT = 10
_rdap_slots = threading.Semaphore(RDAP_WORKERS)
_bootstrap_lock = threading.Lock()
_bootstrap = None
# Its own opener, so the bootstrap fetch is separate from the RDAP requests.
_bootstrap_opener = urllib.request.build_opener()


def dns_query(name, rtype, timeout=5):
    """(status, answers) from DNS-over-HTTPS. Network errors raise."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    return data.get("Status"), data.get("Answer") or []


def rdap_servers(timeout=RDAP_TIMEOUT):
    """TLD -> registry RDAP base URL, from the IANA bootstrap. {} if it can't be read."""
    global _bootstrap
    with _bootstrap_lock:
        if _bootstrap is None:
            try:
                req = urllib.request.Request(BOOTSTRAP_URL, headers={"user-agent": "squatscope"})
                with _bootstrap_opener.open(req, timeout=timeout) as resp:
                    doc = json.load(resp)
                table = {}
                for tlds, urls in doc.get("services") or []:
                    if not urls:
                        continue
                    for tld in tlds:
                        table[str(tld).lower()] = urls[0]
                _bootstrap = table
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                return {}
        return _bootstrap


def rdap_url(domain):
    """Registry RDAP URL for the domain, or the rdap.org URL if there is no server."""
    tld = domain.rsplit(".", 1)[-1].lower()
    base = rdap_servers().get(tld)
    if base:
        return base.rstrip("/") + "/domain/" + urllib.parse.quote(domain)
    return RDAP_URL + urllib.parse.quote(domain)


def retry_wait(err, attempt):
    """Seconds to wait before the next try. Honors a Retry-After given in seconds."""
    header = err.headers.get("Retry-After") if getattr(err, "headers", None) else None
    if header:
        try:
            return max(0.0, min(float(header.strip()), RDAP_MAX_WAIT))
        except ValueError:
            pass
    return RDAP_BACKOFF * (attempt + 1)


def registration_date(domain, timeout=RDAP_TIMEOUT):
    """(date, error). date is None when RDAP has no registration event.

    error is None when the request itself succeeded. A timeout or a 429 is
    tried again, waiting for Retry-After when the server sends one. 403 and
    404 are a final answer, so they are not retried.
    """
    url = rdap_url(domain)
    with _rdap_slots:
        data = None
        last_error = None
        for attempt in range(RDAP_ATTEMPTS):
            wait = RDAP_BACKOFF * (attempt + 1)
            try:
                req = urllib.request.Request(
                    url,
                    headers={"accept": "application/rdap+json", "user-agent": "squatscope"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.load(resp)
                break
            except urllib.error.HTTPError as err:
                last_error = f"HTTP {err.code}"
                wait = retry_wait(err, attempt)
                err.close()
                if err.code in (403, 404) or attempt == RDAP_ATTEMPTS - 1:
                    return None, last_error
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError) as err:
                last_error = str(err) or err.__class__.__name__
                if attempt == RDAP_ATTEMPTS - 1:
                    return None, last_error
            time.sleep(wait)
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
