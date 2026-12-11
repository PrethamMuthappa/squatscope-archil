"""Search certificate transparency logs on crt.sh.

One request per brand. crt.sh is often slow or down, and a failure here
should not sink the scan: the typo list still runs.
"""

import json
import urllib.error
import urllib.parse
import urllib.request

from .generator import registered_domain

CRT_URL = "https://crt.sh/"


def fetch_rows(brand, timeout=25):
    """Raw crt.sh JSON for names containing the brand. Raises on network errors."""
    url = CRT_URL + "?" + urllib.parse.urlencode({"q": f"%{brand}%", "output": "json"})
    req = urllib.request.Request(url, headers={"user-agent": "squatscope"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def names_from_rows(brand, rows, limit=100):
    """Registered domains whose first label contains the brand."""
    found = []
    if not isinstance(rows, list):
        return found
    for row in rows:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if not name:
                continue
            try:
                domain = registered_domain(name)
            except ValueError:
                continue
            # The brand has to show up in the name a person reads, not only a label we dropped.
            if brand in domain.split(".")[0] and domain not in found:
                found.append(domain)
            if len(found) >= limit:
                return found
    return found


def cert_log_candidates(brand, limit=100, timeout=25):
    """(domains, error). error is None on success. A failure returns an empty list."""
    try:
        rows = fetch_rows(brand, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as err:
        return [], str(err)
    if not isinstance(rows, list):
        return [], "crt.sh did not return a list"
    return names_from_rows(brand, rows, limit=limit), None
