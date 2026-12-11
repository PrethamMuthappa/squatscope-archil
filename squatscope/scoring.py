"""Score how likely a domain is a typosquat of a watched brand.

The base score comes from the name alone. apply_observations adds what DNS,
RDAP and the certificate logs said. The total stays in the range 0-100.
"""

import re
from datetime import datetime, timezone

BRANDS = [
    "paypal", "google", "amazon", "microsoft", "apple",
    "netflix", "facebook", "instagram", "github", "chase",
]

# Characters scammers swap in because they look alike
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
MULTI_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d"}

SUSPICIOUS_WORDS = [
    "login", "signin", "secure", "verify", "account",
    "update", "support", "wallet", "billing", "password",
]

RISKY_TLDS = {"xyz", "top", "click", "online", "site", "live", "icu", "shop", "info"}

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


def levenshtein(a, b):
    """Number of single-letter edits needed to turn a into b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize(text):
    """Undo common lookalike swaps, e.g. 'paypa1' -> 'paypal'."""
    for fake, real in MULTI_HOMOGLYPHS.items():
        text = text.replace(fake, real)
    return "".join(HOMOGLYPHS.get(c, c) for c in text)


def clean(domain):
    """Turn user input like 'https://Foo.com/login' into 'foo.com'."""
    domain = domain.strip().lower()
    domain = re.sub(r"^[a-z]+://", "", domain)
    domain = domain.split("/")[0].split(":")[0].rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"'{domain}' is not a valid domain name")
    return domain


def brand_signal(name, tokens, brands):
    """Best brand-imitation signal for this name: (points, reason) or None."""
    best = None
    for brand in brands:
        if brand in name:
            hit = (35, f"contains the brand name '{brand}'")
        elif brand in normalize(name):
            hit = (45, f"uses lookalike characters to imitate '{brand}'")
        else:
            close = [t for t in tokens if len(t) >= 4 and 0 < levenshtein(t, brand) <= 2]
            if not close:
                continue
            hit = (40, f"'{close[0]}' is a near-misspelling of '{brand}'")
        if best is None or hit[0] > best[0]:
            best = hit
    return best


def risk_level(score):
    return "high" if score >= 70 else "medium" if score >= 40 else "low"


def score_domain(domain, extra_brands=()):
    """Score a domain from its name.

    With no brand argument the built-in list is used. A scan passes the brand
    it is watching, and then only that brand is used. Otherwise a name like
    came.com, scanned for acme, is also close to chase and the reason names
    the wrong brand.
    """
    if extra_brands:
        brands = list(dict.fromkeys(extra_brands))
    else:
        brands = list(BRANDS)
    domain = clean(domain)
    labels = domain.split(".")
    registered, tld = labels[-2], labels[-1]

    if registered in brands:
        return {"domain": domain, "score": 0, "risk": "low",
                "reasons": [f"official '{registered}' domain"]}

    name = ".".join(labels[:-1])
    tokens = re.split(r"[.-]", name)
    score, reasons = 0, []

    brand = brand_signal(name, tokens, brands)
    if brand:
        score += brand[0]
        reasons.append(brand[1])

    words = [w for w in SUSPICIOUS_WORDS if w in name]
    if words:
        score += min(10 * len(words), 30)
        reasons.append("uses phishing words: " + ", ".join(words))

    if tld in RISKY_TLDS:
        score += 15
        reasons.append(f"'.{tld}' is a cheap ending popular with scammers")

    if name.count("-") >= 2:
        score += 10
        reasons.append("has many hyphens")

    score = min(score, 100)
    return {"domain": domain, "score": score, "risk": risk_level(score),
            "reasons": reasons or ["no warning signs found"]}


def days_since(iso, now):
    """Whole days between an RDAP timestamp and now. None when the timestamp is junk."""
    if not iso or now is None:
        return None
    try:
        then = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return (now - then).days


def apply_observations(result, facts, now):
    """Add points for a young registration, mail, a certificate, or a live address.

    An official domain stays at zero. Mail on the real brand's domain is normal.
    """
    reasons = list(result["reasons"])
    if any(reason.startswith("official ") for reason in reasons):
        return dict(result)

    score = int(result["score"])
    reasons = [reason for reason in reasons if reason != "no warning signs found"]
    facts = facts or {}

    age = days_since(facts.get("registered_at"), now)
    if age is not None and 0 <= age <= 30:
        score += 15
        reasons.append(f"registered {age} days ago")
    if facts.get("has_mail"):
        score += 15
        reasons.append("can send email (has mail servers)")
    if facts.get("has_cert"):
        score += 10
        reasons.append("has an HTTPS certificate")
    if facts.get("resolves"):
        score += 5
        reasons.append("points to a server")

    score = min(score, 100)
    return {
        "domain": result["domain"],
        "score": score,
        "risk": risk_level(score),
        "reasons": reasons or ["no warning signs found"],
    }
