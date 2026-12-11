"""Build the list of lookalike domains for one brand.

Candidates come from typo tricks on the brand name. Certificate-log hits and
domains already on file are added by the caller; they go in front of the
guesses because those names are real.
"""

from .scoring import clean

TLDS = ["com", "net", "org", "co", "xyz", "online", "shop", "info"]

# One exec has five minutes and checks every candidate. A few hundred DNS
# lookups fit; the old queue could take more because it ran them in parallel
# Lambdas. 80 keeps a brand inside that window.
MAX_CANDIDATES = 80

# Characters scammers swap in because they look alike (the reverse of the scorer's table)
LOOKALIKES = {
    "o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "a": ["4"],
    "s": ["5"], "b": ["8"], "t": ["7"], "m": ["rn"], "w": ["vv"], "d": ["cl"],
}

# Keys next to each other on a QWERTY keyboard: fat-finger typos
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
NEIGHBOURS = {}
for row in KEYBOARD_ROWS:
    for i, key in enumerate(row):
        NEIGHBOURS[key] = row[max(i - 1, 0):i] + row[i + 1:i + 2]

PHISHING_WORDS = ["login", "secure", "support", "account", "verify", "help"]


def lookalike_names(brand):
    """Typo variants of the brand name, without a TLD."""
    names = set()
    for i, ch in enumerate(brand):
        names.add(brand[:i] + brand[i + 1:])                      # missing letter
        names.add(brand[:i] + ch + brand[i:])                     # doubled letter
        if i < len(brand) - 1:
            names.add(brand[:i] + brand[i + 1] + ch + brand[i + 2:])  # swapped neighbours
        for fake in LOOKALIKES.get(ch, []):
            names.add(brand[:i] + fake + brand[i + 1:])           # lookalike character
        for key in NEIGHBOURS.get(ch, ""):
            names.add(brand[:i] + key + brand[i + 1:])            # fat-finger typo
    for word in PHISHING_WORDS:
        names.update({f"{brand}-{word}", f"{word}-{brand}", brand + word})
    names.discard(brand)
    return {n for n in names if len(n) >= 2}


def typo_candidates(brand):
    """Variants on every TLD, plus the brand itself on other TLDs. .com first."""
    names = sorted(lookalike_names(brand))
    domains = [f"{brand}.{tld}" for tld in TLDS if tld != "com"]
    for tld in TLDS:
        domains += [f"{name}.{tld}" for name in names]
    return domains


def registered_domain(name):
    """'*.mail.acme-login.com' -> 'acme-login.com' (naive: last two labels)."""
    labels = clean(name.lstrip("*.").strip()).split(".")
    return ".".join(labels[-2:])


def collect_candidates(brand, tracked, from_certs):
    """Tracked and cert-log names first. Typo guesses fill whatever room is left."""
    official = f"{brand}.com"
    ordered = []
    sources = {}

    def add(domain, source):
        try:
            domain = clean(domain)
        except ValueError:
            return
        if domain == official:
            return
        if domain not in sources:
            if len(ordered) >= MAX_CANDIDATES:
                return
            ordered.append(domain)
            sources[domain] = []
        if source not in sources[domain]:
            sources[domain].append(source)

    for domain in tracked or []:
        add(domain, "tracked")
    for domain in from_certs or []:
        add(domain, "cert")
    for domain in typo_candidates(brand):
        add(domain, "typo")
    return [{"domain": domain, "sources": sources[domain]} for domain in ordered]
