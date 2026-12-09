"""
Hash identifier.

Takes an unknown hash string and works out which algorithm most likely
produced it, based on length and format. This is the same first step an
analyst takes before trying to crack a captured hash: you cannot attack it
until you know what it is.
"""

import re

# Each entry: (name, matcher, note). Order matters only for display.
_SIGNATURES = [
    ("bcrypt",  re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"),
     "Modern, slow, salted. Very expensive to crack."),
    ("MD5",     re.compile(r"^[a-f0-9]{32}$", re.I),
     "Fast and broken. Should never be used for passwords."),
    ("NTLM",    re.compile(r"^[a-f0-9]{32}$", re.I),
     "Windows account hash. Unsalted MD4, cracks fast."),
    ("SHA-1",   re.compile(r"^[a-f0-9]{40}$", re.I),
     "Deprecated. Fast and collision-prone."),
    ("SHA-224", re.compile(r"^[a-f0-9]{56}$", re.I),
     "SHA-2 family, 224-bit."),
    ("SHA-256", re.compile(r"^[a-f0-9]{64}$", re.I),
     "Strong as a digest, but too fast for raw password storage."),
    ("SHA-384", re.compile(r"^[a-f0-9]{96}$", re.I),
     "SHA-2 family, 384-bit."),
    ("SHA-512", re.compile(r"^[a-f0-9]{128}$", re.I),
     "SHA-2 family, 512-bit. Fast when unsalted."),
    ("MySQL 4.1+", re.compile(r"^\*[A-F0-9]{40}$"),
     "MySQL PASSWORD() output, double SHA-1."),
]


def identify(hash_string: str):
    """
    Return a list of candidate algorithms for the given hash.

    Each candidate is a dict with name, confidence and a short note. More than
    one can match the same length (MD5 and NTLM are both 32 hex chars), so the
    tool reports every plausible option rather than guessing one.
    """
    text = (hash_string or "").strip()
    if not text:
        return []

    candidates = []
    for name, pattern, note in _SIGNATURES:
        if pattern.match(text):
            candidates.append({"name": name, "note": note})

    # Confidence: a unique structural match (bcrypt, MySQL) is high; a plain
    # hex length that several algorithms share is medium.
    for c in candidates:
        if c["name"] in ("bcrypt", "MySQL 4.1+"):
            c["confidence"] = "High"
        elif len(candidates) == 1:
            c["confidence"] = "High"
        else:
            c["confidence"] = "Medium"

    return candidates


def length_of(hash_string: str) -> int:
    return len((hash_string or "").strip())
