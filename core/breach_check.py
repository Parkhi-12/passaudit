"""
Breach check against Have I Been Pwned.

Uses the Pwned Passwords range API with k-anonymity. The full password is never
sent anywhere. The tool hashes the password locally with SHA-1, sends only the
first five characters of that hash to the API, and searches the returned list
for the rest of the hash on this machine. This privacy-preserving design is
worth pointing out in the writeup.
"""

import hashlib

import requests

_API = "https://api.pwnedpasswords.com/range/"


def check(password, timeout=8):
    """
    Return how many times this password has appeared in known breaches.

    Result dict: ok, breached, count, error. ok is False when the machine is
    offline so the caller can show a clean message instead of a stack trace.
    """
    if not password:
        return {"ok": False, "breached": False, "count": 0, "error": "Empty password."}

    sha1 = hashlib.sha1(password.encode("utf-8", "ignore")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        response = requests.get(_API + prefix, timeout=timeout,
                                headers={"User-Agent": "PassAudit-Lab-Tool"})
        response.raise_for_status()
    except requests.RequestException as exc:
        return {"ok": False, "breached": False, "count": 0,
                "error": f"Could not reach the breach API ({exc.__class__.__name__}). "
                         "Check your internet connection."}

    for line in response.text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return {"ok": True, "breached": True, "count": int(count.strip()), "error": None}

    return {"ok": True, "breached": False, "count": 0, "error": None}
