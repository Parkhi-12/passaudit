"""
Password strength analyser.

Estimates how much work an attacker would need to guess a password. It measures
the character pool, computes Shannon entropy, checks the password against a list
of known-common passwords, and turns the entropy into an estimated crack time at
a few realistic guessing rates.
"""

import math
import os

# Guessing rates used for the crack-time estimate.
#   online  - a login form with no rate limiting, roughly 1,000 guesses/sec
#   offline - a single modern GPU against a fast unsalted hash like MD5
_RATES = {
    "Online attack (1k/s)": 1_000,
    "Offline, fast hash (10B/s)": 10_000_000_000,
}

_COMMON_CACHE = None


def _load_common(wordlist_path):
    global _COMMON_CACHE
    if _COMMON_CACHE is None:
        words = set()
        if wordlist_path and os.path.exists(wordlist_path):
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    words.add(line.strip().lower())
        _COMMON_CACHE = words
    return _COMMON_CACHE


def _pool_size(password):
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in "!@#$%^&*()-_=+[]{};:,.<>?/\\|`~'\"" for c in password):
        pool += 32
    if any(c == " " for c in password):
        pool += 1
    return pool or 1


def _format_seconds(seconds):
    if seconds < 1:
        return "instant"
    units = [
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value > 1e9:
                return f"{value:.1e} {name}"
            return f"{value:,.1f} {name}"
    return "instant"


def analyse(password, wordlist_path=None):
    """Return a full strength breakdown for one password."""
    if not password:
        return None

    length = len(password)
    pool = _pool_size(password)
    entropy = length * math.log2(pool)

    classes = {
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(not c.isalnum() for c in password),
    }

    common = _load_common(wordlist_path)
    is_common = password.lower() in common

    # Rough combinations the attacker must search, on average half the space.
    combinations = pool ** length
    crack_times = {}
    for label, rate in _RATES.items():
        seconds = (combinations / 2) / rate
        crack_times[label] = _format_seconds(seconds)

    verdict, score = _verdict(entropy, length, is_common, classes)

    return {
        "length": length,
        "pool": pool,
        "entropy": round(entropy, 1),
        "classes": classes,
        "is_common": is_common,
        "crack_times": crack_times,
        "verdict": verdict,
        "score": score,          # 0 to 4, for the UI meter
        "suggestions": _suggestions(length, classes, is_common),
    }


def _verdict(entropy, length, is_common, classes):
    if is_common:
        return "Critical - found in common password list", 0
    class_count = sum(classes.values())
    if entropy < 28 or length < 8:
        return "Very weak", 0
    if entropy < 40:
        return "Weak", 1
    if entropy < 60:
        return "Reasonable", 2
    if entropy < 80 or class_count < 3:
        return "Strong", 3
    return "Very strong", 4


def _suggestions(length, classes, is_common):
    tips = []
    if is_common:
        tips.append("This is a known password. Attackers try these first. Replace it.")
    if length < 12:
        tips.append("Use at least 12 to 16 characters. Length beats complexity.")
    if not classes["uppercase"] or not classes["lowercase"]:
        tips.append("Mix upper and lower case letters.")
    if not classes["digits"]:
        tips.append("Add digits.")
    if not classes["symbols"]:
        tips.append("Add symbols to widen the character pool.")
    if not tips:
        tips.append("Solid password. A passphrase of random words would be even better.")
    return tips
