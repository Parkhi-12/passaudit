"""
Hash cracker.

Two classic offline attacks against a captured password hash:

  1. Dictionary attack  - try every word in a wordlist, optionally with simple
     mutation rules (the way a real list like rockyou is used).
  2. Brute force         - try every combination up to a short length, to show
     why length matters so much.

Everything here runs against hashes you generated yourself in the lab. The tool
is for auditing your own passwords, not attacking anyone else's.
"""

import hashlib
import itertools
import string
import time

from ._md4 import ntlm_hash

try:
    import bcrypt  # noqa: F401
    _HAS_BCRYPT = True
except ImportError:
    _HAS_BCRYPT = False


SUPPORTED = ["md5", "sha1", "sha256", "sha512", "ntlm", "bcrypt"]


def _digest(password: str, algo: str) -> str:
    """Hash one password with the named algorithm and return the hex digest."""
    data = password.encode("utf-8", "ignore")
    if algo == "md5":
        return hashlib.md5(data).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(data).hexdigest()
    if algo == "sha256":
        return hashlib.sha256(data).hexdigest()
    if algo == "sha512":
        return hashlib.sha512(data).hexdigest()
    if algo == "ntlm":
        return ntlm_hash(password)
    raise ValueError(f"Unsupported algorithm for direct hashing: {algo}")


# A handful of common mutation rules. Real cracking rigs use thousands of these,
# but even this short set roughly doubles the reach of a wordlist.
def _mutations(word: str):
    yield word
    yield word.capitalize()
    yield word.upper()
    yield word + "1"
    yield word + "123"
    yield word + "!"
    yield word + "@123"
    # Common leetspeak swaps
    leet = word.translate(str.maketrans("aeios", "4310$"))
    if leet != word:
        yield leet


def _matches(candidate: str, target_hash: str, algo: str) -> bool:
    if algo == "bcrypt":
        if not _HAS_BCRYPT:
            return False
        try:
            return bcrypt.checkpw(candidate.encode("utf-8", "ignore"),
                                  target_hash.encode("utf-8"))
        except (ValueError, TypeError):
            return False
    return _digest(candidate, algo).lower() == target_hash.strip().lower()


def dictionary_attack(target_hash, algo, wordlist_path, use_rules=True, cap=None):
    """
    Try every word (and mutation) against the target hash.

    Returns a result dict: found, password, attempts, seconds, rate.
    """
    algo = algo.lower()
    start = time.time()
    attempts = 0

    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
        for raw in handle:
            word = raw.rstrip("\n\r")
            if not word:
                continue
            guesses = _mutations(word) if use_rules else (word,)
            for guess in guesses:
                attempts += 1
                if _matches(guess, target_hash, algo):
                    elapsed = time.time() - start
                    return _result(True, guess, attempts, elapsed)
                if cap and attempts >= cap:
                    elapsed = time.time() - start
                    return _result(False, None, attempts, elapsed)

    return _result(False, None, attempts, time.time() - start)


def brute_force(target_hash, algo, max_length=4, charset=None):
    """
    Try every combination of characters up to max_length.

    Kept short on purpose. bcrypt is deliberately refused here because brute
    forcing a slow hash this way is pointless and would hang the demo.
    """
    algo = algo.lower()
    if algo == "bcrypt":
        return _result(False, None, 0, 0.0, note="Brute force is not practical against bcrypt.")

    charset = charset or (string.ascii_lowercase + string.digits)
    start = time.time()
    attempts = 0

    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            guess = "".join(combo)
            attempts += 1
            if _matches(guess, target_hash, algo):
                return _result(True, guess, attempts, time.time() - start)

    return _result(False, None, attempts, time.time() - start)


def _result(found, password, attempts, seconds, note=None):
    rate = int(attempts / seconds) if seconds > 0 else attempts
    return {
        "found": found,
        "password": password,
        "attempts": attempts,
        "seconds": round(seconds, 3),
        "rate": rate,
        "note": note,
    }
