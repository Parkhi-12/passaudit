"""
Pure-Python MD4 implementation.

NTLM hashes are MD4 over the UTF-16LE encoding of the password. Newer builds
of OpenSSL drop legacy digests, so hashlib.new("md4") is not reliable across
machines. This small vendored MD4 keeps the NTLM feature working everywhere
without any external dependency.

Reference: RFC 1320.
"""

import struct


def _left_rotate(value, amount):
    value &= 0xFFFFFFFF
    return ((value << amount) | (value >> (32 - amount))) & 0xFFFFFFFF


def md4(message: bytes) -> bytes:
    # Register initial values
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    original_len_bits = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF

    # Padding: a single 1 bit, then zeros, then the 64-bit length
    message += b"\x80"
    while len(message) % 64 != 56:
        message += b"\x00"
    message += struct.pack("<Q", original_len_bits)

    for chunk_start in range(0, len(message), 64):
        chunk = message[chunk_start:chunk_start + 64]
        x = list(struct.unpack("<16I", chunk))
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for i in range(0, 16, 4):
            a = _left_rotate((a + ((b & c) | (~b & d)) + x[i]), 3)
            d = _left_rotate((d + ((a & b) | (~a & c)) + x[i + 1]), 7)
            c = _left_rotate((c + ((d & a) | (~d & b)) + x[i + 2]), 11)
            b = _left_rotate((b + ((c & d) | (~c & a)) + x[i + 3]), 19)

        # Round 2
        for i in range(4):
            a = _left_rotate((a + ((b & c) | (b & d) | (c & d)) + x[i] + 0x5A827999), 3)
            d = _left_rotate((d + ((a & b) | (a & c) | (b & c)) + x[i + 4] + 0x5A827999), 5)
            c = _left_rotate((c + ((d & a) | (d & b) | (a & b)) + x[i + 8] + 0x5A827999), 9)
            b = _left_rotate((b + ((c & d) | (c & a) | (d & a)) + x[i + 12] + 0x5A827999), 13)

        # Round 3
        for i in [0, 2, 1, 3]:
            a = _left_rotate((a + (b ^ c ^ d) + x[i] + 0x6ED9EBA1), 3)
            d = _left_rotate((d + (a ^ b ^ c) + x[i + 8] + 0x6ED9EBA1), 9)
            c = _left_rotate((c + (d ^ a ^ b) + x[i + 4] + 0x6ED9EBA1), 11)
            b = _left_rotate((b + (c ^ d ^ a) + x[i + 12] + 0x6ED9EBA1), 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def ntlm_hash(password: str) -> str:
    """Return the NTLM hash (hex) of a password, the way Windows stores it."""
    return md4(password.encode("utf-16le")).hex()
