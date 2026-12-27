"""Pure-Python Ed25519 (RFC 8032, section 6 reference algorithm). Standard library only.

Used to sign every audit row so an auditor can verify the log with the PUBLIC
key alone. Unlike the approval HMAC secret, the public key cannot be used to
forge anything. Not constant-time: fine for signing our own log entries, not a
general-purpose crypto library. scripts/verify_audit.py carries its own copy of
`verify` (it must stay standalone); a test checks both copies agree.
"""
from __future__ import annotations

import hashlib

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, p - 2, p)


d = -121665 * _inv(121666) % p
_SQRT_M1 = pow(2, (p - 1) // 4, p)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= p:
        return None
    x2 = (y * y - 1) * _inv(d * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * _SQRT_M1 % p
    if (x * x - x2) % p:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


_GY = 4 * _inv(5) % p
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % p)


def _compress(P) -> bytes:
    zi = _inv(P[2])
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little") % L


def _expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_mul(a, _G))


def sign(seed: bytes, msg: bytes, pub: bytes | None = None) -> bytes:
    a, prefix = _expand(seed)
    A = pub or _compress(_mul(a, _G))
    r = _hint(prefix + msg)
    Rs = _compress(_mul(r, _G))
    s = (r + _hint(Rs + A + msg) * a) % L
    return Rs + s.to_bytes(32, "little")


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(pub), _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = _hint(sig[:32] + pub + msg)
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


class Signer:
    """Holds the audit signing key (seed) in memory; exposes only the public key."""

    def __init__(self, seed: bytes):
        self._seed = seed
        self.public = public_key(seed)

    @property
    def public_hex(self) -> str:
        return self.public.hex()

    def sign(self, msg: bytes) -> bytes:
        return sign(self._seed, msg, self.public)


ROW_DOMAIN = b"agentguard-audit-row/1:"


def row_message(row_hash: str) -> bytes:
    """What is signed per audit row: its chain hash (which covers prev + content)."""
    return ROW_DOMAIN + row_hash.encode()
