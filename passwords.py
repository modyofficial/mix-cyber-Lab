"""Password hashing (scrypt, stdlib) and policy checks.

Format: $scrypt$ln=15,r=8,p=1$<salt>$<hash>. Parameters are embedded so they can
be raised later; needs_rehash() drives transparent upgrades at login.
Production note: argon2id (argon2-cffi) is the preferred upgrade path (see ADR-004).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List

MAX_PASSWORD_LENGTH = 1024
MIN_PASSWORD_LENGTH = 12


@dataclass(frozen=True)
class ScryptParams:
    ln: int = 15
    r: int = 8
    p: int = 1
    dklen: int = 32
    salt_len: int = 16


DEFAULT_PARAMS = ScryptParams()
_COMMON = frozenset({
    "password1234", "passwordpassword", "123456789012", "1234567890123", "qwertyuiop12",
    "letmein12345", "administrator", "welcome12345", "iloveyou1234", "changeme1234"})


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _derive(password: str, salt: bytes, ln: int, r: int, p: int, dklen: int) -> bytes:
    n = 1 << ln
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          dklen=dklen, maxmem=128 * n * r * 2 + (1 << 20))


def hash_password(password: str, params: ScryptParams = DEFAULT_PARAMS) -> str:
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError("password too long")
    salt = os.urandom(params.salt_len)
    dk = _derive(password, salt, params.ln, params.r, params.p, params.dklen)
    return f"$scrypt$ln={params.ln},r={params.r},p={params.p}${_b64e(salt)}${_b64e(dk)}"


def _parse(stored: str):
    parts = stored.split("$")
    if len(parts) != 5 or parts[0] != "" or parts[1] != "scrypt":
        raise ValueError("unsupported hash format")
    kv = dict(x.split("=") for x in parts[2].split(","))
    ln, r, p = int(kv["ln"]), int(kv["r"]), int(kv["p"])
    if not (10 <= ln <= 22 and 1 <= r <= 32 and 1 <= p <= 16):
        raise ValueError("parameters out of range")
    return ln, r, p, _b64d(parts[3]), _b64d(parts[4])


def verify_password(password: str, stored: str) -> bool:
    if len(password) > MAX_PASSWORD_LENGTH:
        return False
    try:
        ln, r, p, salt, expected = _parse(stored)
        return hmac.compare_digest(_derive(password, salt, ln, r, p, len(expected)), expected)
    except (ValueError, KeyError):
        return False


def needs_rehash(stored: str, params: ScryptParams = DEFAULT_PARAMS) -> bool:
    try:
        ln, r, p, _, expected = _parse(stored)
    except (ValueError, KeyError):
        return True
    return (ln, r, p, len(expected)) < (params.ln, params.r, params.p, params.dklen)


def validate_password_policy(password: str, *, username: str = "", email: str = "") -> List[str]:
    """Length + blocklist (NIST SP 800-63B style); no arbitrary composition rules."""
    problems: List[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append("too_short")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append("too_long")
    low = password.lower()
    if low in _COMMON:
        problems.append("common_password")
    if password and len(set(password)) <= 2:
        problems.append("repetitive")
    for ident in (username, email.split("@")[0] if email else ""):
        if len(ident) >= 3 and ident.lower() in low:
            problems.append("contains_identity")
            break
    return problems
