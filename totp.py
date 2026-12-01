"""RFC 4226 HOTP / RFC 6238 TOTP with replay protection and recovery codes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple
from urllib.parse import quote


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    step: Optional[int]   # persist as last_used_step to block replay


def generate_secret(nbytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(nbytes)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.replace(" ", "").replace("-", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(secret_b32: str, counter: int, digits: int = 6, algo: str = "sha1") -> str:
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", counter), getattr(hashlib, algo)).digest()
    off = mac[-1] & 0x0F
    val = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(val).zfill(digits)


def totp(secret_b32: str, at: float, step: int = 30, digits: int = 6, algo: str = "sha1") -> str:
    return hotp(secret_b32, int(at) // step, digits, algo)


def verify(secret_b32: str, code: str, now: float, *, window: int = 1, step: int = 30,
           digits: int = 6, algo: str = "sha1", last_used_step: Optional[int] = None) -> VerifyResult:
    code = (code or "").strip()
    if len(code) != digits or not code.isdigit():
        return VerifyResult(False, None)
    cur, hit = int(now) // step, None
    for s in range(cur - window, cur + window + 1):
        if last_used_step is not None and s <= last_used_step:
            continue
        if hmac.compare_digest(hotp(secret_b32, s, digits, algo), code) and hit is None:
            hit = s
    return VerifyResult(hit is not None, hit)


def provisioning_uri(secret_b32: str, account: str, issuer: str = "MIX CYBER LAB") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret_b32}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30")


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


def generate_recovery_codes(n: int = 10) -> Tuple[List[str], List[str]]:
    """Returns (plaintext codes shown once, sha256 hashes to store)."""
    plain = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]
    return plain, [hash_recovery_code(c) for c in plain]


def consume_recovery_code(code: str, stored_hashes: Sequence[str]) -> Optional[List[str]]:
    """Returns remaining hashes if valid (single use), else None."""
    h, remaining, found = hash_recovery_code(code), [], False
    for s in stored_hashes:
        if not found and hmac.compare_digest(s, h):
            found = True
        else:
            remaining.append(s)
    return remaining if found else None
