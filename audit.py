"""Tamper-evident audit log: HMAC-SHA256 hash chain (one chain per organization)."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: str
    org_id: str
    actor: str
    action: str
    target: str
    details: Dict[str, Any]
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class Verification:
    ok: bool
    bad_seq: Optional[int] = None
    reason: str = ""


def _digest(key: bytes, seq, ts, org, actor, action, target, details, prev) -> str:
    payload = json.dumps([seq, ts, org, actor, action, target, details, prev],
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_entries(entries: Sequence[AuditEntry], key: bytes, *,
                   anchor: Optional[Tuple[int, str]] = None) -> Verification:
    """anchor=(last_seq, last_hash) stored externally detects tail truncation."""
    prev = GENESIS
    for i, e in enumerate(entries, start=1):
        if e.seq != i:
            return Verification(False, e.seq, "sequence gap or reorder")
        if e.prev_hash != prev:
            return Verification(False, e.seq, "broken chain link")
        exp = _digest(key, e.seq, e.ts, e.org_id, e.actor, e.action, e.target, e.details, e.prev_hash)
        if not hmac.compare_digest(exp, e.hash):
            return Verification(False, e.seq, "entry content modified")
        prev = e.hash
    if anchor is not None and (len(entries), prev) != (anchor[0], anchor[1]):
        return Verification(False, len(entries), "head does not match external anchor (truncation?)")
    return Verification(True)


class AuditChain:
    def __init__(self, key: bytes, org_id: str,
                 clock: Callable[[], str] = lambda: datetime.now(timezone.utc).isoformat()):
        if len(key) < 16:
            raise ValueError("audit key must be at least 16 bytes")
        self._key, self._org, self._clock = key, org_id, clock
        self._entries: list = []
        self._lock = threading.Lock()

    def append(self, actor: str, action: str, target: str = "",
               details: Optional[Dict[str, Any]] = None) -> AuditEntry:
        with self._lock:
            seq = len(self._entries) + 1
            prev = self._entries[-1].hash if self._entries else GENESIS
            ts, det = self._clock(), dict(details or {})
            h = _digest(self._key, seq, ts, self._org, actor, action, target, det, prev)
            e = AuditEntry(seq, ts, self._org, actor, action, target, det, prev, h)
            self._entries.append(e)
            return e

    @property
    def entries(self) -> Tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def head(self) -> Tuple[int, str]:
        return (len(self._entries), self._entries[-1].hash if self._entries else GENESIS)

    def verify(self) -> Verification:
        return verify_entries(self._entries, self._key, anchor=self.head())
