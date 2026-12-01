"""IOC normalization, refanging, lifecycle (new/active/expired/revoked) and matching."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import Dict, FrozenSet, Iterable, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class IOCStatus(str, Enum):
    NEW = "new"          # single low-confidence source: needs analyst review
    ACTIVE = "active"    # corroborated or high confidence
    EXPIRED = "expired"
    REVOKED = "revoked"


class IOCError(ValueError):
    pass


_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL = re.compile(r"^[a-z0-9._%+-]{1,64}@([a-z0-9-]+\.)+[a-z]{2,}$")
_HASHES = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
DAY = 86400.0


def refang(raw: str) -> str:
    s = re.sub(r"^hxxp", "http", raw.strip(), flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[at]", "@"), ("(at)", "@"), ("[@]", "@")):
        s = s.replace(a, b)
    return s


def defang(value: str) -> str:
    return value.replace("http", "hxxp", 1).replace(".", "[.]") if value else value


def _domain(host: str) -> str:
    h = host.lower().rstrip(".")
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        raise IOCError("invalid domain")
    labels = h.split(".")
    if len(h) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(_LABEL.match(x) for x in labels):
        raise IOCError("invalid domain")
    return h


def normalize_ioc(raw: str) -> Tuple[IOCType, str]:
    s = refang(raw or "")
    if not s or len(s) > 2048:
        raise IOCError("empty or oversized indicator")
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) in _HASHES:
        return _HASHES[len(s)], s.lower()
    if re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        u = urlsplit(s)
        if u.scheme.lower() not in ("http", "https", "ftp") or not u.hostname:
            raise IOCError("unsupported URL")
        try:
            ipaddress.ip_address(u.hostname)
            host = _checked_ip(u.hostname)[1]
        except ValueError:
            host = _domain(u.hostname)
        port = f":{u.port}" if u.port and u.port not in (80, 443, 21) else ""
        return IOCType.URL, urlunsplit((u.scheme.lower(), host + port, u.path or "/", u.query, ""))
    if "@" in s:
        e = s.lower()
        if not _EMAIL.match(e):
            raise IOCError("invalid email")
        return IOCType.EMAIL, e
    try:
        ipaddress.ip_address(s)
        return _checked_ip(s)
    except ValueError:
        pass
    return IOCType.DOMAIN, _domain(s)


def _checked_ip(s: str) -> Tuple[IOCType, str]:
    ip = ipaddress.ip_address(s)
    if not ip.is_global:
        raise IOCError("non-routable address cannot be a threat indicator")
    return (IOCType.IPV4 if ip.version == 4 else IOCType.IPV6), ip.compressed


@dataclass(frozen=True)
class IOC:
    type: IOCType
    value: str
    base_confidence: int            # highest confidence reported by any source, 0..100
    first_seen: float
    last_seen: float
    ttl_days: int = 30
    sources: FrozenSet[str] = frozenset()
    revoked: bool = False

    @property
    def confidence(self) -> int:
        """Corroboration bonus: +5 per additional distinct source (idempotent under re-merge)."""
        return min(100, self.base_confidence + 5 * max(0, len(self.sources) - 1))

    def status_at(self, now: float) -> IOCStatus:
        if self.revoked:
            return IOCStatus.REVOKED
        if now > self.last_seen + self.ttl_days * DAY:
            return IOCStatus.EXPIRED
        return IOCStatus.ACTIVE if (len(self.sources) >= 2 or self.confidence >= 70) else IOCStatus.NEW

    def effective_confidence(self, now: float) -> int:
        """Linear decay from last sighting to zero at TTL; 0 once expired/revoked."""
        if self.status_at(now) in (IOCStatus.EXPIRED, IOCStatus.REVOKED):
            return 0
        age = max(0.0, now - self.last_seen) / (self.ttl_days * DAY)
        return round(self.confidence * (1 - age))


def make_ioc(raw: str, *, source: str, confidence: int, seen_at: float, ttl_days: int = 30) -> IOC:
    if not 0 <= confidence <= 100 or ttl_days < 1:
        raise IOCError("confidence must be 0..100 and ttl_days >= 1")
    t, v = normalize_ioc(raw)
    return IOC(t, v, confidence, seen_at, seen_at, ttl_days, frozenset({source}))


def merge(a: IOC, b: IOC) -> IOC:
    if (a.type, a.value) != (b.type, b.value):
        raise ValueError("cannot merge different indicators")
    return IOC(a.type, a.value, max(a.base_confidence, b.base_confidence), min(a.first_seen, b.first_seen),
               max(a.last_seen, b.last_seen), max(a.ttl_days, b.ttl_days), a.sources | b.sources,
               a.revoked or b.revoked)


class IOCIndex:
    """In-memory matcher; the platform persists IOCs in PostgreSQL and loads active ones here."""

    def __init__(self, allowlist: Iterable[str] = ()):
        self._items: Dict[Tuple[IOCType, str], IOC] = {}
        self._allow = frozenset(normalize_ioc(x)[1] for x in allowlist)

    def upsert(self, ioc: IOC) -> IOC:
        if ioc.value in self._allow:
            raise IOCError("indicator is allowlisted as known-benign")
        k = (ioc.type, ioc.value)
        self._items[k] = merge(self._items[k], ioc) if k in self._items else ioc
        return self._items[k]

    def revoke(self, raw: str) -> bool:
        k = normalize_ioc(raw)
        if k not in self._items:
            return False
        self._items[k] = replace(self._items[k], revoked=True)
        return True

    def match(self, raw: str, now: float) -> Optional[IOC]:
        try:
            k = normalize_ioc(raw)
        except IOCError:
            return None
        ioc = self._items.get(k)
        if ioc and ioc.status_at(now) in (IOCStatus.NEW, IOCStatus.ACTIVE):
            return ioc
        return None
