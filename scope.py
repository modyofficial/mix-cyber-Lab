"""Authorization and scope enforcement for every assessment.

Pure domain logic (no framework imports). Every scanner, collector or
automation must call ScopeGuard.require() before touching a target.
Fail-closed: anything not explicitly authorized is denied.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence


class CheckMode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"


class ScopeViolation(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    code: str
    reason: str
    target: str = ""


@dataclass(frozen=True)
class Authorization:
    org_id: str
    verified: bool                      # ownership proven (DNS TXT / HTTP file / signed doc)
    method: str = "dns_txt"
    expires_at: Optional[float] = None  # epoch seconds; None = no expiry
    domains: Sequence[str] = ()
    cidrs: Sequence[str] = ()
    allow_active: bool = False
    allow_intrusive: bool = False       # separate, explicit, default off


# Never targetable, even if an org lists them: loopback, link-local (cloud
# metadata 169.254.169.254), multicast, reserved, unspecified.
_HARD_DENY = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8"))
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _unmap(ip):
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


def _hard_denied(ip) -> bool:
    ip = _unmap(ip)
    return any(ip in n for n in _HARD_DENY)


def _net_overlaps_hard_deny(net) -> bool:
    return any(net.version == n.version and net.overlaps(n) for n in _HARD_DENY)


def normalize_host(raw: str) -> Optional[str]:
    t = raw.strip().lower().rstrip(".")
    if not t or len(t) > 253 or any(c in t for c in "/@:?#\\ \t\r\n"):
        return None
    try:
        t = t.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = t.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or t.endswith(".localhost"):
        return None
    return t if all(_LABEL.match(l) for l in labels) else None


class TokenBucket:
    def __init__(self, rate_per_sec: float, burst: int, clock: Callable[[], float]):
        self._rate, self._burst, self._clock = rate_per_sec, float(burst), clock
        self._tokens, self._last = float(burst), clock()
        self._lock = threading.Lock()

    def try_acquire(self, n: float = 1.0) -> bool:
        with self._lock:
            now = self._clock()
            self._tokens = min(self._burst, self._tokens + (now - self._last) * self._rate)
            self._last = now
            if self._tokens >= n:
                self._tokens -= n
                return True
            return False


@dataclass
class _Prepared:
    auth: Authorization
    domains: List[str]
    nets: list


class ScopeGuard:
    def __init__(self, authorizations: Iterable[Authorization], *,
                 resolver: Optional[Callable[[str], List[str]]] = None,
                 clock: Callable[[], float] = time.time,
                 max_concurrency: int = 4, rate_per_sec: float = 5.0, burst: int = 10,
                 max_range_addresses: int = 1024):
        self._prep: Dict[str, _Prepared] = {}
        for a in authorizations:
            doms = []
            for d in a.domains:
                h = normalize_host(d[2:] if d.startswith("*.") else d)
                if h is None:
                    raise ValueError(f"invalid authorized domain: {d!r}")
                doms.append(h)
            nets = [ipaddress.ip_network(c, strict=True) for c in a.cidrs]  # raises on bad input
            if any(_net_overlaps_hard_deny(n) for n in nets):
                raise ValueError("authorized CIDR overlaps a forbidden range")
            self._prep[a.org_id] = _Prepared(a, doms, nets)
        self._resolver, self._clock = resolver, clock
        self._max_conc, self._rate, self._burst = max_concurrency, rate_per_sec, burst
        self._max_range = max_range_addresses
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._active: Dict[str, int] = {}
        self._buckets: Dict[str, TokenBucket] = {}

    # --- emergency stop -------------------------------------------------
    def emergency_stop(self) -> None:
        self._stop.set()

    def clear_emergency_stop(self) -> None:
        self._stop.clear()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    # --- decision -------------------------------------------------------
    def check(self, org_id: str, target: str, mode: CheckMode = CheckMode.PASSIVE) -> ScopeDecision:
        def deny(code: str, reason: str) -> ScopeDecision:
            return ScopeDecision(False, code, reason, target)

        if self._stop.is_set():
            return deny("EMERGENCY_STOP", "all assessments are halted")
        p = self._prep.get(org_id)
        if p is None:
            return deny("NO_AUTHORIZATION", "organization has no authorization")
        a = p.auth
        if not a.verified:
            return deny("AUTHORIZATION_UNVERIFIED", "ownership not verified")
        if a.expires_at is not None and self._clock() >= a.expires_at:
            return deny("AUTHORIZATION_EXPIRED", "authorization expired")
        if mode in (CheckMode.ACTIVE, CheckMode.INTRUSIVE) and not a.allow_active:
            return deny("ACTIVE_NOT_PERMITTED", "active checks not authorized")
        if mode == CheckMode.INTRUSIVE and not a.allow_intrusive:
            return deny("INTRUSIVE_NOT_PERMITTED", "intrusive checks not separately authorized")

        t = (target or "").strip()
        if "/" in t:
            return self._check_cidr(p, t, deny)
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            host = normalize_host(t)
            if host is None:
                return deny("INVALID_TARGET", "not a valid host, IP or CIDR")
            return self._check_host(p, host, mode, deny)
        ip = _unmap(ip)
        if _hard_denied(ip):
            return deny("FORBIDDEN_ADDRESS", "address is in a never-targetable range")
        if any(ip in n for n in p.nets):
            return ScopeDecision(True, "OK", "IP within authorized CIDR", t)
        return deny("IP_OUT_OF_SCOPE", "IP not within authorized CIDRs")

    def _check_cidr(self, p, t, deny):
        try:
            net = ipaddress.ip_network(t, strict=True)
        except ValueError:
            return deny("INVALID_TARGET", "not a valid CIDR")
        if _net_overlaps_hard_deny(net):
            return deny("FORBIDDEN_ADDRESS", "range overlaps a never-targetable range")
        if net.num_addresses > self._max_range:
            return deny("RANGE_TOO_LARGE", f"range exceeds {self._max_range} addresses")
        if any(n.version == net.version and net.subnet_of(n) for n in p.nets):
            return ScopeDecision(True, "OK", "range within authorized CIDR", t)
        return deny("IP_OUT_OF_SCOPE", "range not within authorized CIDRs")

    def _check_host(self, p, host, mode, deny):
        if not any(host == d or host.endswith("." + d) for d in p.domains):
            return deny("DOMAIN_OUT_OF_SCOPE", "domain not in authorized list")
        if mode == CheckMode.PASSIVE:
            return ScopeDecision(True, "OK", "domain in scope (passive)", host)
        # Active: defend against DNS rebinding / SSRF by validating resolved IPs.
        if self._resolver is None:
            return deny("RESOLVER_UNAVAILABLE", "cannot validate resolved addresses")
        try:
            addrs = [ipaddress.ip_address(x) for x in self._resolver(host)]
        except Exception:
            return deny("RESOLUTION_FAILED", "could not resolve target")
        if not addrs:
            return deny("RESOLUTION_FAILED", "target resolved to no addresses")
        for ip in addrs:
            ip = _unmap(ip)
            if _hard_denied(ip):
                return deny("RESOLVES_TO_FORBIDDEN_ADDRESS", "resolves to a never-targetable address")
            if not ip.is_global and not any(ip in n for n in p.nets):
                return deny("RESOLVES_OUTSIDE_SCOPE", "resolves to a non-public address outside authorized CIDRs")
        return ScopeDecision(True, "OK", "domain in scope; resolved addresses acceptable", host)

    def require(self, org_id: str, target: str, mode: CheckMode = CheckMode.PASSIVE) -> ScopeDecision:
        d = self.check(org_id, target, mode)
        if not d.allowed:
            raise ScopeViolation(d.code, d.reason)
        return d

    # --- safety limits --------------------------------------------------
    def try_acquire_rate(self, org_id: str) -> bool:
        with self._lock:
            b = self._buckets.setdefault(org_id, TokenBucket(self._rate, self._burst, self._clock))
        return b.try_acquire()

    @contextmanager
    def slot(self, org_id: str) -> Iterator[None]:
        with self._lock:
            if self._active.get(org_id, 0) >= self._max_conc:
                raise ScopeViolation("CONCURRENCY_LIMIT", "too many concurrent assessments")
            self._active[org_id] = self._active.get(org_id, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._active[org_id] -= 1
