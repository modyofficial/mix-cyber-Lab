"""Normalize raw log lines into an ECS-like event. Partial failures are reported, never hidden.

Syslog timestamps carry no year/timezone: callers must supply them, and the
event records that the timezone was assumed (event.timezone_assumed).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from typing import Any, Dict, Iterable, List, Optional, Tuple


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Event:
    id: str
    timestamp: datetime
    dataset: str
    category: Tuple[str, ...]
    action: str
    outcome: Optional[str] = None
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    user_name: Optional[str] = None
    host_name: Optional[str] = None
    message: str = ""
    raw: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "@timestamp": self.timestamp.isoformat(),
            "event": {"id": self.id, "dataset": self.dataset, "category": list(self.category),
                      "action": self.action, **({"outcome": self.outcome} if self.outcome else {})},
            "message": self.message, "raw": self.raw}
        src = {k: v for k, v in (("ip", self.source_ip), ("port", self.source_port)) if v is not None}
        if src: d["source"] = src
        if self.user_name: d["user"] = {"name": self.user_name}
        if self.host_name: d["host"] = {"name": self.host_name}
        for k, v in self.extra.items():
            d.setdefault(k, {}).update(v) if isinstance(v, dict) else d.__setitem__(k, v)
        return d


def _eid(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]   # deterministic => idempotent ingest


def _ip(s: str) -> str:
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        raise ParseError(f"invalid IP address {s!r}")


_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
                     r"(?P<host>\S+)\s+(?P<proc>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
_SSH_FAIL = re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
                       r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
_SSH_OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
_NGINX = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)'
                    r'(?: (?P<proto>[^"]*))?" (?P<status>\d{3}) (?P<bytes>\d+|-)')


def parse_sshd(line: str, *, year: int, tz: tzinfo = timezone.utc) -> Event:
    m = _SYSLOG.match(line.strip())
    if not m or m["proc"] != "sshd":
        raise ParseError("not an sshd syslog line")
    try:
        ts = datetime(year, _MONTHS[m["mon"]], int(m["day"]), *map(int, m["time"].split(":")), tzinfo=tz)
    except (KeyError, ValueError):
        raise ParseError("invalid syslog timestamp")
    msg = m["msg"]
    f, ok = _SSH_FAIL.match(msg), _SSH_OK.match(msg)
    if f:
        action, outcome, g = "ssh_login", "failure", f
    elif ok:
        action, outcome, g = "ssh_login", "success", ok
    else:
        raise ParseError("unrecognized sshd message")
    extra: Dict[str, Any] = {"event": {"auth_method": g["method"], "timezone_assumed": True}}
    if outcome == "failure" and g["invalid"]:
        extra["event"]["reason"] = "invalid_user"
    return Event(_eid(line), ts, "system.auth", ("authentication",), action, outcome, _ip(g["ip"]),
                 int(g["port"]), g["user"], m["host"], msg, line, extra)


def parse_nginx_access(line: str) -> Event:
    m = _NGINX.match(line.strip())
    if not m:
        raise ParseError("not an nginx/apache combined access line")
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        raise ParseError("invalid access-log timestamp")
    status = int(m["status"])
    user = None if m["user"] == "-" else m["user"]
    return Event(_eid(line), ts, "web.access", ("web",), "http_request",
                 "failure" if status >= 400 else "success", _ip(m["ip"]), None, user, None,
                 f'{m["method"]} {m["path"]} {status}', line,
                 {"http": {"request": {"method": m["method"]}, "response": {"status_code": status}},
                  "url": {"path": m["path"].split("?")[0]}})


_TS_KEYS = ("@timestamp", "timestamp", "ts", "time")


def parse_json_event(line: str) -> Event:
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        raise ParseError("invalid JSON")
    if not isinstance(o, dict):
        raise ParseError("JSON event must be an object")
    raw_ts = next((o[k] for k in _TS_KEYS if k in o), None)
    if raw_ts is None:
        raise ParseError("event has no timestamp (refusing to invent one)")
    try:
        ts = (datetime.fromtimestamp(float(raw_ts), timezone.utc) if isinstance(raw_ts, (int, float))
              else datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00")))
    except (ValueError, OverflowError, OSError):
        raise ParseError("unparseable timestamp")
    if ts.tzinfo is None:
        raise ParseError("timestamp has no timezone")
    ip = o.get("src_ip") or o.get("source_ip") or (o.get("source") or {}).get("ip")
    return Event(_eid(line), ts, str(o.get("dataset", "generic.json")), (str(o.get("category", "other")),),
                 str(o.get("action", "unknown")), o.get("outcome"), _ip(str(ip)) if ip else None, None,
                 o.get("user") if isinstance(o.get("user"), str) else None, o.get("host"),
                 str(o.get("message", "")), line)


def normalize(line: str, source_type: str, *, year: Optional[int] = None, tz: tzinfo = timezone.utc) -> Event:
    if source_type == "sshd":
        if year is None:
            raise ParseError("year is required for syslog timestamps")
        return parse_sshd(line, year=year, tz=tz)
    if source_type == "nginx_access":
        return parse_nginx_access(line)
    if source_type == "json":
        return parse_json_event(line)
    raise ParseError(f"unknown source type {source_type!r}")


def normalize_many(lines: Iterable[str], source_type: str, **kw) -> Tuple[List[Event], List[Tuple[int, str]]]:
    """Returns (events, [(line_no, error)]). Bad lines never abort the batch."""
    events: List[Event] = []
    errors: List[Tuple[int, str]] = []
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            events.append(normalize(line, source_type, **kw))
        except ParseError as e:
            errors.append((n, str(e)))
    return events, errors
