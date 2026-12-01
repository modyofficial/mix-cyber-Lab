"""Stateful detection & correlation engine.

Rule types: match (single event), threshold (N events in a sliding window per
group), sequence (ordered steps, optional per-step counts, bounded window).
Events must be fed in non-decreasing time order (process_batch sorts).
State is bounded (LRU over groups) so hostile cardinality cannot exhaust memory.
"""
from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SEVERITIES = ("low", "medium", "high", "critical")
OPS = {"eq", "ne", "in", "contains", "regex", "exists", "gte", "lte"}


class RuleError(ValueError):
    pass


def get_path(obj: Mapping[str, Any], path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any
    _rx: Optional[re.Pattern] = None

    def test(self, ev: Mapping[str, Any]) -> bool:
        v = get_path(ev, self.field)
        if self.op == "exists":
            return (v is not None) == bool(self.value)
        if v is None:
            return False          # missing field never matches (conservative: avoids false positives)
        if self.op == "eq": return v == self.value
        if self.op == "ne": return v != self.value
        if self.op == "in": return v in self.value
        if self.op == "contains": return isinstance(v, str) and str(self.value).lower() in v.lower()
        if self.op == "regex": return isinstance(v, str) and self._rx.search(v) is not None
        try:
            return v >= self.value if self.op == "gte" else v <= self.value
        except TypeError:
            return False


def _conditions(items: Any) -> Tuple[Condition, ...]:
    if not isinstance(items, list) or not items:
        raise RuleError("match must be a non-empty list of conditions")
    out = []
    for c in items:
        if not isinstance(c, dict) or {"field", "op"} - set(c) or c["op"] not in OPS:
            raise RuleError(f"invalid condition: {c!r}")
        if c["op"] != "exists" and "value" not in c:
            raise RuleError(f"condition needs a value: {c!r}")
        rx = None
        if c["op"] == "regex":
            try:
                rx = re.compile(c["value"])
            except (re.error, TypeError) as e:
                raise RuleError(f"invalid regex: {e}")
        if c["op"] == "in" and not isinstance(c["value"], (list, tuple, set)):
            raise RuleError("'in' needs a list")
        out.append(Condition(c["field"], c["op"], c.get("value"), rx))
    return tuple(out)


@dataclass(frozen=True)
class Step:
    conditions: Tuple[Condition, ...]
    count: int = 1

    def matches(self, ev: Mapping[str, Any]) -> bool:
        return all(c.test(ev) for c in self.conditions)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    kind: str
    steps: Tuple[Step, ...]
    group_by: Tuple[str, ...] = ()
    window_s: int = 0
    tags: Tuple[str, ...] = ()

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "Rule":
        for k in ("id", "name", "severity", "type"):
            if not d.get(k):
                raise RuleError(f"missing '{k}'")
        if d["severity"] not in SEVERITIES:
            raise RuleError(f"severity must be one of {SEVERITIES}")
        kind, group = d["type"], tuple(d.get("group_by", ()))
        window = int(d.get("window_s", 0))
        if kind == "match":
            steps: Tuple[Step, ...] = (Step(_conditions(d.get("match"))),)
            window = 0
        elif kind == "threshold":
            n = int(d.get("count", 0))
            if n < 1 or window < 1:
                raise RuleError("threshold needs count >= 1 and window_s >= 1")
            steps = (Step(_conditions(d.get("match")), n),)
        elif kind == "sequence":
            raw = d.get("steps")
            if not isinstance(raw, list) or len(raw) < 2 or window < 1:
                raise RuleError("sequence needs >= 2 steps and window_s >= 1")
            steps = tuple(Step(_conditions(s.get("match")), int(s.get("count", 1))) for s in raw)
            if any(s.count < 1 for s in steps):
                raise RuleError("step count must be >= 1")
        else:
            raise RuleError(f"unknown rule type {kind!r}")
        if kind != "match" and not group:
            raise RuleError("threshold/sequence rules require group_by")
        return Rule(d["id"], d["name"], d["severity"], kind, steps, group, window, tuple(d.get("tags", ())))


@dataclass(frozen=True)
class Alert:
    id: str
    rule_id: str
    rule_name: str
    severity: str
    group: Dict[str, str]
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: Tuple[str, ...]
    tags: Tuple[str, ...]


@dataclass
class _State:
    stage: int = 0
    hits: List[Tuple[float, str]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    anchor: float = 0.0
    cooldown_until: float = 0.0


def _ts(ev: Mapping[str, Any]) -> datetime:
    v = ev.get("@timestamp")
    t = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("event timestamp must be timezone-aware")
    return t


class Engine:
    def __init__(self, rules: Iterable[Rule], *, max_groups: int = 100_000, max_evidence: int = 20):
        self.rules = list(rules)
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise RuleError("duplicate rule ids")
        self._state: "OrderedDict[Tuple[str, Tuple[str, ...]], _State]" = OrderedDict()
        self._max_groups, self._max_ev = max_groups, max_evidence

    @classmethod
    def from_dicts(cls, rule_dicts: Iterable[Mapping[str, Any]], **kw) -> "Engine":
        return cls([Rule.from_dict(d) for d in rule_dicts], **kw)

    def process_batch(self, events: Iterable[Mapping[str, Any]]) -> List[Alert]:
        alerts: List[Alert] = []
        for ev in sorted(events, key=_ts):
            alerts.extend(self.process(ev))
        return alerts

    def process(self, ev: Mapping[str, Any]) -> List[Alert]:
        ts_dt = _ts(ev)
        ts, eid = ts_dt.timestamp(), str(get_path(ev, "event.id") or "")
        out: List[Alert] = []
        for rule in self.rules:
            if rule.kind == "match":
                if rule.steps[0].matches(ev):
                    out.append(self._alert(rule, {}, ts_dt, ts_dt, 1, [eid]))
                continue
            vals = [get_path(ev, g) for g in rule.group_by]
            if any(v is None for v in vals):
                continue      # cannot attribute to a group; skipped rather than lumped together
            key = (rule.id, tuple(str(v) for v in vals))
            st = self._state.get(key)
            if st is None:
                st = self._state[key] = _State()
                if len(self._state) > self._max_groups:
                    self._state.popitem(last=False)
            else:
                self._state.move_to_end(key)
            a = self._advance(rule, st, ev, ts_dt, ts, eid, dict(zip(rule.group_by, key[1])))
            if a:
                out.append(a)
        return out

    def _advance(self, rule, st, ev, ts_dt, ts, eid, group) -> Optional[Alert]:
        if ts < st.cooldown_until:
            return None
        if st.stage == 0:
            st.hits = [h for h in st.hits if ts - h[0] <= rule.window_s]
        elif ts - st.anchor > rule.window_s:
            st.stage, st.hits, st.evidence = 0, [], []
        step = rule.steps[st.stage]
        if not step.matches(ev):
            return None
        st.hits.append((ts, eid))
        if len(st.hits) < step.count:
            return None
        st.evidence += [h[1] for h in st.hits]
        if st.stage == 0:
            st.anchor = st.hits[0][0]
        if st.stage < len(rule.steps) - 1:
            st.stage += 1
            st.hits = []
            return None
        first = datetime.fromtimestamp(st.anchor, ts_dt.tzinfo)
        alert = self._alert(rule, group, first, ts_dt, len(st.evidence), st.evidence)
        st.stage, st.hits, st.evidence, st.cooldown_until = 0, [], [], ts + rule.window_s
        return alert

    def _alert(self, rule, group, first, last, count, evidence) -> Alert:
        gid = "|".join(f"{k}={v}" for k, v in sorted(group.items()))
        aid = hashlib.sha256(f"{rule.id}|{gid}|{first.isoformat()}|{last.isoformat()}".encode()).hexdigest()[:16]
        return Alert(aid, rule.id, rule.name, rule.severity, group, first, last, count,
                     tuple(evidence[: self._max_ev]), rule.tags)
