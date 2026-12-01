import json
import unittest
from datetime import datetime, timedelta, timezone

from app.domain.detection.engine import Engine, Rule, RuleError, get_path
from app.domain.siem.normalize import ParseError, normalize, normalize_many
from app.domain.ti.ioc import IOCIndex, make_ioc

# All log lines below are SYNTHETIC fixtures (RFC 5737 documentation IPs), not live findings.
FAIL = "Dec  1 08:{m:02d}:{s:02d} web01 sshd[4242]: Failed password for {u} from {ip} port 5{n:04d} ssh2"
OK_LINE = "Dec  1 08:{m:02d}:{s:02d} web01 sshd[4242]: Accepted password for root from {ip} port 55555 ssh2"
NGINX = '203.0.113.7 - - [01/Dec/2026:08:35:12 +0000] "GET /admin?x=1 HTTP/1.1" 403 153 "-" "curl/8.0"'

BRUTE = {"id": "MIX-AUTH-001", "name": "SSH brute force", "severity": "high", "type": "threshold",
         "group_by": ["source.ip"], "window_s": 300, "count": 5, "tags": ["attack.t1110"],
         "match": [{"field": "event.action", "op": "eq", "value": "ssh_login"},
                   {"field": "event.outcome", "op": "eq", "value": "failure"}]}
BRUTE_THEN_OK = {"id": "MIX-AUTH-002", "name": "Brute force followed by success", "severity": "critical",
                 "type": "sequence", "group_by": ["source.ip"], "window_s": 600,
                 "steps": [{"match": BRUTE["match"], "count": 5},
                           {"match": [{"field": "event.action", "op": "eq", "value": "ssh_login"},
                                      {"field": "event.outcome", "op": "eq", "value": "success"}]}]}


def fails(ip, n, start_s=0, gap=10, user="invalid user admin"):
    lines = [FAIL.format(m=(start_s + i * gap) // 60, s=(start_s + i * gap) % 60, u=user, ip=ip, n=i) for i in range(n)]
    return [e.to_dict() for e in normalize_many(lines, "sshd", year=2026)[0]]


def success(ip, m=2, s=0):
    return [e.to_dict() for e in normalize_many([OK_LINE.format(m=m, s=s, ip=ip)], "sshd", year=2026)[0]]


class NormalizeTests(unittest.TestCase):
    def test_sshd_failure_fields(self):
        ev = normalize(FAIL.format(m=35, s=12, u="invalid user admin", ip="203.0.113.9", n=1), "sshd", year=2026).to_dict()
        self.assertEqual(get_path(ev, "source.ip"), "203.0.113.9")
        self.assertEqual(get_path(ev, "user.name"), "admin")
        self.assertEqual(get_path(ev, "event.outcome"), "failure")
        self.assertEqual(get_path(ev, "event.reason"), "invalid_user")
        self.assertTrue(get_path(ev, "event.timezone_assumed"))
        self.assertEqual(ev["@timestamp"], "2026-12-01T08:35:12+00:00")

    def test_sshd_success_and_ipv6(self):
        ev = normalize("Dec  1 08:00:01 h sshd[1]: Accepted publickey for alice from 2001:db8::1 port 22 ssh2",
                       "sshd", year=2026)
        self.assertEqual((ev.outcome, ev.source_ip, ev.user_name), ("success", "2001:db8::1", "alice"))

    def test_nginx_access(self):
        ev = normalize(NGINX, "nginx_access").to_dict()
        self.assertEqual(get_path(ev, "http.response.status_code"), 403)
        self.assertEqual(get_path(ev, "url.path"), "/admin")
        self.assertEqual(get_path(ev, "event.outcome"), "failure")
        self.assertEqual(ev["@timestamp"], "2026-12-01T08:35:12+00:00")

    def test_json_event_requires_timestamp_and_timezone(self):
        good = json.dumps({"timestamp": "2026-12-01T08:00:00Z", "src_ip": "203.0.113.5", "action": "login", "outcome": "failure"})
        self.assertEqual(normalize(good, "json").source_ip, "203.0.113.5")
        for bad in [json.dumps({"action": "x"}), json.dumps({"timestamp": "2026-12-01T08:00:00"}),
                    json.dumps({"timestamp": "nope"}), "[1,2]", "{broken"]:
            with self.assertRaises(ParseError, msg=bad):
                normalize(bad, "json")

    def test_partial_failures_reported_not_hidden(self):
        lines = [FAIL.format(m=1, s=0, u="bob", ip="203.0.113.9", n=1), "garbage line", "",
                 FAIL.format(m=1, s=5, u="bob", ip="999.1.1.1", n=2)]
        events, errors = normalize_many(lines, "sshd", year=2026)
        self.assertEqual(len(events), 1)
        self.assertEqual([n for n, _ in errors], [2, 4])

    def test_ids_deterministic_and_unknown_source(self):
        l = FAIL.format(m=1, s=0, u="bob", ip="203.0.113.9", n=1)
        self.assertEqual(normalize(l, "sshd", year=2026).id, normalize(l, "sshd", year=2026).id)
        with self.assertRaises(ParseError):
            normalize(l, "nope")
        with self.assertRaises(ParseError):
            normalize(l, "sshd")          # year missing


class RuleValidationTests(unittest.TestCase):
    def bad(self, **over):
        d = {**BRUTE, **over}
        with self.assertRaises(RuleError, msg=str(over)):
            Rule.from_dict(d)

    def test_invalid_rules_rejected(self):
        self.bad(severity="catastrophic")
        self.bad(type="magic")
        self.bad(count=0)
        self.bad(window_s=0)
        self.bad(group_by=[])
        self.bad(match=[])
        self.bad(match=[{"field": "a", "op": "regex", "value": "("}])
        self.bad(match=[{"field": "a", "op": "bogus", "value": 1}])
        self.bad(id="")
        with self.assertRaises(RuleError):
            Engine.from_dicts([BRUTE, BRUTE])          # duplicate ids


class ThresholdTests(unittest.TestCase):
    def engine(self, **kw):
        return Engine.from_dicts([BRUTE], **kw)

    def test_fires_at_threshold_not_before(self):
        self.assertEqual(self.engine().process_batch(fails("203.0.113.9", 4)), [])
        alerts = self.engine().process_batch(fails("203.0.113.9", 5))
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual((a.rule_id, a.severity, a.count, a.group), ("MIX-AUTH-001", "high", 5, {"source.ip": "203.0.113.9"}))
        self.assertEqual(len(a.evidence), 5)
        self.assertEqual(a.tags, ("attack.t1110",))

    def test_window_slides(self):
        # 5 failures spread over 400s with 100s gaps: never 5 within 300s
        self.assertEqual(self.engine().process_batch(fails("203.0.113.9", 5, gap=100)), [])
        # 4 in a burst, then a long pause, then 1: window expired
        evs = fails("203.0.113.9", 4) + fails("203.0.113.9", 1, start_s=900)
        self.assertEqual(self.engine().process_batch(evs), [])

    def test_groups_are_isolated(self):
        evs = fails("203.0.113.9", 3) + fails("203.0.113.10", 3, start_s=1)
        self.assertEqual(self.engine().process_batch(evs), [])

    def test_cooldown_suppresses_duplicates_then_rearms(self):
        e = self.engine()
        first = e.process_batch(fails("203.0.113.9", 12))              # 12 events within ~110s
        self.assertEqual(len(first), 1)
        later = e.process_batch(fails("203.0.113.9", 5, start_s=1000))  # well after cooldown
        self.assertEqual(len(later), 1)
        self.assertNotEqual(first[0].id, later[0].id)

    def test_out_of_order_batch_is_sorted(self):
        evs = list(reversed(fails("203.0.113.9", 5)))
        self.assertEqual(len(self.engine().process_batch(evs)), 1)

    def test_alert_ids_deterministic(self):
        a1 = self.engine().process_batch(fails("203.0.113.9", 5))[0]
        a2 = self.engine().process_batch(fails("203.0.113.9", 5))[0]
        self.assertEqual(a1.id, a2.id)

    def test_missing_group_field_skipped(self):
        ev = {"@timestamp": "2026-12-01T08:00:00+00:00", "event": {"id": "x", "action": "ssh_login", "outcome": "failure"}}
        e = self.engine()
        self.assertEqual([a for _ in range(10) for a in e.process(ev)], [])

    def test_state_is_bounded(self):
        e = self.engine(max_groups=3)
        for i in range(50):
            e.process_batch(fails(f"203.0.113.{i + 1}", 1, start_s=i))
        self.assertLessEqual(len(e._state), 3)


class SequenceAndMatchTests(unittest.TestCase):
    def test_bruteforce_then_success_fires_critical(self):
        evs = fails("203.0.113.9", 5)
        evs += success("203.0.113.9", m=2)
        alerts = Engine.from_dicts([BRUTE_THEN_OK]).process_batch(evs)
        self.assertEqual([(a.rule_id, a.severity) for a in alerts], [("MIX-AUTH-002", "critical")])
        self.assertEqual(alerts[0].count, 6)

    def test_success_without_prior_failures_or_from_other_ip_does_not_fire(self):
        ok = success("203.0.113.9", m=2)
        e = Engine.from_dicts([BRUTE_THEN_OK])
        self.assertEqual(e.process_batch(ok), [])
        evs = fails("203.0.113.9", 5) + success("203.0.113.77", m=2)
        self.assertEqual(Engine.from_dicts([BRUTE_THEN_OK]).process_batch(evs), [])

    def test_success_after_window_does_not_fire(self):
        evs = fails("203.0.113.9", 5) + success("203.0.113.9", m=40)
        self.assertEqual(Engine.from_dicts([BRUTE_THEN_OK]).process_batch(evs), [])

    def test_match_rule_ops(self):
        rule = {"id": "MIX-WEB-001", "name": "Admin probe", "severity": "medium", "type": "match",
                "match": [{"field": "url.path", "op": "regex", "value": r"^/(admin|wp-login)"},
                          {"field": "http.response.status_code", "op": "gte", "value": 400},
                          {"field": "source.ip", "op": "exists", "value": True}]}
        e = Engine.from_dicts([rule])
        hit = normalize(NGINX, "nginx_access").to_dict()
        miss = normalize(NGINX.replace("/admin", "/home").replace("403", "200"), "nginx_access").to_dict()
        self.assertEqual([a.rule_id for a in e.process(hit)], ["MIX-WEB-001"])
        self.assertEqual(e.process(miss), [])
        self.assertEqual(e.process({"@timestamp": hit["@timestamp"], "event": {"id": "z"}}), [])   # missing fields => no match


class PipelineIntegrationTests(unittest.TestCase):
    """raw logs -> normalize -> detect -> threat-intel enrichment, all real code paths."""

    def test_end_to_end(self):
        attacker = "1.2.3.4"   # routable so it is a legal IOC; synthetic fixture
        lines = [FAIL.format(m=0, s=i * 5, u="root", ip=attacker, n=i) for i in range(6)] + ["### corrupted ###"]
        events, errors = normalize_many(lines, "sshd", year=2026)
        self.assertEqual(len(errors), 1)
        alerts = Engine.from_dicts([BRUTE]).process_batch([e.to_dict() for e in events])
        self.assertEqual(len(alerts), 1)

        now = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc).timestamp()
        idx = IOCIndex()
        idx.upsert(make_ioc(attacker, source="demo-fixture-feed", confidence=85, seen_at=now - 3600))
        hit = idx.match(alerts[0].group["source.ip"], now)
        self.assertIsNotNone(hit)
        self.assertIn("demo-fixture-feed", hit.sources)


if __name__ == "__main__":
    unittest.main()
