import unittest
from app.domain.scope import Authorization, CheckMode, ScopeGuard, ScopeViolation

ORG = "org-a"
PUBLIC_IP = "93.184.216.34"   # globally routable; used only as a resolver fixture


def guard(**kw):
    auth = kw.pop("auth", None) or Authorization(
        ORG, True, domains=["example.com"], cidrs=["10.0.0.0/16", "198.51.100.0/24"],
        allow_active=True)
    return ScopeGuard([auth], **kw)


class ScopeTests(unittest.TestCase):
    def code(self, g, target, mode=CheckMode.PASSIVE, org=ORG):
        return g.check(org, target, mode).code

    def test_allows_authorized_domain_and_subdomain(self):
        g = guard()
        self.assertEqual(self.code(g, "example.com"), "OK")
        self.assertEqual(self.code(g, "WWW.Example.com."), "OK")

    def test_label_boundary_not_suffix_match(self):
        g = guard()
        self.assertEqual(self.code(g, "evilexample.com"), "DOMAIN_OUT_OF_SCOPE")
        self.assertEqual(self.code(g, "example.com.evil.io"), "DOMAIN_OUT_OF_SCOPE")

    def test_rejects_malformed_targets(self):
        g = guard()
        for t in ["https://example.com", "example.com/path", "user@example.com", "localhost",
                  "a.localhost", "127.1", "2130706433", "", "exa mple.com", "a..com"]:
            self.assertIn(self.code(g, t), {"INVALID_TARGET"}, t)

    def test_unknown_org_and_unverified_and_expired(self):
        g = guard()
        self.assertEqual(self.code(g, "example.com", org="other"), "NO_AUTHORIZATION")
        unv = ScopeGuard([Authorization(ORG, False, domains=["example.com"])])
        self.assertEqual(unv.check(ORG, "example.com").code, "AUTHORIZATION_UNVERIFIED")
        exp = ScopeGuard([Authorization(ORG, True, domains=["example.com"], expires_at=100.0)],
                         clock=lambda: 100.0)
        self.assertEqual(exp.check(ORG, "example.com").code, "AUTHORIZATION_EXPIRED")

    def test_modes_need_explicit_permission(self):
        passive_only = ScopeGuard([Authorization(ORG, True, domains=["example.com"])])
        self.assertEqual(passive_only.check(ORG, "example.com", CheckMode.ACTIVE).code, "ACTIVE_NOT_PERMITTED")
        g = guard(resolver=lambda h: [PUBLIC_IP])
        self.assertEqual(self.code(g, "example.com", CheckMode.INTRUSIVE), "INTRUSIVE_NOT_PERMITTED")
        both = ScopeGuard([Authorization(ORG, True, domains=["example.com"], allow_active=True,
                                         allow_intrusive=True)], resolver=lambda h: [PUBLIC_IP])
        self.assertEqual(both.check(ORG, "example.com", CheckMode.INTRUSIVE).code, "OK")

    def test_ip_must_be_in_authorized_cidr(self):
        g = guard()
        self.assertEqual(self.code(g, "10.0.5.9"), "OK")
        self.assertEqual(self.code(g, "10.1.0.1"), "IP_OUT_OF_SCOPE")
        self.assertEqual(self.code(g, "8.8.8.8"), "IP_OUT_OF_SCOPE")

    def test_hard_deny_ranges_even_if_listed_by_org(self):
        with self.assertRaises(ValueError):
            ScopeGuard([Authorization(ORG, True, cidrs=["169.254.0.0/16"])])
        g = guard()
        for t in ["127.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "224.0.0.1"]:
            self.assertEqual(self.code(g, t), "FORBIDDEN_ADDRESS", t)

    def test_cidr_must_be_subnet_and_bounded(self):
        g = guard()
        self.assertEqual(self.code(g, "10.0.1.0/24"), "OK")
        self.assertEqual(self.code(g, "10.0.0.0/16"), "RANGE_TOO_LARGE")
        self.assertEqual(self.code(g, "10.9.0.0/24"), "IP_OUT_OF_SCOPE")
        self.assertEqual(self.code(g, "127.0.0.0/24"), "FORBIDDEN_ADDRESS")
        self.assertEqual(self.code(g, "10.0.1.5/24"), "INVALID_TARGET")  # host bits set

    def test_active_requires_resolver_and_safe_resolution(self):
        self.assertEqual(self.code(guard(), "example.com", CheckMode.ACTIVE), "RESOLVER_UNAVAILABLE")
        ok = guard(resolver=lambda h: [PUBLIC_IP])
        self.assertEqual(self.code(ok, "example.com", CheckMode.ACTIVE), "OK")
        rebind = guard(resolver=lambda h: [PUBLIC_IP, "169.254.169.254"])
        self.assertEqual(self.code(rebind, "example.com", CheckMode.ACTIVE), "RESOLVES_TO_FORBIDDEN_ADDRESS")
        private = guard(resolver=lambda h: ["192.168.1.10"])
        self.assertEqual(self.code(private, "example.com", CheckMode.ACTIVE), "RESOLVES_OUTSIDE_SCOPE")
        internal = guard(resolver=lambda h: ["10.0.3.4"])
        self.assertEqual(self.code(internal, "example.com", CheckMode.ACTIVE), "OK")

    def test_resolver_failure_is_denied(self):
        def boom(h): raise OSError("nxdomain")
        self.assertEqual(self.code(guard(resolver=boom), "example.com", CheckMode.ACTIVE), "RESOLUTION_FAILED")
        self.assertEqual(self.code(guard(resolver=lambda h: []), "example.com", CheckMode.ACTIVE), "RESOLUTION_FAILED")

    def test_emergency_stop_blocks_everything_and_is_reversible(self):
        g = guard()
        g.emergency_stop()
        self.assertEqual(self.code(g, "example.com"), "EMERGENCY_STOP")
        with self.assertRaises(ScopeViolation) as cm:
            g.require(ORG, "example.com")
        self.assertEqual(cm.exception.code, "EMERGENCY_STOP")
        g.clear_emergency_stop()
        self.assertEqual(self.code(g, "example.com"), "OK")

    def test_rate_limit_token_bucket(self):
        now = [0.0]
        g = guard(rate_per_sec=1.0, burst=2, clock=lambda: now[0])
        self.assertTrue(g.try_acquire_rate(ORG))
        self.assertTrue(g.try_acquire_rate(ORG))
        self.assertFalse(g.try_acquire_rate(ORG))
        now[0] = 1.0
        self.assertTrue(g.try_acquire_rate(ORG))
        self.assertFalse(g.try_acquire_rate(ORG))

    def test_concurrency_limit_and_release(self):
        g = guard(max_concurrency=1)
        with g.slot(ORG):
            with self.assertRaises(ScopeViolation):
                with g.slot(ORG):
                    pass
        with g.slot(ORG):   # released after exit, even on error path
            pass

    def test_invalid_authorization_config_fails_loudly(self):
        with self.assertRaises(ValueError):
            ScopeGuard([Authorization(ORG, True, domains=["not a domain"])])
        with self.assertRaises(ValueError):
            ScopeGuard([Authorization(ORG, True, cidrs=["10.0.0.1/8"])])


if __name__ == "__main__":
    unittest.main()
