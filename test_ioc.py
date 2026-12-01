import unittest

from app.domain.ti.ioc import (DAY, IOCError, IOCIndex, IOCStatus, IOCType, defang, make_ioc, merge,
                               normalize_ioc, refang)

T0 = 1_800_000_000.0


class NormalizeTests(unittest.TestCase):
    def test_types_and_canonical_forms(self):
        self.assertEqual(normalize_ioc("Evil[.]Example[.]COM."), (IOCType.DOMAIN, "evil.example.com"))
        self.assertEqual(normalize_ioc("hxxps://Evil[.]example[.]com:8443/a?b=1#frag"),
                         (IOCType.URL, "https://evil.example.com:8443/a?b=1"))
        self.assertEqual(normalize_ioc("https://example.com:443"), (IOCType.URL, "https://example.com/"))
        self.assertEqual(normalize_ioc("1[.]2[.]3[.]4"), (IOCType.IPV4, "1.2.3.4"))
        self.assertEqual(normalize_ioc("2606:4700:4700:0:0:0:0:1111"), (IOCType.IPV6, "2606:4700:4700::1111"))
        self.assertEqual(normalize_ioc("Bad[at]Evil[.]io"), (IOCType.EMAIL, "bad@evil.io"))
        self.assertEqual(normalize_ioc("D41D8CD98F00B204E9800998ECF8427E")[0], IOCType.MD5)
        self.assertEqual(normalize_ioc("a" * 40)[0], IOCType.SHA1)
        self.assertEqual(normalize_ioc("A" * 64), (IOCType.SHA256, "a" * 64))

    def test_rejects_junk_and_non_routable(self):
        for bad in ["", "   ", "not a thing", "10.0.0.1", "127.0.0.1", "192.168.1.5", "http://10.1.1.1/x",
                    "javascript://x", "file:///etc/passwd", "g" * 32, "a@b", "x" * 3000, "1.2.3"]:
            with self.assertRaises(IOCError, msg=bad):
                normalize_ioc(bad)

    def test_refang_defang(self):
        self.assertEqual(refang("hxxp://a[.]b"), "http://a.b")
        self.assertEqual(defang("http://a.b"), "hxxp://a[.]b")


class LifecycleTests(unittest.TestCase):
    def test_status_transitions(self):
        low = make_ioc("evil.example.com", source="feedA", confidence=40, seen_at=T0, ttl_days=10)
        self.assertEqual(low.status_at(T0), IOCStatus.NEW)
        hi = make_ioc("evil.example.com", source="feedA", confidence=80, seen_at=T0, ttl_days=10)
        self.assertEqual(hi.status_at(T0), IOCStatus.ACTIVE)
        self.assertEqual(hi.status_at(T0 + 10 * DAY), IOCStatus.ACTIVE)
        self.assertEqual(hi.status_at(T0 + 10 * DAY + 1), IOCStatus.EXPIRED)
        self.assertEqual(hi.effective_confidence(T0 + 11 * DAY), 0)

    def test_confidence_decays_linearly(self):
        i = make_ioc("1.2.3.4", source="s", confidence=80, seen_at=T0, ttl_days=10)
        self.assertEqual(i.effective_confidence(T0), 80)
        self.assertEqual(i.effective_confidence(T0 + 5 * DAY), 40)

    def test_merge_corroboration_is_idempotent(self):
        a = make_ioc("evil.example.com", source="feedA", confidence=40, seen_at=T0)
        b = make_ioc("EVIL.example.com", source="feedB", confidence=50, seen_at=T0 + DAY)
        m = merge(a, b)
        self.assertEqual((m.base_confidence, m.confidence, len(m.sources)), (50, 55, 2))
        self.assertEqual((m.first_seen, m.last_seen), (T0, T0 + DAY))
        self.assertEqual(m.status_at(T0 + DAY), IOCStatus.ACTIVE)         # two sources => corroborated
        self.assertEqual(merge(m, b).confidence, 55)                      # re-merge does not inflate
        with self.assertRaises(ValueError):
            merge(a, make_ioc("other.example.com", source="x", confidence=1, seen_at=T0))

    def test_input_validation(self):
        with self.assertRaises(IOCError):
            make_ioc("1.2.3.4", source="s", confidence=101, seen_at=T0)
        with self.assertRaises(IOCError):
            make_ioc("1.2.3.4", source="s", confidence=10, seen_at=T0, ttl_days=0)


class IndexTests(unittest.TestCase):
    def test_match_normalizes_and_respects_status(self):
        idx = IOCIndex(allowlist=["google.com"])
        idx.upsert(make_ioc("evil.example.com", source="s", confidence=90, seen_at=T0, ttl_days=5))
        self.assertIsNotNone(idx.match("EVIL[.]example[.]com", T0 + DAY))
        self.assertIsNone(idx.match("evil.example.com", T0 + 6 * DAY))     # expired
        self.assertIsNone(idx.match("clean.example.org", T0))
        self.assertIsNone(idx.match("garbage!!", T0))                      # unparsable => no match, no crash

    def test_revoke_and_allowlist(self):
        idx = IOCIndex(allowlist=["google.com"])
        with self.assertRaises(IOCError):
            idx.upsert(make_ioc("google.com", source="s", confidence=90, seen_at=T0))
        idx.upsert(make_ioc("1.2.3.4", source="s", confidence=90, seen_at=T0))
        self.assertTrue(idx.revoke("1.2.3.4"))
        self.assertIsNone(idx.match("1.2.3.4", T0))
        self.assertFalse(idx.revoke("5.6.7.8"))


if __name__ == "__main__":
    unittest.main()
