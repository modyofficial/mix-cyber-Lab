import base64
import unittest
from dataclasses import replace

from app.domain.audit import AuditChain, verify_entries
from app.domain.security import passwords, rbac, totp

FAST = passwords.ScryptParams(ln=10)   # fast params for tests only


class PasswordTests(unittest.TestCase):
    def test_roundtrip_and_unique_salt(self):
        h1 = passwords.hash_password("correct horse battery", FAST)
        h2 = passwords.hash_password("correct horse battery", FAST)
        self.assertNotEqual(h1, h2)
        self.assertTrue(passwords.verify_password("correct horse battery", h1))
        self.assertFalse(passwords.verify_password("correct horse batterY", h1))

    def test_malformed_hashes_never_verify_or_raise(self):
        for bad in ["", "plain", "$scrypt$", "$bcrypt$a$b$c", "$scrypt$ln=99,r=8,p=1$AAAA$AAAA",
                    "$scrypt$ln=x,r=8,p=1$AAAA$AAAA"]:
            self.assertFalse(passwords.verify_password("x", bad), bad)

    def test_default_params_work_and_rehash_detection(self):
        h = passwords.hash_password("a-long-enough-passphrase")      # production params
        self.assertTrue(passwords.verify_password("a-long-enough-passphrase", h))
        self.assertFalse(passwords.needs_rehash(h))
        weak = passwords.hash_password("a-long-enough-passphrase", FAST)
        self.assertTrue(passwords.needs_rehash(weak))
        self.assertTrue(passwords.needs_rehash("garbage"))

    def test_length_limit_prevents_dos(self):
        with self.assertRaises(ValueError):
            passwords.hash_password("x" * 1025, FAST)
        self.assertFalse(passwords.verify_password("x" * 1025, passwords.hash_password("y", FAST)))

    def test_policy(self):
        self.assertEqual(passwords.validate_password_policy("Tr0ub4dor&3-xylophone"), [])
        self.assertIn("too_short", passwords.validate_password_policy("short"))
        self.assertIn("common_password", passwords.validate_password_policy("Password1234"))
        self.assertIn("repetitive", passwords.validate_password_policy("a" * 20))
        self.assertIn("contains_identity",
                      passwords.validate_password_policy("alice-loves-security", username="alice"))
        self.assertIn("contains_identity",
                      passwords.validate_password_policy("bob.smith-2024-x", email="bob.smith@corp.io"))


class TotpTests(unittest.TestCase):
    # RFC 6238 Appendix B seeds, derived from the ASCII strings in the RFC (never hand-typed base32)
    S1 = base64.b32encode(b"12345678901234567890").decode()
    S256 = base64.b32encode(b"12345678901234567890123456789012").decode()
    S512 = base64.b32encode(b"1234567890123456789012345678901234567890123456789012345678901234").decode()

    def test_rfc6238_vectors_sha1(self):
        for t, exp in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                       (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]:
            self.assertEqual(totp.totp(self.S1, t, digits=8), exp, t)

    def test_rfc6238_vectors_sha256_sha512(self):
        self.assertEqual(totp.totp(self.S256, 59, digits=8, algo="sha256"), "46119246")
        self.assertEqual(totp.totp(self.S512, 59, digits=8, algo="sha512"), "90693936")

    def test_rfc4226_hotp_vectors(self):
        exp = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        self.assertEqual([totp.hotp(self.S1, i) for i in range(10)], exp)

    def test_verify_window_and_replay(self):
        now = 1_700_000_000
        code = totp.totp(self.S1, now)
        r = totp.verify(self.S1, code, now)
        self.assertTrue(r.ok)
        self.assertFalse(totp.verify(self.S1, code, now, last_used_step=r.step).ok)    # replay blocked
        self.assertTrue(totp.verify(self.S1, code, now + 30).ok)                       # +1 step tolerated
        self.assertFalse(totp.verify(self.S1, code, now + 120).ok)                     # outside window
        for bad in ["", "12345", "abcdef", "1234567"]:
            self.assertFalse(totp.verify(self.S1, bad, now).ok)

    def test_secret_provisioning_and_recovery(self):
        s = totp.generate_secret()
        self.assertEqual(len(totp._key(s)), 20)
        self.assertTrue(totp.provisioning_uri(s, "a@b.io").startswith("otpauth://totp/MIX%20CYBER%20LAB:a%40b.io"))
        plain, hashed = totp.generate_recovery_codes(3)
        left = totp.consume_recovery_code(plain[1].upper(), hashed)
        self.assertEqual(len(left), 2)
        self.assertIsNone(totp.consume_recovery_code(plain[1], left))                   # single use
        self.assertIsNone(totp.consume_recovery_code("0000-0000-0000", hashed))


class RbacTests(unittest.TestCase):
    def m(self, role, org="o1", uid="u1"):
        return rbac.Membership(uid, org, role)

    def test_least_privilege_ladder(self):
        self.assertTrue(rbac.has_permission("viewer", "vuln:read"))
        self.assertFalse(rbac.has_permission("viewer", "vuln:write"))
        self.assertTrue(rbac.has_permission("analyst", "scan:passive"))
        self.assertFalse(rbac.has_permission("analyst", "scan:active"))
        self.assertFalse(rbac.has_permission("responder", "automation:approve"))
        self.assertTrue(rbac.has_permission("admin", "scan:active"))
        self.assertFalse(rbac.has_permission("admin", "scan:intrusive"))
        self.assertTrue(rbac.has_permission("owner", "scan:intrusive"))
        self.assertFalse(rbac.has_permission("auditor", "asset:write"))
        self.assertTrue(rbac.has_permission("auditor", "audit:read"))

    def test_unknown_role_or_permission_denied(self):
        self.assertFalse(rbac.has_permission("root", "asset:read"))
        self.assertFalse(rbac.has_permission("owner", "made:up"))

    def test_tenant_isolation(self):
        rbac.authorize(self.m("owner"), "o1", "asset:read")
        with self.assertRaises(rbac.PermissionDenied):
            rbac.authorize(self.m("owner", org="o1"), "o2", "asset:read")
        with self.assertRaises(rbac.PermissionDenied):
            rbac.authorize(self.m("viewer"), "o1", "asset:write")

    def test_separation_of_duties_for_approvals(self):
        admin = self.m("admin", uid="boss")
        self.assertTrue(rbac.can_approve("junior", admin, "o1"))
        self.assertFalse(rbac.can_approve("boss", admin, "o1"))            # no self-approval
        self.assertFalse(rbac.can_approve("junior", admin, "o2"))          # wrong org
        self.assertFalse(rbac.can_approve("junior", self.m("analyst", uid="x"), "o1"))


class AuditTests(unittest.TestCase):
    KEY = b"k" * 32

    def chain(self, n=4):
        c = AuditChain(self.KEY, "o1", clock=lambda: "2026-12-01T00:00:00+00:00")
        for i in range(n):
            c.append(f"user{i}", "asset.update", f"asset:{i}", {"i": i})
        return c

    def test_valid_chain(self):
        c = self.chain()
        self.assertTrue(c.verify().ok)
        self.assertEqual(c.head()[0], 4)

    def test_detects_modification(self):
        c = self.chain()
        es = list(c.entries)
        es[1] = replace(es[1], actor="mallory")
        v = verify_entries(es, self.KEY)
        self.assertFalse(v.ok)
        self.assertEqual((v.bad_seq, v.reason), (2, "entry content modified"))

    def test_detects_deletion_and_reorder(self):
        c = self.chain()
        es = list(c.entries)
        self.assertFalse(verify_entries(es[:1] + es[2:], self.KEY).ok)
        self.assertFalse(verify_entries([es[1], es[0]] + es[2:], self.KEY).ok)

    def test_detects_truncation_only_with_anchor(self):
        c = self.chain()
        es = list(c.entries)[:2]
        self.assertTrue(verify_entries(es, self.KEY).ok)                     # documented limitation
        self.assertFalse(verify_entries(es, self.KEY, anchor=c.head()).ok)   # external anchor catches it

    def test_recomputation_requires_key(self):
        c = self.chain()
        es = list(c.entries)
        forged = replace(es[0], actor="mallory")
        self.assertFalse(verify_entries([forged] + es[1:], b"w" * 32).ok)
        with self.assertRaises(ValueError):
            AuditChain(b"short", "o1")


if __name__ == "__main__":
    unittest.main()
