import unittest

from app.domain import risk
from app.domain.vuln.cvss import CvssError, base_score


class CvssTests(unittest.TestCase):
    V = "CVSS:3.1/"

    def score(self, tail):
        return base_score(self.V + tail).base

    def test_published_reference_scores(self):
        cases = {
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,   # typical unauthenticated RCE
            "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,  # scope changed
            "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,   # local privilege escalation
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,   # reflected XSS
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,   # information disclosure (Heartbleed-style)
            "AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
            "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }
        for tail, exp in cases.items():
            self.assertEqual(self.score(tail), exp, tail)

    def test_severity_bands(self):
        sev = lambda t: base_score(self.V + t).severity
        self.assertEqual(sev("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "CRITICAL")
        self.assertEqual(sev("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), "HIGH")
        self.assertEqual(sev("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), "MEDIUM")
        self.assertEqual(sev("AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), "LOW")
        self.assertEqual(sev("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), "NONE")

    def test_metric_order_is_canonicalized_and_30_accepted(self):
        r = base_score("CVSS:3.0/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N")
        self.assertEqual(r.base, 9.8)
        self.assertTrue(r.vector.startswith("CVSS:3.0/AV:N/AC:L/PR:N"))

    def test_rejects_invalid_vectors(self):
        for bad in ["", "AV:N/AC:L", "CVSS:2.0/AV:N", self.V + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
                    self.V + "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    self.V + "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    self.V + "AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H"]:
            with self.assertRaises(CvssError, msg=bad):
                base_score(bad)


class RiskTests(unittest.TestCase):
    def test_worst_case_is_critical_and_explained(self):
        r = risk.assess(cvss_base=9.8, asset_criticality=5, exposure="internet", kev=True)
        self.assertEqual(r.band, "critical")
        self.assertGreaterEqual(r.score, 95)
        self.assertEqual({c.factor for c in r.contributions}, {"severity", "exploitation", "asset_criticality", "exposure"})
        self.assertAlmostEqual(sum(c.points for c in r.contributions), r.score, delta=0.1)

    def test_low_case(self):
        r = risk.assess(cvss_base=3.0, asset_criticality=1, exposure="isolated", epss=0.01)
        self.assertEqual(r.band, "low")
        self.assertLess(r.score, 15)

    def test_missing_epss_is_a_reported_gap_not_a_guess(self):
        r = risk.assess(cvss_base=7.0, asset_criticality=3, exposure="internal")
        self.assertEqual(r.data_gaps, ("epss",))
        self.assertEqual(next(c for c in r.contributions if c.factor == "exploitation").points, 0.0)

    def test_controls_reduce_but_are_capped(self):
        base = risk.assess(cvss_base=8.0, asset_criticality=4, exposure="internet", epss=0.5)
        waf = risk.assess(cvss_base=8.0, asset_criticality=4, exposure="internet", epss=0.5, controls={"waf": 0.2})
        many = risk.assess(cvss_base=8.0, asset_criticality=4, exposure="internet", epss=0.5,
                           controls={"waf": 0.9, "segmentation": 0.9})
        self.assertLess(waf.score, base.score)
        self.assertAlmostEqual(many.score, base.score * 0.7, delta=0.15)     # 30% cap
        self.assertAlmostEqual(sum(c.points for c in many.contributions), many.score, delta=0.1)

    def test_kev_internet_floor(self):
        r = risk.assess(cvss_base=2.0, asset_criticality=1, exposure="internet", kev=True)
        self.assertLessEqual(r.score, 60)
        self.assertEqual(r.band, "high")
        self.assertIn("policy_floor", {c.factor for c in r.contributions})

    def test_deterministic_and_validated(self):
        kw = dict(cvss_base=5.5, asset_criticality=2, exposure="internal", epss=0.2)
        self.assertEqual(risk.assess(**kw), risk.assess(**kw))
        for bad in [dict(cvss_base=11), dict(asset_criticality=0), dict(exposure="moon"), dict(epss=1.5)]:
            with self.assertRaises(risk.RiskInputError):
                risk.assess(**{**kw, **bad})


if __name__ == "__main__":
    unittest.main()
