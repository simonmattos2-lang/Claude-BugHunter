import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cbh import cli  # noqa: E402

FINDING = {"title": "IDOR", "severity": "High", "asset": "api.example.com", "summary": "S",
           "steps": "### Step 1\ncurl x", "impact": "I", "remediation": "R"}


class Report(unittest.TestCase):
    def test_own_drafts_round_trip(self):
        for platform in ("h1", "intigriti", "bugcrowd"):
            with self.subTest(platform):
                md = cli.parse_finding_metadata(cli.render_report(FINDING, platform))
                for k in ("title", "severity", "asset", "summary", "steps", "impact"):
                    self.assertEqual(md[k], FINDING[k], k)
                self.assertTrue(md["remediation"].startswith("R"))

    def test_frontmatter_wins_and_empty_section_stays_empty(self):
        md = cli.parse_finding_metadata("---\nseverity: Low\n---\n**Severity:** High\n## Summary\n## Impact\nI\n")
        self.assertEqual((md["severity"], md["summary"], md["impact"]), ("Low", "", "I"))

    def test_missing_severity_defaults_to_medium(self):
        self.assertIn("**Severity:** Medium", cli.render_report(cli.parse_finding_metadata("# T\n"), "h1"))


class Crtsh(unittest.TestCase):
    def test_only_names_under_the_target(self):
        rows = '[{"name_value": "a.example.com\\nme@example.com\\n*.example.com\\nother.net\\nexample.com"}]'
        with mock.patch.object(cli, "http_get", return_value=(200, {}, rows)):
            self.assertEqual(cli.recon_subdomains_via_crtsh("example.com"), {"a.example.com", "example.com"})


class Rank(unittest.TestCase):
    def test_hints_match_whole_labels(self):
        for host, prio in {"latest.example.com": "P2", "contest.example.com": "P2", "test.example.com": "P1",
                           "eu.api.example.com": "P1", "app-staging.example.com": "P1",
                           "api-eu.example.com": "P1", "cdn.example.com": "KILL"}.items():
            self.assertEqual(cli._rank_host(host)[0], prio, host)


if __name__ == "__main__":
    unittest.main()
