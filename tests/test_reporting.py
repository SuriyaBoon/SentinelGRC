import unittest
from datetime import datetime, timezone

from sentinelgrc.reporting import _is_overdue, build_executive_report


class ReportingTests(unittest.TestCase):
    def test_report_calculates_kpi_kri_without_evidence_content(self):
        report = build_executive_report([
            {"finding_id": "F-1", "domain": "security", "severity": "critical",
             "status": "open", "due_date": "2026-07-01"},
            {"finding_id": "F-2", "domain": "privacy", "severity": "high",
             "status": "verified", "due_date": "2026-08-01"},
            {"finding_id": "F-3", "domain": "bcm", "severity": "medium",
             "status": "closed", "verification_result": "passed"},
        ], generated_at=datetime(2026, 7, 19, tzinfo=timezone.utc))
        self.assertEqual(report["kpi"]["total_findings"], 3)
        self.assertEqual(report["kpi"]["closure_rate"], 0.6667)
        self.assertEqual(report["kpi"]["overdue_findings"], 1)
        self.assertEqual(report["kri"]["critical_open_findings"], 1)
        self.assertEqual(report["by_domain"]["privacy"], 1)
        self.assertNotIn("evidence", report)

    def test_empty_report_is_safe(self):
        report = build_executive_report([])
        self.assertEqual(report["kpi"]["closure_rate"], 0.0)
        self.assertEqual(report["kri"]["critical_open_findings"], 0)

    def test_compact_iso_due_dates_are_evaluated_like_hyphenated_dates(self):
        now = datetime(2026, 7, 19, tzinfo=timezone.utc)
        hyphenated = {"finding_id": "F-A", "status": "open", "due_date": "2026-07-01"}
        compact = {"finding_id": "F-B", "status": "open", "due_date": "20260701"}
        self.assertTrue(_is_overdue(hyphenated, now))
        self.assertEqual(_is_overdue(compact, now), _is_overdue(hyphenated, now))
        report = build_executive_report(
            [hyphenated, compact], generated_at=now
        )
        self.assertEqual(report["kpi"]["overdue_findings"], 2)
        self.assertEqual(
            set(report["overdue_finding_ids"]), {"F-A", "F-B"}
        )

    def test_kri_normalizes_uppercase_severity_consistently_with_summary(self):
        report = build_executive_report([
            {"finding_id": "F-1", "domain": "security", "severity": "CRITICAL",
             "status": "open"},
            {"finding_id": "F-2", "domain": "security", "severity": "HIGH",
             "status": "open"},
            {"finding_id": "F-3", "domain": "security", "severity": "High",
             "status": "closed"},
        ], generated_at=datetime(2026, 7, 19, tzinfo=timezone.utc))
        self.assertEqual(report["by_severity"]["critical"], 1)
        self.assertEqual(report["by_severity"]["high"], 2)
        self.assertEqual(report["kri"]["critical_open_findings"], 1)
        self.assertEqual(report["kri"]["high_risk_open_findings"], 2)
