import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinelgrc.governance_core import ActorContext, GovernanceCore


class GovernanceCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.core = GovernanceCore(str(Path(self.temp.name) / "governance.db"))
        self.analyst = ActorContext("alice", "analyst")
        self.owner = ActorContext("owner-1", "risk_owner")
        self.approver = ActorContext("bob", "approver")
        self.verifier = ActorContext("carol", "analyst")

    def tearDown(self):
        self.temp.cleanup()

    def test_definition_of_done_lifecycle_and_chain(self):
        finding = self.core.create_finding("F-001", "AC-01", "APP-01",
                                            "MFA is not enabled", "owner-1", "high", self.analyst)
        self.assertEqual(finding["status"], "open")
        self.core.assess_risk("F-001", self.owner, "high", "high")
        self.core.propose_treatment("F-001", self.owner, "mitigate", "Enable MFA", "team-identity", "2026-08-01")
        self.core.approve_treatment("F-001", self.approver, "approved", "approved by control owner")
        self.core.start_action("F-001", self.owner, "engineer-1")
        self.core.submit_evidence("F-001", self.owner, "change-ticket", "ticket-123")
        self.core.verify("F-001", self.verifier, True, "MFA verified in production")
        self.assertEqual(self.core.close("F-001", self.approver)["status"], "closed")
        self.assertTrue(self.core.verify_event_chain("F-001"))
        self.assertEqual(len(self.core.list_events("F-001")), 8)

    def test_separation_of_duties_and_invalid_closure(self):
        self.core.create_finding("F-002", "AC-02", "APP-02",
                                 "Stale account", "owner-2", "critical", self.analyst)
        with self.assertRaises(ValueError):
            self.core.close("F-002", self.approver)
        self.core.assess_risk("F-002", ActorContext("owner-2", "risk_owner"), "medium", "high")
        self.core.propose_treatment("F-002", ActorContext("owner-2", "risk_owner"), "mitigate", "temporary exception", "team-id")
        self_approver = ActorContext("owner-2", "approver")
        with self.assertRaises(PermissionError):
            self.core.approve_treatment("F-002", self_approver, "approved")
        self.core.approve_treatment("F-002", self.approver, "approved")
        self.core.start_action("F-002", ActorContext("owner-2", "risk_owner"), "engineer-2")
        self.core.submit_evidence("F-002", ActorContext("owner-2", "risk_owner"), "ticket", "proof")
        implementer_verifier = ActorContext("engineer-2", "analyst")
        with self.assertRaises(PermissionError):
            self.core.verify("F-002", implementer_verifier, True)
        self.assertNotEqual(self.core.verify("F-002", self.verifier, False)["status"], "closed")

    def test_accepted_risk_requires_authorized_approval(self):
        self.core.create_finding("F-003", "AC-03", "APP-03",
                                 "Unsupported software", "owner-3", "medium", self.analyst)
        owner = ActorContext("owner-3", "risk_owner")
        self.core.assess_risk("F-003", owner, "medium", "medium")
        self.core.propose_treatment("F-003", owner, "accept", "temporary business exception", "service-owner")
        self.assertEqual(self.core.approve_treatment("F-003", self.approver, "approved")["status"], "accepted")
        self.assertEqual(self.core.close("F-003", self.approver)["status"], "closed")

    def test_state_machine_rejects_skipping_action(self):
        self.core.create_finding("F-004", "AC-04", "APP-04",
                                 "Missing logging", "owner-4", "high", self.analyst)
        owner = ActorContext("owner-4", "risk_owner")
        self.core.assess_risk("F-004", owner, "high", "high")
        self.core.propose_treatment("F-004", owner, "mitigate", "enable logging", "service-owner")
        self.core.approve_treatment("F-004", self.approver, "approved")
        with self.assertRaises(ValueError):
            self.core.submit_evidence("F-004", owner, "ticket", "proof")

    def test_finding_upsert_is_idempotent_and_summary_is_reportable(self):
        first = self.core.upsert_finding("F-005", "AC-05", "APP-05",
                                          "Missing backup evidence", "owner-5", "high", self.analyst)
        second = self.core.upsert_finding("F-005", "AC-05", "APP-05",
                                           "Missing backup evidence (reassessed)", "owner-5", "critical", self.analyst)
        self.assertEqual(first["finding_id"], second["finding_id"])
        self.assertEqual(second["severity"], "critical")
        self.assertEqual(self.core.export_summary()["total"], 1)
        self.assertEqual(len(self.core.list_events("F-005")), 2)
        self.assertTrue(self.core.verify_event_chain("F-005"))

    def test_export_summary_includes_executive_kpi_and_kri(self):
        self.core.create_finding("F-KPI", "AC-KPI", "APP-KPI",
                                 "Overdue critical gap", "owner-kpi", "critical", self.analyst)
        owner = ActorContext("owner-kpi", "risk_owner")
        self.core.assess_risk("F-KPI", owner, "high", "high")
        self.core.propose_treatment("F-KPI", owner, "mitigate", "Close the gap", "team-kpi", "2020-01-01")
        self.core.approve_treatment("F-KPI", self.approver, "approved")
        self.core.start_action("F-KPI", owner, "engineer-kpi")
        self.core.submit_evidence("F-KPI", owner, "ticket", "proof-kpi")
        self.core.verify("F-KPI", self.verifier, False, "evidence insufficient")
        summary = self.core.export_summary()
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["by_status"], {"in_progress": 1})
        self.assertEqual(summary["by_severity"], {"critical": 1})
        self.assertEqual(summary["kpi"]["total_findings"], 1)
        self.assertEqual(summary["kpi"]["overdue_findings"], 1)
        self.assertEqual(summary["kpi"]["verification_failure_count"], 1)
        self.assertEqual(summary["kpi"]["closure_rate"], 0.0)
        self.assertEqual(summary["kri"]["critical_open_findings"], 1)
        self.assertEqual(summary["kri"]["high_risk_open_findings"], 1)
        self.assertEqual(summary["overdue_finding_ids"], ["F-KPI"])
        self.assertIn("generated_at", summary)

    def test_event_chain_uses_sequence_when_timestamps_match(self):
        with patch.object(self.core, "_now", return_value=1000.0):
            self.core.upsert_finding("F-SEQ", "AC-SEQ", "APP-SEQ",
                                     "Sequence test", "owner-seq", "high", self.analyst)
            self.core.upsert_finding("F-SEQ", "AC-SEQ", "APP-SEQ",
                                     "Sequence test reassessed", "owner-seq", "high", self.analyst)
        events = self.core.list_events("F-SEQ")
        self.assertEqual([event["event_sequence"] for event in events], [1, 2])
        self.assertTrue(self.core.verify_event_chain("F-SEQ"))

    def test_finding_identity_cannot_change_on_upsert(self):
        self.core.upsert_finding("F-006", "AC-06", "APP-06",
                                 "Weak encryption", "owner-6", "high", self.analyst)
        with self.assertRaises(ValueError):
            self.core.upsert_finding("F-006", "AC-99", "APP-06",
                                     "Weak encryption", "owner-6", "high", self.analyst)

    def test_governance_input_validation_rejects_invalid_risk_and_evidence(self):
        with self.assertRaises(ValueError):
            self.core.create_finding("F-BAD", "AC-BAD", "APP-BAD", "Bad", "owner", "urgent", self.analyst)
        self.core.create_finding("F-VALID", "AC-VALID", "APP-VALID", "Valid", "owner-valid", "high", self.analyst)
        owner = ActorContext("owner-valid", "risk_owner")
        with self.assertRaises(ValueError):
            self.core.assess_risk("F-VALID", owner, "likely", "high")
        self.core.assess_risk("F-VALID", owner, "high", "high")
        with self.assertRaises(ValueError):
            self.core.propose_treatment("F-VALID", owner, "mitigate", "fix", "team", "not-a-date")

    def test_lifecycle_persists_normalized_business_records(self):
        self.core.create_finding("F-007", "AC-07", "APP-07",
                                 "Missing logging", "owner-7", "high", self.analyst)
        owner = ActorContext("owner-7", "risk_owner")
        self.core.assess_risk("F-007", owner, "high", "high")
        self.core.propose_treatment("F-007", owner, "mitigate", "enable logging", "team-7")
        self.core.approve_treatment("F-007", self.approver, "approved")
        self.core.start_action("F-007", owner, "engineer-7")
        self.core.submit_evidence("F-007", owner, "ticket", "proof")
        self.core.verify("F-007", self.verifier, True)
        self.core.close("F-007", self.approver)
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.core.path)) as db:
            counts = [db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                      for table in ("findings", "risk_records", "risk_treatments",
                                    "approval_records", "action_items",
                                    "governance_evidence", "verification_records",
                                    "closure_records")]
        self.assertEqual(counts, [1] * 8)

    def test_actor_is_server_side_context(self):
        with self.assertRaises(ValueError):
            ActorContext("", "analyst")
        with self.assertRaises(ValueError):
            ActorContext("alice", "unknown")

    def test_workflow_write_failure_rolls_back_status_and_event(self):
        import sqlite3
        self.core.create_finding("F-008", "AC-08", "APP-08", "Missing logging", "owner-8", "high", self.analyst)
        with self.assertRaises(sqlite3.OperationalError):
            self.core._mutate(
                "F-008", self.owner, "risk_assessed", "risk_assessed",
                {"likelihood": "high", "impact": "high"},
                allowed_statuses={"open"},
                workflow=("INSERT INTO table_that_does_not_exist VALUES (?)", ("x",)),
            )
        self.assertEqual(self.core.get_finding("F-008")["status"], "open")
        self.assertEqual(len(self.core.list_events("F-008")), 1)

    def test_propose_treatment_normalizes_compact_iso_due_date(self):
        self.core.create_finding("F-DUE", "AC-DUE", "APP-DUE",
                                 "Due date normalization", "owner-due", "high", self.analyst)
        owner = ActorContext("owner-due", "risk_owner")
        self.core.assess_risk("F-DUE", owner, "high", "high")
        finding = self.core.propose_treatment(
            "F-DUE", owner, "mitigate", "normalize", "team-due", "20200101"
        )
        self.assertEqual(finding["due_date"], "2020-01-01")
        self.assertEqual(self.core.get_finding("F-DUE")["due_date"], "2020-01-01")
        summary = self.core.export_summary()
        self.assertEqual(summary["kpi"]["overdue_findings"], 1)
        self.assertEqual(summary["overdue_finding_ids"], ["F-DUE"])

    def test_ping_is_a_lightweight_readiness_probe(self):
        self.assertTrue(self.core.ping())
        self.core.create_finding("F-PING", "AC-PING", "APP-PING",
                                 "Readiness probe", "owner-ping", "low", self.analyst)
        self.assertTrue(self.core.ping())
