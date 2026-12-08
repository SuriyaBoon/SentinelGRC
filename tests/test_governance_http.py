import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinelgrc.governance_api import GovernanceApi
from sentinelgrc.governance_core import ActorContext, GovernanceCore
from sentinelgrc.governance_http import GovernanceHttpApplication
from sentinelgrc.human_identity import AuthenticationError, HumanIdentityStore


ROOT = Path(__file__).resolve().parents[1]


class GovernanceHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        identities = HumanIdentityStore(str(root / "identity.db"))
        identities.create_user("alice", "analyst")
        self.secret = identities.issue_api_key("alice", "alice-v1")
        self.app = GovernanceHttpApplication(
            GovernanceApi(GovernanceCore(str(root / "governance.db")), identities)
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_health_and_authenticated_governance_route(self):
        self.assertEqual(self.app.handle("GET", "/healthz", {}, b"")[0], 200)
        status, result = self.app.handle(
            "POST", "/v1/governance/create",
            {"X-API-Key-ID": "alice-v1", "Authorization": f"Bearer {self.secret}"},
            json.dumps({
                "finding_id": "F-HTTP", "control_id": "AC-HTTP", "asset_id": "APP-HTTP",
                "title": "Missing control", "risk_owner": "owner", "severity": "high",
            }).encode(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["finding_id"], "F-HTTP")

    def test_readiness_and_finding_read_routes_require_authentication(self):
        self.assertEqual(self.app.handle("GET", "/ready", {}, b"")[0], 200)
        headers = {"X-API-Key-ID": "alice-v1", "Authorization": f"Bearer {self.secret}"}
        status, result = self.app.handle("GET", "/findings", headers, b"")
        self.assertEqual(status, 200)
        self.assertEqual(result["findings"], [])
        self.app.handle("POST", "/findings/F-READ/create", headers, json.dumps({
            "control_id": "AC", "asset_id": "APP", "title": "Read route",
            "risk_owner": "owner", "severity": "low",
        }).encode())
        status, result = self.app.handle("GET", "/findings/F-READ", headers, b"")
        self.assertEqual(status, 200)
        self.assertEqual(result["finding_id"], "F-READ")

    def test_readiness_probe_uses_lightweight_ping(self):
        with patch.object(self.app.api.core, "ping", return_value=True) as ping, patch.object(
            self.app.api.core,
            "export_summary",
            side_effect=AssertionError("export_summary must not be used for readiness"),
        ):
            self.assertEqual(
                self.app.handle("GET", "/ready", {}, b""),
                (200, {"status": "ready"}),
            )
            ping.assert_called_once_with()
        with patch.object(self.app.api.core, "ping", side_effect=RuntimeError("db down")):
            self.assertEqual(
                self.app.handle("GET", "/ready", {}, b""),
                (503, {"status": "not_ready"}),
            )

    def test_compact_iso_due_date_counts_as_overdue_in_report(self):
        headers = {"X-API-Key-ID": "alice-v1", "Authorization": f"Bearer {self.secret}"}
        self.app.handle("POST", "/v1/governance/create", headers, json.dumps({
            "finding_id": "F-DUE-HTTP", "control_id": "AC-DUE", "asset_id": "APP-DUE",
            "title": "Due date", "risk_owner": "owner", "severity": "high",
        }).encode())
        self.assertEqual(self.app.handle("POST", "/v1/governance/assess", headers, json.dumps({
            "finding_id": "F-DUE-HTTP", "likelihood": "high", "impact": "high",
        }).encode())[0], 200)
        status, proposed = self.app.handle("POST", "/v1/governance/propose", headers, json.dumps({
            "finding_id": "F-DUE-HTTP", "treatment_type": "mitigate",
            "reason": "normalize", "action_owner": "team-due", "due_date": "20200101",
        }).encode())
        self.assertEqual(status, 200)
        self.assertEqual(proposed["due_date"], "2020-01-01")
        status, report = self.app.handle("GET", "/v1/governance/report", headers, b"")
        self.assertEqual(status, 200)
        self.assertEqual(report["kpi"]["overdue_findings"], 1)
        self.assertEqual(report["overdue_finding_ids"], ["F-DUE-HTTP"])

    def test_get_report_route_is_authenticated_and_covers_ui_metrics(self):
        self.assertEqual(self.app.handle("GET", "/v1/governance/report", {}, b"")[0], 401)
        headers = {"X-API-Key-ID": "alice-v1", "Authorization": f"Bearer {self.secret}"}
        self.app.handle("POST", "/v1/governance/create", headers, json.dumps({
            "finding_id": "F-REPORT", "control_id": "AC-REPORT", "asset_id": "APP-REPORT",
            "title": "Report boundary", "risk_owner": "owner", "severity": "critical",
        }).encode())
        status, result = self.app.handle("GET", "/v1/governance/report", headers, b"")
        self.assertEqual(status, 200)
        for metric in ("total_findings", "closure_rate", "overdue_findings",
                       "verification_failure_count"):
            self.assertIn(metric, result["kpi"])
        for metric in ("critical_open_findings", "high_risk_open_findings"):
            self.assertIn(metric, result["kri"])
        self.assertEqual(result["kpi"]["total_findings"], 1)
        metrics = set(re.findall(
            r'data-metric="([^"]+)"', (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        ))
        self.assertEqual(len(metrics), 4)
        for metric in metrics:
            self.assertTrue(
                metric in result["kpi"] or metric in result["kri"],
                f"{metric} is not exposed by /v1/governance/report",
            )
        app_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn("report.kpi?", app_js)
        self.assertIn("report.kri?", app_js)

    def test_invalid_auth_and_route_are_rejected(self):
        self.assertEqual(self.app.handle("GET", "/wrong", {}, b"")[0], 404)
        status, _ = self.app.handle("POST", "/v1/governance/report", {}, b"{}")
        self.assertEqual(status, 401)

    def test_route_and_json_error_precedence_is_preserved(self):
        self.assertEqual(
            self.app.handle("PUT", "/wrong", {}, b"")[1],
            {"error": "missing_bearer_token"},
        )
        headers = {
            "X-API-Key-ID": "alice-v1",
            "Authorization": f"Bearer {self.secret}",
        }
        self.assertEqual(
            self.app.handle("POST", "/findings/F/extra/action", headers, b"{"),
            (404, {"error": "not_found"}),
        )

        class RejectingVerifier:
            def verify(self, token):
                raise AuthenticationError("invalid bearer token")

        oidc_app = GovernanceHttpApplication(
            self.app.api,
            authentication_mode="oidc",
            oidc_verifier=RejectingVerifier(),
        )
        self.assertEqual(
            oidc_app.handle(
                "POST",
                "/v1/governance/create",
                {"Authorization": "Bearer invalid"},
                b"{",
            ),
            (400, {"error": "invalid_json"}),
        )

    def test_invalid_json_and_oversized_requests_are_rejected(self):
        headers = {"X-API-Key-ID": "alice-v1", "Authorization": f"Bearer {self.secret}"}
        status, result = self.app.handle(
            "POST", "/v1/governance/create", headers, b"\xff"
        )
        self.assertEqual((status, result), (400, {"error": "invalid_json"}))
        status, result = self.app.handle(
            "POST", "/v1/governance/create", headers, b"{"
        )
        self.assertEqual((status, result), (400, {"error": "invalid_json"}))
        self.assertEqual(
            self.app.handle("POST", "/v1/governance/create", headers, b"x" * (256 * 1024 + 1))[0], 413
        )

    def test_authorization_failure_is_not_reported_as_authentication_failure(self):
        identities = HumanIdentityStore(str(Path(self.temp.name) / "restricted-identity.db"))
        identities.create_user("reviewer", "risk_owner")
        secret = identities.issue_api_key("reviewer", "reviewer-v1")
        app = GovernanceHttpApplication(
            GovernanceApi(GovernanceCore(str(Path(self.temp.name) / "restricted.db")), identities)
        )
        status, _ = app.handle(
            "POST", "/v1/governance/create",
            {"X-API-Key-ID": "reviewer-v1", "Authorization": f"Bearer {secret}"},
            json.dumps({
                "finding_id": "F-FORBIDDEN", "control_id": "AC", "asset_id": "APP",
                "title": "Forbidden", "risk_owner": "owner", "severity": "low",
            }).encode(),
        )
        self.assertEqual(status, 403)

    def test_oidc_actor_is_server_derived_and_body_cannot_override_it(self):
        class VerifiedActor:
            def verify(self, token):
                if token != "signed-token":
                    raise AuthenticationError("invalid bearer token")
                return ActorContext("entra-user", "analyst", auth_method="oidc")

        app = GovernanceHttpApplication(
            self.app.api,
            authentication_mode="oidc",
            oidc_verifier=VerifiedActor(),
        )
        headers = {"Authorization": "Bearer signed-token"}
        body = {
            "finding_id": "F-OIDC",
            "control_id": "AC-OIDC",
            "asset_id": "APP-OIDC",
            "title": "OIDC boundary",
            "risk_owner": "owner",
            "severity": "high",
        }
        status, result = app.handle(
            "POST", "/v1/governance/create", headers, json.dumps(body).encode()
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["finding_id"], "F-OIDC")
        event = self.app.api.core.list_events("F-OIDC")[0]
        self.assertEqual((event["actor_id"], event["auth_method"]), (
            "entra-user", "oidc"
        ))
        body["actor_id"] = "forged-user"
        status, _ = app.handle(
            "POST", "/v1/governance/create", headers, json.dumps(body).encode()
        )
        self.assertEqual(status, 400)
