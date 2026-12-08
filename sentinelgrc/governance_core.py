"""Phase 1 governance core for the Sentinel Enterprise Trust Platform.

This module adds a transactional, auditable finding lifecycle on top of the
existing evidence and remediation pipeline. Human actors are supplied by the
trusted application layer; they are never accepted from finding payloads.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import date
from typing import Any

from sentinelgrc.evidence_store import EvidenceStore, MemoryEvidenceStore
from sentinelgrc.persistence import Database, DatabaseConnection, DatabaseIntegrityError
from sentinelgrc.reporting import build_executive_report

ROLES = {"admin", "analyst", "risk_owner", "approver", "ciso", "risk_committee"}
TREATMENTS = {"mitigate", "accept", "transfer", "avoid"}
SEVERITIES = {"low", "medium", "high", "critical"}
RISK_RATINGS = {"low", "medium", "high", "critical"}
MAX_IDENTIFIER_LENGTH = 128
MAX_TEXT_LENGTH = 4_096
MAX_EVIDENCE_BYTES = 256 * 1024
BEGIN_IMMEDIATE_SQL = "BEGIN IMMEDIATE"
FINDING_BY_ID_SQL = "SELECT * FROM findings WHERE finding_id = ?"
ACTIVE_STATUSES = {
    "open",
    "risk_assessed",
    "treatment_proposed",
    "pending_approval",
    "approved",
    "in_progress",
    "evidence_submitted",
    "pending_verification",
    "rejected",
}
TERMINAL_STATUSES = {"verified", "accepted", "closed"}


def _treatment_approval_status(decision: str, treatment_type: str | None) -> str:
    if decision != "approved":
        return "risk_assessed"
    if treatment_type == "accept":
        return "accepted"
    return "approved"

@dataclass(frozen=True)
class ActorContext:
    actor_id: str
    role: str
    auth_method: str = "oidc"

    def __post_init__(self) -> None:
        if not self.actor_id.strip():
            raise ValueError("actor_id is required")
        if self.role not in ROLES:
            raise ValueError(f"unsupported role: {self.role}")
        if not self.auth_method.strip():
            raise ValueError("auth_method is required")

class GovernanceCore:
    def __init__(
        self,
        path: str = "runtime/governance.db",
        *,
        database: Database | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.database = database or Database.from_target(path)
        self.evidence_store = evidence_store or MemoryEvidenceStore()
        self.path = self.database.path or "postgresql"
        if self.database.dialect != "sqlite":
            return
        with closing(self._connect()) as db:
            db.executescript(
                """
                PRAGMA foreign_keys = ON;
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    control_id TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    risk_owner TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    treatment_type TEXT,
                    treatment_reason TEXT,
                    due_date TEXT,
                    action_owner TEXT,
                    implementer TEXT,
                    evidence_submitter TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS risk_records (
                    risk_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    likelihood TEXT NOT NULL,
                    impact TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    UNIQUE(finding_id)
                );
                CREATE TABLE IF NOT EXISTS risk_treatments (
                    treatment_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    treatment_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    proposed_by TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_approval'
                );
                CREATE TABLE IF NOT EXISTS approval_records (
                    approval_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    decision TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS action_items (
                    action_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    owner TEXT NOT NULL,
                    implementer TEXT,
                    due_date TEXT,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS governance_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    source TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    submitted_by TEXT NOT NULL,
                    submitted_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'submitted',
                    object_key TEXT,
                    size_bytes INTEGER,
                    etag TEXT
                );
                CREATE TABLE IF NOT EXISTS verification_records (
                    verification_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    verifier_id TEXT NOT NULL,
                    result TEXT NOT NULL,
                    notes TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS closure_records (
                    closure_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    closed_by TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS governance_events (
                    event_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    event_sequence INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    occurred_at REAL NOT NULL,
                    details_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_events_finding ON governance_events(finding_id, event_sequence);
                CREATE TABLE IF NOT EXISTS governance_outbox (
                    outbox_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE REFERENCES governance_events(event_id),
                    finding_id TEXT NOT NULL,
                    event_sequence INTEGER NOT NULL,
                    topic TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    available_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL,
                    worker_id TEXT,
                    lock_token TEXT,
                    delivered_at REAL,
                    dead_at REAL,
                    broker_message_id TEXT,
                    broker_accepted_at REAL,
                    last_error TEXT
                );
                CREATE TABLE IF NOT EXISTS outbox_worker_heartbeats (
                    worker_id TEXT PRIMARY KEY,
                    heartbeat_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('running', 'degraded'))
                );
                CREATE TABLE IF NOT EXISTS audit_exports (
                    export_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE REFERENCES governance_events(event_id),
                    finding_id TEXT NOT NULL,
                    event_sequence INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    available_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL,
                    worker_id TEXT,
                    lock_token TEXT,
                    archived_at REAL,
                    dead_at REAL,
                    object_key TEXT,
                    sha256 TEXT,
                    size_bytes INTEGER,
                    etag TEXT,
                    last_error TEXT,
                    UNIQUE(finding_id, event_sequence)
                );
                CREATE INDEX IF NOT EXISTS idx_audit_exports_claim
                    ON audit_exports(archived_at, dead_at, available_at, locked_until, created_at);
                """
            )
            columns = {row[1] for row in db.execute("PRAGMA table_info(governance_events)").fetchall()}
            if "event_sequence" not in columns:
                db.execute("ALTER TABLE governance_events ADD COLUMN event_sequence INTEGER NOT NULL DEFAULT 0")
            evidence_columns = {
                row[1]
                for row in db.execute(
                    "PRAGMA table_info(governance_evidence)"
                ).fetchall()
            }
            for name, declaration in (
                ("object_key", "TEXT"),
                ("size_bytes", "INTEGER"),
                ("etag", "TEXT"),
            ):
                if name not in evidence_columns:
                    db.execute(
                        f"ALTER TABLE governance_evidence "
                        f"ADD COLUMN {name} {declaration}"
                    )
            outbox_columns = {
                row[1]
                for row in db.execute(
                    "PRAGMA table_info(governance_outbox)"
                ).fetchall()
            }
            for name, declaration in (
                ("finding_id", "TEXT"),
                ("event_sequence", "INTEGER"),
                ("dead_at", "REAL"),
                ("broker_message_id", "TEXT"),
                ("broker_accepted_at", "REAL"),
            ):
                if name not in outbox_columns:
                    db.execute(
                        f"ALTER TABLE governance_outbox ADD COLUMN {name} {declaration}"
                    )
            db.execute(
                "UPDATE governance_outbox SET "
                "finding_id = (SELECT finding_id FROM governance_events "
                "WHERE governance_events.event_id = governance_outbox.event_id), "
                "event_sequence = (SELECT event_sequence FROM governance_events "
                "WHERE governance_events.event_id = governance_outbox.event_id) "
                "WHERE finding_id IS NULL OR event_sequence IS NULL"
            )
            db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS "
                "idx_governance_outbox_finding_sequence "
                "ON governance_outbox(finding_id, event_sequence)"
            )
            self._backfill_event_sequences(db)
            self._backfill_audit_exports(db)
            db.commit()

    @staticmethod
    def _backfill_event_sequences(db: DatabaseConnection) -> None:
        """Assign deterministic sequence values to existing per-finding chains."""
        finding_rows = db.execute("SELECT DISTINCT finding_id FROM governance_events").fetchall()
        for finding_row in finding_rows:
            finding_id = str(finding_row[0])
            rows = db.execute(
                "SELECT event_id, previous_hash, event_hash, occurred_at FROM governance_events "
                "WHERE finding_id = ? ORDER BY occurred_at, event_id",
                (finding_id,),
            ).fetchall()
            if rows and all(int(row[0] or 0) > 0 for row in db.execute(
                "SELECT event_sequence FROM governance_events WHERE finding_id = ?", (finding_id,)
            ).fetchall()):
                continue
            by_previous = {str(row[1]): row for row in rows}
            ordered: list[Any] = []
            current = by_previous.get("")
            while current is not None:
                ordered.append(current)
                current = by_previous.get(str(current[2]))
            known_ids = {str(row[0]) for row in ordered}
            ordered.extend(row for row in rows if str(row[0]) not in known_ids)
            for sequence, row in enumerate(ordered, start=1):
                db.execute(
                    "UPDATE governance_events SET event_sequence = ? WHERE event_id = ?",
                    (sequence, row[0]),
                )

    @staticmethod
    def _backfill_audit_exports(db: DatabaseConnection) -> None:
        rows = db.execute(
            "SELECT event_id, finding_id, event_sequence, event_type, actor_id, "
            "actor_role, auth_method, occurred_at, details_json, previous_hash, "
            "event_hash FROM governance_events ORDER BY finding_id, event_sequence"
        ).fetchall()
        for row in rows:
            payload = {
                "finding_id": row["finding_id"],
                "event_type": row["event_type"],
                "actor_id": row["actor_id"],
                "actor_role": row["actor_role"],
                "auth_method": row["auth_method"],
                "occurred_at": row["occurred_at"],
                "details": json.loads(row["details_json"]),
                "previous_hash": row["previous_hash"],
                "event_id": row["event_id"],
                "event_sequence": row["event_sequence"],
                "event_hash": row["event_hash"],
            }
            export_id = hashlib.sha256(
                f"audit-export:{row['event_id']}".encode("utf-8")
            ).hexdigest()[:32]
            db.execute(
                "INSERT OR IGNORE INTO audit_exports("
                "export_id, event_id, finding_id, event_sequence, payload_json, "
                "created_at, available_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    export_id,
                    row["event_id"],
                    row["finding_id"],
                    row["event_sequence"],
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    row["occurred_at"],
                    row["occurred_at"],
                ),
            )

    def _insert_workflow(self, sql: str, values: tuple[Any, ...]) -> None:
        with closing(self._connect()) as db:
            db.execute(sql, values)
            db.commit()

    def _connect(self) -> DatabaseConnection:
        return self.database.connect()

    @staticmethod
    def _now() -> float:
        return time.time()

    @staticmethod
    def _require(actor: ActorContext, *roles: str) -> None:
        if actor.role not in roles:
            raise PermissionError(f"role {actor.role} cannot perform this action")

    @staticmethod
    def _required_text(value: str, field: str, limit: int = MAX_TEXT_LENGTH) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{field} must be non-empty and at most {limit} characters")
        return value.strip()

    @classmethod
    def _identifier(cls, value: str, field: str) -> str:
        return cls._required_text(value, field, MAX_IDENTIFIER_LENGTH)

    @staticmethod
    def _severity(value: str) -> str:
        normalized = value.lower() if isinstance(value, str) else ""
        if normalized not in SEVERITIES:
            raise ValueError("severity must be low, medium, high, or critical")
        return normalized

    @staticmethod
    def _risk_rating(value: str, field: str) -> str:
        normalized = value.lower() if isinstance(value, str) else ""
        if normalized not in RISK_RATINGS:
            raise ValueError(f"{field} must be low, medium, high, or critical")
        return normalized

    @staticmethod
    def _due_date(value: str | None) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("due_date must be an ISO date")
        try:
            parsed = date.fromisoformat(value)
        except ValueError as error:
            raise ValueError("due_date must be an ISO date") from error
        return parsed.isoformat()

    def _event(
        self, db: DatabaseConnection, finding_id: str, event_type: str,
        actor: ActorContext, details: dict[str, Any], now: float,
    ) -> None:
        previous = db.execute(
            "SELECT event_hash FROM governance_events WHERE finding_id = ? "
            "ORDER BY event_sequence DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        previous_hash = "" if previous is None else str(previous["event_hash"])
        sequence_row = db.execute(
            "SELECT COALESCE(MAX(event_sequence), 0) + 1 AS next_sequence "
            "FROM governance_events WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        event_sequence = int(sequence_row["next_sequence"])
        body = {
            "finding_id": finding_id, "event_type": event_type,
            "actor_id": actor.actor_id, "actor_role": actor.role,
            "auth_method": actor.auth_method, "occurred_at": now,
            "details": details, "previous_hash": previous_hash,
        }
        event_hash = hashlib.sha256(
            (
                previous_hash
                + json.dumps(body, sort_keys=True, separators=(",", ":"))
            ).encode("utf-8")
        ).hexdigest()
        event_id = uuid.uuid4().hex
        db.execute(
            "INSERT INTO governance_events("
            "event_id, finding_id, event_sequence, event_type, actor_id, actor_role, "
            "auth_method, occurred_at, details_json, previous_hash, event_hash"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (event_id, finding_id, event_sequence, event_type, actor.actor_id,
             actor.role, actor.auth_method, now, json.dumps(details, sort_keys=True),
             previous_hash, event_hash),
        )
        outbox_payload = {
            **body,
            "event_id": event_id,
            "event_sequence": event_sequence,
            "event_hash": event_hash,
        }
        payload_json = json.dumps(
            outbox_payload, sort_keys=True, separators=(",", ":")
        )
        db.execute(
            "INSERT INTO governance_outbox("
            "outbox_id, event_id, finding_id, event_sequence, topic, "
            "payload_json, created_at, available_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                event_id,
                finding_id,
                event_sequence,
                "governance.event.v1",
                payload_json,
                now,
                now,
            ),
        )
        db.execute(
            "INSERT INTO audit_exports("
            "export_id, event_id, finding_id, event_sequence, payload_json, "
            "created_at, available_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                event_id,
                finding_id,
                event_sequence,
                payload_json,
                now,
                now,
            ),
        )

    def _mutate(self, finding_id: str, actor: ActorContext, event_type: str,
                new_status: str, details: dict[str, Any] | None = None,
                updates: dict[str, Any] | None = None,
                allowed_statuses: set[str] | None = None,
                workflow: tuple[str, tuple[Any, ...]] | None = None) -> dict[str, Any]:
        now = self._now()
        with closing(self._connect()) as db:
            db.execute(BEGIN_IMMEDIATE_SQL)
            row = db.execute(
                self.database.for_update(
                    FINDING_BY_ID_SQL
                ),
                (finding_id,),
            ).fetchone()
            if row is None:
                db.rollback()
                raise KeyError(f"finding {finding_id} was not found")
            if allowed_statuses is not None and row["status"] not in allowed_statuses:
                db.rollback()
                raise ValueError(f"finding cannot transition from {row['status']}")
            fields = {"status": new_status, "updated_at": now, **(updates or {})}
            assignments = ", ".join(f"{key} = ?" for key in fields)
            db.execute(f"UPDATE findings SET {assignments} WHERE finding_id = ?",
                       (*fields.values(), finding_id))
            self._event(db, finding_id, event_type, actor, details or {}, now)
            if workflow is not None:
                db.execute(workflow[0], workflow[1])
            db.commit()
            return self.get_finding(finding_id)

    def create_finding(self, finding_id: str, control_id: str, asset_id: str,
                       title: str, risk_owner: str, severity: str,
                       actor: ActorContext) -> dict[str, Any]:
        self._require(actor, "admin", "analyst")
        finding_id = self._identifier(finding_id, "finding_id")
        control_id = self._identifier(control_id, "control_id")
        asset_id = self._identifier(asset_id, "asset_id")
        title = self._required_text(title, "title")
        risk_owner = self._identifier(risk_owner, "risk_owner")
        severity = self._severity(severity)
        values = (finding_id, control_id, asset_id, title, risk_owner, severity, "open",
                  None, None, None, None, None, None, self._now(), self._now())
        with closing(self._connect()) as db:
            db.execute(BEGIN_IMMEDIATE_SQL)
            try:
                db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
                self._event(db, finding_id, "finding_created", actor, {
                    "control_id": control_id, "asset_id": asset_id, "severity": severity
                }, values[-2])
            except DatabaseIntegrityError as error:
                db.rollback()
                raise ValueError(f"finding {finding_id} already exists") from error
            db.commit()
        return self.get_finding(finding_id)

    def assess_risk(self, finding_id: str, actor: ActorContext,
                    likelihood: str, impact: str) -> dict[str, Any]:
        self._require(actor, "risk_owner", "analyst", "admin")
        likelihood = self._risk_rating(likelihood, "likelihood")
        impact = self._risk_rating(impact, "impact")
        finding = self.get_finding(finding_id)
        risk_id = "RS-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "risk_assessed", "risk_assessed",
                              {"likelihood": likelihood, "impact": impact},
                              allowed_statuses={"open", "rejected"},
                              workflow=(
                                  "INSERT INTO risk_records("
                                  "risk_id, finding_id, likelihood, impact, owner, status"
                                  ") VALUES (?, ?, ?, ?, ?, ?) "
                                  "ON CONFLICT(finding_id) DO UPDATE SET "
                                  "risk_id = excluded.risk_id, "
                                  "likelihood = excluded.likelihood, "
                                  "impact = excluded.impact, owner = excluded.owner, "
                                  "status = excluded.status",
                                  (risk_id, finding_id, likelihood, impact, finding["risk_owner"], "open"),
                              ))
        return result

    def propose_treatment(self, finding_id: str, actor: ActorContext,
                          treatment_type: str, reason: str, action_owner: str,
                          due_date: str | None = None) -> dict[str, Any]:
        self._require(actor, "risk_owner", "analyst", "admin")
        if treatment_type not in TREATMENTS:
            raise ValueError(f"unsupported treatment: {treatment_type}")
        reason = self._required_text(reason, "treatment reason")
        action_owner = self._identifier(action_owner, "action_owner")
        due_date = self._due_date(due_date)
        treatment_id = "RT-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "treatment_proposed", "pending_approval", {
            "treatment_type": treatment_type, "reason": reason, "action_owner": action_owner
        }, {"treatment_type": treatment_type, "treatment_reason": reason, "action_owner": action_owner, "due_date": due_date},
                            allowed_statuses={"risk_assessed"},
                            workflow=(
                                "INSERT INTO risk_treatments VALUES (?, ?, ?, ?, ?, ?)",
                                (treatment_id, finding_id, treatment_type, reason, actor.actor_id, "pending_approval"),
                            ))
        return result

    def approve_treatment(self, finding_id: str, actor: ActorContext,
                          decision: str, reason: str = "") -> dict[str, Any]:
        self._require(actor, "approver", "ciso", "risk_committee")
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected")
        finding = self.get_finding(finding_id)
        if actor.actor_id == finding["risk_owner"]:
            raise PermissionError("risk owner cannot approve the same finding")
        status = _treatment_approval_status(decision, finding["treatment_type"])
        approval_id = "AP-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "treatment_approved" if decision == "approved" else "treatment_rejected",
                              status, {"decision": decision, "reason": reason},
                              allowed_statuses={"pending_approval"},
                              workflow=(
                                  "INSERT INTO approval_records VALUES (?, ?, ?, ?, ?, ?)",
                                  (approval_id, finding_id, decision, actor.actor_id, actor.role, reason),
                              ))
        return result

    def start_action(self, finding_id: str, actor: ActorContext,
                     implementer: str) -> dict[str, Any]:
        self._require(actor, "risk_owner", "analyst", "admin")
        implementer = self._identifier(implementer, "implementer")
        finding = self.get_finding(finding_id)
        action_id = "ACT-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "action_started", "in_progress",
                              {"implementer": implementer}, {"implementer": implementer},
                              allowed_statuses={"approved"},
                              workflow=(
                                  "INSERT INTO action_items VALUES (?, ?, ?, ?, ?, ?)",
                                  (action_id, finding_id, finding["action_owner"], implementer, finding["due_date"], "in_progress"),
                              ))
        return result

    def _prepare_evidence(
        self, source: str, content: bytes | str
    ) -> tuple[str, bytes, str]:
        source = self._required_text(source, "evidence source", MAX_IDENTIFIER_LENGTH)
        if not isinstance(content, (bytes, str)):
            raise ValueError("evidence content must be bytes or text")
        raw = content.encode("utf-8") if isinstance(content, str) else content
        if not raw or len(raw) > MAX_EVIDENCE_BYTES:
            raise ValueError("evidence content must be non-empty and within the size limit")
        return source, raw, hashlib.sha256(raw).hexdigest()

    def _has_duplicate_evidence(
        self, finding_id: str, digest: str, source: str, actor_id: str
    ) -> bool:
        return any(
            item["sha256"] == digest
            and item["source"] == source
            and item["submitted_by"] == actor_id
            and item["status"] == "submitted"
            for item in self.list_evidence(finding_id)
        )

    def _persist_checked_evidence(self, raw: bytes, digest: str):
        stored = self.evidence_store.persist(raw)
        if stored.sha256 != digest:
            raise RuntimeError("evidence store returned inconsistent integrity metadata")
        return stored

    @staticmethod
    def _existing_evidence_row(
        db: DatabaseConnection,
        finding_id: str,
        digest: str,
        source: str,
        actor_id: str,
    ):
        return db.execute(
            "SELECT evidence_id FROM governance_evidence "
            "WHERE finding_id = ? AND sha256 = ? AND source = ? "
            "AND submitted_by = ? AND status = 'submitted'",
            (finding_id, digest, source, actor_id),
        ).fetchone()

    def _commit_evidence(
        self,
        finding_id: str,
        actor: ActorContext,
        source: str,
        digest: str,
        evidence_id: str,
        stored,
        now: float,
    ) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            db.execute(BEGIN_IMMEDIATE_SQL)
            row = db.execute(
                self.database.for_update(FINDING_BY_ID_SQL),
                (finding_id,),
            ).fetchone()
            if row is None:
                db.rollback()
                raise KeyError(f"finding {finding_id} was not found")
            if row["status"] != "in_progress":
                existing = self._existing_evidence_row(
                    db, finding_id, digest, source, actor.actor_id
                )
                if existing is not None and row["status"] == "pending_verification":
                    db.rollback()
                    return self.get_finding(finding_id)
                db.rollback()
                raise ValueError(f"finding cannot transition from {row['status']}")
            db.execute(
                "INSERT INTO governance_evidence("
                "evidence_id, finding_id, source, sha256, submitted_by, "
                "submitted_at, status, object_key, size_bytes, etag"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id,
                    finding_id,
                    source,
                    stored.sha256,
                    actor.actor_id,
                    now,
                    "submitted",
                    stored.object_key,
                    stored.size_bytes,
                    stored.etag,
                ),
            )
            db.execute(
                "UPDATE findings SET status = 'pending_verification', "
                "evidence_submitter = ?, updated_at = ? WHERE finding_id = ?",
                (actor.actor_id, now, finding_id),
            )
            self._event(db, finding_id, "evidence_submitted", actor, {
                "evidence_id": evidence_id,
                "source": source,
                "sha256": stored.sha256,
                "object_key": stored.object_key,
                "size_bytes": stored.size_bytes,
            }, now)
            db.commit()
        return None

    def submit_evidence(self, finding_id: str, actor: ActorContext,
                        source: str, content: bytes | str) -> dict[str, Any]:
        self._require(actor, "risk_owner", "analyst", "admin")
        source, raw, digest = self._prepare_evidence(source, content)
        finding = self.get_finding(finding_id)
        if finding["status"] == "pending_verification" and self._has_duplicate_evidence(
            finding_id, digest, source, actor.actor_id
        ):
            return finding
        if finding["status"] != "in_progress":
            raise ValueError(f"finding cannot transition from {finding['status']}")
        stored = self._persist_checked_evidence(raw, digest)
        duplicate = self._commit_evidence(
            finding_id,
            actor,
            source,
            digest,
            "EV-" + uuid.uuid4().hex[:12].upper(),
            stored,
            self._now(),
        )
        return duplicate or self.get_finding(finding_id)

    def verify(self, finding_id: str, actor: ActorContext,
               passed: bool, notes: str = "") -> dict[str, Any]:
        self._require(actor, "analyst", "approver", "ciso", "risk_committee")
        finding = self.get_finding(finding_id)
        if actor.actor_id in {finding.get("implementer"), finding.get("evidence_submitter")}:
            raise PermissionError("verification must be independent from implementation and evidence submission")
        verification_id = "VR-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "verification_passed" if passed else "verification_failed",
                              "verified" if passed else "in_progress", {"passed": passed, "notes": notes},
                              allowed_statuses={"pending_verification"},
                              workflow=(
                                  "INSERT INTO verification_records VALUES (?, ?, ?, ?, ?)",
                                  (verification_id, finding_id, actor.actor_id, "passed" if passed else "failed", notes),
                              ))
        return result

    def close(self, finding_id: str, actor: ActorContext,
              reason: str = "") -> dict[str, Any]:
        self._require(actor, "approver", "ciso", "risk_committee")
        finding = self.get_finding(finding_id)
        if finding["status"] not in {"verified", "accepted"}:
            raise ValueError("finding cannot close before verification or accepted-risk treatment")
        closure_id = "CL-" + uuid.uuid4().hex[:12]
        result = self._mutate(finding_id, actor, "finding_closed", "closed", {"reason": reason},
                              allowed_statuses={"verified", "accepted"},
                              workflow=(
                                  "INSERT INTO closure_records VALUES (?, ?, ?, ?)",
                                  (closure_id, finding_id, actor.actor_id, reason),
                              ))
        return result

    def upsert_finding(self, finding_id: str, control_id: str, asset_id: str,
                       title: str, risk_owner: str, severity: str,
                       actor: ActorContext) -> dict[str, Any]:
        """Create a finding once, then record reassessment without duplicates."""
        self._require(actor, "admin", "analyst")
        finding_id = self._identifier(finding_id, "finding_id")
        control_id = self._identifier(control_id, "control_id")
        asset_id = self._identifier(asset_id, "asset_id")
        title = self._required_text(title, "title")
        risk_owner = self._identifier(risk_owner, "risk_owner")
        severity = self._severity(severity)
        try:
            return self.create_finding(
                finding_id, control_id, asset_id, title, risk_owner, severity, actor
            )
        except ValueError as error:
            if "already exists" not in str(error):
                raise
        now = self._now()
        with closing(self._connect()) as db:
            db.execute(BEGIN_IMMEDIATE_SQL)
            row = db.execute(
                self.database.for_update(
                    FINDING_BY_ID_SQL
                ),
                (finding_id,),
            ).fetchone()
            if row is None:
                db.rollback()
                raise RuntimeError("finding disappeared during upsert")
            if row["control_id"] != control_id or row["asset_id"] != asset_id:
                db.rollback()
                raise ValueError("finding identity cannot change during reassessment")
            db.execute(
                "UPDATE findings SET title = ?, risk_owner = ?, severity = ?, updated_at = ? WHERE finding_id = ?",
                (title, risk_owner, severity, now, finding_id),
            )
            self._event(db, finding_id, "finding_reassessed", actor, {
                "control_id": control_id, "asset_id": asset_id, "severity": severity
            }, now)
            db.commit()
        return self.get_finding(finding_id)

    def ping(self) -> bool:
        """Lightweight readiness probe that avoids full table scans."""
        with closing(self._connect()) as db:
            db.execute("SELECT 1 FROM findings LIMIT 1").fetchone()
            db.rollback()
        return True

    def export_summary(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT f.finding_id AS finding_id, f.status AS status, "
                "f.severity AS severity, f.due_date AS due_date, "
                "(SELECT e.event_type FROM governance_events e "
                "WHERE e.finding_id = f.finding_id "
                "AND e.event_type IN ('verification_passed', 'verification_failed') "
                "ORDER BY e.event_sequence DESC LIMIT 1) AS last_verification "
                "FROM findings f"
            ).fetchall()
            db.rollback()
        summary: dict[str, Any] = {"total": 0, "by_status": {}, "by_severity": {}}
        items: list[dict[str, Any]] = []
        for row in rows:
            status = row["status"]
            severity = row["severity"]
            summary["total"] += 1
            summary["by_status"][status] = summary["by_status"].get(status, 0) + 1
            summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1
            item = {
                "finding_id": row["finding_id"],
                "status": status,
                "severity": severity,
                "due_date": row["due_date"],
            }
            latest_verification = row["last_verification"]
            if latest_verification == "verification_failed":
                item["verification_result"] = "failed"
            elif latest_verification == "verification_passed":
                item["verification_result"] = "passed"
            items.append(item)
        executive = build_executive_report(items)
        summary["kpi"] = executive["kpi"]
        summary["kri"] = executive["kri"]
        summary["overdue_finding_ids"] = executive["overdue_finding_ids"]
        summary["generated_at"] = executive["generated_at"]
        return summary

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            if status:
                rows = db.execute(
                    "SELECT * FROM findings WHERE status = ? ORDER BY updated_at DESC", (status,)
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM findings ORDER BY updated_at DESC").fetchall()
        return [dict(row) for row in rows]

    def get_finding(self, finding_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute(FINDING_BY_ID_SQL, (finding_id,)).fetchone()
        if row is None:
            raise KeyError(f"finding {finding_id} was not found")
        return dict(row)

    def list_events(self, finding_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM governance_events WHERE finding_id = ? ORDER BY event_sequence",
                              (finding_id,)).fetchall()
        return [dict(row) for row in rows]

    def list_evidence(self, finding_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT evidence_id, finding_id, source, sha256, submitted_by, "
                "submitted_at, status, object_key, size_bytes, etag "
                "FROM governance_evidence WHERE finding_id = ? "
                "ORDER BY submitted_at, evidence_id",
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_event_chain(self, finding_id: str) -> bool:
        events = self.list_events(finding_id)
        previous = ""
        for event in events:
            details = json.loads(event["details_json"])
            body = {
                "finding_id": finding_id, "event_type": event["event_type"],
                "actor_id": event["actor_id"], "actor_role": event["actor_role"],
                "auth_method": event["auth_method"], "occurred_at": event["occurred_at"],
                "details": details, "previous_hash": previous,
            }
            expected = hashlib.sha256(
                (
                    previous
                    + json.dumps(body, sort_keys=True, separators=(",", ":"))
                ).encode("utf-8")
            ).hexdigest()
            if event["previous_hash"] != previous or event["event_hash"] != expected:
                return False
            previous = event["event_hash"]
        return True
