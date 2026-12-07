"""Authenticated connector event boundary for enterprise integrations."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from sentinelgrc.contract_validation import is_identifier, is_source_identifier


SHA256_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)


class ConnectorEventConflictError(ValueError):
    """The same source event identity was reused for different bytes."""


def validate_connector_event_identity(
    event_id: object, source: object, payload_hash: object | None = None
) -> None:
    """Validate the stable replay key and, when supplied, its payload digest."""
    if not is_source_identifier(source) or not is_identifier(event_id):
        raise ValueError("source and event_id must be canonical identifiers")
    if payload_hash is not None and (
        not isinstance(payload_hash, str)
        or SHA256_DIGEST.fullmatch(payload_hash) is None
    ):
        raise ValueError("payload_hash must be a lowercase SHA-256 digest")


class ConnectorEventStore:
    def __init__(self, path: str = "runtime/connector-events.db") -> None:
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS connector_events (
                    source TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    accepted_at REAL NOT NULL,
                    PRIMARY KEY (source, event_id)
                )
            """)
            columns = db.execute("PRAGMA table_info(connector_events)").fetchall()
            primary_keys = [row[1] for row in sorted(columns, key=lambda row: row[5]) if row[5]]
            if primary_keys == ["event_id"]:
                db.executescript("""
                    CREATE TABLE connector_events_v2 (
                        source TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        accepted_at REAL NOT NULL,
                        PRIMARY KEY (source, event_id)
                    );
                    INSERT OR IGNORE INTO connector_events_v2(source, event_id, payload_hash, accepted_at)
                        SELECT source, event_id, payload_hash, accepted_at FROM connector_events;
                    DROP TABLE connector_events;
                    ALTER TABLE connector_events_v2 RENAME TO connector_events;
                """)
            db.commit()

    def reserve(self, event_id: str, source: str, payload_hash: str) -> bool:
        validate_connector_event_identity(event_id, source, payload_hash)
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            try:
                db.execute(
                    "INSERT INTO connector_events(source, event_id, payload_hash, accepted_at) VALUES (?, ?, ?, ?)",
                    (source, event_id, payload_hash, time.time()),
                )
            except sqlite3.IntegrityError:
                db.rollback()
                existing = db.execute(
                    "SELECT payload_hash FROM connector_events "
                    "WHERE source = ? AND event_id = ?",
                    (source, event_id),
                ).fetchone()
                if existing is None:
                    raise RuntimeError(
                        "connector event reservation conflict could not be resolved"
                    )
                if existing[0] != payload_hash:
                    raise ConnectorEventConflictError(
                        "connector event identity belongs to a different payload"
                    )
                return False
            db.commit()
            return True


def sign_event(payload: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_event_signature(payload: bytes, signature: str, secret: str) -> bool:
    expected = sign_event(payload, secret)
    provided = signature.removeprefix("sha256=")
    return hmac.compare_digest(expected, provided)


def ingest_event(
    raw: bytes,
    *,
    source: str,
    event_id: str,
    signature: str,
    secret: str,
    store: ConnectorEventStore,
    max_bytes: int = 1_048_576,
) -> dict[str, Any]:
    validate_connector_event_identity(event_id, source)
    if len(raw) > max_bytes:
        raise ValueError("connector payload exceeds size limit")
    if not verify_event_signature(raw, signature, secret):
        raise PermissionError("invalid connector signature")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("connector payload must be valid JSON") from error
    if not isinstance(payload, dict):
        raise ValueError("connector payload must be an object")
    payload_hash = hashlib.sha256(raw).hexdigest()
    accepted = store.reserve(event_id, source, payload_hash)
    return {
        "status": "accepted" if accepted else "duplicate",
        "event_id": event_id,
        "source": source,
        "payload_hash": payload_hash,
        "payload": payload if accepted else None,
    }
