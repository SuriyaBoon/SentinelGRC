"""Authenticated per-agent posture ingestion API for SentinelGRC."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import ssl
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from collections.abc import Callable
from typing import Any, NamedTuple

if __name__ == "__main__" and __package__ in {None, ""}:
    raise SystemExit("Run from the repository root with: python -m scripts.ingestion_api")

from sentinelgrc.contract_validation import is_canonical_text, parse_rfc3339
from sentinelgrc.portfolio_contracts import (
    CRITICALITIES,
    IDENTIFIER,
    normalize_asset_context_v1,
    normalize_remediation_ticket_v1,
)
from sentinelgrc.path_security import (
    configured_runtime_root,
    resolve_directory_under_root,
    resolve_existing_file_under_root,
    resolve_sqlite_database_under_root,
)
from scripts.agent_keys import (
    ASSET_CONTEXT_WRITE_SCOPE,
    POSTURE_WRITE_SCOPE,
    REMEDIATION_TICKET_WRITE_SCOPE,
    AgentKeyRegistry,
)
from sentinelgrc.state_store import DEFAULT_STATE_DB, SQLiteStateStore
from sentinelgrc.publication_reconciliation import (
    RECONCILIATION_GRACE_SECONDS,
    reconcile_pending_publications,
)

DIRECTORY_FSYNC_SUPPORTED = os.name != "nt"
MAX_BODY_BYTES = 64 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
DEFAULT_INGESTION_PORT = 8080
DEFAULT_ASSET_CONTEXT_DIR = "runtime/portfolio-inbox/asset-context"
DEFAULT_REMEDIATION_TICKET_DIR = "runtime/portfolio-inbox/remediation-ticket"
SUPPORTED_ENVIRONMENTS = {"lab", "staging", "production"}
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
REQUIRED_FIELDS = {
    "schema_version", "collected_at", "asset_id", "hostname",
    "bitlocker_system_drive", "firewall_all_profiles_enabled",
    "defender_realtime_enabled", "days_since_last_update",
}
ALLOWED_FIELDS = REQUIRED_FIELDS | {"os", "os_version", "domain", "checks", "owner", "criticality"}
PortfolioNormalizer = Callable[[Any], dict[str, Any]]


class PortfolioRoute(NamedTuple):
    record_type: str
    identity_field: str
    normalizer: PortfolioNormalizer
    required_scope: str
    default_output_dir: str


PORTFOLIO_ROUTES: dict[str, PortfolioRoute] = {
    "/v1/asset-context": PortfolioRoute(
        "asset_context", "context_id", normalize_asset_context_v1,
        ASSET_CONTEXT_WRITE_SCOPE, DEFAULT_ASSET_CONTEXT_DIR,
    ),
    "/v1/remediation-ticket": PortfolioRoute(
        "remediation_ticket", "ticket_context_id",
        normalize_remediation_ticket_v1, REMEDIATION_TICKET_WRITE_SCOPE,
        DEFAULT_REMEDIATION_TICKET_DIR,
    ),
}


def make_signature(secret: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    message = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def parse_authorization(value: str) -> tuple[str, str]:
    if not value.startswith("HMAC "):
        raise ValueError("Missing HMAC authorization.")
    credential = value[5:].strip()
    if ":" not in credential:
        raise ValueError("Key ID is required.")
    key_id, signature = credential.split(":", 1)
    if not KEY_ID_PATTERN.fullmatch(key_id) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise ValueError("Invalid HMAC credential.")
    return key_id, signature


def _validate_posture_shape(payload: dict[str, Any]) -> None:
    missing = REQUIRED_FIELDS.difference(payload)
    if missing:
        raise ValueError(f"Missing required fields: {sorted(missing)}")
    unknown = set(payload).difference(ALLOWED_FIELDS)
    if unknown:
        raise ValueError(f"Unknown fields: {sorted(unknown)}")
    if payload["schema_version"] != "1.0":
        raise ValueError("Unsupported posture schema version.")


def _validate_identity_fields(payload: dict[str, Any]) -> None:
    if not is_canonical_text(payload["asset_id"], 128) or IDENTIFIER.fullmatch(payload["asset_id"]) is None:
        raise ValueError("asset_id must be a canonical identifier.")
    if not is_canonical_text(payload["hostname"], 255):
        raise ValueError("hostname is invalid.")


def _validate_collection_time(value: Any) -> None:
    try:
        parse_rfc3339(value, "posture", "collected_at")
    except ValueError as error:
        raise ValueError(
            "collected_at must be an ISO-8601 timestamp."
        ) from error


def _validate_boolean_fields(payload: dict[str, Any]) -> None:
    for field in ("bitlocker_system_drive", "firewall_all_profiles_enabled", "defender_realtime_enabled"):
        if not isinstance(payload[field], bool):
            raise ValueError(f"{field} must be boolean.")


def _validate_update_age(value: Any) -> None:
    if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
        raise ValueError("days_since_last_update must be a non-negative integer or null.")


def _validate_optional_text(payload: dict[str, Any], field: str, maximum: int) -> None:
    if field not in payload:
        return
    value = payload[field]
    if value is not None and not is_canonical_text(value, maximum):
        raise ValueError(f"{field} must be null or canonical text up to {maximum} characters.")


def _validate_required_text_when_present(
    payload: dict[str, Any], field: str, maximum: int
) -> None:
    if field not in payload:
        return
    value = payload[field]
    if not is_canonical_text(value, maximum):
        raise ValueError(f"{field} must be canonical text up to {maximum} characters.")


def _validate_posture_context(payload: dict[str, Any]) -> None:
    _validate_optional_text(payload, "os", 128)
    _validate_optional_text(payload, "os_version", 128)
    _validate_required_text_when_present(payload, "owner", 128)
    if "domain" in payload and payload["domain"] is not None and not isinstance(payload["domain"], bool):
        raise ValueError("domain must be boolean or null.")
    if "criticality" in payload and (
        not isinstance(payload["criticality"], str)
        or payload["criticality"] not in CRITICALITIES
    ):
        raise ValueError("criticality must be low, medium, high, or critical.")


def _validate_posture_check_shape(check: Any) -> dict[str, Any]:
    required = {"name", "passed", "value", "error"}
    if not isinstance(check, dict) or set(check) != required:
        raise ValueError("each check must contain only name, passed, value, and error.")
    return check


def _validate_posture_check_fields(check: dict[str, Any]) -> None:
    name = check["name"]
    if not is_canonical_text(name, 128):
        raise ValueError("check name must be canonical text up to 128 characters.")
    if not isinstance(check["passed"], bool):
        raise ValueError("check passed must be boolean.")
    error = check["error"]
    if error is not None and not is_canonical_text(error, 512):
        raise ValueError("check error must be null or canonical text up to 512 characters.")


def _validate_posture_checks(value: Any) -> None:
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError("checks must be an array with at most 128 items.")
    for check in value:
        _validate_posture_check_fields(_validate_posture_check_shape(check))


def validate_posture(payload: Any) -> None:
    if not isinstance(payload, dict):
        raise ValueError("Posture payload must be a JSON object.")
    _validate_posture_shape(payload)
    _validate_identity_fields(payload)
    _validate_collection_time(payload["collected_at"])
    _validate_boolean_fields(payload)
    _validate_update_age(payload["days_since_last_update"])
    _validate_posture_context(payload)
    if "checks" in payload:
        _validate_posture_checks(payload["checks"])


class NonceStore:
    def __init__(
        self,
        ttl_seconds: int = MAX_CLOCK_SKEW_SECONDS,
        db_path: str | Path | None = None,
        *,
        storage_root: str | Path | None = None,
    ):
        self.ttl_seconds = ttl_seconds
        self._persistent = (
            SQLiteStateStore(db_path, storage_root=storage_root) if db_path else None
        )
        self._values: dict[str, float] = {}

    def reserve(self, nonce: str, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        if self._persistent is not None:
            return self._persistent.reserve_nonce(nonce, self.ttl_seconds, current)
        if nonce in self._values and self._values[nonce] > current:
            return False
        self._values[nonce] = current + self.ttl_seconds
        return True


class IngestionError(Exception):
    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


def authenticate_request(
    secret: bytes,
    authorization: str,
    timestamp: str,
    nonce: str,
    body: bytes,
    nonce_store: NonceStore,
    now: int | None = None,
) -> None:
    current = int(time.time() if now is None else now)
    try:
        request_time = int(timestamp)
    except ValueError as error:
        raise IngestionError("Invalid timestamp.", HTTPStatus.UNAUTHORIZED) from error
    if abs(current - request_time) > MAX_CLOCK_SKEW_SECONDS:
        raise IngestionError("Timestamp outside replay window.", HTTPStatus.UNAUTHORIZED)
    if not NONCE_PATTERN.fullmatch(nonce):
        raise IngestionError("Invalid nonce.", HTTPStatus.UNAUTHORIZED)
    try:
        _, supplied = parse_authorization(authorization)
    except ValueError as error:
        raise IngestionError(str(error), HTTPStatus.UNAUTHORIZED) from error
    expected = make_signature(secret, timestamp, nonce, body)
    if not hmac.compare_digest(supplied, expected):
        raise IngestionError("Invalid signature.", HTTPStatus.UNAUTHORIZED)
    if not nonce_store.reserve(nonce, now=float(current)):
        raise IngestionError("Replay detected.", HTTPStatus.UNAUTHORIZED)


def _fsync_directory(directory: Path) -> None:
    """Make a POSIX rename durable; Windows cannot open directories this way."""
    if not DIRECTORY_FSYNC_SUPPORTED:
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


class PostureHandler(BaseHTTPRequestHandler):
    server_version = "SentinelGRC/0.7"

    def _read_authenticated_body(self, required_scope: str) -> bytes:
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            raise IngestionError("Content-Type must be application/json.")
        length = int(self.headers.get("Content-Length", "0"))
        if length < 1 or length > MAX_BODY_BYTES:
            raise IngestionError(
                "Payload size is not allowed.", HTTPStatus.REQUEST_ENTITY_TOO_LARGE
            )
        body = self.rfile.read(length)
        if len(body) != length:
            raise IngestionError("Incomplete request body.")
        timestamp = self.headers.get("X-Sentinel-Timestamp", "")
        nonce = self.headers.get("X-Sentinel-Nonce", "")
        key_id, signature = parse_authorization(
            self.headers.get("Authorization", "")
        )
        secret = self.server.key_registry.resolve_secret(
            key_id, self.server.key_secrets
        )
        if secret is None:
            raise IngestionError("Unknown or revoked key.", HTTPStatus.UNAUTHORIZED)
        authenticate_request(
            secret,
            f"HMAC {key_id}:{signature}",
            timestamp,
            nonce,
            body,
            self.server.nonce_store,
        )
        if not self.server.key_registry.is_authorized(key_id, required_scope):
            raise IngestionError(
                "Key is not authorized for this route.", HTTPStatus.FORBIDDEN
            )
        return body

    def _persist_validated_body(
        self, body: bytes, response_fields: dict[str, str], output_dir: Path
    ) -> None:
        """Persist canonical evidence atomically into one record-aware inbox."""
        payload_hash = hashlib.sha256(body).hexdigest()
        evidence_id = payload_hash[:24]
        duplicate_id: str | None = None
        with self.server.publication_lock:
            existing_id = self.server.state_store.get_evidence_id(payload_hash)
            if existing_id:
                duplicate_id = existing_id
            else:
                self.server.state_store.begin_payload(payload_hash, evidence_id)
                destination = output_dir / f"{evidence_id}.json"
                temporary = output_dir / f".{evidence_id}.{secrets.token_hex(16)}.tmp"
                try:
                    with temporary.open("xb") as stream:
                        stream.write(body)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(temporary, destination)
                    _fsync_directory(output_dir)
                finally:
                    temporary.unlink(missing_ok=True)
                if not self.server.state_store.commit_payload(payload_hash, evidence_id):
                    committed_id = self.server.state_store.get_evidence_id(payload_hash)
                    if committed_id != evidence_id:
                        raise sqlite3.OperationalError(
                            "payload publication state was not committed"
                        )
        if duplicate_id is not None:
            self._send_json(HTTPStatus.ACCEPTED, {
                "status": "duplicate", "evidence_id": duplicate_id, **response_fields,
            })
            return
        self._send_json(HTTPStatus.ACCEPTED, {
            "status": "accepted", "evidence_id": evidence_id, **response_fields,
        })

    def _persist_posture(self, body: bytes) -> None:
        payload = json.loads(body.decode("utf-8"))
        validate_posture(payload)
        self._persist_validated_body(
            body, {"record_type": "posture"}, self.server.output_dir
        )

    def _persist_portfolio_record(
        self,
        body: bytes,
        record_type: str,
        identity_field: str,
        normalizer: PortfolioNormalizer,
    ) -> None:
        """Normalize source input before any file or state-store side effect."""
        source = json.loads(body.decode("utf-8"))
        normalized = normalizer(source)
        canonical = json.dumps(
            normalized, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        self._persist_validated_body(
            canonical,
            {"record_type": record_type, identity_field: normalized[identity_field]},
            self.server.portfolio_output_dirs[record_type],
        )

    def do_POST(self) -> None:  # noqa: N802
        portfolio_route = PORTFOLIO_ROUTES.get(self.path)
        if self.path != "/v1/posture" and portfolio_route is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        try:
            required_scope = (
                POSTURE_WRITE_SCOPE
                if portfolio_route is None
                else portfolio_route.required_scope
            )
            body = self._read_authenticated_body(required_scope)
            if portfolio_route is None:
                self._persist_posture(body)
            else:
                self._persist_portfolio_record(
                    body,
                    portfolio_route.record_type,
                    portfolio_route.identity_field,
                    portfolio_route.normalizer,
                )
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
        except IngestionError as error:
            self._send_json(error.status, {"error": str(error)})
        except ValueError as error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except (OSError, sqlite3.Error):
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "Evidence storage is unavailable."},
            )

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: HTTPStatus, payload: dict[str, str]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class IngestionServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        address: tuple[str, int],
        key_registry: AgentKeyRegistry,
        key_secrets: dict[str, str],
        output_dir: Path,
        portfolio_output_dirs: dict[str, Path],
        state_db: Path,
        runtime_root: Path,
    ):
        super().__init__(address, PostureHandler)
        try:
            self._initialize_runtime(
                key_registry, key_secrets, output_dir, portfolio_output_dirs,
                state_db, runtime_root,
            )
        except BaseException:
            self.server_close()
            raise

    def _initialize_runtime(
        self, key_registry: AgentKeyRegistry, key_secrets: dict[str, str],
        output_dir: Path, portfolio_output_dirs: dict[str, Path],
        state_db: Path, runtime_root: Path,
    ) -> None:
        """Initialize post-bind state before serve_forever accepts requests."""
        self.key_registry = key_registry
        self.key_secrets = key_secrets
        self.output_dir = output_dir
        self.portfolio_output_dirs = dict(portfolio_output_dirs)
        for directory in (self.output_dir, *self.portfolio_output_dirs.values()):
            directory.mkdir(parents=True, exist_ok=True)
        self.state_store = SQLiteStateStore(state_db, storage_root=runtime_root)
        self.publication_lock = threading.Lock()
        self.nonce_store = NonceStore(db_path=state_db, storage_root=runtime_root)
        # Self-heal any publication left in 'pending' by a crash on a prior
        # run before this server starts accepting new requests.
        #
        # grace_seconds=0 is deliberate and load-bearing, not an oversight:
        # the default RECONCILIATION_GRACE_SECONDS (300s) exists to avoid
        # racing a request that is genuinely still in flight right now -
        # but nothing can be in flight yet: the socket is bound, but
        # serve_forever has not begun accepting requests. Using the default
        # grace period here would silently reproduce the exact bug this
        # sweep exists to fix: a crash followed by an immediate restart
        # (well within 300s) would find its own orphaned record "too new"
        # and skip it, leaving it stuck exactly as if reconciliation had
        # never run at all.
        reconcile_pending_publications(
            self.state_store,
            [self.output_dir, *self.portfolio_output_dirs.values()],
            grace_seconds=0,
        )


def _runtime_environment() -> str:
    environment = os.environ.get("SENTINEL_ENV", "lab").strip().lower()
    if environment not in SUPPORTED_ENVIRONMENTS:
        raise SystemExit("SENTINEL_ENV must be lab, staging, or production.")
    return environment


def _resolve_ingestion_directories(
    args: argparse.Namespace, runtime_root: Path
) -> tuple[Path, dict[str, Path]]:
    output_dir = resolve_directory_under_root(
        args.output_dir,
        runtime_root,
        purpose="ingestion output directory",
        create=True,
    )
    portfolio_output_dirs: dict[str, Path] = {}
    for route in dict.fromkeys(PORTFOLIO_ROUTES.values()):
        argument_name = f"{route.record_type}_output_dir"
        portfolio_output_dirs[route.record_type] = resolve_directory_under_root(
            getattr(args, argument_name, route.default_output_dir),
            runtime_root,
            purpose=f"{route.record_type.replace('_', '-')} ingestion directory",
            create=True,
        )
    resolved = [output_dir, *portfolio_output_dirs.values()]
    if len(set(resolved)) != len(resolved):
        raise SystemExit("Posture and portfolio output directories must be distinct.")
    for index, directory in enumerate(resolved):
        for other in resolved[index + 1:]:
            if directory in other.parents or other in directory.parents:
                raise SystemExit(
                    "Posture and portfolio output directories must not be nested."
                )
    return output_dir, portfolio_output_dirs


def run_server(args: argparse.Namespace) -> int:
    environment = _runtime_environment()
    if args.allow_loopback_http and environment != "lab":
        raise SystemExit(
            "--allow-loopback-http is permitted only in SENTINEL_ENV=lab."
        )
    raw_keys = os.environ.get(args.keys_env)
    if not raw_keys:
        raise SystemExit(f"Environment variable {args.keys_env} is required.")
    try:
        key_secrets = json.loads(raw_keys)
    except json.JSONDecodeError as error:
        raise SystemExit(f"Environment variable {args.keys_env} must be a JSON object.") from error
    if not isinstance(key_secrets, dict):
        raise SystemExit(f"Environment variable {args.keys_env} must be a JSON object.")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit(
            "The lab ingestion server is loopback-only; use the production HTTPS adapter "
            "for network ingestion."
        )
    if bool(args.tls_cert) != bool(args.tls_key):
        raise SystemExit("TLS certificate and private key must be configured together.")
    runtime_root = configured_runtime_root()
    output_dir, portfolio_output_dirs = _resolve_ingestion_directories(args, runtime_root)
    state_db = resolve_sqlite_database_under_root(
        args.state_db,
        runtime_root,
        purpose="ingestion state database",
    )
    registry = AgentKeyRegistry(state_db, storage_root=runtime_root)
    server = IngestionServer(
        (args.host, args.port),
        registry,
        key_secrets,
        output_dir,
        portfolio_output_dirs,
        state_db,
        runtime_root,
    )
    if args.tls_cert and args.tls_key:
        certificate = resolve_existing_file_under_root(
            args.tls_cert, runtime_root, purpose="TLS certificate"
        )
        private_key = resolve_existing_file_under_root(
            args.tls_key, runtime_root, purpose="TLS private key"
        )
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_context.load_cert_chain(certfile=certificate, keyfile=private_key)
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        protocol = "https"
    elif args.allow_loopback_http and environment == "lab":
        protocol = "http"
    else:
        server.server_close()
        raise SystemExit(
            "TLS certificate and key are required unless lab-only "
            "--allow-loopback-http is explicitly set."
        )
    print(f"SentinelGRC ingestion listening on {protocol}://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _non_negative_int(raw: str) -> int:
    value = int(raw)
    if value < 0:
        raise argparse.ArgumentTypeError("--grace-seconds must not be negative")
    return value


def run_reconcile(args: argparse.Namespace) -> int:
    """Operator-triggerable sweep for a scheduled job (cron/systemd timer/etc).

    IngestionServer.__init__ already self-heals every 'pending' record on
    every server restart (with grace_seconds=0, since nothing can be
    in-flight yet), and scripts/pipeline_worker.py's process_inbox_once()
    self-heals the posture inbox on every poll cycle while it runs. This
    subcommand exists for the remaining gap: a long-running ingestion
    server that never restarts, or a portfolio (asset-context /
    remediation-ticket) directory that no recurring worker currently polls.
    Safe to run on a schedule; every run is idempotent.
    """
    runtime_root = configured_runtime_root()
    output_dir, portfolio_output_dirs = _resolve_ingestion_directories(args, runtime_root)
    state_db = resolve_sqlite_database_under_root(
        args.state_db, runtime_root, purpose="ingestion state database",
    )
    state_store = SQLiteStateStore(state_db, storage_root=runtime_root)
    reconciled = reconcile_pending_publications(
        state_store,
        [output_dir, *portfolio_output_dirs.values()],
        grace_seconds=args.grace_seconds,
    )
    print(json.dumps({"reconciled": reconciled, "count": len(reconciled)}, separators=(",", ":")))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelGRC authenticated per-agent ingestion.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--output-dir", default="evidence-inbox")
    common.add_argument(
        "--asset-context-output-dir", default=DEFAULT_ASSET_CONTEXT_DIR,
    )
    common.add_argument(
        "--remediation-ticket-output-dir", default=DEFAULT_REMEDIATION_TICKET_DIR,
    )
    common.add_argument("--state-db", default=DEFAULT_STATE_DB)

    serve = subparsers.add_parser("serve", parents=[common])
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=DEFAULT_INGESTION_PORT)
    serve.add_argument("--keys-env", default="SENTINELGRC_AGENT_KEYS_JSON")
    serve.add_argument("--tls-cert")
    serve.add_argument("--tls-key")
    serve.add_argument("--allow-loopback-http", action="store_true")

    reconcile = subparsers.add_parser(
        "reconcile",
        parents=[common],
        help="Self-heal publication records left 'pending' by a prior crash. "
        "Safe to run repeatedly; intended for a cron/systemd-timer schedule "
        "on long-running servers, in addition to the automatic sweep every "
        "server does at startup.",
    )
    reconcile.add_argument(
        "--grace-seconds", type=_non_negative_int, default=RECONCILIATION_GRACE_SECONDS,
    )

    args = parser.parse_args()
    if args.command == "reconcile":
        return run_reconcile(args)
    return run_server(args)


if __name__ == "__main__":
    raise SystemExit(main())
