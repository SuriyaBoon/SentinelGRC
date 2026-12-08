# SentinelGRC

Security observations, identity reviews, and incident evidence become traceable findings, role-separated approvals, hash-chained audit records, and accountable closure.

> **Positioning:** Pre-production enterprise security governance and assurance platform engineered as a fail-closed Python 3.12 modular monolith (non-root container runtime; not a certified ISMS or automatic endpoint/AD remediation tool).
>
> **Verified Repository Baseline:** **594 tests (`0` failures)** across unit, contract, PowerShell parser/sandbox, PostgreSQL integration (CI), container import-closure, `pip-audit`, and SonarCloud gates — with `0` root `.py` files and `0` import cycles (`scripts` -> `assurance` -> `sentinelgrc`).
>
> **Cloud & Production Verdict:** **`NO_GO_PENDING_LIVE_EVIDENCE`** — `0/8` live Azure acceptance gates credited. Live cloud execution remains paused (`BLOCKED_EXTERNAL`) pending an independent Azure cleanup guardian (Automation account update returned HTTP 400) and fresh budget/window approval (no PAYG).

## Start Here

| Document | What it covers |
| --- | --- |
| [Project status and remaining acceptance gates](docs/STATUS.md) | Authoritative separation of implemented code, local/CI evidence, `BLOCKED_EXTERNAL` Azure guardian state, and the 8 live acceptance gates. |
| [Local quickstart](docs/getting-started/local-demo.md) | Step-by-step Python 3.12 setup, posture assessment, end-to-end pipeline, replay validation, and bounded worker commands. |
| [Documentation index](docs/README.md) | Categorized map of architecture, operations, Azure runbooks, security decisions, and retained historical/synthetic evidence. |
| [Architecture and trust boundaries](docs/architecture/system-overview.md) | Finding state machine, separation-of-duties rules, HMAC ingestion, lease-fenced queues, and WORM audit/outbox flows. |
| [Connector contracts](docs/integrations/connector-contracts.md) | Source-pinned, fail-closed contracts for `LogWatcher`, `JML-Automation`, and `Mini-SOAR` offline bridges. |
| [Azure staging assurance plan](docs/azure/staging-assurance.md) | Four-track offline readiness (`READY_FOR_MANUAL_AZURE_STAGING`), threat model, incident runbooks, and live go/no-go criteria. |

## System Architecture & Container Trust Boundaries

External callers and read-only collectors stay outside the runtime image. Lab/edge ingestion runs through `scripts/`, while the production-shaped container packages only `sentinelgrc/` and PostgreSQL migrations under non-root UID/GID `10001:10001`.

```mermaid
flowchart TB
    subgraph External["External Callers and Collectors (outside container)"]
        Operators["Operators<br/>Analyst · Risk Owner · Approver"]
        UI["Static Web UI<br/>ui/app.js"]
        Agents["Read-Only Collectors<br/>PowerShell Posture and AD Review"]
    end

    subgraph Edge["Lab and Edge Ingestion Boundary (scripts/)"]
        Ingestion["Ingestion API and Pipeline Worker<br/>TLS 1.2+ · HMAC · Replay and Lease Queue"]
    end

    subgraph Container["Runtime Container (sentinelgrc/ · non-root 10001:10001)"]
        WSGI["WSGI Entry<br/>sentinelgrc.runtime_app"]
        HTTP["HTTP Adapter<br/>governance_http.py"]
        Auth["Auth Boundary<br/>OIDC JWKS · Lab API Keys"]
        API["Governance Dispatcher<br/>governance_api.py"]
        Core["GovernanceCore<br/>State Machine · SoD · Hash-Chained Events"]
        Reporting["Executive Reporting<br/>KPI and KRI Summary (reporting.py)"]
        DB["SQLite and PostgreSQL<br/>persistence.py · Checksummed Migrations"]
        EvStore["Evidence Store<br/>Content-Addressed SHA-256"]
        AuditW["Immutable Audit Worker<br/>audit_delivery · audit_worker · audit_archive"]
        Outbox["Transactional Outbox Worker<br/>outbox_delivery · outbox_worker"]
    end

    subgraph Cloud["Cloud Delivery Target (Staging IaC / Pre-Live)"]
        Azure["Azure Staging Targets<br/>Blob WORM Archive and Session Service Bus"]
    end

    Operators -->|"Bearer JWT / API Key"| WSGI
    UI -->|"GET /v1/governance/report"| WSGI
    Agents -->|"Signed JSON"| Ingestion
    Ingestion -->|"Idempotent Upsert"| Core
    WSGI --> HTTP
    HTTP -->|"Verify Actor"| Auth
    HTTP --> API
    API --> Core
    Core --> Reporting
    Core --> DB
    Core --> EvStore
    Core --> AuditW
    Core --> Outbox
    EvStore --> Azure
    AuditW --> Azure
    Outbox --> Azure
```

Core engineering guarantees:

- **Strict Separation of Duties & Fail-Closed Auth:** Actors are derived exclusively on the server (caller-supplied actor fields fail closed); risk owners cannot self-approve, and implementers or evidence submitters cannot self-verify.
- **Acyclic Package Isolation (`0` Cycles, `0` Root `.py` Files):** Unidirectional dependency flow `scripts/` -> `assurance/` -> `sentinelgrc/`, enforced by `docker_image_manifest.txt`, `tests/test_repository_layout.py`, and `tests/test_production_image_closure.py`.
- **Tamper-Evident Durability & Crash Replay:** Per-finding SHA-256 hash-chained `governance_events`, transactional `governance_outbox` and `audit_exports`, lease-fenced workers, and hard-blocked `SENTINEL_ENV=production` startup until live controls are evidenced.

## Connected Security Ecosystem (3 Upstream GitHub Repositories)

SentinelGRC acts as the central **Governance & Evidence Sink** across a 4-repository security portfolio. Each upstream tool crosses a dedicated, read-only, fail-closed validator or bridge with **zero runtime code imports**, ensuring upstream changes never break SentinelGRC's runtime or CI.

```mermaid
flowchart LR
    LW["LogWatcher<br/>Windows Security Alerting"] --> LWV["scripts.staging_logwatcher<br/>security_alert.v1 Schema Validator"]
    JML["JML-Automation<br/>Joiner-Mover-Leaver IAM"] --> JBV["scripts.bridge_jml<br/>Read-Only SQLite (?mode=ro)"]
    MSOAR["Mini-SOAR<br/>Simulated Incident Response"] --> MBV["scripts.bridge_minisoar<br/>Pinned SHA-256 Bundle Verifier"]
    LWV --> GC["SentinelGRC GovernanceCore<br/>Idempotent Findings and Hash-Chained Audit"]
    JBV --> GC
    MBV --> GC
```

| Upstream Repository | Intake CLI & Module | Artifact Boundary | Fail-Closed Trust Rules |
| --- | --- | --- | --- |
| [SuriyaBoon/LogWatcher](https://github.com/SuriyaBoon/LogWatcher) | `python -m scripts.staging_logwatcher` (`sentinelgrc.security_alert_contract`) | `security_alert.v1` JSONL | Strict JSON Schema, UTC RFC3339 normalization, event-code/kind binding, and idempotent finding upsert (`0` duplicates on replay). |
| [SuriyaBoon/JML-Automation](https://github.com/SuriyaBoon/JML-Automation) | `python -m scripts.bridge_jml` (`sentinelgrc.jml_connector`) | SQLite database (`?mode=ro`) | Opens source DB strictly read-only; imports only `closed` requests with `passed` verification where verifier differs from both requester and executor. |
| [SuriyaBoon/Mini-SOAR](https://github.com/SuriyaBoon/Mini-SOAR) | `python -m scripts.bridge_minisoar` (`sentinelgrc.minisoar_connector`) | `synthetic-lab` evidence bundle | Requires externally pinned `--expected-manifest-sha256` over `SHA256SUMS.txt`, cross-record identity match (`alert.json`, `finding.json`, `verification.json`), and an independent verifier. |

See [Connector contracts](docs/integrations/connector-contracts.md) for audited upstream commits and [Ecosystem reference designs](docs/reference/portfolio/README.md) for simulation-bounded design blueprints.

## Repository Map & Local Verification

| Location | Contents |
| --- | --- |
| `sentinelgrc/` | Core runtime, governance state machine, persistence, auth, and contract package (42 modules) |
| `assurance/` | Offline, hermetic, and staging assurance package (8 modules) |
| `scripts/` | CLI entry points, bounded workers, offline bridges, and evidence collectors (19 files) |
| `tests/` | Unit, contract, PowerShell, container-policy, and PostgreSQL integration suites (61 modules, 594 tests) |
| `agent/` | Read-only Windows security posture and Active Directory PowerShell collectors (2 files) |
| `migrations/` | Ordered, checksummed SQLite and PostgreSQL schema migrations (forward-only) |
| `config/`, `schemas/`, `fixtures/` | Non-secret assurance policy, JSON Schemas, security decision registry, and parser fixtures |
| `infra/azure/` | Reviewed Bicep templates for private Container Apps, PostgreSQL, Key Vault, Blob, and Service Bus |
| `ui/` | Static executive dashboard shell (`GET /v1/governance/report`) |
| `docs/` | Categorized architecture, operations, Azure runbooks, status, and retained evidence |
| `.github/workflows/` | Automated Windows/Linux/PostgreSQL/SonarCloud CI and manual staging image qualification |

### Verify Locally

```powershell
python -m pip install --only-binary :all: --require-hashes --requirement requirements-hashed.txt
python -m pip install --only-binary :all: --require-hashes --requirement requirements-assessment-hashed.txt
python -B -m unittest discover -v -p "test_*.py"
python -B -m scripts.staging_assurance --policy config/staging-assurance.example.json --alerts docs/evidence/staging-readiness/logwatcher-security-alert.v1.jsonl
```

## Scope, Provenance & Release Governance

- **Historical Provenance:** Retained baseline snapshots (`3bdfc88` PR #153 and `d20020d` PR #154) remain documented alongside the current package-organized `594`-test baseline; historical staging artifacts carry their original source-commit boundary and grant no current live-gate credit.
- **Fail-Closed Cloud Boundary:** Passing local and CI checks yields `READY_FOR_MANUAL_AZURE_STAGING` offline only. Reaching production requires clearing the external Azure cleanup-guardian blocker, evidencing all 8 live Azure gates (`docs/STATUS.md`), locking WORM audit retention, completing a bounded pilot, and recording an explicit human `GO`.
- **Repository Hygiene:** Generated databases, secrets, caches, `.archify/` outputs, and `runtime/` artifacts are excluded from Git.
