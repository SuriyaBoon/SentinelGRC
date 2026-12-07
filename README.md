# SentinelGRC

Security observations become traceable findings, governed remediation, verified evidence and accountable closure.

**Status: local demonstration delivered (evidence snapshot 2026-09-15; local test baseline refreshed 2026-11-24); Azure acceptance blocked.**
**Production verdict: `NO_GO_PENDING_LIVE_EVIDENCE`.**

SentinelGRC is a pre-production enterprise security governance and assurance platform engineered as a fail-closed Python modular monolith. It is not a live production deployment, certified ISMS, or automatic endpoint remediation system.

## Start here

- [Project status and remaining acceptance gates](docs/STATUS.md)
- [Local quickstart](docs/getting-started/local-demo.md)
- [Documentation index](docs/README.md)
- [Architecture and trust boundaries](docs/architecture/system-overview.md)
- [Connector contracts](docs/integrations/connector-contracts.md)

## Current evidence

The inspected evidence baseline remains `3bdfc881d0f0e8d4a2c22f827816bb328fe69514` (merged PR #153); the current repository HEAD is `d20020d4e7c3697990ae8b3dc91a88b08048621c` (merged PR #154).
On 2026-11-24 a local Python 3.12.16 run on that HEAD completed 579 tests: 569 non-skipped and 10 skipped (Postgres integration modules only, `SENTINEL_TEST_POSTGRES_URL` unset), with no failures in 97.237s.
The earlier 2026-09-15 packaged-source baseline recorded 576 tests: 555 non-skipped and 21 skipped.
The synthetic lifecycle, replay, local outbox and bounded load/soak demonstration passed.
The current package-organized tree (`sentinelgrc/` + `assurance/`, zero root `.py` files) verifies on Python 3.12 with 584+ tests and 0 failures, alongside green Windows/Linux container, PostgreSQL, `pip-audit` and SonarCloud CI runs.
These are local test results, not CI approval of subsequent changes or Azure production evidence, and the live cloud gates remain `0/8` (`NO_GO_PENDING_LIVE_EVIDENCE`).

The independent Azure cleanup guardian remains blocked after an Automation account update returned HTTP 400.
It is a tracked external blocker, not a reason to repeat deployments, weaken cleanup requirements or claim a pass.
New Azure execution is paused pending safe cleanup protection and fresh budget/time approval. No PAYG.

## Repository map

| Location | Responsibility |
| --- | --- |
| `sentinelgrc/` | Runtime, domain, persistence, and contract package |
| `assurance/` | Offline, hermetic, and staging assurance package |
| `scripts/` | CLI entry points, bounded workers and evidence collectors |
| `tests/` | Unit, regression and optional integration suites |
| `agent/` | Read-only Windows/AD collectors |
| `config/`, `schemas/`, `fixtures/` | Non-secret policy, contracts and test fixtures |
| `migrations/` | Ordered SQLite/PostgreSQL migrations; never delete to roll back |
| `infra/azure/` | Reviewed infrastructure templates, not deployment permission |
| `ui/` | Static workflow interface |
| `docs/` | Categorized guides, status and retained evidence |
| `.github/` | CI and explicitly dispatched image qualification/publication |

Root JSON examples and policy inputs remain in place because documented commands and runtime defaults use them.
Runtime modules live in the `sentinelgrc/` package and assurance modules live in the `assurance/` package.
Generated databases, secrets, caches and `runtime/` outputs are excluded from Git.
Adjacent upstream repositories and local worker/task artifacts do not belong in this repository.

## Verify locally

Use Python 3.12 and the hash-locked dependencies described in the quickstart.

```powershell
python -m unittest discover -v
python -m scripts.staging_assurance --policy config/staging-assurance.example.json --alerts docs/evidence/staging-readiness/logwatcher-security-alert.v1.jsonl
```

Skipped tests grant no integration credit. PostgreSQL, Docker, Bicep and cloud checks have distinct prerequisites.
See [status](docs/STATUS.md) for the exact separation of implemented code, local evidence, historical CI and unverified live controls.

## Scope and safety

SentinelGRC governs findings, risks, approvals, evidence and closure.
LogWatcher, JML and Mini-SOAR are separately bounded inputs; their reference designs are documented as
[ecosystem reference designs](docs/reference/portfolio/README.md), not additional SentinelGRC product commitments.

No production launch, new cloud budget, automatic deployment or merge is authorized by this README.
Historical evidence is retained with its original revision boundary.

