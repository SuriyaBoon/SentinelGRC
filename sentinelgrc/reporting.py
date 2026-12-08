"""Executive KPI/KRI reporting over normalized governance findings."""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, timezone
from typing import Any

_TERMINAL_STATUSES = frozenset({"closed", "verified", "accepted"})


def _is_overdue(item: dict[str, Any], now: datetime) -> bool:
    due_date = item.get("due_date")
    if not due_date:
        return False
    try:
        overdue = date.fromisoformat(str(due_date)) < now.date()
    except ValueError:
        overdue = str(due_date) < now.date().isoformat()
    return overdue and _is_open_finding(item)


def _is_open_finding(item: dict[str, Any]) -> bool:
    return item.get("status") not in _TERMINAL_STATUSES


def _compute_kri(findings: list[dict[str, Any]]) -> dict[str, int]:
    open_findings = [item for item in findings if _is_open_finding(item)]
    return {
        "critical_open_findings": sum(
            1
            for item in open_findings
            if str(item.get("severity", "")).lower() == "critical"
        ),
        "high_risk_open_findings": sum(
            1
            for item in open_findings
            if str(item.get("severity", "")).lower() in {"critical", "high"}
        ),
    }


def build_executive_report(
    findings: list[dict[str, Any]],
    *,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    now = generated_at or datetime.now(timezone.utc)
    statuses = Counter(str(item.get("status", "open")) for item in findings)
    severities = Counter(str(item.get("severity", "unknown")).lower() for item in findings)
    domains = Counter(str(item.get("domain", "security")) for item in findings)
    overdue = [item for item in findings if _is_overdue(item, now)]
    verification_failed = sum(
        1 for item in findings if item.get("verification_result") == "failed"
    )
    total = len(findings)
    closed = sum(statuses.get(status, 0) for status in _TERMINAL_STATUSES)
    kri = _compute_kri(findings)
    return {
        "schema_version": "1.0",
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "scope": "enterprise_governance",
        "kpi": {
            "total_findings": total,
            "closure_rate": round(closed / total, 4) if total else 0.0,
            "overdue_findings": len(overdue),
            "verification_failure_count": verification_failed,
        },
        "kri": kri,
        "by_status": dict(statuses),
        "by_severity": dict(severities),
        "by_domain": dict(domains),
        "overdue_finding_ids": [str(item["finding_id"]) for item in overdue],
    }
