"""Immutable data models shared across SentinelDesk engines."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any

from sentineldesk.fs_safe import sanitize_display

VALID_CATEGORIES: frozenset[str] = frozenset(
    {"file", "hash", "pe", "script", "email", "url", "attachment"}
)
VALID_SEVERITIES: frozenset[str] = frozenset(
    {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
)
VALID_SCAN_TYPES: frozenset[str] = frozenset({"file", "email", "url", "lab"})
VALID_VERDICTS: frozenset[str] = frozenset({"SAFE", "SUSPICIOUS", "HIGH_RISK"})

_MAX_SERIALIZE_DEPTH: int = 16
_MAX_SERIALIZE_ITEMS: int = 512
_MAX_STRING_LEN: int = 4096
_MAX_INT_BITS: int = 13_000


def _safe_str_int(value: Any) -> str:
    """Convert arbitrary value/int to str safely without exceeding int-to-str digit limits."""
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > _MAX_INT_BITS:
        return "[oversized int]"
    try:
        return str(value)
    except ValueError:
        return "[oversized int]"


@dataclass(frozen=True)
class Finding:
    """Single immutable defensive triage finding."""

    id: str
    category: str
    severity: str
    score: int
    title: str
    evidence: str
    explanation: str
    recommendation: str
    source: str

    def __post_init__(self) -> None:
        if isinstance(self.score, bool) or not isinstance(self.score, int):
            raise TypeError("Finding.score must be an int (not bool)")
        clamped_score = max(0, min(100, self.score))
        object.__setattr__(self, "id", sanitize_display(self.id, max_len=32))
        object.__setattr__(self, "category", sanitize_display(self.category, max_len=32).lower())
        object.__setattr__(self, "severity", sanitize_display(self.severity, max_len=16).upper())
        object.__setattr__(self, "score", clamped_score)
        object.__setattr__(self, "title", sanitize_display(self.title, max_len=120))
        object.__setattr__(self, "evidence", sanitize_display(self.evidence, max_len=240))
        object.__setattr__(self, "explanation", sanitize_display(self.explanation, max_len=1000))
        object.__setattr__(
            self, "recommendation", sanitize_display(self.recommendation, max_len=500)
        )
        object.__setattr__(self, "source", sanitize_display(self.source, max_len=240))


@dataclass(frozen=True)
class ScanReport:
    """Immutable report produced by risk_engine.build_report."""

    tool: str
    version: str
    scan_type: str
    target_name: str
    target_sha256: str
    target_size: int
    risk_score: int
    verdict: str
    summary: str
    metadata: dict[str, Any]
    findings: list[Finding]
    recommended_actions: list[str]
    warnings: list[str]

    def __post_init__(self) -> None:
        if isinstance(self.risk_score, bool) or not isinstance(self.risk_score, int):
            raise TypeError("ScanReport.risk_score must be an int (not bool)")
        if isinstance(self.target_size, bool) or not isinstance(self.target_size, int):
            raise TypeError("ScanReport.target_size must be an int (not bool)")
        if self.target_size < 0:
            raise ValueError("ScanReport.target_size must be non-negative")
        object.__setattr__(self, "tool", sanitize_display(self.tool, max_len=64))
        object.__setattr__(self, "version", sanitize_display(self.version, max_len=32))
        object.__setattr__(self, "scan_type", sanitize_display(self.scan_type, max_len=32).lower())
        object.__setattr__(self, "target_name", sanitize_display(self.target_name, max_len=240))
        object.__setattr__(
            self, "target_sha256", sanitize_display(self.target_sha256, max_len=64).lower()
        )
        object.__setattr__(self, "risk_score", max(0, min(100, self.risk_score)))
        object.__setattr__(self, "verdict", sanitize_display(self.verdict, max_len=32).upper())
        object.__setattr__(self, "summary", sanitize_display(self.summary, max_len=1200))


_MAX_GLOBAL_NODES = 5_000


def _json_safe(
    value: Any,
    *,
    depth: int = 0,
    _budget: list[int] | None = None,
) -> Any:
    """Convert arbitrary values into strictly JSON-safe primitives with depth/size/node bounds."""
    if _budget is None:
        _budget = [_MAX_GLOBAL_NODES]
    if _budget[0] <= 0 or depth > _MAX_SERIALIZE_DEPTH:
        return "<truncated>"
    _budget[0] -= 1
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() > _MAX_INT_BITS:
            return "[oversized int]"
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return sanitize_display(value, max_len=_MAX_STRING_LEN)
    if isinstance(value, Path):
        return sanitize_display(str(value), max_len=_MAX_STRING_LEN)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        preview = raw[:64].hex()
        if len(raw) > 64:
            return f"{preview}... ({len(raw)} bytes)"
        return preview
    if isinstance(value, Finding):
        return {
            "id": value.id,
            "category": value.category,
            "severity": value.severity,
            "score": value.score,
            "title": value.title,
            "evidence": value.evidence,
            "explanation": value.explanation,
            "recommendation": value.recommendation,
            "source": value.source,
        }
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= _MAX_SERIALIZE_ITEMS or _budget[0] <= 0:
                break
            safe_key = sanitize_display(_safe_str_int(k), max_len=120)
            if safe_key in ("__proto__", "constructor", "prototype"):
                continue
            out[safe_key] = _json_safe(v, depth=depth + 1, _budget=_budget)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items: list[Any] = []
        for idx, item in enumerate(value):
            if idx >= _MAX_SERIALIZE_ITEMS or _budget[0] <= 0:
                break
            items.append(_json_safe(item, depth=depth + 1, _budget=_budget))
        return items
    return sanitize_display(_safe_str_int(value), max_len=_MAX_STRING_LEN)


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    """Serialize a ScanReport to a sanitized, strictly JSON-safe dictionary."""
    if not isinstance(report, ScanReport):
        raise TypeError("report must be a ScanReport instance")

    safe_findings = [
        {
            "id": f.id,
            "category": f.category,
            "severity": f.severity,
            "score": f.score,
            "title": f.title,
            "evidence": f.evidence,
            "explanation": f.explanation,
            "recommendation": f.recommendation,
            "source": f.source,
        }
        for f in report.findings
    ]

    return {
        "tool": report.tool,
        "version": report.version,
        "scan_type": report.scan_type,
        "target_name": report.target_name,
        "target_sha256": report.target_sha256,
        "target_size": (
            report.target_size
            if report.target_size.bit_length() <= _MAX_INT_BITS
            else "[oversized int]"
        ),
        "risk_score": report.risk_score,
        "verdict": report.verdict,
        "summary": report.summary,
        "metadata": _json_safe(report.metadata if isinstance(report.metadata, dict) else {}),
        "findings": safe_findings[:2000],
        "recommended_actions": [
            sanitize_display(_safe_str_int(a), max_len=500) for a in report.recommended_actions[:100]
        ],
        "warnings": [sanitize_display(_safe_str_int(w), max_len=500) for w in report.warnings[:100]],
    }
