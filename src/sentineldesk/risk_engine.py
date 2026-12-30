"""Risk aggregation, deduplication, scoring, and plain-English report builder."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from sentineldesk import __version__
from sentineldesk.fs_safe import sanitize_display
from sentineldesk.models import Finding, ScanReport

TOOL_NAME = "SentinelDesk"

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

SEVERITY_DEFAULT_WEIGHT: dict[str, int] = {
    "CRITICAL": 45,
    "HIGH": 28,
    "MEDIUM": 14,
    "LOW": 5,
    "INFO": 0,
}

VALID_CATEGORIES: frozenset[str] = frozenset(
    {"file", "hash", "pe", "script", "email", "url", "attachment"}
)
VALID_SCAN_TYPES: frozenset[str] = frozenset({"file", "email", "url", "lab"})

VERDICT_SUSPICIOUS_THRESHOLD = 25
VERDICT_HIGH_RISK_THRESHOLD = 60

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_INT_BITS = 13_000


def _safe_int_str(value: Any) -> str:
    """Convert value to str without raising ValueError on huge Python ints."""
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > _MAX_INT_BITS:
        return "[oversized int]"
    try:
        return str(value)
    except ValueError:
        return "[oversized int]"

_SCAN_TYPE_LABELS: dict[str, str] = {
    "file": "file",
    "email": "email message",
    "url": "URL",
    "lab": "synthetic lab item",
}

_VERDICT_EXPLANATIONS: dict[str, str] = {
    "SAFE": (
        "No obvious static red flags were detected offline. "
        "Note: offline triage cannot verify live domain reputation, hidden server redirects, or page content — "
        "use opt-in Online Check or VirusTotal before trusting unexpected links."
    ),
    "SUSPICIOUS": "Multiple warning signs warrant caution and manual verification before trusting it.",
    "HIGH_RISK": "Strong indicators of phishing or malicious behavior were detected. Treat this as dangerous.",
}


def _normalize_severity(severity: str) -> str:
    sev = str(severity or "INFO").strip().upper()
    return sev if sev in SEVERITY_ORDER else "INFO"


def _normalize_category(category: str) -> str:
    cat = str(category or "file").strip().lower()
    return cat if cat in VALID_CATEGORIES else "file"


def _normalize_score(raw_score: Any, severity: str) -> int:
    if isinstance(raw_score, bool) or not isinstance(raw_score, int):
        return SEVERITY_DEFAULT_WEIGHT.get(severity, 0)
    return max(0, min(100, raw_score))


def _normalize_sha256(value: str) -> str:
    if not isinstance(value, str):
        return ""
    candidate = value.strip()
    if _SHA256_RE.match(candidate):
        return candidate.lower()
    return ""


def _score_to_verdict(score: int) -> str:
    if score >= VERDICT_HIGH_RISK_THRESHOLD:
        return "HIGH_RISK"
    if score >= VERDICT_SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"
    return "SAFE"


def _sanitize_finding(finding: Finding) -> Finding:
    severity = _normalize_severity(finding.severity)
    category = _normalize_category(finding.category)
    score = _normalize_score(finding.score, severity)
    return Finding(
        id=finding.id,
        category=category,
        severity=severity,
        score=score,
        title=sanitize_display(str(finding.title), max_len=120),
        evidence=sanitize_display(str(finding.evidence), max_len=240),
        explanation=sanitize_display(str(finding.explanation), max_len=500),
        recommendation=sanitize_display(str(finding.recommendation), max_len=300),
        source=sanitize_display(str(finding.source), max_len=160),
    )


def _deduplicate_and_sort(findings: list[Finding]) -> list[Finding]:
    deduped: dict[tuple[str, str, str, str, str], Finding] = {}
    for raw in findings:
        raw_digest = hashlib.sha256(
            "\x00".join(
                (
                    _safe_int_str(raw.category),
                    _safe_int_str(raw.title),
                    _safe_int_str(raw.source),
                    _safe_int_str(raw.evidence),
                )
            ).encode("utf-8", errors="replace")
        ).hexdigest()[:16]
        item = _sanitize_finding(raw)
        key = (item.category, item.title, item.source, item.evidence, raw_digest)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = item
        else:
            existing_rank = (SEVERITY_ORDER[existing.severity], -existing.score)
            new_rank = (SEVERITY_ORDER[item.severity], -item.score)
            if new_rank < existing_rank:
                deduped[key] = item

    ordered = sorted(
        deduped.values(),
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            -f.score,
            f.category,
            f.title,
            f.source,
            f.evidence,
        ),
    )

    renumbered: list[Finding] = []
    for idx, f in enumerate(ordered, start=1):
        renumbered.append(
            Finding(
                id=f"SD-{idx:04d}",
                category=f.category,
                severity=f.severity,
                score=f.score,
                title=f.title,
                evidence=f.evidence,
                explanation=f.explanation,
                recommendation=f.recommendation,
                source=f.source,
            )
        )
    return renumbered


def _build_recommended_actions(findings: list[Finding], verdict: str) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()
    for f in findings:
        rec = f.recommendation.strip()
        if not rec:
            continue
        norm = rec.casefold()
        if norm not in seen:
            seen.add(norm)
            actions.append(rec)

    if not actions:
        if verdict == "SAFE":
            actions.append(
                "No obvious static red flags were found. Still avoid opening unexpected "
                "attachments or entering passwords from unsolicited links."
            )
        else:
            actions.append(
                "Avoid opening or interacting with this item until you confirm its origin "
                "through a separate trusted channel."
            )
    return actions


def _build_summary(
    scan_type: str,
    target_name: str,
    risk_score: int,
    verdict: str,
    findings: list[Finding],
    warnings: list[str],
) -> str:
    label = _SCAN_TYPE_LABELS.get(scan_type, "item")
    headline = (
        f"Offline static triage rated {label} '{target_name}' as {verdict} "
        f"(risk score {risk_score}/100). {_VERDICT_EXPLANATIONS[verdict]}"
    )

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    nonzero = [
        f"{counts[sev]} {sev.lower()}"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        if counts.get(sev, 0) > 0
    ]

    if nonzero:
        breakdown = f" Findings: {', '.join(nonzero)}."
        top = findings[0]
        highlight = f" Highest-priority issue: {top.title}."
    else:
        breakdown = " Findings: none."
        highlight = ""

    warn_note = (
        f" ({len(warnings)} analysis note{'s' if len(warnings) != 1 else ''} recorded.)"
        if warnings
        else ""
    )
    disclaimer = (
        " This is a static offline pre-check and does not replace real-time endpoint protection."
    )
    return f"{headline}{breakdown}{highlight}{warn_note}{disclaimer}"


def build_report(
    scan_type: str,
    target_name: str,
    target_sha256: str,
    target_size: int,
    findings: list[Finding],
    metadata: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> ScanReport:
    """Deduplicate findings, compute capped risk score and verdict, and build a ScanReport."""
    safe_scan_type = str(scan_type or "file").strip().lower()
    if safe_scan_type not in VALID_SCAN_TYPES:
        safe_scan_type = "file"

    safe_target_name = sanitize_display(
        _safe_int_str(target_name) if target_name else "unknown",
        max_len=240,
    )
    safe_sha256 = _normalize_sha256(target_sha256)
    safe_size = (
        target_size
        if isinstance(target_size, int) and not isinstance(target_size, bool) and target_size >= 0
        else 0
    )

    unique_findings = _deduplicate_and_sort(list(findings))
    risk_score = min(100, sum(f.score for f in unique_findings))
    # Enforce severity floor so CRITICAL/HIGH findings can never yield a SAFE verdict.
    if any(f.severity == "CRITICAL" for f in unique_findings):
        risk_score = max(risk_score, VERDICT_HIGH_RISK_THRESHOLD)
    elif any(f.severity == "HIGH" for f in unique_findings):
        risk_score = max(risk_score, VERDICT_SUSPICIOUS_THRESHOLD)
    verdict = _score_to_verdict(risk_score)

    if isinstance(warnings, str):
        raw_warnings: list[Any] = [warnings]
    elif warnings is None or isinstance(warnings, (bytes, bytearray, memoryview)):
        raw_warnings = []
    else:
        try:
            raw_warnings = list(warnings)[:100]
        except TypeError:
            raw_warnings = [str(warnings)]

    clean_warnings = [
        sanitize_display(txt, max_len=240)
        for w in raw_warnings
        if (txt := _safe_int_str(w)).strip()
    ]
    clean_metadata = dict(metadata) if isinstance(metadata, dict) else {}
    recommended_actions = _build_recommended_actions(unique_findings, verdict)
    summary = _build_summary(
        safe_scan_type,
        safe_target_name,
        risk_score,
        verdict,
        unique_findings,
        clean_warnings,
    )

    return ScanReport(
        tool=TOOL_NAME,
        version=__version__,
        scan_type=safe_scan_type,
        target_name=safe_target_name,
        target_sha256=safe_sha256,
        target_size=safe_size,
        risk_score=risk_score,
        verdict=verdict,
        summary=summary,
        metadata=clean_metadata,
        findings=unique_findings,
        recommended_actions=recommended_actions,
        warnings=clean_warnings,
    )
