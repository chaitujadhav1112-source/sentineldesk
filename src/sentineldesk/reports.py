"""Safe multi-format report rendering and atomic bundle writing for SentinelDesk."""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
import math
import os
import stat
from pathlib import Path
from typing import Any

from sentineldesk import __version__
from sentineldesk.fs_safe import (
    SafetyError,
    check_safe_path,
    ensure_distinct_output_dir,
    sanitize_csv_cell,
    sanitize_display,
    sanitize_md_cell,
    write_text_atomic,
)
from sentineldesk.models import Finding, ScanReport, report_to_dict

_VALID_VERDICTS = frozenset({"SAFE", "SUSPICIOUS", "HIGH_RISK"})
_VALID_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
_MAX_METADATA_ITEMS = 64
_MAX_METADATA_DEPTH = 4
_MAX_LIST_ITEMS = 50
_MAX_REPORT_FINDINGS = 2000
_MAX_ACTIONS = 100
_MAX_WARNINGS = 100
_GAUGE_RADIUS = 54.0
_GAUGE_CIRCUMFERENCE = 2.0 * math.pi * _GAUGE_RADIUS

_BUNDLE_FILENAMES: dict[str, str] = {
    "html": "sentineldesk_report.html",
    "json": "sentineldesk_report.json",
    "csv": "sentineldesk_report.csv",
    "md": "sentineldesk_report.md",
}

_REPORT_CSS = """
:root {
  color-scheme: dark;
  --bg: #0b1220;
  --surface: #111a2e;
  --surface-alt: #16213a;
  --border: #24324d;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --safe: #10b981;
  --safe-bg: #06392c;
  --suspicious: #f59e0b;
  --suspicious-bg: #452708;
  --high-risk: #f43f5e;
  --high-risk-bg: #4c1122;
  --unknown: #64748b;
  --unknown-bg: #1e293b;
  --critical: #fb7185;
  --critical-bg: #4c1122;
  --high: #f97316;
  --high-bg: #431a0a;
  --medium: #facc15;
  --medium-bg: #3f3108;
  --low: #38bdf8;
  --low-bg: #0c354c;
  --info: #94a3b8;
  --info-bg: #1e293b;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.5;
  font-size: 14px;
}
.container {
  max-width: 1200px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 20px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border);
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.brand-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: #172a46;
  border: 1px solid #2b456d;
  color: var(--accent);
  font-weight: 800;
  font-size: 15px;
}
.brand-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: 0.2px;
}
.brand-sub {
  margin: 0;
  color: var(--muted);
  font-size: 12px;
}
.pill-offline {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--accent);
  font-size: 12px;
  font-weight: 600;
}
.banner {
  display: grid;
  grid-template-columns: 156px 1fr;
  gap: 20px;
  align-items: center;
  border-radius: 14px;
  padding: 20px 24px;
  border: 1px solid var(--border);
  margin-bottom: 20px;
}
.banner-safe { background: var(--safe-bg); border-color: var(--safe); }
.banner-suspicious { background: var(--suspicious-bg); border-color: var(--suspicious); }
.banner-high_risk { background: var(--high-risk-bg); border-color: var(--high-risk); }
.banner-unknown { background: var(--unknown-bg); border-color: var(--unknown); }
.gauge-wrap {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}
.gauge-svg { width: 136px; height: 136px; }
.gauge-track { fill: none; stroke: #24324d; stroke-width: 11; }
.gauge-arc { fill: none; stroke-width: 11; stroke-linecap: round; }
.gauge-safe { stroke: var(--safe); }
.gauge-suspicious { stroke: var(--suspicious); }
.gauge-high_risk { stroke: var(--high-risk); }
.gauge-unknown { stroke: var(--unknown); }
.gauge-score {
  fill: var(--text);
  font-size: 30px;
  font-weight: 800;
  text-anchor: middle;
}
.gauge-label {
  fill: var(--muted);
  font-size: 11px;
  font-weight: 600;
  text-anchor: middle;
  letter-spacing: 0.6px;
}
.verdict-kicker {
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 1px;
  text-transform: uppercase;
  color: var(--muted);
  margin: 0 0 4px;
}
.verdict-title {
  margin: 0 0 6px;
  font-size: 30px;
  font-weight: 800;
  letter-spacing: 0.4px;
}
.verdict-safe { color: var(--safe); }
.verdict-suspicious { color: var(--suspicious); }
.verdict-high_risk { color: var(--high-risk); }
.verdict-unknown { color: var(--text); }
.verdict-target {
  margin: 0 0 10px;
  font-size: 15px;
  color: var(--text);
  word-break: break-all;
}
.verdict-summary {
  margin: 0;
  color: var(--text);
  font-size: 14px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
}
.kpi-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: var(--muted);
  margin-bottom: 4px;
}
.kpi-value {
  font-size: 15px;
  font-weight: 700;
  color: var(--text);
  word-break: break-all;
}
.mono {
  font-family: "Cascadia Code", "Fira Code", Consolas, "Liberation Mono", Menlo, monospace;
  font-size: 12.5px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 20px;
}
.card h2 {
  margin: 0 0 12px;
  font-size: 16px;
  font-weight: 700;
  color: var(--text);
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 10px 18px;
}
.meta-item {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
}
.meta-key {
  font-size: 11px;
  text-transform: uppercase;
  color: var(--muted);
  letter-spacing: 0.5px;
  margin-bottom: 2px;
}
.meta-val {
  font-size: 13px;
  color: var(--text);
  word-break: break-word;
  white-space: pre-wrap;
}
.table-wrap {
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
th {
  text-align: left;
  padding: 10px 10px;
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
td {
  padding: 10px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  word-break: break-word;
}
tr:last-child td { border-bottom: none; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.4px;
  white-space: nowrap;
}
.sev-critical { color: var(--critical); background: var(--critical-bg); border: 1px solid var(--critical); }
.sev-high { color: var(--high); background: var(--high-bg); border: 1px solid var(--high); }
.sev-medium { color: var(--medium); background: var(--medium-bg); border: 1px solid var(--medium); }
.sev-low { color: var(--low); background: var(--low-bg); border: 1px solid var(--low); }
.sev-info { color: var(--info); background: var(--info-bg); border: 1px solid var(--border); }
.finding-title { font-weight: 700; color: var(--text); margin-bottom: 4px; }
.finding-evidence {
  display: block;
  margin-top: 4px;
  padding: 5px 7px;
  border-radius: 6px;
  background: #0d1526;
  border: 1px solid var(--border);
  color: #cbd5e1;
  word-break: break-all;
}
.detail-label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--accent);
  letter-spacing: 0.4px;
  margin: 0 0 2px;
}
.detail-block { margin-bottom: 6px; }
.detail-block:last-child { margin-bottom: 0; }
.list-clean {
  margin: 0;
  padding-left: 20px;
}
.list-clean li { margin-bottom: 6px; }
.warn-box {
  background: #3b2a08;
  border: 1px solid #92600a;
  color: #fde68a;
  border-radius: 8px;
  padding: 10px 14px;
}
.empty-state {
  padding: 16px;
  border-radius: 8px;
  background: var(--safe-bg);
  border: 1px solid var(--safe);
  color: #a7f3d0;
  font-weight: 600;
}
.footer {
  margin-top: 24px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 12px;
}
@media (max-width: 720px) {
  .banner { grid-template-columns: 1fr; text-align: center; }
}
""".strip()

_REPORT_CSS_SHA256 = base64.b64encode(
    hashlib.sha256(_REPORT_CSS.encode("utf-8")).digest()
).decode("ascii")


def _safe_int(
    value: Any,
    *,
    default: int = 0,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Convert value to a bounded int, rejecting bool, NaN, and Inf."""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        num = value
    elif isinstance(value, float):
        if not math.isfinite(value):
            return default
        num = int(value)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return default
        try:
            num = int(raw)
        except ValueError:
            return default
    else:
        return default
    if min_val is not None and num < min_val:
        num = min_val
    if max_val is not None and num > max_val:
        num = max_val
    return num


_MAX_INT_BITS = 13_000


def _safe_str(value: Any, max_len: int = 240) -> str:
    """Convert any value safely to a sanitized display string."""
    if value is None:
        return ""
    if isinstance(value, float) and not math.isfinite(value):
        return "N/A"
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > _MAX_INT_BITS:
        return "[oversized int]"
    try:
        text = str(value)
    except ValueError:
        return "[oversized int]"
    return sanitize_display(text, max_len=max_len)


def _safe_esc(value: Any, max_len: int = 240) -> str:
    """Sanitize for display and HTML-escape with quotes enabled."""
    return html.escape(_safe_str(value, max_len=max_len), quote=True)


def _normalize_verdict(verdict: Any) -> tuple[str, str]:
    """Return (display_label, css_slug) for a report verdict."""
    raw = _safe_str(verdict, max_len=32).upper().strip()
    if raw in _VALID_VERDICTS:
        return raw, raw.lower()
    return (raw or "UNKNOWN"), "unknown"


def _normalize_severity(severity: Any) -> tuple[str, str]:
    """Return (display_label, css_slug) for a finding severity."""
    raw = _safe_str(severity, max_len=24).upper().strip()
    if raw in _VALID_SEVERITIES:
        return raw, raw.lower()
    return (raw or "INFO"), "info"


def _safe_findings(report: ScanReport) -> list[Finding]:
    """Return a bounded list of valid Finding-like records."""
    raw_findings = getattr(report, "findings", None)
    if not isinstance(raw_findings, (list, tuple)):
        return []
    result: list[Finding] = []
    for item in raw_findings[:_MAX_REPORT_FINDINGS]:
        if isinstance(item, Finding):
            result.append(item)
    return result


def _safe_str_list(value: Any, *, max_items: int, max_len: int = 240) -> list[str]:
    """Safely extract a bounded list of sanitized display strings."""
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for item in value[:max_items]:
        text = _safe_str(item, max_len=max_len)
        if text:
            out.append(text)
    return out


def _format_size(size_bytes: int) -> str:
    """Format byte size cleanly for non-expert readers without float overflow."""
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes <= 0:
        return "0 B"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KiB"
    mib_int = size_bytes // (1024 * 1024)
    if mib_int > 10**12:
        return ">1,000,000,000,000 MiB (oversized)"
    return f"{size_bytes / (1024 * 1024):.2f} MiB"


def _format_metadata_value(
    value: Any,
    *,
    depth: int = 0,
    _budget: list[int] | None = None,
) -> str:
    """Safely format nested metadata values without recursion, DAG blowup, or NaN leaks."""
    if _budget is None:
        _budget = [1_000]
    if _budget[0] <= 0 or depth >= _MAX_METADATA_DEPTH:
        return _safe_str("[truncated]", max_len=64)
    _budget[0] -= 1
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, int):
        if value.bit_length() > _MAX_INT_BITS:
            return "[oversized int]"
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "N/A"
        return f"{value:.4f}".rstrip("0").rstrip(".")
    if isinstance(value, str):
        return _safe_str(value, max_len=240)
    if isinstance(value, (list, tuple)):
        if not value:
            return "None"
        parts = [
            _format_metadata_value(item, depth=depth + 1, _budget=_budget)
            for item in value[:_MAX_LIST_ITEMS]
            if _budget[0] > 0
        ]
        suffix = f" (+{len(value) - len(parts)} more)" if len(value) > len(parts) else ""
        return (", ".join(parts) + suffix)[:1024]
    if isinstance(value, dict):
        if not value:
            return "None"
        pairs: list[str] = []
        for idx, (k, v) in enumerate(value.items()):
            if idx >= _MAX_LIST_ITEMS or _budget[0] <= 0:
                pairs.append(f"... (+{len(value) - idx} more)")
                break
            pairs.append(
                f"{_safe_str(k, max_len=64)}: {_format_metadata_value(v, depth=depth + 1, _budget=_budget)}"
            )
        return "; ".join(pairs)[:1024]
    return _safe_str(value, max_len=240)


def _render_svg_gauge(score: int, verdict_slug: str) -> str:
    """Build a pure inline SVG 0-100 risk gauge with zero JS and zero inline styles."""
    clamped = max(0, min(100, score))
    filled = _GAUGE_CIRCUMFERENCE * (clamped / 100.0)
    dash_array = f"{filled:.2f} {_GAUGE_CIRCUMFERENCE:.2f}"
    return (
        f'<svg class="gauge-svg" viewBox="0 0 136 136" role="img" '
        f'aria-label="Risk score {clamped} out of 100">'
        f'<circle class="gauge-track" cx="68" cy="68" r="{_GAUGE_RADIUS:.0f}" />'
        f'<circle class="gauge-arc gauge-{verdict_slug}" cx="68" cy="68" '
        f'r="{_GAUGE_RADIUS:.0f}" stroke-dasharray="{dash_array}" '
        f'transform="rotate(-90 68 68)" />'
        f'<text class="gauge-score" x="68" y="69">{clamped}</text>'
        f'<text class="gauge-label" x="68" y="88">RISK / 100</text>'
        f'</svg>'
    )


def _render_context_card(report: ScanReport) -> str:
    """Render an optional email/attachment/URL/file context card from metadata."""
    meta = getattr(report, "metadata", None)
    if not isinstance(meta, dict) or not meta:
        return ""

    scan_type = _safe_str(getattr(report, "scan_type", ""), max_len=32).lower()
    if scan_type == "email":
        heading = "Email & Attachment Context"
    elif scan_type == "url":
        heading = "URL / Link Inspection Context"
    else:
        heading = "File & Analysis Context"

    items: list[str] = []
    for idx, (key, value) in enumerate(meta.items()):
        if idx >= _MAX_METADATA_ITEMS:
            break
        label = _safe_esc(_safe_str(key, max_len=64).replace("_", " ").title(), max_len=64)
        formatted = html.escape(_format_metadata_value(value), quote=True)
        items.append(
            f'<div class="meta-item">'
            f'<div class="meta-key">{label}</div>'
            f'<div class="meta-val">{formatted}</div>'
            f'</div>'
        )
    if not items:
        return ""
    return (
        f'<section class="card">'
        f'<h2>{heading}</h2>'
        f'<div class="meta-grid">{"".join(items)}</div>'
        f'</section>'
    )


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings grouped by normalized severity."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        label, _ = _normalize_severity(f.severity)
        counts[label] = counts.get(label, 0) + 1
    return counts


def render_html_report(report: ScanReport) -> str:
    """Render a strict-CSP dark-slate HTML report with pure inline SVG and zero JS."""
    tool = _safe_esc(getattr(report, "tool", "SentinelDesk"), max_len=64)
    version = _safe_esc(getattr(report, "version", __version__), max_len=32)
    scan_type_raw = _safe_str(getattr(report, "scan_type", "unknown"), max_len=32)
    scan_type = html.escape(scan_type_raw.upper(), quote=True)
    target_name = _safe_esc(getattr(report, "target_name", "unknown"), max_len=240)
    target_sha256 = _safe_esc(getattr(report, "target_sha256", ""), max_len=128)
    target_size = _safe_int(getattr(report, "target_size", 0), default=0, min_val=0)
    risk_score = _safe_int(
        getattr(report, "risk_score", 0), default=0, min_val=0, max_val=100
    )
    verdict_label, verdict_slug = _normalize_verdict(getattr(report, "verdict", "UNKNOWN"))
    summary = _safe_esc(getattr(report, "summary", ""), max_len=1200)
    findings = _safe_findings(report)
    actions = _safe_str_list(
        getattr(report, "recommended_actions", []), max_items=_MAX_ACTIONS, max_len=300
    )
    warnings = _safe_str_list(
        getattr(report, "warnings", []), max_items=_MAX_WARNINGS, max_len=300
    )

    counts = _severity_counts(findings)
    counts_text = (
        f"Critical {counts['CRITICAL']} · High {counts['HIGH']} · "
        f"Medium {counts['MEDIUM']} · Low {counts['LOW']} · Info {counts['INFO']}"
    )

    csp_value = (
        f"default-src 'none'; style-src 'sha256-{_REPORT_CSS_SHA256}'; "
        "base-uri 'none'; form-action 'none'"
    )
    gauge_svg = _render_svg_gauge(risk_score, verdict_slug)

    sha_display = target_sha256 if target_sha256 else "N/A (URL-only)"
    size_display = _format_size(target_size) if target_size > 0 else "N/A"

    kpis_html = (
        '<section class="kpi-grid">'
        f'<div class="kpi-card"><div class="kpi-label">Scan Type</div>'
        f'<div class="kpi-value">{scan_type}</div></div>'
        f'<div class="kpi-card"><div class="kpi-label">Target Size</div>'
        f'<div class="kpi-value">{html.escape(size_display, quote=True)}</div></div>'
        f'<div class="kpi-card"><div class="kpi-label">Total Findings</div>'
        f'<div class="kpi-value">{len(findings)}</div></div>'
        f'<div class="kpi-card"><div class="kpi-label">Severity Breakdown</div>'
        f'<div class="kpi-value">{html.escape(counts_text, quote=True)}</div></div>'
        f'<div class="kpi-card"><div class="kpi-label">SHA-256 Digest</div>'
        f'<div class="kpi-value mono">{sha_display}</div></div>'
        '</section>'
    )

    context_html = _render_context_card(report)

    if findings:
        rows: list[str] = []
        for f in findings:
            fid = _safe_esc(f.id, max_len=32)
            sev_label, sev_slug = _normalize_severity(f.severity)
            cat = _safe_esc(f.category, max_len=32).upper()
            fscore = _safe_int(f.score, default=0, min_val=0, max_val=100)
            title = _safe_esc(f.title, max_len=160)
            evidence = _safe_esc(f.evidence, max_len=320)
            explanation = _safe_esc(f.explanation, max_len=480)
            recommendation = _safe_esc(f.recommendation, max_len=480)
            source = _safe_esc(f.source, max_len=160)
            rows.append(
                "<tr>"
                f'<td class="mono">{fid}</td>'
                f'<td><span class="badge sev-{sev_slug}">{html.escape(sev_label, quote=True)}</span></td>'
                f'<td class="mono">{cat}</td>'
                f'<td class="mono">{fscore}</td>'
                f'<td><div class="finding-title">{title}</div>'
                f'<code class="finding-evidence mono">{evidence}</code></td>'
                f'<td class="mono">{source}</td>'
                f'<td><div class="detail-block"><div class="detail-label">Why it matters</div>'
                f'{explanation}</div>'
                f'<div class="detail-block"><div class="detail-label">What to do</div>'
                f'{recommendation}</div></td>'
                "</tr>"
            )
        findings_html = (
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            "<th>ID</th><th>Severity</th><th>Category</th><th>Score</th>"
            "<th>Finding &amp; Evidence</th><th>Source</th>"
            "<th>Plain-English Guidance</th>"
            "</tr></thead>"
            f'<tbody>{"".join(rows)}</tbody>'
            "</table></div>"
        )
    else:
        findings_html = (
            '<div class="empty-state">'
            "No suspicious indicators were detected by offline static triage checks."
            "</div>"
        )

    actions_html = ""
    if actions:
        action_items = "".join(
            f"<li>{html.escape(act, quote=True)}</li>" for act in actions
        )
        actions_html = (
            '<section class="card">'
            "<h2>Recommended Next Steps</h2>"
            f'<ul class="list-clean">{action_items}</ul>'
            "</section>"
        )

    warnings_html = ""
    if warnings:
        warn_items = "".join(
            f"<li>{html.escape(w, quote=True)}</li>" for w in warnings
        )
        warnings_html = (
            '<section class="card">'
            "<h2>Analysis Warnings &amp; Limits</h2>"
            f'<div class="warn-box"><ul class="list-clean">{warn_items}</ul></div>'
            "</section>"
        )

    title_text = f"{tool} Report — {target_name} ({html.escape(verdict_label, quote=True)})"

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp_value}" />\n'
        f"<title>{title_text}</title>\n"
        f"<style>{_REPORT_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<main class="container">\n'
        '<header class="topbar">'
        '<div class="brand">'
        '<span class="brand-mark">SD</span>'
        f'<div><h1 class="brand-title">{tool} v{version}</h1>'
        '<p class="brand-sub">Chaitali Jadhav — Offline File &amp; Phishing Safety Report</p></div>'
        "</div>"
        '<span class="pill-offline">OFFLINE &amp; READ-ONLY</span>'
        "</header>\n"
        f'<section class="banner banner-{verdict_slug}">'
        f'<div class="gauge-wrap">{gauge_svg}</div>'
        "<div>"
        '<p class="verdict-kicker">Safety Verdict</p>'
        f'<h2 class="verdict-title verdict-{verdict_slug}">{html.escape(verdict_label, quote=True)}</h2>'
        f'<p class="verdict-target mono">Target: {target_name}</p>'
        f'<p class="verdict-summary">{summary}</p>'
        "</div>"
        "</section>\n"
        f"{kpis_html}\n"
        f"{context_html}\n"
        '<section class="card">'
        f"<h2>Findings ({len(findings)})</h2>"
        f"{findings_html}"
        "</section>\n"
        f"{actions_html}\n"
        f"{warnings_html}\n"
        '<footer class="footer">'
        f"Generated locally by {tool} v{version}. This is an automated static pre-check "
        "and triage aid — not a kernel antivirus replacement. Zero files were executed, "
        "zero data was uploaded, and zero remote URLs were fetched."
        "</footer>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def render_json_report(report: ScanReport) -> str:
    """Render report as strict JSON (allow_nan=False, indent=2)."""
    payload = report_to_dict(report)
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def render_csv_report(report: ScanReport) -> str:
    """Render findings as CSV with formula-injection neutralization on every cell."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\r\n")
    headers = [
        "ID",
        "Category",
        "Severity",
        "Score",
        "Title",
        "Source",
        "Evidence",
        "Explanation",
        "Recommendation",
        "Target",
        "ScanType",
        "Verdict",
        "RiskScore",
    ]
    writer.writerow([sanitize_csv_cell(col) for col in headers])

    target = getattr(report, "target_name", "")
    scan_type = getattr(report, "scan_type", "")
    verdict = getattr(report, "verdict", "")
    risk_score = _safe_int(
        getattr(report, "risk_score", 0), default=0, min_val=0, max_val=100
    )

    findings = _safe_findings(report)
    if not findings:
        writer.writerow(
            [
                sanitize_csv_cell(val)
                for val in [
                    "",
                    "summary",
                    "INFO",
                    0,
                    "No suspicious findings detected",
                    target,
                    "",
                    getattr(report, "summary", ""),
                    "",
                    target,
                    scan_type,
                    verdict,
                    risk_score,
                ]
            ]
        )
    else:
        for f in findings:
            fscore = _safe_int(f.score, default=0, min_val=0, max_val=100)
            row = [
                f.id,
                f.category,
                f.severity,
                fscore,
                f.title,
                f.source,
                f.evidence,
                f.explanation,
                f.recommendation,
                target,
                scan_type,
                verdict,
                risk_score,
            ]
            writer.writerow([sanitize_csv_cell(val) for val in row])

    return buf.getvalue()


def render_markdown_report(report: ScanReport) -> str:
    """Render report as sanitized Markdown suitable for tickets or docs."""
    tool = sanitize_md_cell(getattr(report, "tool", "SentinelDesk"))
    version = sanitize_md_cell(getattr(report, "version", __version__))
    scan_type = sanitize_md_cell(str(getattr(report, "scan_type", "")).upper())
    target_name = sanitize_md_cell(getattr(report, "target_name", ""))
    target_sha256 = sanitize_md_cell(getattr(report, "target_sha256", "") or "N/A")
    target_size = _safe_int(getattr(report, "target_size", 0), default=0, min_val=0)
    risk_score = _safe_int(
        getattr(report, "risk_score", 0), default=0, min_val=0, max_val=100
    )
    verdict_label, _ = _normalize_verdict(getattr(report, "verdict", "UNKNOWN"))
    verdict_md = sanitize_md_cell(verdict_label)
    summary = sanitize_md_cell(getattr(report, "summary", ""))

    lines: list[str] = [
        f"# {tool} v{version} — Safety Triage Report",
        "",
        f"**Verdict:** {verdict_md} ({risk_score}/100)",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Target | {target_name} |",
        f"| Scan Type | {scan_type} |",
        f"| Size | {sanitize_md_cell(_format_size(target_size) if target_size > 0 else 'N/A')} |",
        f"| SHA-256 | {target_sha256} |",
        f"| Risk Score | {risk_score}/100 |",
        f"| Verdict | {verdict_md} |",
        "",
        "## Plain-English Summary",
        "",
        summary,
        "",
    ]

    meta = getattr(report, "metadata", None)
    if isinstance(meta, dict) and meta:
        lines.extend(["## Context Metadata", "", "| Key | Value |", "| :--- | :--- |"])
        for idx, (k, v) in enumerate(meta.items()):
            if idx >= _MAX_METADATA_ITEMS:
                break
            lines.append(
                f"| {sanitize_md_cell(_safe_str(k, max_len=64).replace('_', ' ').title())} "
                f"| {sanitize_md_cell(_format_metadata_value(v))} |"
            )
        lines.append("")

    findings = _safe_findings(report)
    lines.extend([f"## Findings ({len(findings)})", ""])
    if findings:
        lines.extend(
            [
                "| ID | Severity | Category | Score | Title | Source | Evidence | Why It Matters | What To Do |",
                "| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in findings:
            fscore = _safe_int(f.score, default=0, min_val=0, max_val=100)
            lines.append(
                "| "
                + " | ".join(
                    [
                        sanitize_md_cell(f.id),
                        sanitize_md_cell(f.severity),
                        sanitize_md_cell(f.category),
                        sanitize_md_cell(fscore),
                        sanitize_md_cell(f.title),
                        sanitize_md_cell(f.source),
                        sanitize_md_cell(f.evidence),
                        sanitize_md_cell(f.explanation),
                        sanitize_md_cell(f.recommendation),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(
            ["No suspicious indicators were detected by offline static triage checks.", ""]
        )

    actions = _safe_str_list(
        getattr(report, "recommended_actions", []), max_items=_MAX_ACTIONS, max_len=300
    )
    if actions:
        lines.extend(["## Recommended Next Steps", ""])
        for act in actions:
            lines.append(f"- {sanitize_md_cell(act)}")
        lines.append("")

    warnings = _safe_str_list(
        getattr(report, "warnings", []), max_items=_MAX_WARNINGS, max_len=300
    )
    if warnings:
        lines.extend(["## Warnings & Limits", ""])
        for w in warnings:
            lines.append(f"- {sanitize_md_cell(w)}")
        lines.append("")

    lines.append(
        f"_Generated offline by {tool} v{version}. Static pre-check only — not a kernel antivirus replacement._"
    )
    lines.append("")
    return "\n".join(lines)


def _preflight_bundle_dest(
    dest: Path,
    *,
    resolved_source: Path | None,
    allow_overwrite: bool,
) -> None:
    """Verify a target bundle file is safe before any file in the bundle is written."""
    check_safe_path(dest)
    if resolved_source is not None:
        try:
            if dest.resolve(strict=False) == resolved_source:
                raise SafetyError(
                    f"Refusing to overwrite source input file: {sanitize_display(str(dest))}"
                )
        except OSError as exc:
            raise SafetyError(f"Failed to resolve destination path: {exc}") from exc

    if dest.is_symlink():
        raise SafetyError(
            f"Refusing to write through symlink: {sanitize_display(str(dest))}"
        )

    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SafetyError(f"Unable to inspect destination path: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise SafetyError(
            f"Refusing to write through symlink: {sanitize_display(str(dest))}"
        )
    if stat.S_ISDIR(st.st_mode):
        raise SafetyError(
            f"Destination path is a directory, not a file: {sanitize_display(str(dest))}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise SafetyError(
            f"Destination path is not a regular file: {sanitize_display(str(dest))}"
        )
    if not allow_overwrite:
        raise SafetyError(
            f"Report file already exists (use allow_overwrite=True to replace): "
            f"{sanitize_display(str(dest))}"
        )


def write_report_bundle(
    report: ScanReport,
    out_dir: Path,
    *,
    source_path: Path | None = None,
    allow_overwrite: bool = False,
) -> dict[str, Path]:
    """Pre-check all 4 report destinations and write HTML/JSON/CSV/MD atomically."""
    out_dir = Path(out_dir)
    if source_path is not None:
        source_path = Path(source_path)

    # Render all formats first so validation errors (e.g., NaN in JSON) fail before any IO.
    rendered: dict[str, str] = {
        "html": render_html_report(report),
        "json": render_json_report(report),
        "csv": render_csv_report(report),
        "md": render_markdown_report(report),
    }

    safe_out_dir = ensure_distinct_output_dir(source_path, out_dir)
    check_safe_path(safe_out_dir)

    if safe_out_dir.is_symlink():
        raise SafetyError(
            f"Output directory must not be a symlink: {sanitize_display(str(safe_out_dir))}"
        )
    if safe_out_dir.exists() and not safe_out_dir.is_dir():
        raise SafetyError(
            f"Output path exists and is not a directory: {sanitize_display(str(safe_out_dir))}"
        )

    resolved_source: Path | None = None
    if source_path is not None:
        try:
            resolved_source = source_path.resolve(strict=False)
        except OSError as exc:
            raise SafetyError(f"Unable to resolve source path: {exc}") from exc

    targets: dict[str, Path] = {
        key: safe_out_dir / filename for key, filename in _BUNDLE_FILENAMES.items()
    }

    # Pre-check ALL target files before creating the directory or writing any file.
    for dest in targets.values():
        _preflight_bundle_dest(
            dest,
            resolved_source=resolved_source,
            allow_overwrite=allow_overwrite,
        )

    safe_out_dir.mkdir(parents=True, exist_ok=True)
    check_safe_path(safe_out_dir)
    if not safe_out_dir.is_dir() or safe_out_dir.is_symlink():
        raise SafetyError(
            f"Output directory failed safety verification: {sanitize_display(str(safe_out_dir))}"
        )

    # Back up any pre-existing target files before overwriting so rollback restores them cleanly.
    backups: dict[str, bytes] = {}
    if allow_overwrite:
        for key, dest in targets.items():
            if dest.exists() and dest.is_file() and not dest.is_symlink():
                try:
                    backups[key] = dest.read_bytes()
                except OSError:
                    pass

    written: dict[str, Path] = {}
    try:
        for key, dest in targets.items():
            written[key] = write_text_atomic(
                dest,
                rendered[key],
                allow_overwrite=allow_overwrite,
                private_mode=0o600,
            )
    except BaseException:
        for key, created_path in written.items():
            try:
                if key in backups:
                    write_text_atomic(
                        created_path,
                        backups[key].decode("utf-8", errors="replace"),
                        allow_overwrite=True,
                        private_mode=0o600,
                    )
                else:
                    created_path.unlink(missing_ok=True)
            except (OSError, SafetyError):
                pass
        raise
    return written
