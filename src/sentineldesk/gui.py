"""Dark-slate offline Tkinter desktop GUI for SentinelDesk."""

from __future__ import annotations

import json
import math
import os
import queue
import re
import stat
import threading
import webbrowser
from datetime import datetime
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    _TK_IMPORT_ERROR: Exception | None = None
except ImportError as _exc:  # Headless Linux / Python builds without libtk
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    _TK_IMPORT_ERROR = _exc
from typing import Any

from sentineldesk import __version__
from sentineldesk.file_scanner import scan_file_path
from sentineldesk.fs_safe import (
    SafetyError,
    check_safe_path,
    ensure_distinct_output_dir,
    read_regular_bytes,
    sanitize_display,
)
from sentineldesk.lab import generate_synthetic_lab
from sentineldesk.models import Finding, ScanReport
from sentineldesk.phish_scanner import scan_email_path
from sentineldesk.reports import write_report_bundle
from sentineldesk.risk_engine import build_report
from sentineldesk.url_scanner import scan_url

_MAX_JSON_REPORT_BYTES = 16 * 1024 * 1024
_MAX_URL_LEN = 2048

# Dark-slate palette matching reports.py
_BG = "#0b1220"
_SURFACE = "#111a2e"
_SURFACE_ALT = "#17233b"
_BORDER = "#263552"
_TEXT = "#e2e8f0"
_MUTED = "#94a3b8"
_ACCENT = "#38bdf8"
_ACCENT_DARK = "#0c354c"
_BTN_PRIMARY = "#0284c7"
_BTN_PRIMARY_ACTIVE = "#0369a1"
_BTN_SECONDARY = "#1e293b"
_BTN_SECONDARY_ACTIVE = "#334155"

_VERDICT_COLORS: dict[str, tuple[str, str]] = {
    "SAFE": ("#10b981", "#06392c"),
    "SUSPICIOUS": ("#f59e0b", "#452708"),
    "HIGH_RISK": ("#f43f5e", "#4c1122"),
}
_SEV_TAG_COLORS: dict[str, tuple[str, str]] = {
    "CRITICAL": ("#fda4af", "#4c1122"),
    "HIGH": ("#fdba74", "#431a0a"),
    "MEDIUM": ("#fde047", "#3f3108"),
    "LOW": ("#7dd3fc", "#0c354c"),
    "INFO": ("#cbd5e1", "#16213a"),
}


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON numeric constant: {value}")


def _reject_non_finite_float(value: str) -> float:
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"Non-finite floating-point value in JSON report: {sanitize_display(value)}")
    return num


def _strict_int(value: Any, *, field: str, min_val: int = 0, max_val: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Expected integer for '{field}'")
    if value < min_val:
        raise ValueError(f"Field '{field}' must be >= {min_val}")
    if max_val is not None and value > max_val:
        raise ValueError(f"Field '{field}' must be <= {max_val}")
    return value


def _strict_str(value: Any, *, field: str, max_len: int = 2000) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Expected string for '{field}'")
    return sanitize_display(value, max_len=max_len)


_VT_URL_RE = re.compile(r"^/gui/(?:url|file)/[A-Za-z0-9_-]{1,2048}$")
_VALID_SCAN_TYPES: frozenset[str] = frozenset({"file", "email", "url", "lab"})
_VALID_CATEGORIES: frozenset[str] = frozenset({"file", "hash", "pe", "script", "email", "url", "attachment"})
_VALID_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PROTO_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})


def _validate_vt_lookup_url(raw: str) -> str | None:
    """Strictly validate a VirusTotal lookup URL before passing to webbrowser.open."""
    if not isinstance(raw, str) or not raw or len(raw) > 2048:
        return None
    if any(ord(ch) < 33 or ord(ch) > 126 or ch in "\"'\\<>" for ch in raw):
        return None
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or parsed.hostname != "www.virustotal.com"
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not _VT_URL_RE.match(parsed.path or "")
    ):
        return None
    return f"https://www.virustotal.com{parsed.path}"


def _bound_metadata(val: Any, *, depth: int = 0, _budget: list[int] | None = None) -> Any:
    if _budget is None:
        _budget = [2_000]
    if _budget[0] <= 0 or depth > 8:
        return "<truncated>"
    _budget[0] -= 1
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(val.items()):
            if idx >= 200 or _budget[0] <= 0:
                break
            ks = str(k)
            if ks in _PROTO_KEYS:
                continue
            out[sanitize_display(ks, max_len=120)] = _bound_metadata(v, depth=depth + 1, _budget=_budget)
        return out
    if isinstance(val, list):
        return [_bound_metadata(item, depth=depth + 1, _budget=_budget) for item in val[:200] if _budget[0] > 0]
    if isinstance(val, str):
        return sanitize_display(val, max_len=1024)
    return val


def _check_json_nesting_depth(text: str, max_depth: int = 64) -> None:
    """Reject JSON documents nested deeper than max_depth before parsing."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "[" or ch == "{":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"Invalid or deeply nested JSON report: nesting depth exceeds {max_depth}"
                )
        elif ch == "]" or ch == "}":
            depth = max(0, depth - 1)


def _load_report_json(path: Path) -> ScanReport:
    """Safely load and validate a SentinelDesk JSON report file."""
    check_safe_path(path)
    raw_bytes = read_regular_bytes(path, max_bytes=_MAX_JSON_REPORT_BYTES)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"JSON report is not valid UTF-8: {exc}") from exc

    _check_json_nesting_depth(text)
    try:
        data = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_reject_non_finite_float,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid or deeply nested JSON report: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON report root must be an object.")

    for req_key in ("verdict", "risk_score", "findings"):
        if req_key not in data:
            raise ValueError(f"JSON report missing required field '{req_key}'.")

    findings_raw = data.get("findings")
    if not isinstance(findings_raw, list):
        raise ValueError("Field 'findings' must be a list.")
    if len(findings_raw) > 2000:
        raise ValueError("Field 'findings' exceeds maximum allowed count (2000).")

    findings: list[Finding] = []
    for item in findings_raw:
        if not isinstance(item, dict):
            raise ValueError("Each finding entry must be an object.")
        cat = _strict_str(item.get("category", "file"), field="finding.category", max_len=32).lower()
        if cat not in _VALID_CATEGORIES:
            raise ValueError(f"Unsupported finding category: {cat}")
        sev = _strict_str(item.get("severity", "INFO"), field="finding.severity", max_len=24).upper()
        if sev not in _VALID_SEVERITIES:
            raise ValueError(f"Unsupported finding severity: {sev}")
        findings.append(
            Finding(
                id=_strict_str(item.get("id", ""), field="finding.id", max_len=32),
                category=cat,
                severity=sev,
                score=_strict_int(item.get("score", 0), field="finding.score", min_val=0, max_val=100),
                title=_strict_str(item.get("title", ""), field="finding.title", max_len=160),
                evidence=_strict_str(item.get("evidence", ""), field="finding.evidence", max_len=320),
                explanation=_strict_str(item.get("explanation", ""), field="finding.explanation", max_len=480),
                recommendation=_strict_str(
                    item.get("recommendation", ""), field="finding.recommendation", max_len=480
                ),
                source=_strict_str(item.get("source", ""), field="finding.source", max_len=160),
            )
        )

    metadata_raw = data.get("metadata", {})
    if not isinstance(metadata_raw, dict):
        raise ValueError("Field 'metadata' must be an object.")
    metadata = _bound_metadata(metadata_raw)

    actions_raw = data.get("recommended_actions", [])
    if not isinstance(actions_raw, list) or len(actions_raw) > 100:
        raise ValueError("Field 'recommended_actions' must be a list (max 100).")
    actions = [_strict_str(x, field="recommended_actions[]", max_len=320) for x in actions_raw]

    warnings_raw = data.get("warnings", [])
    if not isinstance(warnings_raw, list) or len(warnings_raw) > 100:
        raise ValueError("Field 'warnings' must be a list (max 100).")
    warnings = [_strict_str(x, field="warnings[]", max_len=320) for x in warnings_raw]

    verdict = _strict_str(data.get("verdict"), field="verdict", max_len=32).upper()
    if verdict not in _VERDICT_COLORS:
        raise ValueError(f"Unsupported verdict value: {verdict}")

    scan_type = _strict_str(data.get("scan_type", "file"), field="scan_type", max_len=32).lower()
    if scan_type not in _VALID_SCAN_TYPES:
        raise ValueError(f"Unsupported scan_type value: {scan_type}")

    sha256_val = _strict_str(data.get("target_sha256", ""), field="target_sha256", max_len=128)
    if sha256_val and not _SHA256_HEX_RE.match(sha256_val):
        raise ValueError("Field 'target_sha256' must be empty or a 64-character hex digest.")

    risk_score = _strict_int(data.get("risk_score"), field="risk_score", min_val=0, max_val=100)
    expected_verdict = "HIGH_RISK" if risk_score >= 60 else ("SUSPICIOUS" if risk_score >= 25 else "SAFE")
    if verdict != expected_verdict:
        raise ValueError(f"Inconsistent verdict '{verdict}' for risk_score {risk_score}.")
    target_size = _strict_int(data.get("target_size", 0), field="target_size", min_val=0, max_val=10**15)

    return ScanReport(
        tool=_strict_str(data.get("tool", "SentinelDesk"), field="tool", max_len=64),
        version=_strict_str(data.get("version", __version__), field="version", max_len=32),
        scan_type=scan_type,
        target_name=_strict_str(data.get("target_name", "unknown"), field="target_name", max_len=240),
        target_sha256=sha256_val,
        target_size=target_size,
        risk_score=risk_score,
        verdict=verdict,
        summary=_strict_str(data.get("summary", ""), field="summary", max_len=1200),
        metadata=metadata,
        findings=findings,
        recommended_actions=actions,
        warnings=warnings,
    )


def _verify_safe_html_report(html_path: Path, report_dir: Path) -> Path:
    """Verify html_path is a regular .html file strictly inside report_dir."""
    check_safe_path(report_dir)
    check_safe_path(html_path)

    if html_path.is_symlink() or report_dir.is_symlink():
        raise SafetyError("Refusing to open a symlinked report path.")
    if html_path.suffix.lower() != ".html":
        raise SafetyError("Report path does not have an .html extension.")

    try:
        st = os.lstat(html_path)
    except OSError as exc:
        raise SafetyError(f"HTML report is unavailable: {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise SafetyError("HTML report path is not a regular file.")

    resolved_dir = report_dir.resolve(strict=True)
    resolved_html = html_path.resolve(strict=True)
    try:
        resolved_html.relative_to(resolved_dir)
    except ValueError as exc:
        raise SafetyError("HTML report escapes the selected report directory.") from exc
    return resolved_html


class SentinelDeskApp:
    """Main dark-slate Tkinter controller for SentinelDesk."""

    def __init__(self, root: tk.Tk, *, preload_report: Path | None = None) -> None:
        self.root = root
        self.root.title(f"SentinelDesk v{__version__} — File & Phishing Safety Checker")
        self.root.geometry("1140x740")
        self.root.minsize(1020, 660)
        self.root.configure(bg=_BG)

        self._work_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._busy = False
        self._action_widgets: list[ttk.Button] = []

        self._current_report: ScanReport | None = None
        self._current_source_path: Path | None = None
        self._last_html_path: Path | None = None
        self._last_report_dir: Path | None = None
        self._findings_by_iid: dict[str, Finding] = {}

        # Form state variables
        self.file_path_var = tk.StringVar(value="")
        self.file_blocklist_var = tk.StringVar(value="")
        self.eml_path_var = tk.StringVar(value="")
        self.eml_blocklist_var = tk.StringVar(value="")
        self.url_var = tk.StringVar(value="")
        self.url_online_var = tk.BooleanVar(value=False)
        self.url_vt_key_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(
            value="Ready — Offline & read-only. Zero files uploaded, zero URLs fetched."
        )

        # Verdict display vars
        self.verdict_label_var = tk.StringVar(value="NO SCAN YET")
        self.verdict_score_var = tk.StringVar(value="Score: -- / 100")
        self.verdict_target_var = tk.StringVar(value="Select a file, email, link, or run the synthetic demo.")
        self.verdict_meta_var = tk.StringVar(value="Scan Type: —  |  Findings: 0  |  SHA-256: —")

        self._configure_styles()
        self._build_layout()

        if preload_report is not None:
            self._load_json_from_path(preload_report)

        self.root.after(100, self._poll_queue)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=_BG, foreground=_TEXT, font=("Segoe UI", 10))
        style.configure("TFrame", background=_BG)
        style.configure("Card.TFrame", background=_SURFACE, relief="flat")
        style.configure("Card.TCheckbutton", background=_SURFACE, foreground=_TEXT, font=("Segoe UI", 9))
        style.map("Card.TCheckbutton", background=[("active", _SURFACE)], foreground=[("active", _ACCENT)])
        style.configure("Alt.TFrame", background=_SURFACE_ALT, relief="flat")

        style.configure("TLabel", background=_BG, foreground=_TEXT, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=_SURFACE, foreground=_TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=_SURFACE, foreground=_MUTED, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=_BG, foreground=_TEXT, font=("Segoe UI", 15, "bold"))
        style.configure("SubTitle.TLabel", background=_BG, foreground=_MUTED, font=("Segoe UI", 9))
        style.configure(
            "Section.TLabel", background=_SURFACE, foreground=_TEXT, font=("Segoe UI", 12, "bold")
        )
        style.configure(
            "OfflinePill.TLabel",
            background=_ACCENT_DARK,
            foreground=_ACCENT,
            font=("Segoe UI", 9, "bold"),
            padding=(10, 4),
        )
        style.configure(
            "Status.TLabel",
            background=_SURFACE,
            foreground=_MUTED,
            font=("Segoe UI", 9),
            padding=(10, 6),
        )

        style.configure(
            "TEntry",
            fieldbackground=_SURFACE_ALT,
            foreground=_TEXT,
            insertcolor=_TEXT,
            bordercolor=_BORDER,
            lightcolor=_BORDER,
            darkcolor=_BORDER,
            padding=(8, 6),
        )

        style.configure(
            "TCombobox",
            fieldbackground=_SURFACE_ALT,
            background=_SURFACE_ALT,
            foreground=_TEXT,
            arrowcolor=_TEXT,
            bordercolor=_BORDER,
            padding=(6, 4),
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", _SURFACE_ALT)],
            foreground=[("readonly", _TEXT)],
        )

        style.configure(
            "Primary.TButton",
            background=_BTN_PRIMARY,
            foreground="#ffffff",
            borderwidth=0,
            focusthickness=1,
            focuscolor=_ACCENT,
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Primary.TButton",
            background=[("active", _BTN_PRIMARY_ACTIVE), ("disabled", "#1e3a5f")],
            foreground=[("disabled", "#94a3b8")],
        )

        style.configure(
            "Secondary.TButton",
            background=_BTN_SECONDARY,
            foreground=_TEXT,
            bordercolor=_BORDER,
            borderwidth=1,
            padding=(12, 7),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Secondary.TButton",
            background=[("active", _BTN_SECONDARY_ACTIVE), ("disabled", "#111827")],
            foreground=[("disabled", "#64748b")],
        )

        style.configure(
            "TNotebook",
            background=_BG,
            borderwidth=0,
            tabmargins=(0, 0, 0, 0),
        )
        style.configure(
            "TNotebook.Tab",
            background=_SURFACE,
            foreground=_MUTED,
            padding=(18, 10),
            font=("Segoe UI", 10, "bold"),
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", _SURFACE_ALT), ("active", "#1d2c49")],
            foreground=[("selected", _ACCENT), ("active", _TEXT)],
        )

        style.configure(
            "Treeview",
            background=_SURFACE,
            fieldbackground=_SURFACE,
            foreground=_TEXT,
            bordercolor=_BORDER,
            rowheight=28,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=_SURFACE_ALT,
            foreground=_ACCENT,
            bordercolor=_BORDER,
            font=("Segoe UI", 9, "bold"),
            padding=(8, 6),
        )
        style.map(
            "Treeview",
            background=[("selected", "#1d4ed8")],
            foreground=[("selected", "#ffffff")],
        )
        style.map("Treeview.Heading", background=[("active", "#243556")])

        style.configure(
            "Vertical.TScrollbar",
            background=_SURFACE_ALT,
            troughcolor=_BG,
            bordercolor=_BORDER,
            arrowcolor=_MUTED,
        )
        style.configure(
            "Horizontal.TScrollbar",
            background=_SURFACE_ALT,
            troughcolor=_BG,
            bordercolor=_BORDER,
            arrowcolor=_MUTED,
        )
        style.configure("TPanedwindow", background=_BG)
        style.configure("Sash", sashthickness=6, background=_BORDER)

    def _build_layout(self) -> None:
        # Top Header
        header = ttk.Frame(self.root, padding=(18, 14, 18, 10))
        header.pack(fill="x")

        title_box = ttk.Frame(header)
        title_box.pack(side="left", fill="x", expand=True)
        ttk.Label(
            title_box,
            text=f"SentinelDesk v{__version__} — File & Phishing Safety Checker",
            style="Title.TLabel",
        ).pack(anchor="w")
        ttk.Label(
            title_box,
            text="Chaitali Jadhav  ·  Local Static Pre-Check & Plain-English Triage Assistant",
            style="SubTitle.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        ttk.Label(
            header,
            text="OFFLINE & READ-ONLY",
            style="OfflinePill.TLabel",
        ).pack(side="right", anchor="center")

        # Main Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=18, pady=(4, 10))

        self.tab_file = ttk.Frame(self.notebook, padding=16)
        self.tab_email = ttk.Frame(self.notebook, padding=10)
        self.tab_results = ttk.Frame(self.notebook, padding=12)

        self.notebook.add(self.tab_file, text="  1. Scan File  ")
        self.notebook.add(self.tab_email, text="  2. Scan Email / Link  ")
        self.notebook.add(self.tab_results, text="  3. Results & Report  ")

        self._build_tab_file()
        self._build_tab_email()
        self._build_tab_results()

        # Status Bar
        status_frame = tk.Frame(self.root, bg=_SURFACE, highlightbackground=_BORDER, highlightthickness=1)
        status_frame.pack(fill="x", side="bottom")
        ttk.Label(status_frame, textvariable=self.status_var, style="Status.TLabel").pack(
            side="left", fill="x", expand=True
        )
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate", length=140)
        self.progress.pack(side="right", padx=12, pady=5)

    def _make_card(self, parent: tk.Widget, *, pad: tuple[int, int] = (20, 18)) -> ttk.Frame:
        outer = tk.Frame(parent, bg=_SURFACE, highlightbackground=_BORDER, highlightthickness=1)
        outer.pack(fill="x", pady=(0, 14))
        inner = ttk.Frame(outer, style="Card.TFrame", padding=pad)
        inner.pack(fill="x")
        return inner

    def _build_tab_file(self) -> None:
        # Offline & Read-Only notice banner
        notice = tk.Frame(
            self.tab_file, bg=_ACCENT_DARK, highlightbackground=_ACCENT, highlightthickness=1
        )
        notice.pack(fill="x", pady=(0, 14))
        tk.Label(
            notice,
            text=(
                "OFFLINE & READ-ONLY SAFETY GUARANTEE:  SentinelDesk never executes scanned files, "
                "never uploads anything to the cloud, and never modifies source folders."
            ),
            bg=_ACCENT_DARK,
            fg="#e0f2fe",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
            justify="left",
            wraplength=920,
            padx=14,
            pady=10,
        ).pack(fill="x")

        card = self._make_card(self.tab_file)
        ttk.Label(card, text="Check a Suspicious File", style="Section.TLabel").pack(
            anchor="w", pady=(0, 4)
        )
        ttk.Label(
            card,
            text=(
                "Inspect Windows executables (.exe, .dll), scripts (.ps1, .bat, .vbs, .js), "
                "PDFs, ZIP archives, or any file for high-risk static indicators and SHA-256 matches."
            ),
            style="Muted.TLabel",
            wraplength=900,
        ).pack(anchor="w", pady=(0, 14))

        # File row
        ttk.Label(card, text="Target File", style="Card.TLabel").pack(anchor="w", pady=(0, 4))
        file_row = ttk.Frame(card, style="Card.TFrame")
        file_row.pack(fill="x", pady=(0, 12))
        ttk.Entry(file_row, textvariable=self.file_path_var).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        browse_file_btn = ttk.Button(
            file_row, text="Browse File...", style="Secondary.TButton", command=self._browse_scan_file
        )
        browse_file_btn.pack(side="right")

        # Optional blocklist row
        ttk.Label(
            card, text="Optional Local SHA-256 Blocklist (.txt / .csv)", style="Card.TLabel"
        ).pack(anchor="w", pady=(0, 4))
        bl_row = ttk.Frame(card, style="Card.TFrame")
        bl_row.pack(fill="x", pady=(0, 16))
        ttk.Entry(bl_row, textvariable=self.file_blocklist_var).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        ttk.Button(
            bl_row,
            text="Clear",
            style="Secondary.TButton",
            command=lambda: self.file_blocklist_var.set(""),
        ).pack(side="right", padx=(6, 0))
        ttk.Button(
            bl_row,
            text="Browse Blocklist...",
            style="Secondary.TButton",
            command=lambda: self._browse_blocklist(self.file_blocklist_var),
        ).pack(side="right")

        # Action buttons
        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x")
        scan_btn = ttk.Button(
            btn_row,
            text="Scan File Safely",
            style="Primary.TButton",
            command=self._start_file_scan,
        )
        scan_btn.pack(side="left", padx=(0, 10))
        demo_btn = ttk.Button(
            btn_row,
            text="Run Synthetic Demo",
            style="Secondary.TButton",
            command=self._start_demo,
        )
        demo_btn.pack(side="left")
        self._action_widgets.extend([scan_btn, demo_btn])

        # Synthetic Demo info card
        demo_card = self._make_card(self.tab_file, pad=(20, 14))
        ttk.Label(demo_card, text="First Time Here? Try the Synthetic Demo", style="Section.TLabel").pack(
            anchor="w", pady=(0, 4)
        )
        ttk.Label(
            demo_card,
            text=(
                "The synthetic demo creates 100% harmless test artifacts (zero real malware, "
                "zero raw EICAR strings, RFC 2606 .invalid domains) inside a folder you choose "
                "and loads a full phishing-email + attachment analysis report."
            ),
            style="Muted.TLabel",
            wraplength=900,
        ).pack(anchor="w")

    def _build_tab_email(self) -> None:
        # Email card
        eml_card = self._make_card(self.tab_email, pad=(18, 12))
        ttk.Label(eml_card, text="Scan a Saved Email (.eml)", style="Section.TLabel").pack(
            anchor="w", pady=(0, 2)
        )
        ttk.Label(
            eml_card,
            text=(
                "Parses sender headers, SPF/DKIM/DMARC authentication results, Reply-To mismatches, "
                "embedded links, and automatically scans extracted attachments in memory."
            ),
            style="Muted.TLabel",
            wraplength=900,
        ).pack(anchor="w", pady=(0, 8))

        ttk.Label(eml_card, text="Email File (.eml)", style="Card.TLabel").pack(anchor="w", pady=(0, 2))
        eml_row = ttk.Frame(eml_card, style="Card.TFrame")
        eml_row.pack(fill="x", pady=(0, 6))
        ttk.Entry(eml_row, textvariable=self.eml_path_var).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        ttk.Button(
            eml_row, text="Browse .eml...", style="Secondary.TButton", command=self._browse_eml_file
        ).pack(side="right")

        ttk.Label(
            eml_card, text="Optional Local SHA-256 Blocklist for Attachments", style="Card.TLabel"
        ).pack(anchor="w", pady=(0, 4))
        ebl_row = ttk.Frame(eml_card, style="Card.TFrame")
        ebl_row.pack(fill="x", pady=(0, 14))
        ttk.Entry(ebl_row, textvariable=self.eml_blocklist_var).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        ttk.Button(
            ebl_row,
            text="Clear",
            style="Secondary.TButton",
            command=lambda: self.eml_blocklist_var.set(""),
        ).pack(side="right", padx=(6, 0))
        ttk.Button(
            ebl_row,
            text="Browse Blocklist...",
            style="Secondary.TButton",
            command=lambda: self._browse_blocklist(self.eml_blocklist_var),
        ).pack(side="right")

        eml_btn = ttk.Button(
            eml_card,
            text="Scan Email (+ Attachments)",
            style="Primary.TButton",
            command=self._start_email_scan,
        )
        eml_btn.pack(anchor="w")
        self._action_widgets.append(eml_btn)

        # URL card
        url_card = self._make_card(self.tab_email, pad=(18, 12))
        ttk.Label(url_card, text="Check a Suspicious Link / URL", style="Section.TLabel").pack(
            anchor="w", pady=(0, 2)
        )
        ttk.Label(
            url_card,
            text=(
                "Offline by default — checks tunnels, lure keywords, short-link paths, homoglyphs, "
                "IP hosts, @-tricks, and lookalike brands. Enable the checkbox below for an opt-in HTTPS HEAD peek."
            ),
            style="Muted.TLabel",
            wraplength=940,
        ).pack(anchor="w", pady=(0, 8))

        ttk.Label(url_card, text="URL / Link Text (max 2,048 chars)", style="Card.TLabel").pack(
            anchor="w", pady=(0, 2)
        )
        url_row = ttk.Frame(url_card, style="Card.TFrame")
        url_row.pack(fill="x", pady=(0, 8))
        url_entry = ttk.Entry(url_row, textvariable=self.url_var)
        url_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        url_entry.bind("<Return>", lambda _evt: self._start_url_scan())

        url_btn = ttk.Button(
            url_row,
            text="Check Link Safely",
            style="Primary.TButton",
            command=self._start_url_scan,
        )
        url_btn.pack(side="right")
        self._action_widgets.append(url_btn)

        opt_row = ttk.Frame(url_card, style="Card.TFrame")
        opt_row.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(
            opt_row,
            text="Opt-in Live Redirect Peek (HTTPS HEAD only, SSRF-blocked — default OFF / offline)",
            variable=self.url_online_var,
            style="Card.TCheckbutton",
        ).pack(side="left")

        vt_row = ttk.Frame(url_card, style="Card.TFrame")
        vt_row.pack(fill="x")
        ttk.Label(vt_row, text="Optional VirusTotal API Key (not saved):", style="Muted.TLabel").pack(
            side="left", padx=(0, 8)
        )
        ttk.Entry(vt_row, textvariable=self.url_vt_key_var, show="*", width=44).pack(
            side="left", fill="x", expand=True
        )

    def _build_tab_results(self) -> None:
        # Verdict Banner
        self.banner_frame = tk.Frame(
            self.tab_results,
            bg=_SURFACE,
            highlightbackground=_BORDER,
            highlightthickness=2,
            padx=16,
            pady=12,
        )
        self.banner_frame.pack(fill="x", pady=(0, 10))

        left_banner = tk.Frame(self.banner_frame, bg=_SURFACE)
        left_banner.pack(side="left", fill="x", expand=True)
        self.verdict_title_lbl = tk.Label(
            left_banner,
            textvariable=self.verdict_label_var,
            bg=_SURFACE,
            fg=_MUTED,
            font=("Segoe UI", 22, "bold"),
            anchor="w",
        )
        self.verdict_title_lbl.pack(anchor="w")
        self.verdict_target_lbl = tk.Label(
            left_banner,
            textvariable=self.verdict_target_var,
            bg=_SURFACE,
            fg=_TEXT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        )
        self.verdict_target_lbl.pack(anchor="w", pady=(2, 0))
        self.verdict_meta_lbl = tk.Label(
            left_banner,
            textvariable=self.verdict_meta_var,
            bg=_SURFACE,
            fg=_MUTED,
            font=("Consolas", 9),
            anchor="w",
        )
        self.verdict_meta_lbl.pack(anchor="w", pady=(2, 0))
        self._banner_widgets = [
            self.banner_frame,
            left_banner,
            self.verdict_title_lbl,
            self.verdict_target_lbl,
            self.verdict_meta_lbl,
        ]

        # Score bar canvas on right
        right_banner = tk.Frame(self.banner_frame, bg=_SURFACE)
        right_banner.pack(side="right", padx=(16, 0))
        self._banner_widgets.append(right_banner)
        self.score_lbl = tk.Label(
            right_banner,
            textvariable=self.verdict_score_var,
            bg=_SURFACE,
            fg=_TEXT,
            font=("Segoe UI", 12, "bold"),
            anchor="e",
        )
        self.score_lbl.pack(anchor="e", pady=(0, 6))
        self._banner_widgets.append(self.score_lbl)

        self.score_canvas = tk.Canvas(
            right_banner,
            width=230,
            height=22,
            bg="#0b1220",
            highlightthickness=1,
            highlightbackground=_BORDER,
        )
        self.score_canvas.pack(anchor="e")
        self._draw_score_bar(0, "UNKNOWN")

        # Toolbar
        toolbar = ttk.Frame(self.tab_results)
        toolbar.pack(fill="x", pady=(0, 10))
        open_html_btn = ttk.Button(
            toolbar,
            text="Open HTML Report",
            style="Primary.TButton",
            command=self._open_html_report,
        )
        open_html_btn.pack(side="left", padx=(0, 8))
        export_btn = ttk.Button(
            toolbar,
            text="Export All Reports",
            style="Secondary.TButton",
            command=self._export_all_reports,
        )
        export_btn.pack(side="left", padx=(0, 8))
        load_json_btn = ttk.Button(
            toolbar,
            text="Load JSON Report",
            style="Secondary.TButton",
            command=self._browse_and_load_json,
        )
        load_json_btn.pack(side="left", padx=(0, 8))
        vt_lookup_btn = ttk.Button(
            toolbar,
            text="Open in VirusTotal",
            style="Secondary.TButton",
            command=self._open_in_virustotal,
        )
        vt_lookup_btn.pack(side="left")
        self._action_widgets.extend([open_html_btn, export_btn, load_json_btn, vt_lookup_btn])

        # Split pane: Findings Treeview (left) + Plain-English Detail Panel (right)
        paned = ttk.PanedWindow(self.tab_results, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left_pane = tk.Frame(paned, bg=_SURFACE, highlightbackground=_BORDER, highlightthickness=1)
        paned.add(left_pane, weight=3)

        columns = ("id", "severity", "category", "title", "source")
        self.tree = ttk.Treeview(left_pane, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("id", text="ID")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("category", text="Category")
        self.tree.heading("title", text="Title")
        self.tree.heading("source", text="Source")

        self.tree.column("id", width=74, minwidth=64, stretch=False)
        self.tree.column("severity", width=82, minwidth=70, stretch=False)
        self.tree.column("category", width=86, minwidth=70, stretch=False)
        self.tree.column("title", width=230, minwidth=140, stretch=True)
        self.tree.column("source", width=155, minwidth=110, stretch=True)

        for sev, (fg, bg) in _SEV_TAG_COLORS.items():
            self.tree.tag_configure(sev, foreground=fg, background=bg)

        vsb = ttk.Scrollbar(left_pane, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(left_pane, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        left_pane.grid_rowconfigure(0, weight=1)
        left_pane.grid_columnconfigure(0, weight=1)
        self.tree.bind("<<TreeviewSelect>>", self._on_finding_select)

        # Right pane: Plain-English Detail panel
        right_pane = tk.Frame(paned, bg=_SURFACE, highlightbackground=_BORDER, highlightthickness=1)
        paned.add(right_pane, weight=2)

        detail_header = tk.Label(
            right_pane,
            text="Plain-English Detail & Guidance",
            bg=_SURFACE_ALT,
            fg=_ACCENT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            padx=12,
            pady=8,
        )
        detail_header.pack(fill="x")

        detail_body = tk.Frame(right_pane, bg=_SURFACE)
        detail_body.pack(fill="both", expand=True)

        self.detail_text = tk.Text(
            detail_body,
            wrap="word",
            bg=_SURFACE,
            fg=_TEXT,
            insertbackground=_TEXT,
            relief="flat",
            borderwidth=0,
            padx=12,
            pady=10,
            font=("Segoe UI", 9),
            state="disabled",
        )
        detail_vsb = ttk.Scrollbar(detail_body, orient="vertical", command=self.detail_text.yview)
        self.detail_text.configure(yscrollcommand=detail_vsb.set)
        self.detail_text.pack(side="left", fill="both", expand=True)
        detail_vsb.pack(side="right", fill="y")

        self.detail_text.tag_configure("heading", foreground=_ACCENT, font=("Segoe UI", 10, "bold"))
        self.detail_text.tag_configure("title", foreground="#ffffff", font=("Segoe UI", 11, "bold"))
        self.detail_text.tag_configure(
            "evidence", foreground="#e2e8f0", background="#0b1220", font=("Consolas", 9)
        )
        self.detail_text.tag_configure("warn", foreground="#fde68a", font=("Segoe UI", 9, "bold"))

    def _draw_score_bar(self, score: int, verdict: str) -> None:
        self.score_canvas.delete("all")
        clamped = max(0, min(100, int(score)))
        width = 230
        fill_w = int((clamped / 100.0) * width)
        fg_color, _ = _VERDICT_COLORS.get(verdict, ("#64748b", _SURFACE))
        if fill_w > 0:
            self.score_canvas.create_rectangle(0, 0, fill_w, 22, fill=fg_color, width=0)
        self.score_canvas.create_text(
            width // 2,
            11,
            text=f"{clamped} / 100",
            fill="#f8fafc",
            font=("Segoe UI", 9, "bold"),
        )

    def _set_busy(self, busy: bool, message: str | None = None) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        for btn in self._action_widgets:
            btn.configure(state=state)
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()
        if message is not None:
            self.status_var.set(sanitize_display(message, max_len=240))

    def _browse_scan_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select File to Scan Safely",
            filetypes=[
                ("High-Risk & Common Files", "*.exe *.dll *.ps1 *.bat *.vbs *.js *.pdf *.zip"),
                ("Executables & Scripts", "*.exe *.dll *.ps1 *.bat *.cmd *.vbs *.js"),
                ("Documents & Archives", "*.pdf *.zip"),
                ("All Files", "*.*"),
            ],
        )
        if selected:
            self.file_path_var.set(selected)

    def _browse_eml_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select Email (.eml) File",
            filetypes=[("Email Files", "*.eml"), ("All Files", "*.*")],
        )
        if selected:
            self.eml_path_var.set(selected)

    def _browse_blocklist(self, target_var: tk.StringVar) -> None:
        selected = filedialog.askopenfilename(
            title="Select Local SHA-256 Blocklist",
            filetypes=[("Text / CSV Blocklists", "*.txt *.csv *.sha256"), ("All Files", "*.*")],
        )
        if selected:
            target_var.set(selected)

    def _run_worker(self, fn: Any, status_msg: str) -> None:
        if self._busy:
            return
        self._set_busy(True, status_msg)

        def _target() -> None:
            try:
                fn()
            except (SafetyError, ValueError, OSError) as exc:
                self._work_queue.put(("error", str(exc)))
            except Exception as exc:
                self._work_queue.put(("error", f"Unexpected error: {exc}"))

        thread = threading.Thread(target=_target, daemon=True)
        thread.start()

    def _start_file_scan(self) -> None:
        raw_path = self.file_path_var.get().strip()
        if not raw_path:
            messagebox.showwarning("SentinelDesk", "Please select a file to scan first.")
            return
        bl_raw = self.file_blocklist_var.get().strip()
        target = Path(raw_path)
        blocklist = Path(bl_raw) if bl_raw else None

        def _job() -> None:
            check_safe_path(target)
            if blocklist is not None:
                check_safe_path(blocklist)
            report = scan_file_path(target, blocklist_path=blocklist)
            self._work_queue.put(
                ("done", (report, target, None, None, f"Finished scanning file: {report.target_name}"))
            )

        self._run_worker(_job, f"Scanning file safely: {sanitize_display(target.name, max_len=80)} ...")

    def _start_email_scan(self) -> None:
        raw_path = self.eml_path_var.get().strip()
        if not raw_path:
            messagebox.showwarning("SentinelDesk", "Please select an .eml email file first.")
            return
        bl_raw = self.eml_blocklist_var.get().strip()
        target = Path(raw_path)
        blocklist = Path(bl_raw) if bl_raw else None

        def _job() -> None:
            check_safe_path(target)
            if blocklist is not None:
                check_safe_path(blocklist)
            report = scan_email_path(target, blocklist_path=blocklist)
            self._work_queue.put(
                ("done", (report, target, None, None, f"Finished scanning email: {report.target_name}"))
            )

        self._run_worker(_job, f"Scanning email safely: {sanitize_display(target.name, max_len=80)} ...")

    def _start_url_scan(self) -> None:
        url_text = self.url_var.get().strip()
        if not url_text:
            messagebox.showwarning("SentinelDesk", "Please paste or type a URL to check.")
            return
        if len(url_text) > _MAX_URL_LEN:
            messagebox.showerror("SentinelDesk", f"URL exceeds maximum length ({_MAX_URL_LEN} chars).")
            return
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in url_text):
            messagebox.showerror("SentinelDesk", "URL contains invalid control characters.")
            return

        check_online = bool(self.url_online_var.get())
        vt_key = self.url_vt_key_var.get().strip() if check_online else ""
        if check_online and vt_key:
            # Clear API key from Tk StringVar immediately after reading into local scope.
            self.url_vt_key_var.set("")

        def _job() -> None:
            findings, meta = scan_url(url_text, source="url")
            warnings: list[str] = []
            mode_label = "offline URL check"
            if check_online:
                from sentineldesk.reputation import check_virustotal_url, peek_redirect_chain

                mode_label = "URL check (+ live HEAD peek)"
                chain, redir_findings, redir_warnings = peek_redirect_chain(url_text)
                findings.extend(redir_findings)
                warnings.extend(redir_warnings)
                if len(chain) > 1:
                    meta["redirect_chain"] = chain
                    dest_findings, _ = scan_url(chain[-1], source="redirect-final")
                    findings.extend(dest_findings)
                if vt_key:
                    vt_findings, vt_meta, vt_warnings = check_virustotal_url(url_text, vt_key)
                    findings.extend(vt_findings)
                    meta.update(vt_meta)
                    warnings.extend(vt_warnings)
            report = build_report(
                scan_type="url",
                target_name=sanitize_display(url_text, max_len=240),
                target_sha256="",
                target_size=0,
                findings=findings,
                metadata=meta,
                warnings=warnings,
            )
            self._work_queue.put(
                ("done", (report, None, None, None, f"Finished {mode_label}: {report.verdict} ({report.risk_score}/100)"))
            )

        msg = (
            "Checking URL with opt-in live HTTPS HEAD peek ..."
            if check_online
            else "Checking URL offline (zero network requests) ..."
        )
        self._run_worker(_job, msg)

    def _open_in_virustotal(self) -> None:
        if self._current_report is None:
            messagebox.showinfo("SentinelDesk", "Run a scan or load a report first.")
            return
        rep = self._current_report
        vt_url = ""
        links = rep.metadata.get("lookup_links") if isinstance(rep.metadata, dict) else None
        if isinstance(links, dict) and isinstance(links.get("virustotal"), str):
            vt_url = links["virustotal"]
        elif isinstance(rep.metadata, dict) and isinstance(rep.metadata.get("vt_link"), str):
            vt_url = rep.metadata["vt_link"]
        safe_vt_url = _validate_vt_lookup_url(vt_url)
        if not safe_vt_url:
            messagebox.showinfo("SentinelDesk", "No valid VirusTotal lookup link is available for this report.")
            return
        webbrowser.open(safe_vt_url)

    def _start_demo(self) -> None:
        chosen = filedialog.askdirectory(
            title="Select Folder for Synthetic Demo Lab & Reports",
            mustexist=False,
        )
        if not chosen:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_dir = Path(chosen) / f"sentineldesk_demo_{stamp}"

        def _job() -> None:
            check_safe_path(base_dir)
            lab_dir = base_dir / "synthetic_lab"
            report_dir = base_dir / "reports"
            lab = generate_synthetic_lab(lab_dir, allow_overwrite=False)
            report = scan_email_path(lab["phish_eml"], blocklist_path=lab["blocklist"])
            bundle = write_report_bundle(
                report,
                report_dir,
                source_path=lab["phish_eml"],
                allow_overwrite=False,
            )
            self._work_queue.put(
                (
                    "done",
                    (
                        report,
                        lab["phish_eml"],
                        bundle["html"],
                        report_dir,
                        f"Synthetic demo complete! Report saved to {sanitize_display(str(report_dir), max_len=120)}",
                    ),
                )
            )

        self._run_worker(_job, "Generating synthetic lab & running offline demo scan ...")

    def _export_all_reports(self) -> None:
        if self._current_report is None:
            messagebox.showinfo("SentinelDesk", "Run a scan or load a JSON report first.")
            return
        chosen = filedialog.askdirectory(
            title="Select Output Folder for HTML / JSON / CSV / MD Reports",
            mustexist=False,
        )
        if not chosen:
            return
        out_dir = Path(chosen)
        report = self._current_report
        source_path = self._current_source_path

        def _job() -> None:
            safe_out = ensure_distinct_output_dir(source_path, out_dir)
            bundle = write_report_bundle(
                report,
                safe_out,
                source_path=source_path,
                allow_overwrite=False,
            )
            self._work_queue.put(("exported", (bundle, safe_out)))

        self._run_worker(_job, "Exporting HTML, JSON, CSV, and Markdown reports ...")

    def _open_html_report(self) -> None:
        if self._last_html_path is None or self._last_report_dir is None:
            messagebox.showinfo(
                "SentinelDesk",
                "No generated HTML report yet. Click 'Export All Reports' first.",
            )
            return
        try:
            verified = _verify_safe_html_report(self._last_html_path, self._last_report_dir)
            webbrowser.open(verified.as_uri())
            self.status_var.set(f"Opened HTML report: {sanitize_display(verified.name, max_len=120)}")
        except (SafetyError, OSError, ValueError) as exc:
            messagebox.showerror(
                "SentinelDesk — Safety Check Failed",
                sanitize_display(str(exc), max_len=400),
            )

    def _browse_and_load_json(self) -> None:
        selected = filedialog.askopenfilename(
            title="Load SentinelDesk JSON Report",
            filetypes=[("JSON Reports", "*.json"), ("All Files", "*.*")],
        )
        if selected:
            self._load_json_from_path(Path(selected))

    def _load_json_from_path(self, path: Path) -> None:
        try:
            report = _load_report_json(path)
        except (SafetyError, ValueError, OSError, json.JSONDecodeError, RecursionError) as exc:
            messagebox.showerror(
                "SentinelDesk — Failed to Load Report",
                sanitize_display(str(exc), max_len=400),
            )
            self.status_var.set("Failed to load JSON report.")
            return
        self._display_report(
            report,
            source_path=None,
            html_path=None,
            report_dir=None,
            status_msg=f"Loaded JSON report: {sanitize_display(path.name, max_len=120)}",
        )

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._work_queue.get_nowait()
                if kind == "done":
                    report, source_path, html_path, report_dir, msg = payload
                    self._set_busy(False)
                    self._display_report(
                        report,
                        source_path=source_path,
                        html_path=html_path,
                        report_dir=report_dir,
                        status_msg=msg,
                    )
                elif kind == "exported":
                    bundle, report_dir = payload
                    self._last_html_path = bundle["html"]
                    self._last_report_dir = report_dir
                    self._set_busy(
                        False,
                        f"Exported all 4 reports to {sanitize_display(str(report_dir), max_len=140)}",
                    )
                    messagebox.showinfo(
                        "SentinelDesk — Reports Exported",
                        "Saved HTML, JSON, CSV, and Markdown reports to:\n"
                        f"{sanitize_display(str(report_dir), max_len=300)}",
                    )
                elif kind == "error":
                    self._set_busy(False, f"Error: {sanitize_display(str(payload), max_len=180)}")
                    messagebox.showerror(
                        "SentinelDesk — Error",
                        sanitize_display(str(payload), max_len=500),
                    )
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._poll_queue)

    def _display_report(
        self,
        report: ScanReport,
        *,
        source_path: Path | None,
        html_path: Path | None,
        report_dir: Path | None,
        status_msg: str,
    ) -> None:
        self._current_report = report
        self._current_source_path = source_path
        self._last_html_path = html_path
        self._last_report_dir = report_dir

        verdict_raw = sanitize_display(str(report.verdict), max_len=32).upper()
        fg, bg = _VERDICT_COLORS.get(verdict_raw, ("#e2e8f0", _SURFACE))
        score = report.risk_score
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
            score_int = 0
        else:
            score_int = max(0, min(100, int(score)))

        self.verdict_label_var.set(verdict_raw)
        self.verdict_score_var.set(f"Risk Score: {score_int} / 100")
        self.verdict_target_var.set(f"Target: {sanitize_display(report.target_name, max_len=160)}")

        sha_short = sanitize_display(report.target_sha256, max_len=64)
        if len(sha_short) > 20:
            sha_short = sha_short[:16] + "..."
        if not sha_short:
            sha_short = "N/A"
        self.verdict_meta_var.set(
            f"Type: {sanitize_display(str(report.scan_type).upper(), max_len=24)}  |  "
            f"Findings: {len(report.findings)}  |  SHA-256: {sha_short}"
        )

        self.banner_frame.configure(bg=bg, highlightbackground=fg)
        for widget in self._banner_widgets:
            if widget is not self.banner_frame:
                widget.configure(bg=bg)
        self.verdict_title_lbl.configure(fg=fg)
        self.verdict_target_lbl.configure(fg=_TEXT)
        self.verdict_meta_lbl.configure(fg="#cbd5e1")
        self.score_lbl.configure(fg=_TEXT)
        self._draw_score_bar(score_int, verdict_raw)

        # Populate Treeview
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._findings_by_iid.clear()

        for idx, f in enumerate(report.findings):
            sev = sanitize_display(str(f.severity), max_len=24).upper()
            tag = sev if sev in _SEV_TAG_COLORS else "INFO"
            iid = f"f{idx}"
            self._findings_by_iid[iid] = f
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    sanitize_display(f.id, max_len=32),
                    sev,
                    sanitize_display(f.category, max_len=32).upper(),
                    sanitize_display(f.title, max_len=140),
                    sanitize_display(f.source, max_len=120),
                ),
                tags=(tag,),
            )

        self._render_summary_detail(report)
        self.status_var.set(sanitize_display(status_msg, max_len=240))
        self.notebook.select(self.tab_results)

    def _set_detail_content(self, blocks: list[tuple[str, str | None]]) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        for text, tag in blocks:
            if tag:
                self.detail_text.insert("end", text, tag)
            else:
                self.detail_text.insert("end", text)
        self.detail_text.configure(state="disabled")

    def _render_summary_detail(self, report: ScanReport) -> None:
        blocks: list[tuple[str, str | None]] = [
            ("Overall Plain-English Summary\n", "heading"),
            (f"{sanitize_display(report.summary, max_len=1200)}\n\n", None),
        ]
        if report.recommended_actions:
            blocks.append(("Recommended Actions\n", "heading"))
            for act in report.recommended_actions:
                blocks.append((f"• {sanitize_display(act, max_len=300)}\n", None))
            blocks.append(("\n", None))
        if report.warnings:
            blocks.append(("Warnings & Limits\n", "warn"))
            for warn in report.warnings:
                blocks.append((f"• {sanitize_display(warn, max_len=300)}\n", None))
            blocks.append(("\n", None))
        if report.findings:
            blocks.append(("Tip: Click any row in the findings table to inspect its evidence.\n", None))
        else:
            blocks.append(("No suspicious indicators detected by static offline triage.\n", None))
        self._set_detail_content(blocks)

    def _on_finding_select(self, _event: Any) -> None:
        selection = self.tree.selection()
        if not selection:
            if self._current_report is not None:
                self._render_summary_detail(self._current_report)
            return
        finding = self._findings_by_iid.get(selection[0])
        if finding is None:
            return
        blocks: list[tuple[str, str | None]] = [
            (
                f"{sanitize_display(finding.id, max_len=32)}  ·  "
                f"{sanitize_display(finding.severity, max_len=24).upper()}  ·  "
                f"Weight +{finding.score}\n",
                "heading",
            ),
            (f"{sanitize_display(finding.title, max_len=160)}\n\n", "title"),
            ("Source\n", "heading"),
            (f"{sanitize_display(finding.source, max_len=200)}\n\n", None),
            ("Evidence\n", "heading"),
            (f"{sanitize_display(finding.evidence, max_len=360)}\n\n", "evidence"),
            ("Why It Matters\n", "heading"),
            (f"{sanitize_display(finding.explanation, max_len=600)}\n\n", None),
            ("Recommended Action\n", "heading"),
            (f"{sanitize_display(finding.recommendation, max_len=600)}\n", None),
        ]
        self._set_detail_content(blocks)


def launch_gui(preload_report: Path | None = None) -> None:
    """Launch the SentinelDesk dark-slate Tkinter desktop application."""
    if tk is None:
        raise RuntimeError(
            "Tkinter is not available in this Python installation. "
            "Install python3-tk (or use the SentinelDesk CLI)."
        ) from _TK_IMPORT_ERROR
    root = tk.Tk()
    SentinelDeskApp(root, preload_report=preload_report)
    root.mainloop()
