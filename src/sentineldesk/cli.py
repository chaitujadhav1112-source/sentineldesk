"""Command-line interface for SentinelDesk (offline & read-only)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from sentineldesk import __version__
from sentineldesk.file_scanner import scan_file_path
from sentineldesk.fs_safe import (
    SafetyError,
    _EXTRA_INVISIBLE_CHARS,
    check_safe_path,
    ensure_distinct_output_dir,
    read_regular_bytes,
    sanitize_display,
)
from sentineldesk.lab import generate_synthetic_lab
from sentineldesk.models import ScanReport
from sentineldesk.phish_scanner import scan_email_path
from sentineldesk.reports import write_report_bundle
from sentineldesk.risk_engine import build_report
from sentineldesk.url_scanner import scan_url

_MAX_URL_LEN = 2048
_VERDICT_RANK: dict[str, int] = {
    "SAFE": 0,
    "SUSPICIOUS": 1,
    "HIGH_RISK": 2,
}
_FAIL_ON_RANK: dict[str, int] = {
    "safe": 0,
    "suspicious": 1,
    "high_risk": 2,
}


def _evaluate_exit_code(report: ScanReport, fail_on: str | None) -> int:
    if fail_on is None:
        return 0
    threshold = _FAIL_ON_RANK[fail_on.lower()]
    verdict_rank = _VERDICT_RANK.get(str(report.verdict).upper(), 2)
    return 1 if verdict_rank >= threshold else 0


def _validate_target_file(path: Path, label: str) -> Path:
    check_safe_path(path)
    if not path.exists():
        raise SafetyError(f"{label} does not exist: {sanitize_display(str(path))}")
    if path.is_symlink() or not path.is_file():
        raise SafetyError(f"{label} must be a regular file: {sanitize_display(str(path))}")
    return path


def _require_nonempty_out(raw_out: object) -> Path:
    if not isinstance(raw_out, str) or not raw_out.strip():
        raise SafetyError("Output directory must not be empty.")
    return Path(raw_out)


def _validate_url_input(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise ValueError("URL must not be empty.")
    if len(url) > _MAX_URL_LEN:
        raise ValueError(f"URL exceeds maximum allowed length of {_MAX_URL_LEN} characters.")
    for ch in url:
        code = ord(ch)
        if (
            code < 32
            or code == 127
            or (0x80 <= code <= 0x9F)
            or (0xD800 <= code <= 0xDFFF)
            or ch in _EXTRA_INVISIBLE_CHARS
        ):
            raise ValueError("URL contains forbidden control, bidi, invisible, or surrogate characters.")
    return url


def _print_single_summary(report: ScanReport, bundle: dict[str, Path]) -> None:
    print(f"SentinelDesk v{__version__} — {sanitize_display(report.scan_type.upper(), max_len=24)} Scan")
    print(f"  Target   : {sanitize_display(report.target_name, max_len=200)}")
    if report.target_sha256:
        print(f"  SHA-256  : {sanitize_display(report.target_sha256, max_len=128)}")
    print(f"  Verdict  : {sanitize_display(report.verdict, max_len=32)} ({report.risk_score}/100)")
    print(f"  Findings : {len(report.findings)}")
    print(f"  Summary  : {sanitize_display(report.summary, max_len=300)}")
    print("  Reports  :")
    for key in ("html", "json", "csv", "md"):
        print(f"    {key.upper():<4} -> {sanitize_display(str(bundle[key]), max_len=240)}")


def _cmd_scan_file(args: argparse.Namespace) -> int:
    target = _validate_target_file(Path(args.target), "Target file")
    if args.blocklist is not None:
        if not args.blocklist.strip():
            raise SafetyError("Blocklist path must not be empty.")
        blocklist = _validate_target_file(Path(args.blocklist), "Blocklist file")
    else:
        blocklist = None
    raw_out = _require_nonempty_out(args.out)
    out_dir = ensure_distinct_output_dir(target, raw_out)
    check_safe_path(out_dir)

    report = scan_file_path(target, blocklist_path=blocklist)
    bundle = write_report_bundle(
        report,
        out_dir,
        source_path=target,
        allow_overwrite=bool(args.overwrite),
    )
    _print_single_summary(report, bundle)
    return _evaluate_exit_code(report, args.fail_on)


def _cmd_scan_eml(args: argparse.Namespace) -> int:
    target = _validate_target_file(Path(args.target), "Email (.eml) file")
    if args.blocklist is not None:
        if not args.blocklist.strip():
            raise SafetyError("Blocklist path must not be empty.")
        blocklist = _validate_target_file(Path(args.blocklist), "Blocklist file")
    else:
        blocklist = None
    raw_out = _require_nonempty_out(args.out)
    out_dir = ensure_distinct_output_dir(target, raw_out)
    check_safe_path(out_dir)

    report = scan_email_path(target, blocklist_path=blocklist)
    bundle = write_report_bundle(
        report,
        out_dir,
        source_path=target,
        allow_overwrite=bool(args.overwrite),
    )
    _print_single_summary(report, bundle)
    return _evaluate_exit_code(report, args.fail_on)


def _cmd_scan_url(args: argparse.Namespace) -> int:
    url = _validate_url_input(args.url)
    out_dir = _require_nonempty_out(args.out)
    check_safe_path(out_dir)

    findings, meta = scan_url(url, source="url")
    warnings: list[str] = []
    if getattr(args, "check_online", False):
        from sentineldesk.reputation import check_virustotal_url, peek_redirect_chain

        chain, redir_findings, redir_warnings = peek_redirect_chain(url)
        findings.extend(redir_findings)
        warnings.extend(redir_warnings)
        if len(chain) > 1:
            meta["redirect_chain"] = chain
            # Re-scan the final destination URL through offline heuristics too
            dest_findings, _ = scan_url(chain[-1], source="redirect-final")
            findings.extend(dest_findings)
        vt_key = (getattr(args, "vt_key", None) or os.environ.get("VT_API_KEY", "")).strip()
        if vt_key:
            vt_findings, vt_meta, vt_warnings = check_virustotal_url(url, vt_key)
            findings.extend(vt_findings)
            meta.update(vt_meta)
            warnings.extend(vt_warnings)

    report = build_report(
        scan_type="url",
        target_name=sanitize_display(url, max_len=240),
        target_sha256="",
        target_size=0,
        findings=findings,
        metadata=meta,
        warnings=warnings,
    )
    bundle = write_report_bundle(
        report,
        out_dir,
        source_path=None,
        allow_overwrite=bool(args.overwrite),
    )
    _print_single_summary(report, bundle)
    return _evaluate_exit_code(report, args.fail_on)


def _read_lab_url(url_file: Path) -> str:
    check_safe_path(url_file)
    raw = read_regular_bytes(url_file, max_bytes=4096)
    text = raw.decode("utf-8", errors="replace")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return _validate_url_input(stripped)
    raise ValueError(f"Synthetic URL file is empty: {sanitize_display(str(url_file))}")


def _cmd_demo(args: argparse.Namespace) -> int:
    out_dir = _require_nonempty_out(args.out)
    check_safe_path(out_dir)
    if out_dir.is_symlink():
        raise SafetyError("Demo output path must not be a symlink.")
    if out_dir.exists() and not out_dir.is_dir():
        raise SafetyError("Demo output path exists and is not a directory.")

    lab_dir = out_dir / "synthetic_lab"
    reports_root = out_dir / "reports"
    allow_overwrite = bool(args.overwrite)

    lab = generate_synthetic_lab(lab_dir, allow_overwrite=allow_overwrite)
    blocklist = lab["blocklist"]
    phish_url_text = _read_lab_url(lab["phish_url"])

    url_findings, url_meta = scan_url(phish_url_text, source="url")
    url_report = build_report(
        scan_type="url",
        target_name=sanitize_display(phish_url_text, max_len=240),
        target_sha256="",
        target_size=0,
        findings=url_findings,
        metadata=url_meta,
        warnings=[],
    )

    jobs: list[tuple[str, ScanReport, Path | None]] = [
        ("suspicious_ps1", scan_file_path(lab["suspicious_ps1"]), lab["suspicious_ps1"]),
        (
            "double_ext_pe",
            scan_file_path(lab["double_ext_pe"], blocklist_path=blocklist),
            lab["double_ext_pe"],
        ),
        (
            "phish_eml",
            scan_email_path(lab["phish_eml"], blocklist_path=blocklist),
            lab["phish_eml"],
        ),
        ("phish_url", url_report, None),
        ("clean_eml", scan_email_path(lab["clean_eml"]), lab["clean_eml"]),
        ("clean_txt", scan_file_path(lab["clean_txt"]), lab["clean_txt"]),
    ]

    print(f"SentinelDesk v{__version__} — Synthetic Offline Demo")
    print(f"Lab directory: {sanitize_display(str(lab_dir), max_len=200)}\n")

    header = f"{'Sample':<16} {'Type':<7} {'Score':>5} {'Verdict':<11} {'Findings':>8}  HTML Report"
    print(header)
    print("-" * len(header))

    for name, report, src_path in jobs:
        sample_out = reports_root / name
        bundle = write_report_bundle(
            report,
            sample_out,
            source_path=src_path,
            allow_overwrite=allow_overwrite,
        )
        print(
            f"{sanitize_display(name, max_len=16):<16} "
            f"{sanitize_display(report.scan_type, max_len=7):<7} "
            f"{report.risk_score:>5} "
            f"{sanitize_display(report.verdict, max_len=11):<11} "
            f"{len(report.findings):>8}  "
            f"{sanitize_display(str(bundle['html']), max_len=180)}"
        )

    print(
        "\nDemo complete (100% synthetic artifacts, zero real malware, zero network requests)."
    )
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    preload: Path | None = None
    if args.load_report is not None:
        if not args.load_report.strip():
            raise SafetyError("JSON report path must not be empty.")
        preload = _validate_target_file(Path(args.load_report), "JSON report")
    from sentineldesk.gui import launch_gui

    launch_gui(preload_report=preload)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentineldesk",
        description=(
            f"SentinelDesk v{__version__} — Offline Windows Suspicious-File "
            "& Phishing Safety Analyzer"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"SentinelDesk {__version__}"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_file = sub.add_parser(
        "scan-file", help="Statically analyze a suspicious file offline."
    )
    p_file.add_argument("target", help="Path to the file to inspect.")
    p_file.add_argument("--out", default="reports", help="Output directory for reports.")
    p_file.add_argument("--blocklist", help="Optional local SHA-256 blocklist file.")
    p_file.add_argument(
        "--overwrite", action="store_true", help="Allow overwriting existing report files."
    )
    p_file.add_argument(
        "--fail-on",
        choices=("safe", "suspicious", "high_risk"),
        help="Exit with code 1 if verdict meets or exceeds threshold.",
    )
    p_file.set_defaults(func=_cmd_scan_file)

    p_eml = sub.add_parser(
        "scan-eml", help="Analyze an .eml email and its attachments offline."
    )
    p_eml.add_argument("target", help="Path to the .eml file to inspect.")
    p_eml.add_argument("--out", default="reports", help="Output directory for reports.")
    p_eml.add_argument(
        "--blocklist", help="Optional local SHA-256 blocklist for attachments."
    )
    p_eml.add_argument(
        "--overwrite", action="store_true", help="Allow overwriting existing report files."
    )
    p_eml.add_argument(
        "--fail-on",
        choices=("safe", "suspicious", "high_risk"),
        help="Exit with code 1 if verdict meets or exceeds threshold.",
    )
    p_eml.set_defaults(func=_cmd_scan_eml)

    p_url = sub.add_parser(
        "scan-url", help="Inspect a URL string strictly offline (zero network fetch)."
    )
    p_url.add_argument("url", help="URL string to analyze.")
    p_url.add_argument("--out", default="reports", help="Output directory for reports.")
    p_url.add_argument(
        "--overwrite", action="store_true", help="Allow overwriting existing report files."
    )
    p_url.add_argument(
        "--check-online",
        action="store_true",
        help="Opt-in: perform SSRF-blocked HTTPS HEAD redirect peek (and VirusTotal lookup if --vt-key/VT_API_KEY set).",
    )
    p_url.add_argument(
        "--vt-key",
        help="Optional VirusTotal API v3 key (prefer VT_API_KEY env var on shared hosts; read-only lookup only).",
    )
    p_url.add_argument(
        "--fail-on",
        choices=("safe", "suspicious", "high_risk"),
        help="Exit with code 1 if verdict meets or exceeds threshold.",
    )
    p_url.set_defaults(func=_cmd_scan_url)

    p_demo = sub.add_parser(
        "demo", help="Generate a 100%% synthetic lab, scan all samples, and print summary."
    )
    p_demo.add_argument(
        "--out", default="demo_out", help="Output directory for synthetic lab and reports."
    )
    p_demo.add_argument(
        "--overwrite", action="store_true", help="Allow overwriting existing demo files."
    )
    p_demo.set_defaults(func=_cmd_demo)

    p_gui = sub.add_parser("gui", help="Launch the dark-slate SentinelDesk desktop GUI.")
    p_gui.add_argument(
        "--load-report", help="Optional JSON report path to preload on launch."
    )
    p_gui.set_defaults(func=_cmd_gui)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point returning 0 (ok), 1 (--fail-on triggered), or 2 (error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 2

    try:
        return int(args.func(args))
    except (SafetyError, ValueError, OSError) as exc:
        print(
            f"ERROR: {sanitize_display(str(exc), max_len=400)}",
            file=sys.stderr,
        )
        return 2
