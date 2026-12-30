# SentinelDesk v1.0.0 — System Architecture

**Product:** Intermediate offline Windows Suspicious-File Checker + Phishing Email/Link Safety Analyzer (`WinTriage + PhishCheck`), built by **Chaitali Jadhav** as a practical everyday defensive triage app with a **dark-slate Desktop GUI**, **CLI**, and **plain-English HTML/JSON/CSV/MD reports**.

> **Honest Scope:** SentinelDesk is a static pre-check / triage assistant — **not** a kernel antivirus replacement for Windows Defender, and it performs **zero** automatic file uploads, **zero** remote URL fetching, and **zero** network telemetry.

---

## 1. High-Level Pipeline

```text
  [File: .exe/.dll/.ps1/.bat/.vbs/.js/.pdf/.zip]    [Email: .eml]    [URL / Link string]
                         |                                |                    |
                         v                                v                    v
                file_scanner.py                  phish_scanner.py       url_scanner.py
                 + hash_check.py                (headers, SPF/DKIM/       (punycode,
                 (PE, scripts,                   DMARC, Reply-To,         homoglyphs,
                  double-ext, RLO,               links, attachments)      IP host, @,
                  entropy, hashes)                   |        |           lookalikes)
                         |                           |        |                |
                         |         attachments ----->+        +---> URLs ----->+
                         |         (auto-scanned via                           |
                         |          scan_file_bytes!)                          |
                         +---------------------------+-------------------------+
                                                     |
                                                     v
                                              risk_engine.py
                                   (dedup, weighted 0-100 score,
                                    SAFE / SUSPICIOUS / HIGH_RISK,
                                    plain-English recommended actions)
                                                     |
                                                     v
                                        +------------+------------+
                                        |            |            |
                                        v            v            v
                                   reports.py     gui.py       cli.py
                                 (CSP HTML,     (3-tab dark   (scan-file,
                                  JSON, CSV,     Tkinter app   scan-eml,
                                  Markdown)      + demo)       scan-url,
                                                               demo, gui)
```

---

## 2. Shared Data Contract (`src/sentineldesk/models.py`)

All engines communicate exclusively through these immutable dataclasses (created by Dev Agent 1 first, or strictly mirrored per this spec):

```python
@dataclass(frozen=True)
class Finding:
    id: str              # e.g. "SD-0001" (re-numbered by risk_engine)
    category: str        # "file" | "hash" | "pe" | "script" | "email" | "url" | "attachment"
    severity: str        # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    score: int           # Weight contribution 0..100
    title: str           # Short plain-English title (max 120 chars)
    evidence: str        # Concrete redacted/sanitized evidence snippet (max 240 chars)
    explanation: str     # Plain-English "why this matters" for non-experts
    recommendation: str  # Concrete safe action ("Do not run", "Verify sender out-of-band", etc.)
    source: str          # File name, header name, attachment name, or URL host

@dataclass
class ScanReport:
    tool: str            # "SentinelDesk"
    version: str         # "1.0.0"
    scan_type: str       # "file" | "email" | "url" | "lab"
    target_name: str     # Sanitized display name (never raw control/bidi chars)
    target_sha256: str   # Lowercase 64-char hex SHA-256 (empty string if URL-only)
    target_size: int     # Bytes (0 for URL-only)
    risk_score: int      # Capped 0..100
    verdict: str         # "SAFE" (0-24) | "SUSPICIOUS" (25-59) | "HIGH_RISK" (60-100)
    summary: str         # One-paragraph plain-English verdict summary
    metadata: dict[str, Any]
    findings: list[Finding]
    recommended_actions: list[str]
    warnings: list[str]
```

**Canonical Severity Weights (used by `risk_engine.py`):**
- `CRITICAL`: default 45 (single hit makes verdict at least `SUSPICIOUS`; 2+ hits or combined -> `HIGH_RISK`)
- `HIGH`: default 28
- `MEDIUM`: default 14
- `LOW`: default 5
- `INFO`: 0
- Total `risk_score = min(100, sum(f.score for f in unique_findings))`
- Verdict thresholds: `0..24 = SAFE`, `25..59 = SUSPICIOUS`, `60..100 = HIGH_RISK`.

---

## 3. Strict Module Ownership (Zero File Collisions)

| Owner | Files Owned | Exact Public API |
| :--- | :--- | :--- |
| **Coordinator** | `pyproject.toml`, `.gitignore`, `LICENSE`, `.github/workflows/ci.yml`, `README.md`, `docs/ARCHITECTURE.md`, `src/sentineldesk/__init__.py` | `__version__ = "1.0.0"` |
| **Dev Agent 1** (Core + File Triage) | `src/sentineldesk/fs_safe.py`, `src/sentineldesk/models.py`, `src/sentineldesk/hash_check.py`, `src/sentineldesk/file_scanner.py` | `SafetyError`, `check_safe_path`, `read_regular_bytes`, `write_text_atomic`, `sanitize_display`, `sanitize_csv_cell`, `sanitize_md_cell`, `Finding`, `ScanReport`, `lookup_sha256`, `scan_file_bytes`, `scan_file_path` |
| **Dev Agent 2** (Phish + Email + URL + Lab) | `src/sentineldesk/url_scanner.py`, `src/sentineldesk/phish_scanner.py`, `src/sentineldesk/risk_engine.py`, `src/sentineldesk/lab.py` | `scan_url`, `scan_email_bytes`, `scan_email_path`, `build_report`, `generate_synthetic_lab` |
| **Dev Agent 3** (Reports + GUI + CLI) | `src/sentineldesk/reports.py`, `src/sentineldesk/gui.py`, `src/sentineldesk/cli.py`, `src/sentineldesk/__main__.py`, `Launch_SentinelDesk.bat` | `render_html_report`, `render_json_report`, `render_csv_report`, `render_markdown_report`, `launch_gui`, `main` |
| **Sec Agent 1** (Read-Only Breaker) | Audits `fs_safe.py`, `models.py`, `hash_check.py`, `file_scanner.py`, `cli.py` | Bug report with exact `file:line`, repro, severity |
| **Sec Agent 2** (Read-Only Breaker) | Audits `url_scanner.py`, `phish_scanner.py`, `risk_engine.py`, `lab.py`, `reports.py`, `gui.py` | Bug report with exact `file:line`, repro, severity |
| **Fixer Agent** | Patches all confirmed findings + creates `tests/test_sentineldesk.py` | Green `compileall`, `pytest -v`, and live `demo` |

---

## 4. Mandatory Security Invariants

1. **Offline & Read-Only:** Never opens network sockets, never fetches remote URLs, never executes scanned files/scripts, never writes into source input folders.
2. **Bounded IO:** Max input file `32 MiB`, max `.eml` `16 MiB`, max MIME parts `64`, max MIME nesting depth `8`, max attachment scan `16 MiB`, max total extracted attachment bytes `24 MiB`, max URLs extracted per email `100`, max URL length `2048`.
3. **Path Safety:** Refuses UNC/device paths (`\\`, `//`, `\??\`, `\/`, `/\`), null bytes, symlinks & NTFS reparse points, Windows reserved DOS names (`CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9`, `CONIN$`, `CONOUT$`, `CLOCK$`), and NTFS Alternate Data Streams (`:`). Single-FD `O_RDONLY | O_BINARY | O_NOFOLLOW | O_NONBLOCK` reads.
4. **No Overwrite & Atomic Writes:** `tempfile.mkstemp` + `fsync` + `os.link` (fallback `O_CREAT | O_EXCL` with cleanup). Pre-checks all output files before writing bundles.
5. **ReDoS-Free Parsing:** Linear bounded regexes only; zero nested quantifiers on untrusted text.
6. **Output Safety:** Dark HTML uses strict CSP (`default-src 'none'; style-src 'sha256-...'; base-uri 'none'; form-action 'none'`), zero JS, full `html.escape`, control/bidi/ANSI/OSC/DCS stripping, CSV formula neutralization (even behind invisible Unicode prefixes), Markdown `<`/`>`/`|`/`[`/`]`/backtick escaping, and strict `allow_nan=False` JSON.
7. **Zero Real Malware / Real Victim Data:** Built-in `lab.py` generates 100% synthetic test files using EICAR-style harmless marker hashes (NOT raw EICAR string so Windows Defender won't quarantine the repo!) and RFC 2606 `.invalid` domains.
8. **GUI Safety:** All heavy scans run in a background `threading.Thread` posting results via `queue.Queue` + `root.after` (never touching Tkinter widgets from worker threads); `Open HTML Report` verifies the file is a regular file created inside the chosen report directory before calling `webbrowser.open(path.as_uri())`.

---

## 5. Exact Function Signatures Between Modules

To guarantee zero import/type mismatches across parallel Developer Agents:

- `fs_safe.py`:
  - `class SafetyError(ValueError)`
  - `check_safe_path(path: Path) -> None`
  - `read_regular_bytes(path: Path, max_bytes: int = MAX_FILE_BYTES) -> bytes`
  - `write_text_atomic(dest: Path, text: str, *, allow_overwrite: bool = False, private_mode: int = 0o600) -> Path`
  - `write_bytes_atomic(dest: Path, data: bytes, *, allow_overwrite: bool = False, private_mode: int = 0o600) -> Path`
  - `ensure_distinct_output_dir(source_path: Path | None, out_dir: Path) -> Path`
  - `sanitize_display(text: str, max_len: int = 240) -> str`
  - `sanitize_csv_cell(value: Any) -> str`
  - `sanitize_md_cell(value: Any) -> str`
  - `safe_sha256(data: bytes) -> str`
- `models.py`: `Finding`, `ScanReport`, `report_to_dict(report: ScanReport) -> dict[str, Any]`
- `hash_check.py`:
  - `lookup_sha256(sha256_hex: str, blocklist_path: Path | None = None) -> list[Finding]`
  - `build_virustotal_link(sha256_hex: str) -> str` (read-only URL reference only; NEVER fetches)
- `file_scanner.py`:
  - `scan_file_bytes(data: bytes, filename: str, *, blocklist_path: Path | None = None) -> tuple[list[Finding], dict[str, Any]]`
  - `scan_file_path(path: Path, *, blocklist_path: Path | None = None) -> ScanReport`
- `url_scanner.py`:
  - `scan_url(url: str, *, source: str = "url") -> tuple[list[Finding], dict[str, Any]]`
  - `extract_urls_from_text(text: str, max_urls: int = 100) -> list[str]`
- `phish_scanner.py`:
  - `scan_email_bytes(data: bytes, filename: str = "message.eml", *, blocklist_path: Path | None = None) -> ScanReport`
  - `scan_email_path(path: Path, *, blocklist_path: Path | None = None) -> ScanReport`
- `risk_engine.py`:
  - `build_report(scan_type: str, target_name: str, target_sha256: str, target_size: int, findings: list[Finding], metadata: dict[str, Any] | None = None, warnings: list[str] | None = None) -> ScanReport`
- `lab.py`:
  - `generate_synthetic_lab(out_dir: Path, *, allow_overwrite: bool = False) -> dict[str, Path]`
    *(Keys: `"suspicious_ps1"`, `"double_ext_pe"`, `"phish_eml"`, `"phish_url"`, `"clean_eml"`, `"clean_txt"`, `"blocklist"`)*
- `reports.py`:
  - `render_html_report(report: ScanReport) -> str`
  - `render_json_report(report: ScanReport) -> str`
  - `render_csv_report(report: ScanReport) -> str`
  - `render_markdown_report(report: ScanReport) -> str`
  - `write_report_bundle(report: ScanReport, out_dir: Path, *, source_path: Path | None = None, allow_overwrite: bool = False) -> dict[str, Path]`
- `gui.py`: `launch_gui(preload_report: Path | None = None) -> None`
- `cli.py`: `main(argv: list[str] | None = None) -> int`
