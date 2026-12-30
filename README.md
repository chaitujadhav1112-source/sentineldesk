# SentinelDesk

**Offline Windows Suspicious-File Checker & Phishing Email/Link Safety Analyzer — zero external dependencies, plain-English verdicts, dark-slate Desktop GUI & CLI.**

Drop a suspicious Windows file (`.exe`, `.dll`, `.ps1`, `.bat`, `.vbs`, `.js`, `.pdf`, `.zip`), a saved email (`.eml`), or a sketchy link — and SentinelDesk gives you an instant **SAFE / SUSPICIOUS / HIGH_RISK (0–100)** score with plain-English explanations of *why* it matters and *what* to do next. **Bonus:** email attachments are **automatically extracted in memory and scanned by the file checker** in one shot.

<p align="center">
  <img src="docs/screenshots/03_results_phish_report.png" alt="SentinelDesk Results and Plain-English Report" width="90%" />
</p>
<p align="center">
  <img src="docs/screenshots/01_scan_file.png" alt="SentinelDesk Tab 1 Scan File" width="48%" />
  <img src="docs/screenshots/02_scan_email_link.png" alt="SentinelDesk Tab 2 Scan Email and Link" width="48%" />
</p>

## Quick Start

**Zero `pip install` required** (pure Python 3.10+ stdlib + Tkinter):

### Windows One-Click GUI
Double-click **`Launch_SentinelDesk.bat`**.

### Or From a Terminal

```bash
git clone https://github.com/chaitujadhav1112-source/sentineldesk.git
cd sentineldesk
pip install -e ".[dev]"

# Launch the Desktop GUI
sentineldesk gui

# Run the built-in 100% synthetic demo (zero real malware, zero network calls)
sentineldesk demo --out demo_out

# Scan a suspicious file, email (.eml + attachments), or link
sentineldesk scan-file suspicious.ps1 --out reports
sentineldesk scan-eml message.eml --out reports
sentineldesk scan-url "http://paypal.com.account-check.invalid/login" --out reports
```

*(No install? Run `PYTHONPATH=src python -m sentineldesk demo --out demo_out` — on Windows PowerShell: `$env:PYTHONPATH="src"; python -m sentineldesk demo --out demo_out`.)*

## What It Checks

| Mode | Key Detections |
| --- | --- |
| **File Triage** (`scan-file`) | Double-extension spoofing (`invoice.pdf.exe`), invisible/bidi Unicode filename tricks (RLO, ZWSP, Braille/Hangul fillers), local SHA-256 blocklist lookup + read-only VirusTotal reference link, magic-byte vs extension mismatch (`MZ`/`ELF`/`ISO`/`Mach-O`/`PDF`), safe PE32/PE32+ section/entropy/OOB checks & risky API combo detection (`VirtualAlloc` + `WriteProcessMemory` + `CreateRemoteThread`), obfuscated PowerShell/BAT/VBS/JS/LOLBin patterns (backticks, carets, abbreviations, Unicode dashes), and PDF `#XX` hex-escaped `/JavaScript`, `/OpenAction`, `/Launch` tags |
| **Email Forensics** (`scan-eml`) | Strict worst-status `Authentication-Results` / `ARC-Authentication-Results` / `Received-SPF` ranking (blocks prepended forged `pass` headers!), duplicate `From`/`Reply-To`/`Content-Type` header checks, `From` vs `Reply-To`/`Return-Path` mismatch, display-name brand impersonation (ZWSP & Cyrillic homoglyph aware), urgency/credential lures, HTML `href` vs visible text + SVG `xlink:href` + nested `<a>` + `!important` hidden CSS lures, **recursive nested `.eml`/`message/rfc822` scanning**, and **in-memory auto-triage of every attachment** |
| **Link / URL Check** (`scan-url`) | Never fetches the URL! Checks dangerous schemes (`javascript:`, `data:`, `file:`), `@` userinfo & authority backslash tricks, raw/hex/octal/decimal/IPv6 hosts, IDN punycode (`xn--`), Cyrillic/Greek homoglyphs, fullwidth dots (`\u3002`, `\uff0e`), `%XX` in host, schemeless-authority `http:host`, lookalike & concatenated brand domains (`evilpaypal.com`, `paypal.com.evil.invalid`), shorteners, risky TLDs, open redirects (incl. `javascript:` & triple-encoded), defanged `hxxps[://]` extraction, and double-encoded risky download extensions |
| **Reports & GUI** | Color-coded **dark-slate CSP-strict HTML report** (pure inline SVG risk gauge, zero JS, exact SHA-256 style hash), strict `allow_nan=False` **JSON**, formula-neutralized **CSV**, escaped **Markdown**, and a thread-safe 3-tab **Tkinter Desktop GUI** |

## Live Synthetic Demo Results

```text
Sample           Type    Score Verdict     Findings
---------------------------------------------------
suspicious_ps1   file      100 HIGH_RISK          5
double_ext_pe    file      100 HIGH_RISK          3
phish_eml        email     100 HIGH_RISK         19  (auto-scanned attachment!)
phish_url        url        70 HIGH_RISK          4
clean_eml        email       0 SAFE               0
clean_txt        file        0 SAFE               0
```

## Architecture & Security Hardening

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete system diagram, data contracts, scoring rules, and invariants.

- **Strictly offline & read-only:** Zero network sockets, zero remote URL fetching, zero execution of scanned files or scripts.
- **Path & parser safety:** Refuses symlinks, NTFS reparse points, UNC/device paths (`\\.\`, `\??\`, `CONIN$`, `COM0`, `LPT0`), NTFS ADS (`:`), drive-relative paths, single-FD `O_NOFOLLOW`/`O_NONBLOCK` reads, PE section-entropy caching, MIME part/depth/size caps, and ReDoS-free linear regexes.
- **Report safety:** Strict CSP (`default-src 'none'; style-src 'sha256-...'; base-uri 'none'; form-action 'none'`), full HTML escaping, CSV formula neutralization (even behind invisible/fullwidth prefixes), Markdown escaping, rollback cleanup on failed bundle writes, and `RecursionError`/`1e999999`/`10**5000` resilience.
- **Honest Scope & Audit Disclosure:** SentinelDesk is a static pre-check triage assistant — **not** a replacement for Windows Defender or an enterprise email gateway. All security checks were performed via **2 parallel automated AI-assisted adversarial source-code audits** (29 confirmed bugs + 1 bonus `message/rfc822` finding fixed and regression-tested) — not an independent external human penetration test. On Windows, `os.chmod(0o600)` does not restrict NTFS ACLs.

## Testing

```bash
python -m compileall -q src tests
python -m pytest -v
```

## License

MIT License — Copyright (c) 2026 Chaitali Jadhav.
