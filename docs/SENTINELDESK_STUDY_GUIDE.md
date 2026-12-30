# The Complete Beginner's Study Book: SentinelDesk (`v1.3.1`)

*Written like a classroom textbook for someone starting from zero coding experience.*

---

## Welcome! How to Read This Book

Imagine you receive a suspicious file on WhatsApp (`invoice_2026.pdf.exe`), a scary email from a "bank" saying your account will close today, or a strange shortened link. You want to know: **is this safe or is someone trying to trick me?**

**SentinelDesk** is a Windows desktop app and command-line tool that acts like a careful security inspector. It reads files, emails, and links **without opening or running them**, stays **100% offline by default**, and writes a **plain-English report** saying `SAFE`, `SUSPICIOUS`, or `HIGH_RISK` (with a score from `0` to `100`).

This repository has **three companion study books**:
1. **Zero-to-Advanced Textbook (`SENTINELDESK_ZERO_TO_ADVANCED_PYTHON_BOOK.md`)**: Teaches Python & security engineering from absolute zero up to advanced architecture — with real SentinelDesk examples, a 14-day study plan, standard-library cheat sheet, and exercises with answers.
2. **This book (`SENTINELDESK_STUDY_GUIDE.md`)**: The big picture, real-life analogies, every Python file's job, every cybersecurity concept explained in simple words, how we built every version (`v1.0.0` to `v1.3.1`), real bugs we caught and fixed, and exam/interview Q&A.
3. **The companion code book (`SENTINELDESK_LINE_BY_LINE_CODE_BOOK.md`)**: Every single Python file walked through line range by line so you can open the code side-by-side and understand every single piece.

---

## Chapter 1: The Big Picture (How Everything Fits Together)

Think of SentinelDesk as a **hospital triage desk** — not a surgeon, not a replacement for antivirus, but the smart desk that checks a visitor safely before anyone lets them inside.

```mermaid
flowchart TD
    User["User (GUI Window or CLI Command)"] --> Input{"What are we checking?"}
    Input -->|File| FS["fs_safe.py (Security Guard)"]
    Input -->|Email .eml| FS
    Input -->|Link / URL| URL["url_scanner.py (Fake-Link Detective)"]

    FS --> FileScan["file_scanner.py (X-Ray Machine)"]
    FS --> HashCheck["hash_check.py (Wanted-Poster Checker)"]
    FS --> PhishScan["phish_scanner.py (Email Investigator)"]

    PhishScan --> URL
    PhishScan --> FileScan

    URL --> OptNet{"User clicked Online Check?"}
    OptNet -->|No - Default Offline| Judge
    OptNet -->|Yes - Opt-In Only| Rep["reputation.py (Safe Phone-a-Friend)"]
    Rep --> Judge

    FileScan --> Judge["risk_engine.py (Judge & Scorekeeper)"]
    HashCheck --> Judge
    PhishScan --> Judge
    URL --> Judge

    Judge --> Model["models.py (Standard Report Form)"]
    Model --> Reports["reports.py (Report Printer: HTML, JSON, CSV, MD)"]
    Reports --> SafeWrite["fs_safe.py (Atomic Safe File Writer)"]
    SafeWrite --> Out["Final Plain-English Report"]
```

### The Three Golden Rules of SentinelDesk
1. **Never run the suspicious file.** Reading a letter is safe; following its instructions is dangerous. SentinelDesk only reads raw bytes and text.
2. **Offline by default.** Just pasting a link or scanning an email sends **zero** internet requests. Optional live checks (`Online Check` / `--check-online`) only happen when the user asks.
3. **Explain the "why" in plain English.** Every warning tells a normal human *what* was found, *why* it matters, and *what to do next*.

---

## Chapter 2: Meet Every Python File in the Project

There are **17 Python files** in total (`11,351` lines) plus one launcher script (`Launch_SentinelDesk.bat`). Think of them as a team of specialists:

| File | Real-Life Nickname | Simple Job |
|---|---|---|
| `src/sentineldesk/__init__.py` | Name Tag | Stores the current version number (`"1.3.1"`). |
| `src/sentineldesk/__main__.py` | Front Door | Lets you launch the app with `python -m sentineldesk`. |
| `src/sentineldesk/models.py` | Standard Form | Defines the two data shapes used everywhere: `Finding` (one clue) and `ScanReport` (the full case file). Cleans data so it stays safe for JSON. |
| `src/sentineldesk/fs_safe.py` | Security Guard | Blocks dangerous file paths (symlinks, Windows `CON`/`NUL`, `C:\evil:stream`), reads files safely with hard size caps, saves files atomically, and cleans text for screen/CSV/Markdown. |
| `src/sentineldesk/hash_check.py` | Wanted-Poster Checker | Computes a file's SHA-256 fingerprint and checks it against a local user blocklist file (JSON or text). Also creates a click-free VirusTotal lookup link. |
| `src/sentineldesk/file_scanner.py` | X-Ray Machine | Inspects files without running them: fake double extensions (`invoice.pdf.exe`), hidden invisible Unicode letters, magic-byte mismatches, PE (`.exe`/`.dll`) sections & risky APIs, randomness (entropy), PDF hidden tags, and PowerShell/Batch/Script tricks. |
| `src/sentineldesk/url_scanner.py` | Fake-Link Detective | Pulls links out of text (even defanged `hxxps://` or IDN links) and hunts for IP tricks, `@` and `\` disguises, lookalike brands (40 curated brands), homoglyphs (`pаypal.com`), tunnel sites (`trycloudflare.com`), PHP harvester paths (`/login.php`), social lures (`ig_followers`), and sneaky redirects. |
| `src/sentineldesk/phish_scanner.py` | Email Investigator | Opens `.eml` files safely (no network, capped depth/parts/size), checks SPF/DKIM/DMARC/compauth/SCL/BCL/Return-Path headers, spots forged headers and brand spoofing, detects hidden CSS/HTML text, scans mismatched links, and automatically hands attachments to `file_scanner.py` (or recursively checks nested `.eml` messages). |
| `src/sentineldesk/reputation.py` | Opt-In Phone-a-Friend | Only runs when the user explicitly turns on online checking. Blocks SSRF (localhost, private Wi-Fi, cloud metadata, CGNAT, 6to4/Teredo IPv6), follows `HEAD`-only redirects while pinning the public IP, and optionally queries VirusTotal API v3 (read-only; never uploads files or URLs). |
| `src/sentineldesk/risk_engine.py` | Judge & Scorekeeper | Removes duplicate clues (even when evidence text is long), sorts clues from most dangerous to least, adds up the score (`0` to `100`), enforces a minimum floor for `CRITICAL`/`HIGH` clues, picks the final verdict (`SAFE` / `SUSPICIOUS` / `HIGH_RISK`), and writes the summary. |
| `src/sentineldesk/reports.py` | Report Printer | Turns a `ScanReport` into 4 clean formats: locked-down HTML (strict CSP, zero JavaScript, inline SVG gauge), JSON, formula-safe CSV, and Markdown. Backs up old files before overwriting so a crash never wipes them. |
| `src/sentineldesk/lab.py` | Safe Practice Range | Generates 100% harmless synthetic demo files (`suspicious_demo_script.ps1`, `invoice_2026.pdf.exe`, `phish_demo.eml`, `clean_newsletter.eml`, etc.) using fake `.invalid` domains so anyone can test safely. |
| `src/sentineldesk/cli.py` | Text Remote Control | Lets power users run `scan-file`, `scan-eml`, `scan-url`, `demo`, and `gui` from the terminal with strict input checks and exit codes (`--fail-on`). |
| `src/sentineldesk/gui.py` | Desktop App Window | Builds the dark-slate 3-tab Tkinter interface (`Scan File`, `Scan Email / Link`, `Results & Report`) using background worker threads so the screen does not freeze during scans. |
| `Launch_SentinelDesk.bat` | One-Click Launcher | Safely starts the GUI on Windows while blocking `python.bat` hijacking in the app folder and clearing risky Python environment variables. |
| `benchmarks/eval_dataset.py` | Exam Paper | Runs 38 labeled test cases (18 benign, 20 risky) and prints exact `TP`, `TN`, `FP`, `FN`, Precision, Recall, and F1 score. |
| `benchmarks/safe_url_generator.py` | Safe Practice Link Maker | Emits deterministic, **strictly non-resolvable RFC 2606 `.invalid`** URLs for testing SentinelDesk — never creates live phishing pages or real links. |
| `tests/test_sentineldesk.py` | Crash-Test Dummies | 30 automated `pytest` checks that try to trick, crash, spoof, and bypass every module to prove our fixes hold. |

---

## Chapter 3: The Cybersecurity Concepts Explained Simply

Think of these as the "cheat sheet" for every security idea used inside SentinelDesk:

### 1. SHA-256 Fingerprint (`hash_check.py`, `fs_safe.py`)
A SHA-256 hash is like a **digital DNA fingerprint**. Change even one comma in a file, and the 64-letter fingerprint completely changes. We use it to check if a file matches a known bad list without running the file.

### 2. Magic Bytes vs File Extension (`file_scanner.py`)
- A **file extension** is the sticker on the outside (`.pdf`, `.jpg`, `.txt`). Anyone can rename a program to `homework.pdf`.
- **Magic bytes** are the real stamp printed on the first bytes inside the file. Windows programs start with `MZ`, Linux programs start with `\x7fELF`, macOS programs start with Mach-O bytes, and real PDFs start with `%PDF`.
- When the sticker says `.pdf` (or `.html` or `.docm`) and the inside says `MZ`, SentinelDesk raises a mismatch alarm!

### 3. Double Extensions & Invisible Unicode Tricks (`file_scanner.py`)
Attackers name a virus `invoice.pdf.exe` (Windows often hides `.exe`, so victims only see `invoice.pdf`). Worse, they insert **invisible characters** like Right-to-Left Override (`U+202E`) so `gpj.exe` visually reads backward, or zero-width fillers (`U+200B`, `U+3164`). SentinelDesk strips invisible characters to see the *real* ending and flags the trick.

### 4. Shannon Entropy — Measuring Randomness (`file_scanner.py`, `url_scanner.py`)
- Normal English text is predictable (low entropy, around `3.5–4.8` bits per byte).
- Encrypted or "packed" malware looks like scrambled coin flips (high entropy, `>= 7.2` bits per byte).
- We measure randomness to spot packed executable sections and random-looking tracking tokens in URLs (like `/t/tB9CnPsA9Z0A`).

### 5. Script Obfuscation & Context-Aware Scoring (`file_scanner.py`)
Bad scripts try to hide words from scanners:
- PowerShell ignores backticks: `` I`E`X `` runs as `IEX`.
- Windows Batch ignores carets: `c^e^r^t^u^t^i^l` runs as `certutil`.
- Flags can be abbreviated or quoted: `-enc "base64..."`, `-ep:bypass -w:hidden`.
SentinelDesk removes those disguises before scanning.

At the same time, **good IT scripts** sometimes need `-ExecutionPolicy Bypass` or a speed-test download. So we built **context-aware tuning**: if a script reads *itself* (`$env:SELF`), runs only a known speed-test URL (`speed.cloudflare.com/__down`), has 4+ real diagnostic cmdlets (outside comments and quoted strings!), and has **zero** persistence/hidden-window/remote-loader tricks, we soften the score so good admin tools stay `SAFE`.

### 6. Brand Spoofing, Homoglyphs & Parser Tricks (`url_scanner.py`)
- **Subdomain spoofing:** In `https://facebook.com.security-check.invalid/login.php`, the *real* owner is `security-check.invalid`, NOT `facebook.com`! Always read domains right-to-left.
- **Homoglyphs & Fullwidth letters:** Cyrillic `а` (`U+0430`) looks identical to English `a`. Fullwidth `ｐａｙｐａｌ` looks like `paypal`. SentinelDesk normalizes with `NFKC` and a lookalike map to reveal the real letters.
- **Edit distance (Typosquatting):** `g1thub` is 1 change away from `github`. Wait — remember our lesson! Turning fuzzy matching on for everyday English words caused `stream.com` to look like `steam` and `switch.com` to look like `twitch`. So we skip fuzzy matching for common-word brands (`_NO_FUZZY_BRANDS`) and require context (`login`, `store`, `verify`) for `origin` and `steam`.
- **Backslash confusion (`\@`):** Browsers turn `\` into `/` inside web addresses, while Python's `urlsplit` does not. So `https://evil.example\@facebook.com/login.php` actually sends victims to `evil.example`! SentinelDesk catches it and inspects the *pre-backslash* host.
- **UGC / Shared Cloud Hosts:** Anyone can upload a phishing page to `github.io`, `blob.core.windows.net`, or `s3.amazonaws.com`. We never let those suppress `/login.php` or spoofing of other brands (like `amazon-verify.s3.amazonaws.com`).

### 7. Email Authentication & Hidden HTML Tricks (`phish_scanner.py`)
- **SPF / DKIM / DMARC:** Three checks mail servers run to ask "Did this email really come from the domain it claims?"
- **Forged prepended headers:** If a phisher slips a fake `spf=pass` header on top of the real `spf=fail` header, SentinelDesk takes the **worst** status across all headers and warns you!
- **`compauth=fail`, `SCL >= 5`, `BCL >= 7`, raw cloud VPS `Return-Path`:** Extra server clues caught in real phishing emails (like `root@ubuntu-s-1vcpu-...`).
- **Duplicate HTML attributes:** HTML5 browsers keep the **first** `href` if a tag has two (`<a href="evil" href="paypal">`), while Python's dictionary keeps the last by default. We fixed it to **first-wins** so hidden links can never slip past!
- **Hidden CSS lures:** Tiny fonts (`0.5px`), `opacity:0`, `display:none`, `left:-9999px`, `clip:rect(0,0,0,0)`, CSS comments (`display/*x*/:none`), and the HTML `hidden` attribute.

### 8. SSRF & DNS Rebinding (`reputation.py`)
If an online link checker blindly visits whatever link you paste, an attacker could paste `http://127.0.0.1:8080/admin` or `http://169.254.169.254/` and force your computer to probe internal services. That is **SSRF** (Server-Side Request Forgery).
SentinelDesk blocks it by:
1. Checking `ip.is_global` plus rejecting private, loopback, link-local, multicast, reserved, unspecified, CGNAT (`100.64.0.1`), cloud-internal (`100.100.100.200`), IPv4-mapped IPv6 (`::ffff:100.64.0.1`), **6to4** (`2002:...`), and **Teredo** addresses.
2. Connecting directly to the checked **IP address** (while still verifying the SSL certificate for the domain name) so DNS cannot swap to `127.0.0.1` halfway through (**DNS rebinding protection**).
3. Using **`HEAD` only** (never downloading webpage bodies).

### 9. Safe Reports: XSS, CSP, CSV Formulas & Atomic Writes (`reports.py`, `fs_safe.py`)
- **XSS & CSP:** Every piece of untrusted text in HTML reports is escaped with `html.escape`, and the page sends a strict `Content-Security-Policy` blocking **all** JavaScript (`default-src 'none'`; only the exact SHA-256 hash of our own stylesheet is allowed).
- **CSV Formula Injection:** If a malicious filename starts with `=CMD|...` (or hidden behind spaces, quotes, BOM, or Unicode `＝`, `｜`, `−`), Excel can treat it as a formula! Putting a leading single quote `'` turns it into harmless text.
- **Atomic Writes & Safe Rollback:** Instead of writing half a broken file on a crash, we write to a temporary file, flush to disk (`fsync`), and publish safely. If overwriting a 4-file report bundle fails on file #3, we **restore** the backed-up originals instead of deleting them!

### 10. ReDoS (Slow Regex Attacks)
A badly written regex can take hours on a 100 KB weird string, freezing the app. Every regex in SentinelDesk is written to run in **linear time** (fast and predictable), and we test 100 KB hostile inputs directly in `pytest`.

---

## Chapter 4: How We Built & Improved SentinelDesk (Version Story)

Every real software project grows in honest steps — you build, test on real examples, get surprised by mistakes, and make it stronger:

1. **`v1.0.0` — The Foundation (6-Agent Build + First Security Audit)**
   - Combined offline suspicious-file triage (`WinTriage` style) and email/link phishing analysis (`PhishCheck` style) with a dark-slate Tkinter GUI, CLI, synthetic demo lab, and 4-format reports.
   - Ran 2 security-attacker agents simultaneously, found and fixed **29 real bugs** (plus a nested `message/rfc822` attachment gap). Verified `26/26` tests passing.
2. **`v1.1.0` — Real-World Tunnel & Short-Link Detection + Opt-In Live Check**
   - Caught real blind spots: ephemeral tunnels (`trycloudflare.com` with `adware` + multi-hyphen subdomain -> `HIGH_RISK 77/100`) and opaque tracking links (`/t/<token>?s=pr&m=w` -> `SUSPICIOUS 26/100`).
   - Added strictly opt-in, SSRF-safe `reputation.py` (`HEAD`-only peek + optional VT API v3 read-only lookup) and polished Tab 2 GUI layout. Verified `27/27` tests passing.
3. **`v1.2.0` — Reducing False Alarms & Catching Real Bank Phishing**
   - Learned to tell a real **good IT diagnostic `.bat` script** (`SAFE 19/100`) apart from a comment-spoofed malware script (`HIGH_RISK 98/100`).
   - Added real-world phishing signals: `compauth=fail`, raw cloud VPS `Return-Path`, `SCL >= 5`, `BCL >= 7`, multilingual urgency lures, and digit-interleaved disposable domains.
   - Created the first transparent labeled benchmark (`benchmarks/eval_dataset.py`, 18 cases: `P=100%, R=90%, F1=94.74%`). Verified `28/28` tests passing.
4. **`v1.3.0` — Phishing-Kit Detection Metadata & False-Positive Cleanup**
   - Extracted **only defensive metadata** (20 new brands, PHP harvester endpoints like `/login.php`, social-lure tokens like `ig_followers` and `fb_security`) — never copying, running, or hosting any phishing kit files!
   - Swept 45 common benign domains and caught a big mistake: naive fuzzy matching flagged `stream.com`, `switch.com`, `credit.com`, `original.com`, `ebay.de`, and `gitlab.com`. Fixed it so **all 45/45 benign domains scored `SAFE 0/100`**.
   - Added strictly inert RFC 2606 `.invalid` URL generator (`benchmarks/safe_url_generator.py`) and expanded the benchmark to **38 cases** (`P=100%, R=95%, F1=97.44%`). Verified `29/29` tests passing.
5. **`v1.3.1` — `binxray` Scan + Deep 3-Agent Security Hardening**
   - Ran our own `binxray` engine across all 16 Python files + synthetic PE fixture (`0` crypto/obfuscation findings — honest note: `binxray` targets compiled binaries, not Python source).
   - Ran a 3-agent deep source-code audit and fixed every verified High/Medium/Low bug: missing `import os` in `cli.py`, PowerShell quote/colon bypasses, `Launch_SentinelDesk.bat` CWD hijacking, SSRF CGNAT/6to4/Teredo gaps, backslash authority confusion, Unicode URL truncation, HTML duplicate-attribute hiding, `message/rfc822` `.exe` spoofing, 160-char filename truncation, `BCL:` 5000-digit crash, context-tuning bypasses, VT lookup URL validation, JSON schema/verdict consistency, DAG node caps, bundle overwrite rollback, `CRITICAL`/`HIGH` verdict floor, extended CSV formula prefixes, and truncated-prefix dedup collisions.
   - Verified **`30/30 pytest` passed in 2.27s**, `compileall` clean, and benchmark **`38 cases | TP=19 TN=18 FP=0 FN=1 | P=100.00% R=95.00% F1=97.44%`**.

---

## Chapter 5: Benchmark Snapshot (Honest Numbers)

Run anytime with:
```powershell
$env:PYTHONPATH = "src"
python benchmarks/eval_dataset.py
```

Current `v1.3.1` result:
- **Total cases:** `38` (`18` benign, `20` risky)
- **True Positives (TP):** `19` (risky items caught correctly)
- **True Negatives (TN):** `18` (safe items left alone correctly)
- **False Positives (FP):** `0` (zero safe items wrongly scared the user)
- **False Negatives (FN):** `1` (`risky_digit_domain_url` scored `16/100 SAFE` standalone — left conservative intentionally; inside a phishing email with bad auth headers it hits `100/100 HIGH_RISK`)
- **Precision:** `100.00%` | **Recall:** `95.00%` | **F1:** `97.44%`

*(Honest note: this is a small, transparent, deterministic rule-based benchmark — NOT a trained machine-learning model and NOT a claim of 100% real-world accuracy.)*

---

## Chapter 6: Simple Viva / Interview Q&A

**Q1. What does SentinelDesk do in one sentence?**
It is an offline-first Windows desktop and CLI tool that inspects suspicious files, `.eml` emails, and links without running them, then writes a plain-English safety report.

**Q2. Is it Machine Learning / AI?**
No. It is **deterministic rule-based static triage** (clear, explainable heuristics, parsers, hashes, and entropy). That makes every score 100% explainable and fast, with zero mystery black box.

**Q3. Does it ever execute malware or open phishing links?**
Never. It reads raw bytes safely with size caps, parses emails/HTML without executing JavaScript, and makes zero network requests unless the user explicitly turns on `Online Check`.

**Q4. How do you stop SSRF if the user enables Online Check?**
We check `ip.is_global` and recursively reject private/loopback/metadata/CGNAT/IPv4-mapped/6to4/Teredo IPs, connect directly to the validated public IP (preventing DNS rebinding), and send `HEAD` requests only.

**Q5. How do you know your fixes actually work?**
Every bug class we caught has an automated regression test in `tests/test_sentineldesk.py` (`30/30` passing) plus the 38-case labeled benchmark.

**Q6. What are its honest limitations?**
- Cannot catch zero-day malware or cloaked server-side phishing pages offline.
- Static caps (e.g., 2 MiB text scan, 8 MiB PE API scan, 64 MiB max file size) are deliberate memory/speed trade-offs.
- Does not replace real-time EDR/antivirus, OS firewalls, or browser Safe Browsing.
- Audited with automated AI-assisted source audits, not an independent external human penetration test.

---

## Chapter 7: Mini Glossary (Plain Words)

- **API (Application Programming Interface):** A structured way one program asks another program for data (like VirusTotal API v3).
- **Atomic Write:** Save to a temp file first, then swap it into place in one step so files never end up half-written.
- **CSV Formula Injection:** Hiding spreadsheet commands like `=CMD|...` inside a cell so Excel tries to run it.
- **CSP (Content Security Policy):** A rule inside an HTML page telling the browser "do not run scripts or load external stuff."
- **Entropy:** A number (`0` to `8` for bytes) measuring how random data looks. High entropy can mean encryption or packing.
- **Homoglyph:** A letter from another alphabet (like Cyrillic `а`) that looks just like an English letter.
- **IDN / Punycode:** Web addresses containing non-English letters, encoded with `xn--...`.
- **LOLBin:** A real built-in Windows tool (like `certutil` or `bitsadmin`) that hackers misuse to download bad files.
- **MIME:** The format emails use to hold text, HTML, and attachments inside one `.eml` file.
- **NFKC:** A Unicode cleanup step that turns weird styled characters (like fullwidth `ｐ`) back into normal letters (`p`).
- **Pytest:** A tool that runs our automated crash tests and reports PASS or FAIL.
- **ReDoS:** Making a text-matching pattern (regex) freeze the CPU by giving it specially crafted repetitive input.
- **Regex:** A compact search pattern used to find text shapes (like URLs or flags).
- **RFC 2606 (`.invalid`):** Domain endings officially reserved to **never** exist on the real internet — perfect for safe tests.
- **SHA-256:** A 64-character mathematical fingerprint unique to a file's exact bytes.
- **SSRF:** Tricking a program into connecting to internal/private addresses like `127.0.0.1` or cloud metadata.
- **Symlink / Reparse Point:** A shortcut on disk that points somewhere else (sometimes used to trick programs into reading or overwriting the wrong file).
- **XSS (Cross-Site Scripting):** Sneaking HTML/JavaScript into a report so it runs inside the viewer's browser.
