# SentinelDesk Line-by-Line Code Walkthrough Book (`v1.3.1`)

*Every single Python file in `C:\reaserch\sentineldesk` — all 17 files, 11,351 lines — explained in simple, friendly English.*

## How to Use This Book
- Open the matching `.py` file in your editor next to this book.
- Read one file section at a time. Whenever a new Python word shows up (like `def`, `class`, `frozenset`, `try/except`, `dataclass`, or `re.compile`), we define it right there in plain words.
- Every line number, variable name, constant, regex, and example comes directly from the real `v1.3.1` code on disk.

## Table of Contents
1. **Book I — Foundation, Guard & File Engine**
   - `src/sentineldesk/__init__.py` (3 lines) — The Front Door Label
   - `src/sentineldesk/__main__.py` (6 lines) — The "Start Here" Button
   - `src/sentineldesk/models.py` (210 lines) — The Report Card Blueprints
   - `src/sentineldesk/fs_safe.py` (707 lines) — The Safety Gatekeeper
   - `src/sentineldesk/hash_check.py` (301 lines) — The Offline Fingerprint Checker
   - `src/sentineldesk/file_scanner.py` (1647 lines) — The Static File Detective
   - `src/sentineldesk/lab.py` (310 lines) — The Safe Practice-Range Builder
2. **Book II — Link, Email & Opt-In Network Engine**
   - `src/sentineldesk/url_scanner.py` (1548 lines) — The Link Detective
   - `src/sentineldesk/phish_scanner.py` (1705 lines) — The Email Inspector
   - `src/sentineldesk/reputation.py` (315 lines) — The Opt-In Live Checker
3. **Book III — Judge, Reports, App, Benchmarks & Tests**
   - `src/sentineldesk/risk_engine.py` (317 lines) — The Scorekeeper and Judge
   - `src/sentineldesk/reports.py` (1096 lines) — The Printing Press and Safe Vault
   - `src/sentineldesk/cli.py` (393 lines) — The Text-Command Front Desk
   - `src/sentineldesk/gui.py` (1410 lines) — The Desktop Control Room
   - `benchmarks/eval_dataset.py` (205 lines) — The Report Card Exam
   - `benchmarks/safe_url_generator.py` (94 lines) — The Harmless URL Factory
   - `tests/test_sentineldesk.py` (1084 lines) — The 30-Part Crash-Test Lab

---

# Book I — Foundation, Guard & File Engine

Welcome. You do not need any coding background to read this guide. Think of a Python file as a recipe written for a very literal assistant (the computer). Whenever a new Python word shows up for the first time, we will define it in plain English right where it appears.

Zero emojis, real line numbers, real names, real constants.

---

## File: `src/sentineldesk/__init__.py` (3 lines) — The Front Door Label
- **One-sentence job:** Marks the `sentineldesk` folder as a Python package and stores its official version number.
- **Line-by-line walkthrough:**
  - **Line 1:** `"""SentinelDesk — Offline Windows Suspicious-File & Phishing Safety Analyzer."""`
    - *What it does:* This is a **docstring** (a short description wrapped in triple quotes `"""..."""`). Python reads it as documentation describing what the whole package is for; it does not run any action.
    - *Why we wrote it that way:* Every reader (and Python's built-in `help()` tool) immediately learns that SentinelDesk works **offline** and focuses on defensive safety analysis.
  - **Line 2:** Blank line. Blank lines are ignored by Python and exist purely to make code easier for human eyes to read.
  - **Line 3:** `__version__ = "1.3.1"`
    - *What it does:* Creates a **variable** (a labeled box that holds a value) named `__version__` and puts the **string** (a piece of text wrapped in quotes) `"1.3.1"` inside it. Names with double underscores on both sides (nicknamed "dunder" names) are Python conventions for special metadata.
    - *Why we wrote it that way:* Other files and reports can look up `sentineldesk.__version__` in one single place instead of typing `"1.3.1"` in ten places and forgetting to update one.

---

## File: `src/sentineldesk/__main__.py` (6 lines) — The "Start Here" Button
- **One-sentence job:** Lets a user run SentinelDesk from the terminal with `python -m sentineldesk` and hands control straight to the command-line interface.
- **Line-by-line walkthrough:**
  - **Line 1:** `"""Module entry point for `python -m sentineldesk`."""`
    - *What it does:* A docstring explaining that Python looks for a file specifically named `__main__.py` when someone runs a package with `python -m sentineldesk`.
  - **Line 2:** Blank line for readability.
  - **Line 3:** `from sentineldesk.cli import main`
    - *What it does:* **Imports** (borrows) a function named `main` from another file (`src/sentineldesk/cli.py`).
    - *Why we wrote it that way:* Keeping startup logic tiny and separate from the real CLI code keeps responsibilities clean and makes testing easier.
  - **Line 4:** Blank line for readability.
  - **Lines 5-6:** `if __name__ == "__main__":` and `raise SystemExit(main())`
    - *What it does:* The `if` statement asks a yes-or-no question: "Was this file launched directly as the program?" (Python sets the special variable `__name__` to `"__main__"` only when that is true.) Inside the indented block, `main()` runs the app and returns a numeric status code (for example `0` for success). `raise SystemExit(...)` tells the operating system to quit with that exact status code.
    - *Why we wrote it that way:* Returning the real exit code lets automated scripts and terminals know whether the scan succeeded or failed.

---

## File: `src/sentineldesk/models.py` (210 lines) — The Report Card Blueprints
- **One-sentence job:** Defines the locked, tamper-resistant data structures for individual findings and complete scan reports, plus a safe converter that prepares them for JSON output.
- **Line-by-line walkthrough:**
  - **Line 1:** Docstring describing the file as immutable (unchangeable after creation) data models shared across SentinelDesk.
  - **Line 3:** `from __future__ import annotations`
    - *What it does:* Tells Python to treat **type hints** (labels like `: str` or `-> int` that explain what kind of data a variable or function expects) as plain notes rather than evaluating them immediately.
    - *Why we wrote it that way:* Prevents errors when types reference each other or use newer Python 3.10+ syntax.
  - **Lines 5-8:** Standard library imports:
    - `from dataclasses import dataclass`: Imports a shortcut tool (`dataclass`) for creating data-holding blueprints without writing repetitive boilerplate.
    - `import math`: Imports math helpers (used later to check whether a decimal number is normal or infinite/"Not a Number").
    - `from pathlib import Path`: Imports `Path`, a smart object representing a file or folder path.
    - `from typing import Any`: Imports `Any`, a type hint meaning "could be any kind of value."
  - **Line 10:** `from sentineldesk.fs_safe import sanitize_display`
    - *What it does:* Borrows our text-cleaning function from `fs_safe.py` so dangerous invisible characters and terminal escape codes are stripped before data is stored.
  - **Lines 12-19:** Allowed value lists (`VALID_CATEGORIES`, `VALID_SEVERITIES`, `VALID_SCAN_TYPES`, `VALID_VERDICTS`).
    - *New term — `frozenset`:* A collection of unique items (no duplicates) that **cannot be modified** after creation. Checking "is X inside this set?" is very fast.
    - *What they contain:*
      - `VALID_CATEGORIES`: `"file"`, `"hash"`, `"pe"`, `"script"`, `"email"`, `"url"`, `"attachment"`.
      - `VALID_SEVERITIES`: `"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, `"LOW"`, `"INFO"`.
      - `VALID_SCAN_TYPES`: `"file"`, `"email"`, `"url"`, `"lab"`.
      - `VALID_VERDICTS`: `"SAFE"`, `"SUSPICIOUS"`, `"HIGH_RISK"`.
    - *Why we wrote it that way:* Because they are `frozenset`s, no accidental bug can add a bogus severity like `"SUPER_BAD"` to the global allowlist at runtime.
  - **Lines 21-24:** Safety caps for turning Python objects into JSON text:
    - `_MAX_SERIALIZE_DEPTH = 16` (maximum nesting levels, like boxes inside boxes).
    - `_MAX_SERIALIZE_ITEMS = 512` (maximum entries per dictionary or list).
    - `_MAX_STRING_LEN = 4096` (maximum characters per text value).
    - `_MAX_INT_BITS = 13_000` (underscore in `13_000` is just a visual comma for readability; 13,000 bits is roughly 3,913 decimal digits).
    - *Why we wrote them that way:* Prevents denial-of-service (freezing or exhausting memory) when converting huge or deeply nested data into JSON. (Python 3.11+ also raises an error if you try to turn an integer longer than 4,300 digits into text.)
  - **Lines 27-34:** `def _safe_str_int(value: Any) -> str:`
    - *New term — `def`:* Short for "define." It creates a reusable **function** (a mini-recipe with a name, inputs in parentheses, and an output after `->`).
    - *New term — `try/except`:* A safety net. Python runs the code inside `try:`. If a specific error happens (here `ValueError`), instead of crashing the whole program, Python jumps to `except ValueError:`.
    - *What it does:* Before calling `str(value)` (converting something to text), checks if `value` is a true integer (`int`) and **not** a boolean (`bool` — in Python `True` and `False` sneakily count as `int`s `1` and `0`!). If its bit length exceeds `_MAX_INT_BITS` (or `str(value)` raises `ValueError`), it returns `"[oversized int]"`.
    - *Concrete example:* If someone passes `10 ** 10000` (a 10,001-digit number), instead of crashing Python's int-to-string limit, this returns `"[oversized int]"`.
  - **Lines 37-65:** `@dataclass(frozen=True)` `class Finding:`
    - *New term — `class`:* A blueprint for creating objects that bundle data and behavior together.
    - *New term — `@dataclass(frozen=True)`:* A **decorator** (an `@` label stacked above a class) that automatically builds the setup code for a data record. `frozen=True` locks the record so once a `Finding` is created, nobody can secretly change `finding.score = 0` later.
    - **Lines 41-49:** The 9 fields of every finding: `id`, `category`, `severity`, `score`, `title`, `evidence`, `explanation`, `recommendation`, `source`.
    - **Lines 51-65:** `def __post_init__(self) -> None:`
      - *What it does:* Python automatically runs `__post_init__` right after creating a `Finding`.
      - **Lines 52-53:** Rejects `score` if it is a `bool` or not an `int` (so `score=True` or `score="high"` raises a `TypeError`).
      - **Line 54:** `clamped_score = max(0, min(100, self.score))` forces the score into the safe range `0..100` (example: `150` becomes `100`, `-5` becomes `0`).
      - **Lines 55-65:** Uses `object.__setattr__(self, ...)` (the special backdoor needed only inside `__post_init__` of a frozen dataclass) to clean every text field with `sanitize_display` and enforce max lengths (`id`: 32, `category`: 32 and `.lower()`, `severity`: 16 and `.upper()`, `title`: 120, `evidence`: 240, `explanation`: 1000, `recommendation`: 500, `source`: 240).
      - *Why we wrote it that way:* Guarantees every single `Finding` anywhere in SentinelDesk is already clean, bounded, and safe to print.
  - **Lines 68-102:** `@dataclass(frozen=True)` `class ScanReport:`
    - *What it does:* Blueprint for the finished report produced by `risk_engine.build_report`.
    - **Lines 72-84:** 13 fields: `tool`, `version`, `scan_type`, `target_name`, `target_sha256`, `target_size`, `risk_score`, `verdict`, `summary`, `metadata` (a **dict**, or dictionary mapping names to values), `findings` (a **list** of `Finding`s), `recommended_actions` (list of strings), and `warnings` (list of strings).
    - **Lines 86-102:** `__post_init__` checks that `risk_score` and `target_size` are true `int`s (not `bool`), rejects negative `target_size` with `ValueError`, clamps `risk_score` to `0..100`, and sanitizes `tool` (64), `version` (32), `scan_type` (32, lowercase), `target_name` (240), `target_sha256` (64, lowercase), `verdict` (32, uppercase), and `summary` (1200).
    - *Why we wrote it that way:* Stops invalid or poisoned report metadata before any exporter (JSON, Markdown, HTML, CSV) ever touches it.
  - **Line 105:** `_MAX_GLOBAL_NODES = 5_000`
    - *What it does:* Sets a total budget of 5,000 items across an entire metadata tree so even a clever wide-and-deep dictionary cannot stall JSON conversion.
  - **Lines 108-167:** `def _json_safe(value: Any, *, depth: int = 0, _budget: list[int] | None = None) -> Any:`
    - *New term — `*` in function parameters:* Means arguments after `*` (`depth`, `_budget`) must be passed by name (e.g., `depth=1`), preventing mix-ups by position.
    - *New term — recursion:* A function calling itself to handle nested structures (like a dictionary inside a list inside a dictionary).
    - *What it does step by step:*
      - **Lines 115-116:** On the very first call, creates a single shared counter `_budget = [5000]` inside a 1-item list so every recursive call counts down from the same pool.
      - **Lines 117-119:** If the budget runs out or `depth > 16`, returns `"<truncated>"` immediately; otherwise spends 1 unit of budget.
      - **Lines 120-121:** `None` (empty value) and `bool` (`True`/`False`) pass straight through unchanged.
      - **Lines 122-125:** `int` values exceeding `_MAX_INT_BITS` become `"[oversized int]"`.
      - **Lines 126-127:** `float` (decimal number) is kept only if `math.isfinite(value)` is true; `NaN` (Not a Number) or `Infinity` become `None`, because strict JSON forbids `NaN`/`Infinity`.
      - **Lines 128-131:** `str` and `Path` values are cleaned with `sanitize_display(..., max_len=4096)`.
      - **Lines 132-137:** Raw binary data (`bytes`, `bytearray`, or `memoryview`) is turned into a short **hexadecimal** preview (first 64 bytes as base-16 text), adding `... (N bytes)` if longer.
      - **Lines 138-149:** A `Finding` object is unpacked into a plain 9-key dictionary.
      - **Lines 150-159:** A `dict` is copied key by key up to `_MAX_SERIALIZE_ITEMS` (512) and while budget remains. Keys are sanitized (max 120 chars). Critically, **lines 156-157** skip the reserved JavaScript prototype-pollution keys `"__proto__"`, `"constructor"`, and `"prototype"`. Each value is cleaned recursively with `depth + 1`.
      - **Lines 160-166:** Sequences (`list`, `tuple`, `set`, `frozenset`) are converted into a plain `list`, capped at 512 items and remaining budget, cleaning each element recursively.
      - **Line 167:** Any other unexpected object falls back to `sanitize_display(_safe_str_int(value), max_len=4096)`.
    - *Why we wrote it that way:* Ensures reports always export as strict, valid, safe JSON without crashing on weird Python objects, `NaN`, prototype-pollution keys, or giant nested trees.
  - **Lines 170-210:** `def report_to_dict(report: ScanReport) -> dict[str, Any]:`
    - *Lines 172-173:* Ensures the input really is a `ScanReport` (raises `TypeError` otherwise).
    - *Lines 175-188:* Converts every `Finding` into a plain dict using a **list comprehension** (a compact loop written inside `[...]`).
    - *Lines 190-210:* Assembles the final JSON-ready dict: passes `target_size` through the bit-length check, cleans `metadata` through `_json_safe` (falling back to `{}` if it is not a dict), caps `findings` at `2000`, and caps `recommended_actions` and `warnings` at `100` each (cleaning every string with `sanitize_display(..., max_len=500)`).

---

## File: `src/sentineldesk/fs_safe.py` (707 lines) — The Safety Gatekeeper
- **One-sentence job:** Enforces every filesystem and text-display safety rule: blocking dangerous paths, reading files with hard size caps, saving files atomically without accidental overwrites, and stripping dangerous characters from terminal/CSV/Markdown output.
- **Line-by-line walkthrough:**
  - **Line 1:** Docstring explaining the module's role.
  - **Lines 3-14:** Imports:
    - `errno`: Numeric codes for OS errors (like "file not found" or "operation not supported").
    - `hashlib`: Computes cryptographic fingerprints like SHA-256.
    - `ntpath`: Windows-style path splitter (works even if SentinelDesk runs on Linux or macOS).
    - `os`: Low-level operating system tools (file descriptors, `lstat`, `open`, `link`, `replace`).
    - `Path`: Modern object-oriented path helper.
    - `re`: **Regular expressions** (pattern-matching mini-language for finding text patterns).
    - `stat`: Decodes file metadata flags (regular file vs folder vs symlink).
    - `tempfile`: Safely creates uniquely named temporary files.
    - `Any`: Type hint for arbitrary values.
    - `unicodedata`: Looks up official Unicode character categories (e.g., invisible control chars) and normalizes look-alike characters.
  - **Lines 16-20:** Core constants:
    - `MAX_FILE_BYTES = 32 * 1024 * 1024` (32 MB cap for scanned files).
    - `MAX_EML_BYTES = 16 * 1024 * 1024` (16 MB cap for `.eml` email files).
    - `_READ_CHUNK_BYTES = 65536` (reads files in 64 KB scoops).
    - `_FILE_ATTRIBUTE_REPARSE_POINT`: Windows flag (`0x0400`) identifying NTFS junctions/reparse points (shortcuts that act like folders/files pointing somewhere else). `getattr(stat, ..., 0x0400)` safely falls back to `0x0400` on non-Windows OSes.
  - **Lines 22-41:** `_RESERVED_DOS_NAMES` (`frozenset[str]`):
    - *What it does:* Lists legacy Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM0`–`COM9`, `LPT0`–`LPT9`, plus superscript versions `COM¹²³` and `LPT¹²³`).
    - *Why we wrote it that way:* On Windows, opening a file named `CON.txt` or `NUL` does not open a normal file—it talks to hardware/console devices and can hang or break programs.
  - **Lines 43-50:** Linear, ReDoS-free terminal escape-sequence regexes:
    - *New term — `re.compile(...)`:* Pre-compiles a text-search pattern once so reusing it is fast.
    - *New term — ReDoS:* "Regular Expression Denial of Service" — a badly written pattern can make the computer try millions of guesses and freeze on crafted input. These patterns are **linear** (single quick pass, no catastrophic backtracking).
    - *What they match:* ANSI and C1 terminal control sequences (`_OSC_RE`, `_DCS_RE`, `_CSI_RE`, `_ESC_SINGLE_RE`, `_C1_OSC_RE`, `_C1_DCS_RE`, `_C1_CSI_RE`) — invisible commands that can change terminal colors, rename your window title, or overwrite previously printed lines to fool a human reader.
  - **Lines 52-87:** `_EXTRA_INVISIBLE_CHARS` (`frozenset[str]`):
    - *What it does:* Lists 31 invisible/filler/direction-control Unicode characters (like zero-width space `\u200b`, Right-to-Left Override `\u202e`, soft hyphen `\u00ad`, Braille blank `\u2800`, BOM `\ufeff`).
    - *Why we wrote it that way:* Attackers hide these characters in filenames or reports to make `invoice.exe` look like something harmless.
  - **Lines 89-108:** `_CSV_FORMULA_PREFIXES` (`tuple[str, ...]`) and `_MAX_INT_BITS_FOR_STR = 13_000`:
    - *New term — `tuple`:* An ordered list that cannot be changed after creation, written with `(...)`.
    - *What it contains:* Characters that spreadsheet apps (Excel, LibreOffice Calc) treat as the start of a formula: `=`, `+`, `-`, `@`, `|`, tab `\t`, carriage return `\r`, plus Unicode look-alike versions (minus `−`, fullwidth `＝＋－＠｜`, small `﹦﹢﹣﹫`).
    - *Why we wrote it that way:* Prevents CSV formula injection, where opening a scan report in Excel could secretly execute commands.
  - **Lines 111-118:** `def _safe_str_value(value: Any) -> str:`
    - *What it does:* Same oversized-integer guard as `models.py` (blocks Python 3.11+ `ValueError` on huge ints) and safely converts any value to text.
  - **Lines 121-127:** `def _strip_extended_prefix(path_str: str) -> str:`
    - *What it does:* Strips Windows extended-length prefixes (`\\?\` and `\\?\UNC\`, case-insensitive on `unc`) so path comparisons work consistently.
    - *Concrete example:* `\\?\C:\Temp\report.json` becomes `C:\Temp\report.json`; `\\?\UNC\server\share` becomes `\\server\share`.
  - **Lines 130-148:** `def _normalize_win_compare_path(path_str: str) -> Path:`
    - *What it does:* Cleans a path strictly for comparing two folders on Windows: strips extended prefix, splits drive (`C:`) from the rest, splits on `\` or `/`, strips trailing spaces and dots from each folder name (Windows secretly ignores trailing dots/spaces, so `folder...` equals `folder`), rebuilds the path, and wraps it in `os.path.normcase(...)` (which lowercases on Windows because Windows filenames are case-insensitive).
    - *Why we wrote it that way:* Stops someone from sneaking an output file into the input folder using tricks like `C:\scans. ` vs `C:\scans`.
  - **Lines 151-152:** `class SafetyError(ValueError):`
    - *What it does:* Creates a custom error type named `SafetyError` (built on top of Python's `ValueError`). Whenever a safety invariant is violated, SentinelDesk raises `SafetyError` so callers can recognize and handle it cleanly.
  - **Lines 155-165:** `def _is_reparse_or_symlink(st: os.stat_result) -> bool:`
    - *What it does:* Inspects file metadata (`st`) and returns `True` if it is a symbolic link (`stat.S_ISLNK`), has the Windows `FILE_ATTRIBUTE_REPARSE_POINT` bit set (checked using bitwise AND `&`), or has a non-zero `st_reparse_tag`.
    - *Why we wrote it that way:* A symlink or junction could trick the scanner into reading `C:\Windows\System32\...` or overwriting an unrelated file when the user only pointed at a folder of downloads.
  - **Lines 168-184:** `def _check_reserved_component(component: str) -> None:`
    - *What it does:* Skips empty parts, `"."`, and `".."`. Otherwise checks the piece before the first dot (with trailing spaces/dots stripped and uppercased) AND the full piece (trailing spaces/dots stripped and uppercased) against `_RESERVED_DOS_NAMES`. Raises `SafetyError` on a match.
    - *Concrete example:* `nul.pdf`, `COM1.exe`, or `CONIN$. ` are all rejected.
  - **Lines 187-234:** `def _check_stat_prefixes(raw_path: str) -> None:`
    - *What it does:* Splits the path into step-by-step prefixes (for example `C:\`, `C:\Users`, `C:\Users\me`, `C:\Users\me\file.txt`) **without** collapsing `..` first. For each existing prefix, calls `os.lstat(prefix)` (which inspects the link itself instead of following it). Stops early if a prefix does not exist yet (`FileNotFoundError` / `ENOENT`). Raises `SafetyError` if a non-directory blocks the path (`NotADirectoryError`), if inspection fails unexpectedly (allowing only bare drive-root `EINVAL` on Windows), or if `_is_reparse_or_symlink(st)` is `True`.
    - *Why we wrote it that way:* Catches a symlink sitting *before* `..` (like `C:\safe\symlink_to_secret\..\something`) before path normalization can hide it.
  - **Lines 237-301:** `def check_safe_path(path: Path) -> None:`
    - *What it does:* The master path bouncer. In order:
      1. Lines 243-252: Accepts only `Path` or `str` (no raw `bytes` paths).
      2. Lines 253-256: Rejects empty/whitespace-only paths and null bytes (`\x00`, a classic truncation trick).
      3. Lines 259-271: Rejects UNC network paths and device namespaces (`\\`, `//`, `\/`, `/\`, `\??\`, `/??/`, both before and after turning `/` into `\`). This keeps SentinelDesk strictly offline and stops Windows from making network SMB connections to an attacker's server!
      4. Lines 274-286: Allows at most one ASCII drive-letter prefix like `C:\` (rejecting drive-relative paths like `C:file.txt`), then rejects any remaining `:` — blocking NTFS Alternate Data Streams (hidden streams like `report.txt:secret.exe`).
      5. Lines 289-290: Runs `_check_reserved_component` on every path segment.
      6. Lines 293-301: Runs `_check_stat_prefixes` on the raw path first, then on `os.path.abspath(raw)` (to also check parent folders of the current working directory when given a relative path).
  - **Lines 304-384:** `def read_regular_bytes(path: Path, max_bytes: int = MAX_FILE_BYTES) -> bytes:`
    - *What it does:* Safely reads a normal file into memory using one single open handle and a strict byte limit.
    - *Lines 306-310:* Rejects bad `max_bytes` (must be non-negative `int`, not `bool`), converts `path` to `Path`, calls `check_safe_path`.
    - *Lines 312-317:* Builds OS open flags using bitwise OR `|`: read-only (`O_RDONLY`), raw binary mode on Windows (`O_BINARY`), never follow final symlink (`O_NOFOLLOW`), and never block on special pipes/devices (`O_NONBLOCK`).
    - *Lines 319-335:* Calls `os.lstat` *before* opening and rejects symlinks/reparse points and non-regular files (folders, pipes, devices).
    - *Lines 337-355:* Opens the file to get a **file descriptor** (`fd`, a numbered ticket to the already-opened file), then inspects that exact open ticket with `os.fstat(fd)`. Re-checks regular-file and non-reparse status. **Lines 346-350** compare `(st_dev, st_ino)` (device + unique file ID) between `pre_lstat` and `fstat` to defeat **TOCTOU races** ("Time-Of-Check to Time-Of-Use" — an attacker swapping the file in the microsecond between checking and opening). Rejects files larger than `max_bytes`.
    - *Lines 357-372:* Reads in 64 KB chunks into a `bytearray` (a growable bucket of bytes), intentionally requesting at most `max_bytes - total + 1` bytes so if a file grows *while* being read, SentinelDesk notices the extra byte and stops immediately with `SafetyError`.
    - *Lines 379-384 (`finally:`):* Code in `finally:` *always* runs even when an error occurs, guaranteeing the file descriptor is closed so we never leak OS handles.
  - **Lines 387-422:** `def ensure_distinct_output_dir(source_path: Path | None, out_dir: Path) -> Path:`
    - *What it does:* Validates `out_dir`, resolves it, strips extended prefixes, re-checks it, and ensures it is not an existing file. If `source_path` is provided, checks that `out_dir` is NOT the same folder as (nor nested inside) the folder holding `source_path` by normalizing both with `_normalize_win_compare_path` and testing `norm_out.relative_to(norm_src_dir)`.
    - *Why we wrote it that way:* Keeps generated reports cleanly separated from the suspicious input folder so analysts do not accidentally mix output artifacts with untrusted samples.
  - **Lines 425-434:** `def _write_all_fd(fd: int, data: bytes) -> None:`
    - *New term — `memoryview`:* A zero-copy window onto bytes, allowing slicing without duplicating megabytes in RAM.
    - *What it does:* Loops until every single byte is written (because `os.write` is allowed to write only part of a buffer per call). Raises `OSError` if `0` bytes are written (prevents an infinite loop).
  - **Lines 437-598:** `def write_bytes_atomic(dest: Path, data: bytes, *, allow_overwrite: bool = False, private_mode: int = 0o600) -> Path:`
    - *What "atomic" means:* Either the complete, finished file appears at `dest`, or nothing changes — never a half-written corrupted file if the power cuts out or the program crashes.
    - *Lines 445-452:* Validates `data` is bytes-like, `private_mode` is an `int` (not `bool`) in `0..0o777` (`0o600` is octal permission "owner read+write only"), and calls `check_safe_path(target)`.
    - *Lines 454-464:* Creates missing parent folders with `mkdir(parents=True, exist_ok=True)`, then re-checks both `parent` and `target` to block symlink/reparse races.
    - *Lines 466-489:* Calls `os.lstat` on `target` if it already exists; refuses symlinks/reparse points, non-regular files, and (unless `allow_overwrite=True`) refuses to overwrite existing files.
    - *Lines 495-505:* Creates a uniquely named hidden temp file (`.sentineldesk-*.tmp`) in the same folder using `tempfile.mkstemp`, writes all bytes, applies `os.fchmod(tmp_fd, private_mode)` on non-Windows OSes (POSIX permission bits do not apply on Windows), calls `os.fsync` to flush bytes to disk, and closes it.
    - *Lines 507-511:* If `allow_overwrite=True`, re-checks `target` and calls `os.replace` (an atomic rename over the destination).
    - *Lines 513-536:* When `allow_overwrite=False`, uses `os.link(tmp_name, str(target))` (creates a hard link atomically; fails safely with `FileExistsError` if another process created the destination a microsecond earlier). Only allows a specific fallback if the filesystem does not support hard links (plus `EACCES` on Windows for restricted sandboxes).
    - *Lines 538-581:* Fallback using `os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW` ("create only if it does not already exist"), writing, `fchmod` (non-Windows), `fsync`, closing, and deleting any partial file on error.
    - *Lines 588-598 (`finally:`):* Always closes `tmp_fd` if still open and deletes the temp file if it was not consumed by `os.replace`.
  - **Lines 601-617:** `def write_text_atomic(...) -> Path:`
    - *What it does:* Confirms `text` is a `str`, encodes it to UTF-8 bytes (`errors="replace"` avoids crashing on lone invalid surrogates), and delegates straight to `write_bytes_atomic`.
  - **Lines 620-657:** `def sanitize_display(text: str, max_len: int = 240) -> str:`
    - *What it does:* The main text sanitizer used everywhere in SentinelDesk.
      1. Lines 622-626: Returns `""` if `max_len <= 0` or `text is None`; safely converts non-strings via `_safe_str_value`.
      2. Line 629: Removes lone UTF-16 surrogate characters (`0xD800`–`0xDFFF`), which can crash UTF-8 encoders.
      3. Lines 632-638: Strips all 7 terminal escape-sequence regex patterns.
      4. Lines 640-650: Loops character by character: turns `\r`, `\n`, `\t` into a single space `" "`, drops anything in `_EXTRA_INVISIBLE_CHARS`, and drops any character whose Unicode category starts with `"C"` (control/format characters).
      5. Lines 652-657: Joins characters, trims outer spaces, and if longer than `max_len`, cuts it cleanly and adds `"..."` (when `max_len >= 4`).
    - *Concrete example:* `"\x1b[31mFAKE\x1b[0m\nreport\u202e.exe"` becomes `"FAKE report.exe"`.
  - **Lines 660-684:** `def sanitize_csv_cell(value: Any) -> str:`
    - *What it does:* Runs `sanitize_display` (max 4096 chars), then skips past any leading whitespace, `"` quotes, variation selector `\ufe0f`, or invisible/space/combining Unicode categories (`Zs`, `Cf`, `Cc`, `Mn`). Checks the first real visible character (both raw and **NFKC-normalized**, which turns fullwidth `＝` into plain `=`). If it matches `_CSV_FORMULA_PREFIXES`, prepends a single quote `'` so spreadsheets treat it as plain text.
    - *Concrete example:* `'  "＝cmd|\' /C calc\'!A0'` gets prefixed with `'` so Excel displays it harmlessly instead of treating it as a formula.
  - **Lines 687-700:** `def sanitize_md_cell(value: Any) -> str:`
    - *What it does:* Runs `sanitize_display` (max 4096 chars), deletes backticks `` ` ``, escapes backslashes `\`, converts `&`, `<`, `>` to HTML entities (`&amp;`, `&lt;`, `&gt;`), and escapes table/link characters `|`, `[`, `]`.
    - *Why we wrote it that way:* Keeps untrusted filenames or email text from breaking Markdown tables or injecting fake links/HTML when rendered.
  - **Lines 703-707:** `def safe_sha256(data: bytes) -> str:`
    - *What it does:* Verifies `data` is bytes-like and computes its lowercase 64-character hexadecimal SHA-256 fingerprint.
    - *Analogy:* A SHA-256 hash is like a unique 64-character digital fingerprint of a file's exact bytes — change even one comma and the entire fingerprint changes.

---

---

## File: `src/sentineldesk/hash_check.py` (301 lines) — The Offline Fingerprint Checker
- **One-sentence job:** Checks a file's SHA-256 fingerprint against a tiny built-in harmless demo list and an optional local blocklist file, and builds a read-only VirusTotal reference link without ever going online.
- **Line-by-line walkthrough:**
  - **Lines 1-6:** Docstring explicitly clarifying that `SYNTHETIC_DEMO_BLOCKLIST` contains **only** harmless placeholder hashes — no live malware hashes and not even the EICAR antivirus test string.
  - **Lines 8-17:** Imports: `annotations`, `json`, `math`, `Path`, `re`, `Any`, plus `SafetyError`, `read_regular_bytes`, `sanitize_display` from `fs_safe`, and `Finding`, `VALID_SEVERITIES` from `models`.
  - **Lines 19-20:** Hard size caps:
    - `MAX_BLOCKLIST_BYTES = 4 * 1024 * 1024` (4 MB max blocklist file).
    - `MAX_BLOCKLIST_ENTRIES = 50_000` (50,000 hashes max).
    - *Why we wrote them that way:* Stops a giant crafted blocklist from exhausting memory.
  - **Lines 22-23:**
    - `_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")`: Matches **only** exactly 64 lowercase hexadecimal characters (`0`–`9`, `a`–`f`).
    - `_RESERVED_KEYS = frozenset({"__proto__", "constructor", "prototype"})`: Blocks JavaScript prototype-pollution keys inside JSON blocklists.
  - **Lines 25-31:** `_SEVERITY_DEFAULT_SCORES`: A dictionary mapping severity labels to default numeric risk points: `"CRITICAL": 45`, `"HIGH": 28`, `"MEDIUM": 14`, `"LOW": 5`, `"INFO": 0`.
  - **Lines 33-54:** `SYNTHETIC_DEMO_BLOCKLIST`: A nested dict mapping 3 harmless SHA-256 fingerprints (computed from `"SENTINELDESK-SYNTHETIC-DEMO-MARKER-001"`, `002`, and `003`) to their `label`, `severity`, and `description`:
    - Marker 001 (`f1c17ee4...`): `"HIGH"`
    - Marker 002 (`5f1e5a1e...`): `"CRITICAL"`
    - Marker 003 (`88521cff...`): `"MEDIUM"`
  - **Lines 57-68:** `def _validate_sha256(sha256_hex: Any) -> str:`
    - *What it does:* Ensures the input is a `str`, rejects any leading/trailing spaces (`sha256_hex != sha256_hex.strip()`), lowercases it, and checks `_SHA256_RE.fullmatch(normalized)`. Raises `SafetyError` if invalid.
    - *Concrete example:* `"ABCD..."` (uppercase, 64 valid hex chars) becomes `"abcd..."`, whereas `"abcd...\n"` or `"../../etc/passwd"` is rejected.
    - *Why we wrote it that way:* Guarantees nothing untrusted can ever sneak into a VirusTotal URL or dictionary lookup.
  - **Lines 71-79:** JSON parser guard callbacks:
    - `_reject_json_constant(token)`: Rejects non-standard JSON tokens like `NaN`, `Infinity`, or `-Infinity`.
    - `_reject_non_finite_float(token)`: Rejects huge floating-point literals that overflow into `inf` (like `1e9999`).
  - **Lines 82-95:** `def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:`
    - *What it does:* Runs on every JSON object (`{...}`) during parsing. Rejects non-string keys, rejects `_RESERVED_KEYS`, and rejects duplicate keys **case-insensitively** (`seen_lower`).
    - *Why we wrote it that way:* Stops duplicate-key confusion (e.g., having both `"ABCDEF..."` and `"abcdef..."` with different severities so two tools disagree on which one wins).
  - **Lines 98-106:** `def _normalize_severity(raw_severity: Any, *, default: str = "CRITICAL") -> str:`
    - *What it does:* Returns `default` if omitted (`None`). Otherwise demands a `str`, trims and uppercases it, and verifies it is in `VALID_SEVERITIES`.
  - **Lines 109-133:** `def _parse_entry_value(raw_val: Any) -> dict[str, str]:`
    - *What it does:* Accepts either:
      - A plain string label (e.g., `"Suspicious sample"`), giving it default severity `"CRITICAL"` and a standard description.
      - A dict with optional string fields `"label"`, `"description"`, and `"severity"` (validated via `_normalize_severity`).
    - *Lines 118-126:* Rejects non-string labels or descriptions (so `{"label": 123}` or `{"label": ["x"]}` fails loudly instead of silently turning into weird text).
  - **Lines 136-196:** `def _parse_json_blocklist(text: str) -> dict[str, dict[str, str]]:`
    - *Lines 137-147:* Calls `json.loads` with all three strict hooks (`parse_constant`, `parse_float`, `object_pairs_hook`), catching malformed JSON or deeply nested `RecursionError` and wrapping them in `SafetyError`.
    - *Lines 151-164:* Detects wrapper objects whose keys are a subset of `{"hashes", "entries", "description", "version", "name", "synthetic_demo_only"}`. Checks `synthetic_demo_only` is a `bool` if present, forbids having both `"hashes"` and `"entries"` at the same time, rejects `None` containers, and unwraps the inner list or dict.
    - *Lines 166-182:* Handles a JSON **list** of SHA-256 strings (enforcing `MAX_BLOCKLIST_ENTRIES`, validating every item is a string and valid SHA-256, and rejecting duplicate hashes).
    - *Lines 184-194:* Handles a JSON **dict** mapping SHA-256 keys to string/object values (enforcing cap, validating keys, rejecting duplicates, parsing values with `_parse_entry_value`).
    - *Line 196:* Rejects any other JSON shape (like a bare number or boolean).
  - **Lines 199-222:** `def _parse_text_blocklist(text: str) -> dict[str, dict[str, str]]:`
    - *What it does:* Parses line-by-line plain-text blocklists. Skips blank lines and `#` comment lines. Enforces `MAX_BLOCKLIST_ENTRIES`. Splits each line on whitespace, commas, or semicolons (`maxsplit=1`) so `<sha256>`, `<sha256> <label>`, and `<sha256>,<label>` all work. Validates the hash, rejects duplicates (reporting the exact `line_no`), sanitizes the optional label (max 120 chars), and sets severity to `"CRITICAL"`.
  - **Lines 225-239:** `def _load_blocklist(path: Path) -> dict[str, dict[str, str]]:`
    - *What it does:* Reads the file safely using `read_regular_bytes(path, max_bytes=MAX_BLOCKLIST_BYTES)` (so all symlink, ADS, DOS-name, and size-cap checks apply automatically). Rejects null bytes (`b"\x00"`), strictly decodes UTF-8 (`errors="strict"`), strips an optional UTF-8 BOM (`\ufeff`), returns `{}` for empty files, and chooses JSON parsing if the file ends in `.json` or starts with `{` or `[`, otherwise plain-text parsing.
  - **Lines 242-295:** `def lookup_sha256(sha256_hex: str, blocklist_path: Path | None = None) -> list[Finding]:`
    - *What it does:* Validates the digest first.
      - Lines 247-269: Checks `SYNTHETIC_DEMO_BLOCKLIST`; on a hit, appends a `Finding` with `id="HASH-DEMO"` and `source="hash:synthetic-demo"`. Note the evidence shows only the first 24 hex characters (`digest[:24]...`).
      - Lines 271-293: If `blocklist_path` is provided, loads it with `_load_blocklist` and checks for a match; on a hit, appends a `Finding` with `id="HASH-LOCAL"` and `source="hash:local-blocklist"`, including the sanitized blocklist filename in evidence.
  - **Lines 298-301:** `def build_virustotal_link(sha256_hex: str) -> str:`
    - *What it does:* Validates the SHA-256 hex digest and returns `f"https://www.virustotal.com/gui/file/{digest}"`. It **never** opens a network connection — it only formats a safe link a human can choose to visit manually.

---

## File: `src/sentineldesk/file_scanner.py` (1647 lines) — The Static File Detective (Part A: Lines 1–868)
- **One-sentence job:** Safely examines a file's name, fingerprint, magic bytes, Windows PE executable structure, randomness (entropy), PDF tags, and script commands **without ever running the file**.
- **Line-by-line walkthrough (Lines 1–868):**
  - **Line 1:** Docstring explaining it uses pure Python 3.10+ standard library (zero third-party dependencies).
  - **Lines 3-22:** Imports: `annotations`, `Counter` (counts how often each item appears), `math`, `Path`, `re`, `struct` (reads raw binary bytes as numbers like integers), `Any`, helpers from `fs_safe` (including `_EXTRA_INVISIBLE_CHARS`), `hash_check`, and `models`.
  - **Lines 24-27:** Size and structural caps:
    - `MAX_SCAN_TEXT_BYTES = 2 * 1024 * 1024` (2 MB max slice for text/PDF pattern scanning).
    - `MAX_PE_API_SCAN_BYTES = 8 * 1024 * 1024` (8 MB max slice for scanning Windows API names inside executables).
    - `MAX_PE_SECTION_ENTROPY_BYTES = MAX_FILE_BYTES` (32 MB total budget for computing section entropy so overlapping PE sections cannot make the scanner do the same work 96 times!).
    - `MAX_PE_SECTIONS = 96` (matches normal Windows loader limits).
  - **Lines 29-39:** PE header constants:
    - `_IMAGE_SCN_MEM_EXECUTE = 0x20000000` (bit flag meaning "this section holds runnable code").
    - `_IMAGE_SCN_MEM_WRITE = 0x80000000` (bit flag meaning "this section can be overwritten while running").
    - `_PE_MACHINE_NAMES`: Dict translating CPU code numbers into readable names (`0x014C` = x86, `0x8664` = x64, `0x01C0` = ARM, `0x01C4` = ARMv7, `0xAA64` = ARM64).
  - **Lines 41-63:** `_KNOWN_PACKER_SECTIONS` (`frozenset[str]`): Lowercase section names associated with executable packers/protectors (`upx0`, `upx1`, `upx2`, `.upx`, `.aspack`, `.adata`, `.mpress`, `.mpress1`, `.mpress2`, `.themida`, `.vmp0`, `.vmp1`, `.petite`, `.nsp0`, `.nsp1`, `.enigma1`, `.enigma2`, `.pec1`, `.pec2`).
  - **Lines 65-97:** `_DECOY_EXTENSIONS`: Harmless-looking extensions attackers place earlier in a filename (`.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.txt`, `.rtf`, `.csv`, images, media, archives, macro docs, `.html`, `.htm`, `.eml`).
  - **Lines 99-138:** `_DANGEROUS_EXTENSIONS`: 34 executable/script/shortcut/container extensions dangerous behind a decoy (`.exe`, `.dll`, `.scr`, `.pif`, `.com`, `.bat`, `.cmd`, `.ps1`, `.psm1`, `.pyw`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.hta`, `.cpl`, `.msc`, `.msi`, `.msp`, `.jar`, `.reg`, `.lnk`, `.scf`, `.url`, `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`, `.xll`, `.diagcab`, `.appref-ms`, `.one`).
  - **Lines 140-206:** Focused extension groups:
    - `_HIGH_RISK_LURE_EXTENSIONS`: `.lnk`, `.scr`, `.hta`, `.pif`, `.scf`, `.url`.
    - `_CONTAINER_LURE_EXTENSIONS`: `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`.
    - `_PE_EXTENSIONS`: `.exe`, `.dll`, `.scr`, `.sys`, `.cpl`, `.ocx`, `.drv`, `.efi`, `.com`.
    - `_SCRIPT_EXTENSIONS`: 15 script types including `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.py`, `.sh`, `.reg`.
    - `_TEXT_SCANNABLE_EXTENSIONS`: Union (`|`) of `_SCRIPT_EXTENSIONS` plus `.pdf`, `.txt`, `.log`, `.html`, `.htm`, `.xml`, `.svg`, `.csv`, `.ini`, `.cfg`, `.json`.
    - `_DOCUMENT_OR_MEDIA_EXTENSIONS`: 29 extensions expected to be passive documents, media, archives, or data files (used to catch disguised executables).
    - `_DOC_PASSIVE_EXTENSIONS`: `.md`, `.txt`, `.json` (skipped during script-pattern scanning so study notes or READMEs do not trigger noisy false positives).
    - `_POWERSHELL_EXTENSIONS`: `.ps1`, `.psm1`, `.psd1`.
  - **Lines 207-213:** Helper regexes:
    - `_PS_CONTEXT_RE`: Case-insensitive (`(?i)`) check for PowerShell context keywords (`powershell`, `pwsh`, `downloadstring`, `webclient`, `frombase64string`, `new-object`, `invoke-expression`, `iwr`, `irm`, `iex`, flags like `-enc`/`-ep`/`-w`). Used later to avoid flagging the English/code word `iex` inside unrelated non-PowerShell text.
    - `_UNICODE_DASH_RE`: Matches Unicode en-dash, em-dash, and horizontal bar (`\u2013`–`\u2015`) — attackers swap them for `-` in obfuscated flags like `–enc`.
    - `_PDF_HEX_ESCAPE_RE`: Matches PDF `#XX` name hex escapes (byte pattern `rb"#([0-9A-Fa-f]{2})"` — `b` means raw bytes, `r` means raw string so backslashes stay literal). Example: `/#4aa#73` decodes to `/Js` / `/Launch` evasions.
  - **Lines 214-234:** `_ZIP_COMPATIBLE_EXTENSIONS` (`.zip`, `.docx`, `.xlsx`, `.pptx`, `.jar`, `.apk`, `.odt`, `.whl`, etc. — many modern files are actually ZIP files underneath, so we do NOT falsely flag them as disguised archives) and `_IMAGE_EXTENSIONS` (`.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.webp`).
  - **Lines 236-253:** Filename spoofing character sets:
    - `_BIDI_SPOOF_CHARS`: 12 Unicode bidirectional control characters, notably `\u202e` (Right-to-Left Override, which can reverse `report\u202efdp.exe` on screen so it reads `reportexe.pdf`!).
    - `_ZERO_WIDTH_SPOOF_CHARS`: `_EXTRA_INVISIBLE_CHARS - _BIDI_SPOOF_CHARS` (set subtraction: all invisible fillers *except* the bidi ones already in `_BIDI_SPOOF_CHARS`).
  - **Lines 255-273:** `_PE_API_SPECS`: Tuple of 16 `(api_name, group, compiled_bytes_regex)` triples representing classic Windows APIs grouped into:
    - `"injection"`: `VirtualAlloc(Ex)`, `WriteProcessMemory`, `CreateRemoteThread(Ex)`, `NtUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, `VirtualProtect(Ex)`.
    - `"hook"`: `SetWindowsHookEx(A/W)`, `GetAsyncKeyState`.
    - `"persistence"`: `RegSet(Key)Value(Ex)(A/W)`, `RegCreateKey(Ex)(A/W)`.
    - `"execution"`: `WinExec`, `ShellExecute(Ex)(A/W)`.
    - `"download"`: `URLDownloadToFile(A/W)`, `InternetOpen(Url)(A/W)`, `WinHttpOpen`.
    - Uses `\b` word boundaries so partial words inside unrelated strings do not trigger false hits.
  - **Lines 275-390:** `_SCRIPT_PATTERNS`: Tuple of 11 linear, ReDoS-free rules `(id, severity, score, title, pattern, explanation, recommendation)`:
    1. `SCR-ENC` (`HIGH`, 28): PowerShell `-EncodedCommand` and every valid prefix abbreviation down to `-e` followed by 8+ Base64-like characters.
    2. `SCR-IEX` (`HIGH`, 28): `Invoke-Expression` or `iex`.
    3. `SCR-DL` (`HIGH`, 28): `DownloadString`, `DownloadFile`, `DownloadData`, `Net.WebClient`, `System.Net.WebClient`.
    4. `SCR-B64` (`MEDIUM`, 14): `FromBase64String`.
    5. `SCR-BYPASS` (`MEDIUM`, 14): `-ExecutionPolicy Bypass/Unrestricted` (down to `-ep`/`-ex`) or `-WindowStyle Hidden/1` (down to `-w`).
    6. `SCR-CERTUTIL` (`HIGH`, 28): `certutil` + `-urlcache`/`/urlcache` or `-decode`/`/decode` within 512 chars on the same line (notice the bounded `{0,512}` keeps regex runtime strictly linear!).
    7. `SCR-BITSADMIN` (`HIGH`, 28): `bitsadmin /transfer` or `mshta http(s)://...` within 512 chars on the same line.
    8. `SCR-SCHTASKS` (`HIGH`, 28): `schtasks /create` within 512 chars on the same line.
    9. `SCR-REGRUN` (`HIGH`, 28): Windows Registry `Run` / `RunOnce` keys under `HKCU` or `HKLM`.
    10. `SCR-WSCRIPT` (`MEDIUM`, 14): `WScript.Shell`, `Shell.Application`, or `ADODB.Stream`.
    11. `SCR-WEBHOOK` (`HIGH`, 28): Hardcoded Discord webhook URLs (including `ptb.`/`canary.`) or Telegram bot API URLs (`{1,120}` bounded).
  - **Lines 392-430:** `_PDF_TAG_PATTERNS`: 4 byte regexes looking for dangerous PDF actions using a **lookahead** `(?=...)` so `/JS` matches at delimiters or end-of-file (`\Z`) without falsely matching prose like `/JS/bundle.js`:
    1. `PDF-LAUNCH` (`CRITICAL`, 45): `/Launch`.
    2. `PDF-JS` (`HIGH`, 28): `/JavaScript` or `/JS` (also allows `/JS/A...` uppercase sub-names).
    3. `PDF-OPENACTION` (`MEDIUM`, 14): `/OpenAction` or `/AA`.
    4. `PDF-EMBED` (`MEDIUM`, 14): `/EmbeddedFile`.
  - **Lines 433-440:** `def _extract_raw_basename(filename: str) -> str:`
    - *What it does:* Splits a filename on both `/` and `\`, then walks backwards and returns the last non-empty piece.
    - *Concrete example:* `"C:\\Users\\Alice\\invoice.pdf.exe"` becomes `"invoice.pdf.exe"`, and even on Linux/macOS it understands Windows backslashes.
  - **Lines 443-454:** `def _escape_invisible_for_evidence(raw: str, max_len: int = 120) -> str:`
    - *What it does:* Instead of letting `sanitize_display` silently erase sneaky hidden characters, replaces bidi, zero-width, and control characters (`< 0x20` or `0x7F`) with visible `<U+XXXX>` hex tags so an analyst can actually *see* the attack!
    - *Concrete example:* `"invoice\u202efdp.exe"` displays as `"invoice<U+202E>fdp.exe"`.
  - **Lines 457-470:** `def _extract_extensions(raw_basename: str) -> list[str]:`
    - *What it does:* Strips trailing spaces and dots (mimicking Windows), ignores leading-dot Unix dotfiles with no second dot (like `.gitignore`), splits on `.`, trims and lowercases each piece after the first, and prepends `.`.
    - *Concrete example:* `"invoice.pdf.exe. "` becomes `[".pdf", ".exe"]`.
  - **Lines 473-484:** `def _shannon_entropy(data: bytes) -> float:`
    - *Plain-English idea:* **Shannon entropy** measures how unpredictable bytes are on a scale from `0.0` (all identical, like `AAAAAAA`) to `8.0` (completely random, like encrypted or compressed data).
    - *What it does:* Counts every byte value (`0..255`) in a single pass with `Counter(data)`, converts each count to probability `p`, sums `-p * log2(p)`, and rounds to 4 decimal places.
  - **Lines 487-495:** `def _has_pe_sig_or_binary_bytes(data: bytes) -> bool:`
    - *What it does:* Prevents plain English text files that happen to start with the letters `"MZ"` (for example, `"MZ is my initials..."`) from being mistaken for Windows executables. Returns `True` only if either the `e_lfanew` pointer at offset `0x3C` (60) points to a real `b"PE\x00\x00"` signature, OR the first 4096 bytes contain binary control bytes / null bytes (`0`).
  - **Lines 498-565:** `def _detect_magic_type(data: bytes) -> str:`
    - *Plain-English idea:* File extensions can lie (you can rename `game.exe` to `photo.jpg`). **Magic bytes** are the real signature stamp stored inside the first few bytes of the file.
    - *What it checks:*
      - Empty bytes -> `"empty"`
      - `MZ` (with `_has_pe_sig_or_binary_bytes`) -> `"pe"` (Windows EXE/DLL)
      - `\x7fELF` -> `"elf"` (Linux binary)
      - 4 macOS Mach-O signatures -> `"macho"`
      - `\xca\xfe\xba\xbe` -> `"macho_or_class"` (Java class or macOS universal binary)
      - `%PDF-` within the first 1024 bytes -> `"pdf"` (PDF spec allows small preamble bytes)
      - `L\x00\x00\x00\x01\x14\x02\x00` -> `"lnk"` (Windows shortcut)
      - `PK\x03\x04` / `PK\x05\x06` / `PK\x07\x08` -> `"zip"`
      - `Rar!\x1a\x07` -> `"rar"`, `7z\xbc\xaf\x27\x1c` -> `"7z"`, `\x1f\x8b` -> `"gzip"`
      - `{\rtf` -> `"rtf"`, `\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1` -> `"ole2"` (older Office docs)
      - `\x89PNG\r\n\x1a\n` -> `"png"`, `\xff\xd8\xff` -> `"jpeg"`, `GIF87a`/`GIF89a` -> `"gif"`, `RIFF....WEBP` -> `"webp"`
      - `CD001` at sector offsets `0x8001`, `0x8801`, or `0x9001` -> `"iso"` (disk image)
      - Lines 547-563: Checks if the first 4096 bytes look like text — UTF-16 BOM (`\xff\xfe` or `\xfe\xff`), zero null bytes with at least 85% printable bytes, or BOM-less UTF-16LE/BE (at least 70% nulls in odd positions and under 10% in even positions, or vice versa).
      - Fallback: `"binary"`.
  - **Lines 568-587:** `def _decode_for_text_scan(data: bytes) -> str:`
    - *What it does:* Slices at most `MAX_SCAN_TEXT_BYTES` (2 MB), detects UTF-16LE/BE with or without a BOM (checking the first 2048 bytes), and otherwise decodes as UTF-8 (`errors="replace"`), falling back to `latin-1`.
    - *Why we wrote it that way:* Windows PowerShell and registry scripts are frequently saved as UTF-16LE; without this, every letter would be separated by a hidden `\x00` byte and regexes would miss them completely.
  - **Lines 590-722:** `def _check_filename_spoofing(...) -> tuple[list[Finding], bool]:`
    - *What it does:*
      - Lines 600-655: Checks raw basename for bidi/RLO (`FILE-RLO`, `CRITICAL`, 45), else zero-width/invisible chars (`FILE-INVIS`, `HIGH`, 28), and separately control chars (`FILE-CTRL`, `MEDIUM`, 14). Uses `_escape_invisible_for_evidence` so analysts see `<U+XXXX>` markers.
      - Lines 657-685: Checks **both** `exts` and `stripped_exts` (after stripping invisible chars, preventing an attacker from breaking `.pdf.exe` detection with a zero-width space inside `.exe`!). If there are at least 2 extensions, the final one is in `_DANGEROUS_EXTENSIONS`, and any earlier one is in `_DECOY_EXTENSIONS`, emits `FILE-DBL-EXT` (`CRITICAL`, 45) and sets `double_ext = True`.
      - *Concrete example:* `invoice_2026.pdf.exe` has `exts = [".pdf", ".exe"]`, decoy `.pdf`, actual `.exe` -> `FILE-DBL-EXT`!
      - Lines 687-720: If not already flagged as double-extension, checks `_HIGH_RISK_LURE_EXTENSIONS` (`FILE-LURE-EXT`, `HIGH`, 28) or `_CONTAINER_LURE_EXTENSIONS` (`FILE-CONTAINER-EXT`, `MEDIUM`, 14).
  - **Lines 725-867:** `def _check_magic_mismatch(...) -> list[Finding]:`
    - *What it does:* Compares the real magic-byte file type against the extension written on the filename:
      - Windows `pe` disguised as document/media/script -> `FILE-MZ-MISMATCH` (`CRITICAL`, 45).
      - Linux `elf` disguised as doc/media/script -> `FILE-ELF-MISMATCH` (`HIGH`, 28).
      - macOS `macho` (or `macho_or_class` when extension is not `.class`/`.jar`) disguised as doc/media/script -> `FILE-MACHO-MISMATCH` (`HIGH`, 28).
      - Disk image `iso` not ending in `.iso`/`.img` -> `FILE-ISO-MISMATCH` (`HIGH`, 28).
      - Windows shortcut `lnk` not ending in `.lnk` -> `FILE-LNK-MISMATCH` (`CRITICAL`, 45).
      - `.pdf` extension whose bytes are not `"pdf"` (for files >= 8 bytes) -> `FILE-PDF-INVALID` (`MEDIUM`, 14).
      - Archive (`zip`, `rar`, `7z`) disguised as an image, `.pdf`, or `.txt` -> `FILE-ARC-MISMATCH` (`MEDIUM`, 14). (Notice `.docx`/`.xlsx`/`.jar` are NOT flagged here!)

Continued in Part 3 of 3 (`file_scanner.py` Lines 869–1647 and `lab.py`).

---

---

## File: `src/sentineldesk/file_scanner.py` (continued — Part B: Lines 870–1647)

- **Lines 870-1236:** `def _parse_pe_and_apis(data: bytes, safe_name: str) -> tuple[bool, dict[str, Any], list[Finding]]:`
  - *Plain-English idea:* Every Windows `.exe` or `.dll` uses the **PE** ("Portable Executable") format — a table of contents at the front of the file telling Windows which CPU it runs on and where its code/data "sections" live. This function reads that table of contents **purely as bytes**, never running a single instruction.
  - *New term — `struct.unpack_from("<HHIIIHH", data, coff_off)`:* Reads raw binary bytes as typed numbers. `<` means **little-endian** (least-significant byte first, the standard Intel/Windows order); `H` = 2-byte unsigned number; `I` = 4-byte unsigned number; `8s` = 8 raw bytes of text.
  - *Step-by-step:*
    - **Lines 875-876:** Quick exit if shorter than 64 bytes, does not start with `b"MZ"`, or fails `_has_pe_sig_or_binary_bytes`.
    - **Lines 879-899:** Reads `e_lfanew` (the byte offset pointing to the `"PE\x00\x00"` header) from offset `0x3C` (60). If it points before `0x40` or past `len(data) - 24`, records `PE-MALFORMED-OFF` (`MEDIUM`, 14) and stops safely instead of crashing.
    - **Lines 901-902:** Verifies `b"PE\x00\x00"` sits at that exact offset.
    - **Lines 904-915:** Unpacks the 20-byte COFF header (`machine`, `num_sections`, `opt_size`, `characteristics`), checks `characteristics & 0x2000` to see if it is a `.dll`, and reads the 2-byte optional-header magic (`0x20B` means 64-bit PE32+).
    - **Lines 917-940:** Computes where the section table starts (`opt_off + opt_size`). If `num_sections == 0` or `> MAX_PE_SECTIONS` (96), records `PE-SEC-COUNT` (`MEDIUM`, 14).
    - **Lines 942-1006:** Loops over at most `min(num_sections, 96)` sections (each entry is 40 bytes):
      - **Lines 948-965:** Stops cleanly with `PE-SEC-TRUNC` (`MEDIUM`, 14) if the section table runs past the end of the file.
      - **Lines 967-970:** Unpacks the 8-byte section name (cutting at the first null byte `\x00` and sanitizing to 16 chars, defaulting to `sec_{idx}`), virtual size/address, raw size/pointer, and section permission flags (`s_chars`).
      - **Lines 971-983:** Computes Shannon entropy for sections with `raw_size > 0`. If `raw_ptr + raw_size > len(data)`, appends to `oob_sections` instead of crashing. Caches results by `(raw_ptr, raw_size)` in `entropy_cache` and enforces `MAX_PE_SECTION_ENTROPY_BYTES` (32 MB) so crafted overlapping sections cannot cause repeated expensive work.
      - **Lines 985-995:** Checks permission bits:
        - Both executable AND writable (`RWX`) -> `rwx_sections`.
        - Name matches `_KNOWN_PACKER_SECTIONS` -> `packer_sections`.
        - Executable, at least 512 bytes, entropy >= `7.2` -> `high_entropy_exec_sections`.
        - Executable with `v_size > 0` but `raw_size == 0` -> `empty_exec_sections` (common staging trick for packers/injectors).
    - **Lines 1008-1096:** Turns any collected section flags into `Finding`s: `PE-RWX` (`HIGH`, 28), `PE-PACKER-SEC` (`MEDIUM`, 14), `PE-SEC-ENTROPY` (`HIGH`, 28), `PE-SEC-OOB` (`MEDIUM`, 14), `PE-EMPTY-EXEC` (`MEDIUM`, 14).
    - **Lines 1098-1225:** Scans the first `MAX_PE_API_SCAN_BYTES` (8 MB) against all 16 regexes in `_PE_API_SPECS`, then raises **one** highest-priority combination finding so scores do not double-count endlessly:
      - `VirtualAlloc` + `WriteProcessMemory` + `CreateRemoteThread` -> `PE-API-INJECT` (`CRITICAL`, 45) — classic process injection trio.
      - Any `download` + any `execution` -> `PE-API-DROPPER` (`HIGH`, 28).
      - Any `hook` + any `persistence` -> `PE-API-HOOK-PERSIST` (`HIGH`, 28).
      - 3 or more matched APIs -> `PE-API-MULTI` (`HIGH`, 28).
      - 1–2 APIs including a high-signal one (`CreateRemoteThread`, `WriteProcessMemory`, `SetWindowsHookEx`, `URLDownloadToFile`, `NtUnmapViewOfSection`) -> `PE-API-SENSITIVE` (`MEDIUM`, 14).
      - 1–2 weaker APIs -> `PE-API-INFO` (`LOW`, 5).
    - **Lines 1227-1236:** Returns `(True, pe_info, findings)` with machine name, bitness, DLL flag, optional magic, section count, section metadata list, and matched API names.

- **Lines 1239-1302:** `def _check_entropy(...) -> list[Finding]:`
  - *What it does:*
    - For PE executables (or `.exe`/`.dll`/etc. extensions) of at least 1024 bytes, **only if** a per-section entropy finding did not already fire (`not has_pe_section_entropy_hit`, avoiding double-penalty):
      - `entropy >= 7.2` -> `FILE-ENTROPY-HIGH` (`HIGH`, 28).
      - `6.8 <= entropy < 7.2` -> `FILE-ENTROPY-ELEV` (`MEDIUM`, 14).
    - For script extensions of at least 256 bytes with `entropy >= 5.8` -> `FILE-ENTROPY-SCRIPT` (`MEDIUM`, 14) — normal readable scripts have much lower entropy than encoded Base64 blobs.

- **Lines 1305-1313:** `def _decode_pdf_name_hex_escapes(raw: bytes) -> bytes:`
  - *What it does:* Inside a PDF, attackers can spell `/Launch` as `/#4caunch` using `#XX` hex codes. The nested helper `_repl` converts any `#XX` whose numeric value is printable ASCII (`0x20`–`0x7E`) back into its real byte character.
  - *Concrete example:* `b"/#4a#53"` becomes `b"/JS"`, letting the PDF tag regexes catch obfuscated tags cleanly.

- **Lines 1316-1323:** `def _normalize_script_text(text: str, final_ext: str) -> str:`
  - *What it does:* Replaces Unicode dashes (`–`, `—`, `―`) with plain ASCII `-`. For `.bat`/`.cmd` files, strips both caret `^` (Windows Command Prompt escape char) and backtick `` ` ``. For PowerShell files (or anything not in `_DOC_PASSIVE_EXTENSIONS`), strips backtick `` ` `` (PowerShell's escape char).
  - *Concrete example:* ``I`E`X`` becomes `IEX`; `pow^ersh^ell` (in a `.bat`) becomes `powershell`; `–EncodedCommand` becomes `-EncodedCommand`.

- **Lines 1326-1532:** `def _scan_script_and_pdf_patterns(data: bytes, file_type: str, final_ext: str, safe_name: str) -> list[Finding]:`
  - **Lines 1335-1356 (PDF scanning):** If `file_type == "pdf"` or `final_ext == ".pdf"`, slices up to `MAX_SCAN_TEXT_BYTES` (2 MB), creates `decoded_pdf_slice` only if `b"#"` is present, and tests all 4 `_PDF_TAG_PATTERNS` against both the raw and decoded slices.
  - **Lines 1358-1393 (Script/text scanning):** Skips `_DOC_PASSIVE_EXTENSIONS` (`.md`, `.txt`, `.json`) so passive notes do not trigger noisy hits. Otherwise decodes with `_decode_for_text_scan`, normalizes with `_normalize_script_text`, checks `_PS_CONTEXT_RE` for PowerShell context, and tests all 11 `_SCRIPT_PATTERNS`:
    - **Lines 1371-1372:** Short `iex` (not the full word `invoke-expression`) only counts when PowerShell context is present (avoids false hits in non-PowerShell files).
    - **Lines 1373-1379:** Very short flags `-e` and `-en` only trigger `SCR-ENC` when PowerShell context is present OR the extension is `.bat`, `.cmd`, `.vbs`, `.js`, or `.hta` (so normal Unix/CLI flags like `grep -e pattern` do not falsely look like PowerShell).
  - **Lines 1395-1530 (Context-aware false-positive tuning):** Reduces severity *only* for clearly self-contained admin/diagnostic utilities, and **never** relaxes rules when any hard-malicious indicator (`SCR-ENC`, `SCR-B64`, `SCR-CERTUTIL`, `SCR-BITSADMIN`, `SCR-SCHTASKS`, `SCR-REGRUN`, `SCR-WSCRIPT`, `SCR-WEBHOOK`) is present:
    - **Lines 1407-1419:** Strips PowerShell `<# ... #>` block comments, `#` comments, `::` and `REM` batch comments, and quoted string literals (for diagnostic-cmdlet counting only) so malware cannot stick fake diagnostic cmdlet names inside comments or strings to trick the tuner!
    - **Lines 1421-1430:** Checks for risky loaders (`invoke-webrequest`, `invoke-restmethod`, `irm`, `iwr`, `downloadstring`, `downloadfile`, `frombase64string`, `assembly]::load`), dynamic method calls (`$a.$b(`), and file writes (`writeallbytes`, `out-file`, `set-content`, `add-content`). Notice `downloaddata` is intentionally handled separately just below for known speed-test hosts.
    - **Lines 1432-1446 (`self_polyglot`):** Recognizes a classic harmless batch/PowerShell hybrid that reads *its own* file via `$var = Get-Content $env:SELF` and runs a single `Invoke-Expression ($var -split ...)` with the same variable name, with no remote loader and no dynamic member call.
    - **Lines 1447-1457 (`all_dl_benign_speedtest`):** Recognizes scripts whose *only* download calls are `DownloadData("https://...")` pointing strictly to `speed.cloudflare.com/__down`, `cachefly.cachefly.net/`, or `proof.ovh.net/files/`, with no remote loader, dynamic call, or file write.
    - **Lines 1458-1470 (`is_diag_script`):** Counts 12 read-only Windows diagnostic cmdlets (`get-ciminstance`, `get-physicaldisk`, `get-mpcomputerstatus`, `get-netfirewallprofile`, `get-netadapter`, `resolve-dnsname`, `test-connection`, `get-hotfix`, `convertto-html`, `powercfg /batteryreport`, `get-scheduledtask`, `get-nettcpconnection`). Needs at least 4 distinct hits AND no `-WindowStyle Hidden` flag.
    - **Lines 1472-1530:** When matched, downgrades `SCR-IEX` (self-polyglot -> `LOW`, 6), `SCR-DL` (speed-test -> `LOW`, 5), and `SCR-BYPASS` (diagnostic context without hidden window -> `LOW`, 8) — still keeping them visible in the report rather than hiding them!

- **Lines 1535-1622:** `def scan_file_bytes(data: bytes, filename: str, *, blocklist_path: Path | None = None) -> tuple[list[Finding], dict[str, Any]]:`
  - *What it does:* The central orchestrator when scanning bytes already in memory.
    1. Lines 1542-1552: Validates `data` is bytes-like, `filename` is `str`, and size <= `MAX_FILE_BYTES` (32 MB).
    2. Lines 1554-1566: Extracts `raw_basename`, sanitizes `safe_name`, builds `stripped_basename` (removing bidi/invisible/control chars), extracts both `exts` and `stripped_exts`, and picks `final_ext`.
    3. Lines 1568-1571: Computes `sha256`, read-only `vt_link`, `entropy`, and `file_type`.
    4. Lines 1575-1607: Runs all 6 checks in sequence:
       - (1) Filename spoofing (`_check_filename_spoofing`)
       - (2) SHA-256 blocklist lookup (`lookup_sha256`)
       - (3) Magic-byte vs extension mismatch (`_check_magic_mismatch`)
       - (4) Safe PE32/PE32+ header & API scan (`_parse_pe_and_apis`; if `is_pe`, ensures `file_type = "pe"`)
       - (5) Shannon entropy (`_check_entropy`)
       - (6) Script & PDF linear pattern scan (`_scan_script_and_pdf_patterns`)
    5. Lines 1609-1622: Packs summary `metadata` (plus `pe_info` when applicable) and returns `(findings, metadata)`.

- **Lines 1625-1647:** `def scan_file_path(path: Path, *, blocklist_path: Path | None = None) -> ScanReport:`
  - *What it does:* Disk-facing wrapper around `scan_file_bytes`. Validates path safety (`check_safe_path`), reads bytes safely (`read_regular_bytes`), runs `scan_file_bytes`, **lazily imports** `build_report` from `sentineldesk.risk_engine` (imported inside the function so two files importing each other at startup do not create a circular-import crash), and returns a complete scored `ScanReport`.

---

## File: `src/sentineldesk/lab.py` (310 lines) — The Safe Practice-Range Builder
- **One-sentence job:** Generates a folder of 100% harmless synthetic sample files (using RFC 2606 `.invalid` domains that can never resolve on the real internet) so anyone can practice running SentinelDesk without ever touching real malware.
- **Line-by-line walkthrough:**
  - **Line 1:** Docstring explaining the module builds harmless synthetic fixtures for demos and verification.
  - **Lines 3-16:** Imports: `annotations`, `EmailMessage` (Python's built-in email builder), `json`, `Path`, `struct` (packs numbers into raw binary headers), plus `SafetyError`, `check_safe_path`, `safe_sha256`, `write_bytes_atomic`, `write_text_atomic` from `fs_safe`.
    - *Accurate code note spotted while reading:* `sanitize_display` is NOT imported here, even though line 237 calls it (details at line 237 below).
  - **Lines 19-108:** `def _build_synthetic_pe32plus_stub(marker: bytes, api_tokens: tuple[bytes, ...], extra_strings: tuple[bytes, ...] = ()) -> bytes:`
    - *What it does:* Assembles a tiny, inert, non-runnable Windows PE32+ file byte by byte so the PE parser can be tested without including any real program:
      - **Lines 25-30 (DOS header, `0x80` bytes):** Writes `b"MZ"` at byte 0, packs `0x80` into offset `0x3C` (`e_lfanew`), and writes the readable marker `b"SENTINELDESK_HARMLESS_SYNTHETIC_FIXTURE"`.
      - **Lines 32-48 (PE signature + COFF header, 24 bytes):** Writes `b"PE\x00\x00"`, `machine_amd64 = 0x8664`, `num_sections = 2`, fixed timestamp `0x67700000`, optional header size `0xF0`, and characteristics `0x0022`.
      - **Lines 50-62 (PE32+ Optional header, `0xF0` bytes):** Writes magic `0x020B` (64-bit PE32+) and placeholder header numbers (alignments, image size, console subsystem `3`, 16 data directories).
      - **Lines 64-92 (Two 40-byte section headers):**
        - `.text` (marked executable + readable + code: `0x60000020`).
        - `.rdata` (marked readable + initialized data: `0x40000040`).
      - **Lines 94-99:** Pads headers to `0x200` (512 bytes) and fills `.text` with 512 **zero bytes** (`b"\x00" * 0x200`) — literally zero runnable machine instructions!
      - **Lines 101-108:** Joins the harmless marker string, fake API name tokens, and extra strings with null bytes, truncates if over `0x400` bytes, pads `.rdata` to `0x400` (1024 bytes), and returns `headers + text_body + rdata_body` (2048 bytes total).
  - **Lines 111-124:** `def _build_suspicious_ps1_text() -> str:`
    - *What it does:* Returns a harmless PowerShell script whose suspicious-looking tokens (`-EncodedCommand`, `DownloadString`, `schtasks /Create`, `HKCU\...\Run`) are all **commented out with `#`** so running it would only print a friendly sentence (`Write-Output`). Note the Base64 token `SQBuAHQAZQByAG0AZQBkAGkAYQB0AGUARABlAG0AbwA=` decodes harmlessly to UTF-16LE `"IntermediateDemo"`.
  - **Lines 127-175:** `def _build_phish_eml_bytes(attachment_bytes: bytes) -> bytes:`
    - *What it does:* Builds a fake phishing email using `.invalid` domains only (`paypa1-verify.invalid`, `evil.invalid`, `campus-news.invalid`). Packs classic phishing red flags:
      - Display-name brand spoofing (`"PayPal Support" <alert@paypa1-verify.invalid>`)
      - Mismatched `Reply-To` and `Return-Path` (`evil.invalid`)
      - `Authentication-Results` showing `spf=fail`, `dkim=fail`, `dmarc=fail` and `Received-SPF: fail`
      - Urgent threat subject ("suspended within 24 hours")
      - Plain-text and HTML bodies with a deceptive link (visible text says `paypal.com`, actual `href` goes to `paypal.com.account-check.invalid` with a redirect to `evil.invalid`)
      - Hidden filter-evasion HTML span (`style="opacity:0; font-size:0px"`)
      - Harmless synthetic PE attachment named `receipt.pdf.exe` (double extension!).
  - **Lines 178-218:** `def _build_clean_eml_bytes() -> bytes:`
    - *What it does:* Builds a benign campus library newsletter email where `From`, `Reply-To`, and `Return-Path` match `campus-news.invalid`, SPF/DKIM/DMARC all say `pass`, and the link matches its visible domain. Provides a clean "control group" so students can compare a `SAFE` email against a `HIGH_RISK` phishing email.
  - **Lines 221-310:** `def generate_synthetic_lab(out_dir: Path, *, allow_overwrite: bool = False) -> dict[str, Path]:`
    - *What it does:*
      - **Lines 223-234:** Validates `out_dir` with `check_safe_path` and plans 7 output file paths inside it: `suspicious_demo_script.ps1`, `invoice_2026.pdf.exe`, `phish_demo.eml`, `phish_demo_url.txt`, `clean_newsletter.eml`, `study_notes.txt`, and `demo_blocklist.json`.
      - **Lines 236-237:** Checks if `target_dir` already exists as a regular file instead of a folder and tries to raise `SafetyError(...)`. *(Bug spotted accurately in the real file on disk: line 237 calls `sanitize_display`, which is not imported in `lab.py` lines 10–16, so hitting that exact error path would raise a `NameError` before raising `SafetyError`.)*
      - **Lines 239-245:** Pre-checks **every** planned output path (`check_safe_path` and refuses to overwrite unless `allow_overwrite=True`) *before* creating the folder or writing any file — preventing half-created lab folders.
      - **Line 247:** Creates `target_dir` if needed.
      - **Lines 249-258:** Builds `double_ext_bytes` (synthetic PE stub with `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`, and `http://lab.invalid/beacon`), `attachment_pe_bytes` (`VirtualAlloc`, `WriteProcessMemory`), and computes `double_ext_sha256`.
      - **Lines 260-273:** Builds `demo_blocklist.json` (`synthetic_demo_only: True`, listing the SHA-256 of `invoice_2026.pdf.exe`), serialized strictly with `ensure_ascii=True, allow_nan=False`.
      - **Lines 275-286:** Creates `clean_notes` (benign study notes mentioning HTTP 200/301/404) and `phish_url_text` (`http://paypal.com.account-check.invalid/login?redirect=http://evil.invalid`).
      - **Lines 288-308:** Writes all 7 files atomically using `write_text_atomic` / `write_bytes_atomic` (respecting `allow_overwrite`).
      - **Line 310:** Returns the dictionary mapping logical fixture names to their written `Path` objects.

---

All 7 requested files have been walked through completely from line 1 to their final line, matching the exact code on disk. No files were edited.

---

# Book II — Link, Email & Opt-In Network Engine

Welcome! Think of this guide as sitting next to a patient teacher with the code open on screen. You do not need any prior coding background. Every Python file is just a recipe of small checks that protect a user from tricks. We will go from line 1 to the very last line of each file, using the real line numbers, real variable names, and tiny concrete examples.

---

## File: `src/sentineldesk/url_scanner.py` (1548 lines) — The Link Detective
- **One-sentence job:** Reads a single web link (or pulls links out of text) completely offline and checks it for every common trick scammers use to disguise where a link really goes.
- **Line-by-line walkthrough:**

### Imports, Safety Caps, and Pattern Tools (Lines 1-114)
- **Lines 1-12:** File description (docstring) and imports.
  - What it does: Tells Python this file is a strictly offline URL analyzer, then borrows built-in tools: `ipaddress` (understands internet numbers like `127.0.0.1`), `re` (searches text patterns called regular expressions, or "regexes"), `unicodedata` (normalizes lookalike Unicode characters), `typing.Any` (type label), and `parse_qsl`, `unquote`, `urlsplit` from `urllib.parse` (safely splits and decodes web links). From SentinelDesk itself it borrows `sanitize_display` (strips unsafe hidden characters before displaying text) and `Finding` (the standard alert card format).
  - Why it is written this way: By not importing any networking library (like `socket` or `http`), this file physically cannot visit a dangerous link on the internet.
  - Example: When given a link, it inspects the text like reading an envelope without opening the door.

- **Lines 14-17:** Hard safety limits.
  - What it does: Sets `MAX_URL_LENGTH = 2048`, `MAX_URLS_DEFAULT = 100`, `MAX_URLS_HARD_CAP = 500`, and `MAX_TEXT_SCAN_CHARS = 512_000`.
  - Why it is written this way: Stops denial-of-service (DoS) slowdowns where an attacker pastes a giant 50-megabyte wall of text or thousands of links to freeze the scanner.
  - Example: If someone pastes a 5,000-character link, the scanner only examines the first 2,048 characters (and raises a warning).

- **Lines 19-37:** Core text-search patterns (regexes) and constants.
  - `_EXTRACT_URL_RE` (Lines 20-22): Finds links starting with `http`, `https`, or "defanged" versions `hxxp` / `hxxps` (security analysts replace `tt` with `xx` and `:` with `[:]` so links are not accidentally clickable). Uses bounded repetition `{1,2048}` and a simple character class so it runs in straight-line time with no ReDoS (a regex freeze attack caused by catastrophic backtracking).
  - `_IDNA_FULLWIDTH_DOTS` (Line 23): Tuple of three alternative Unicode dot characters: `\u3002` (`。`), `\uff0e` (`．`), and `\uff61` (`｡`).
  - `_DEFANG_SCHEME_LOOKAHEAD` (Line 24): A tiny pattern helper that checks whether `hxxp`/`hxxps` is immediately followed by `[://]`, `[//]`, `:`, or `[:]` plus `//` or `[//]` so ordinary words starting with "hxxp" are not accidentally turned into links.
  - `_CTRL_OR_BIDI_RE` (Lines 25-27): Matches invisible control characters (`\x00-\x1f`, `\x7f`), zero-width joiners/spaces (`\u200b-\u200f`, `\u2060-\u2069`, `\ufeff`), and bidirectional override characters (`\u202a-\u202e`, `\u061c`) that can flip text backwards visually.
  - `_SCHEME_PREFIX_RE` (Line 28): Grabs the protocol word at the very start of a link before the first colon (up to 32 characters).
  - `_DECIMAL_OR_OCT_OR_HEX_RE` (Line 29): Matches pure numbers or `0x...` hex numbers inside a hostname.
  - `_TOKEN_SPLIT_RE` (Line 30): Splits a word anywhere there is a character that is NOT `a-z` or `0-9` (like hyphens, dots, or underscores).
  - `_SENSITIVE_KEYWORD_RE` (Lines 31-34): Matches account/login words such as `login`, `signin`, `verify`, `password`, `wallet`, `otp`-related `auth`, `billing`, `suspend`, `webmail`.
  - `_PERCENT_ENC_RE` (Line 35): Matches URL percent-encoding sequences like `%40` (which decodes to `@`).
  - `_TRAILING_PUNCT` (Line 36): Characters like `.,;:!?'\"`>}` that often stick to the end of a link pasted inside a sentence.
  - `_TRACKING_PATH_RE` (Line 37): Matches short redirect-style paths like `/t/`, `/r/`, `/go/`, `/click/`, `/dl/` followed by a 6-to-64-character token.
  - Example: In `Click hxxps[:]//evil.example/login.php.`, `_EXTRACT_URL_RE` finds the defanged link, and `_TRAILING_PUNCT` later trims the final period.

- **Lines 39-62:** `EPHEMERAL_TUNNEL_DOMAINS`.
  - What it does: A read-only set (`frozenset`) of 19 instant temporary tunnel services such as `trycloudflare.com`, `ngrok.io`, `ngrok-free.app`, `loca.lt`, `serveo.net`, `localhost.run`, `pinggy.io`, `bore.pub`, `zrok.io`.
  - Why it is written this way: Anyone can spin up a temporary website from their laptop in seconds with zero identity check, so scammers love these for disposable phishing links.
  - Example: `https://random-cat-jump-fast.trycloudflare.com/login.php`.

- **Lines 64-98:** `FREE_HOSTING_AND_DDNS_DOMAINS`.
  - What it does: A `frozenset` of 30 free dynamic DNS and shared cloud hosting domains such as `duckdns.org`, `no-ip.org`, `ddns.net`, `workers.dev`, `pages.dev`, `web.app`, `firebaseapp.com`, `sites.google.com`, `vercel.app`, `netlify.app`, `github.io`, `s3.amazonaws.com`, `blob.core.windows.net`, `storage.googleapis.com`.
  - Why it is written this way: These services are legitimate for developers, so they only get a MEDIUM alert rather than being called outright evil — but because anyone can host a page there, the root brand does not vouch for the content.
  - Example: `https://bank-verify-portal.workers.dev`.

- **Lines 100-114:** `_HOST_THREAT_KEYWORDS` and `_HOST_LURE_KEYWORDS`.
  - What it does: Two `frozenset` word lists. `_HOST_THREAT_KEYWORDS` (Lines 100-107) holds explicit malware/attack words like `malware`, `ransomware`, `trojan`, `stealer`, `phish`, `drainer`, `keygen`, `botnet`, `exploit`, `rat`. `_HOST_LURE_KEYWORDS` (Lines 108-114) holds social-engineering words like `airdrop`, `kyc`, `claim`, `prize`, `refund`, `urgent`, `suspended`, `otp`, `cvv`, `seedphrase`, `webmail`.
  - Why it is written this way: Separates blatantly dangerous domain names (HIGH severity) from suspicious lure words (MEDIUM severity).
  - Example: `https://free-crypto-airdrop.example` hits `airdrop` in `_HOST_LURE_KEYWORDS`.

### Randomness Helper & Threat Lookup Lists (Lines 117-437)
- **Lines 117-124:** `_str_entropy(text)`.
  - What it does: Measures how random/scrambled a string looks using Shannon entropy (imports `Counter` and `math` inside the function). Returns `0.0` for an empty string.
  - Why it is written this way: Human-chosen words like `summer` have lower entropy than randomly generated tracking tokens like `tB9CnPsA9Z0A`.
  - Example: `"aaaaaa"` has entropy `0.0`; `"tB9CnPsA9Z0A"` mixes uppercase, lowercase, and digits for high entropy.

- **Lines 126-129:** `DANGEROUS_SCHEMES` and `UNUSUAL_SCHEMES`.
  - What it does: `DANGEROUS_SCHEMES` lists `javascript`, `data`, `file`, `vbscript`, `blob`, `ms-msdt`, `search-ms`. `UNUSUAL_SCHEMES` lists `ftp`, `ftps`, `telnet`, `gopher`, `ws`, `wss`.
  - Why it is written this way: Links like `javascript:...` or `ms-msdt:...` can run code or open local system tools instead of simply visiting a web page.
  - Example: `javascript:alert(1)` is flagged immediately as HIGH (score 36).

- **Lines 131-153:** `URL_SHORTENERS`.
  - What it does: Lists 19 link-shortening services (`bit.ly`, `tinyurl.com`, `t.co`, `is.gd`, `rb.gy`, `ow.ly`, `goo.gl`, `lnkd.in`, etc.).
  - Why it is written this way: Short links hide the true destination until you click them.
  - Example: `https://bit.ly/3xYzAbC` hides where the visitor will end up.

- **Lines 155-179:** `RISKY_TLDS`.
  - What it does: Lists 21 top-level domain endings frequently abused in phishing campaigns, including `zip`, `mov`, `tk`, `ml`, `ga`, `cf`, `gq`, `xyz`, `top`, `click`, `work`, `loan`, `buzz`, `icu`, `sbs`, `cyou`, `support`.
  - Why it is written this way: Cheap or free endings attract throwaway scams, and `.zip`/`.mov` look confusingly like file names (`invoice.zip`).
  - Example: `https://secure-update.zip`.

- **Lines 181-262:** `BRAND_OFFICIAL_DOMAINS`.
  - What it does: A dictionary mapping 40 popular brand names (banks, tech giants, social networks, gaming platforms — including `paypal`, `bradesco`, `livelo`, `itau`, `santander`, `nubank`, `microsoft`, `google`, `amazon`, `apple`, `netflix`, `github`, `linkedin`, `sbi`, `hdfc`, `icici`, `instagram`, `whatsapp`, `dropbox`, `adobe`, `facebook`, `twitter`, `snapchat`, `spotify`, `steam`, `twitch`, `reddit`, `pinterest`, `ebay`, `yahoo`, `yandex`, `protonmail`, `wordpress`, `stackoverflow`, `playstation`, `xbox`, `origin`, `deviantart`, `badoo`, `discord`) to their real official domains.
  - Why it is written this way: If a link mentions `paypal` in its address, the scanner must know whether it is genuinely on `paypal.com` or on a fake lookalike.
  - Example: `paypal.me` is in the official set for `paypal`, so it is trusted; `paypal-help.invalid` is not.

- **Lines 264-271:** `_PHISH_KIT_PATH_RE` and `_SOCIAL_LURE_PATH_RE`.
  - What it does: `_PHISH_KIT_PATH_RE` (Lines 264-266) spots classic PHP phishing kit endpoints like `/login.php`, `/signin.php`, `/post.php`, `/capture.php`, `/otp.php`, `/ip.php`, `/login2.php`. `_SOCIAL_LURE_PATH_RE` (Lines 267-271) spots pre-built social-media lure words like `ig-followers`, `fb-security`, `free-followers`, `blue-tick`, `verify-badge`, `google-poll`, `claim-reward`, `free-nitro`.
  - Why it is written this way: Mass-produced phishing kits reuse the same file names and lure templates over and over.
  - Example: `https://evil.example/post.php` or `https://example.invalid/free-followers`.

- **Lines 272-279:** `_NO_FUZZY_BRANDS`, `_CONTEXT_REQUIRED_BRANDS`, `_BRAND_CONTEXT_RE`.
  - What it does: `_NO_FUZZY_BRANDS` skips fuzzy spelling-distance checks for 10 brands (`steam`, `twitch`, `reddit`, `origin`, `ebay`, `yahoo`, `badoo`, `xbox`, `apple`, `adobe`) because they are short or close to everyday English words. `_CONTEXT_REQUIRED_BRANDS` (`origin`, `steam`) requires an auth/gaming/security clue matching `_BRAND_CONTEXT_RE` (like `login`, `verify`, `games`, `reward`, `.php`) before flagging.
  - Why it is written this way: Cuts down false alarms on harmless sites like `steamed-rice.example` or `original-art.example`, while still catching `st3am.invalid/login.php`!
  - Example: `https://st3am.invalid/login.php` folds `3` to `e` to get exact match `steam` plus context `.php`, so it IS caught even though `steam` is in `_NO_FUZZY_BRANDS`.

- **Lines 280-298:** `_UGC_OFFICIAL_DOMAINS`.
  - What it does: Lists 15 multi-tenant cloud or user-generated-content (UGC) domains owned by big companies where any stranger can upload their own page (`github.io`, `githubusercontent.com`, `dropboxusercontent.com`, `wordpress.com`, `blob.core.windows.net`, `s3.amazonaws.com`, `storage.googleapis.com`, `sites.google.com`, etc.).
  - Why it is written this way: Stops scammers from hiding a fake Amazon or Microsoft login page on `amazon-verify.s3.amazonaws.com` and getting a free pass just because `amazonaws.com` is in Amazon's official list.
  - Example: `https://amazon-verify.s3.amazonaws.com` is NOT treated as official Amazon.

- **Line 300:** `BRANDS`.
  - What it does: Saves the list of all 40 brand names as a fast tuple of keys from `BRAND_OFFICIAL_DOMAINS`.

- **Lines 302-313:** `_MULTI_PART_PUBLIC_SUFFIXES`.
  - What it does: Lists 36 two-part country endings like `co.uk`, `co.in`, `com.au`, `com.br`, `co.jp`, `com.mx`, `co.za`.
  - Why it is written this way: In `bank.co.uk`, the real website owner is `bank.co.uk` (3 parts), NOT `co.uk` (2 parts). Without this list, two completely unrelated British websites would look like the same domain.
  - Example: `evil.co.uk` and `paypal.co.uk` both end in `co.uk`, so the scanner needs 3 parts to tell them apart.

- **Lines 315-351:** `REDIRECT_QUERY_KEYS` and `SENSITIVE_QUERY_KEYS`.
  - What it does: `REDIRECT_QUERY_KEYS` (Lines 315-334) lists 16 parameter names used to forward users (`redirect`, `redirect_uri`, `next`, `return_to`, `url`, `goto`, `callback`, etc.). `SENSITIVE_QUERY_KEYS` (Lines 336-351) lists 12 parameter names that carry secrets or login state (`token`, `access_token`, `auth`, `login`, `session`, `password`, `otp`, `pin`, etc.).
  - Why it is written this way: Scammers abuse "open redirects" on legitimate sites to bounce victims to a phishing site.
  - Example: `https://good.example/go?next=https://evil.example`.

- **Lines 353-388:** `HIGH_RISK_EXTENSIONS`, `ARCHIVE_EXTENSIONS`, `DECOY_EXTENSIONS`.
  - What it does: Lists 26 executable/script/disk-image endings (`.exe`, `.scr`, `.bat`, `.ps1`, `.vbs`, `.js`, `.hta`, `.lnk`, `.iso`, `.msi`, `.dll`, `.jar`, `.com`, etc.), 6 archive endings (`.zip`, `.rar`, `.7z`, `.cab`, `.gz`, `.tar`), and 12 harmless-looking document/image decoy endings (`.pdf`, `.doc`, `.docx`, `.xlsx`, `.jpg`, `.png`, `.csv`, etc.).
  - Why it is written this way: Windows often hides the last file extension, so attackers name malware `invoice.pdf.exe` hoping you only see `invoice.pdf`.
  - Example: `https://evil.example/receipt.pdf.exe` triggers the double-extension alert.

- **Lines 390-437:** `_HOMOGLYPH_MAP`.
  - What it does: A fast character-translation table (`str.maketrans`) mapping 43 lookalike Cyrillic letters (like `\u0430` Cyrillic `а`, `\u0440` Cyrillic `р`), Greek letters (like `\u03b1` alpha, `\u03bf` omicron), Latin script `ɡ` (`\u0261`), and Cyrillic palochka (`\u04cf`) to ordinary ASCII letters `a`-`z`.
  - Why it is written this way: Stops IDN homograph attacks where a foreign letter looks identical to an English letter to human eyes.
  - Example: `pаypal.com` (with a Cyrillic `а`) translates cleanly back to `paypal.com` so brand-spoofing detection catches it.

### Helper Functions (Lines 440-843)
- **Lines 440-448:** `_unquote_multi(value, rounds=3)`.
  - What it does: Decodes URL percent-encoding (like `%20` -> space, `%40` -> `@`) up to 3 times in a row, stopping early if nothing changes.
  - Why it is written this way: Attackers "double-encode" or "triple-encode" characters (for instance `%2540` -> `%40` -> `@`) to slip past scanners that only decode once.
  - Example: `"%252Flogin%252Ephp"` becomes `"/login.php"` in two rounds.

- **Lines 451-473:** `_normalize_defanged(raw)`.
  - What it does: Converts defanged analyst notation back into a normal parseable URL (`hxxps` -> `https`, `hxxp` -> `http`, `[://]`, `[:][//]`, `[:]`, `[//]`, `[.]`, `(.)` -> real punctuation) and returns `(normalized_text, was_defanged)`. Notice lines 468-469: if `[//]` appears again after `://` is already present, it becomes `//` instead of duplicating the colon.
  - Why it is written this way: Lets people safely paste defanged links from threat reports and still scan them accurately without turning them into clickable links.
  - Example: `hxxps[:]//evil[.]example/login` becomes `https://evil.example/login` with `was_defanged = True`.

- **Lines 476-490:** `_strip_trailing_url_punct(candidate)`.
  - What it does: Loops from the end of a matched URL stripping punctuation in `_TRAILING_PUNCT`, and also strips `)` or `]` ONLY when there are more closing brackets than opening brackets.
  - Why it is written this way: Keeps legitimate Wikipedia-style URLs like `https://en.wikipedia.org/wiki/Phishing_(disambiguation)` intact while trimming the `)` around `(see https://evil.example)`.
  - Example: `(https://evil.example/test).` becomes `https://evil.example/test`.

- **Lines 493-519:** `extract_urls_from_text(text, max_urls=MAX_URLS_DEFAULT)`.
  - What it does: Rejects empty or non-string inputs, defends against `bool` being passed as `max_urls` (because in Python `isinstance(True, int)` is `True`!), clamps the limit between `0` and `MAX_URLS_HARD_CAP` (500), truncates input to `MAX_TEXT_SCAN_CHARS` (512,000), runs `_EXTRACT_URL_RE.finditer`, strips trailing punctuation, clips each link to `MAX_URL_LENGTH`, deduplicates using a `seen` set, and stops at `limit`.
  - Why it is written this way: Prevents memory blowups, duplicate scans, and crashes on weird input types.
  - Example: Pulling 100 unique links out of a pasted email body.

- **Lines 522-529:** `_registrable_domain(host)`.
  - What it does: Splits a hostname on dots and returns the base domain that someone actually registers (last 2 labels normally, or last 3 labels if the last 2 are in `_MULTI_PART_PUBLIC_SUFFIXES`).
  - Why it is written this way: Lets every other check read domains right-to-left like browsers do.
  - Example: `login.paypal.com.evil.example` -> `evil.example`; `a.b.bank.co.uk` -> `bank.co.uk`.

- **Lines 532-549:** `_is_official_brand_domain(brand, host)`.
  - What it does: Checks if `host` belongs to `brand`'s official domains. Before trusting it, lines 539-545 check if `host` sits on a shared cloud/UGC domain in `_UGC_OFFICIAL_DOMAINS`. Only the platform's own domain (`github` on `github.io`, `wordpress` on `wordpress.com`/`wordpress.org`/`wp.com`) is allowed through that gate.
  - Why it is written this way: Stops scammers from abusing multi-tenant cloud hosts like `paypal-login.blob.core.windows.net` to impersonate Microsoft/PayPal.
  - Example: `user.github.io` is allowed as `github`'s own platform (though `/login.php` is still checked separately), while `amazon-verify.s3.amazonaws.com` returns `False`.

- **Lines 552-573:** `_levenshtein(a, b, max_dist=2)`.
  - What it does: Counts the minimum number of single-letter insertions, deletions, or swaps needed to turn word `a` into word `b`. Returns `max_dist + 1` immediately as soon as the difference is guaranteed to exceed `max_dist` (both by length check at line 556 and row minimum check at line 570).
  - Why it is written this way: Catches typosquatting fast without wasting CPU comparing wildly different strings.
  - Example: `_levenshtein("paypl", "paypal")` is `1` (one missing `a`); `"gogle"` vs `"google"` is `1`.

- **Lines 576-605:** `_fold_confusables(token)`.
  - What it does: First runs `unicodedata.normalize("NFKC", token)` (turns fullwidth letters like `ａ` into `a`), lowercases, applies `_HOMOGLYPH_MAP` (Cyrillic/Greek to ASCII), then creates "leetspeak" variants replacing `0`->`o`, `1`->`i` or `l`, `3`->`e`, `4`->`a`, `5`->`s`, `7`->`t`, `rn`->`m`, `vv`->`w`. Returns the deduplicated list of variants.
  - Small honest teacher note on Line 590: In `leet_l = leet_i.replace("1", "l")`, line 582 already replaced every `"1"` in `leet_i` with `"i"`, so `leet_l` ends up identical to `leet_i` — however, `base_l` right below it (Lines 591-600) starts fresh from `base`, so `1`->`l` still works properly!
  - Why it is written this way: Catches visual lookalikes written with digits or letter pairs (`rn` looks like `m`, `vv` looks like `w`).
  - Example: `"st3am"` -> `"steam"`, `"paypa1"` -> `"paypai"` and `"paypal"`, `"arnazon"` -> `"amazon"`.

- **Lines 608-648:** `_detect_ip_kind(host)`.
  - What it does: First strips brackets `[]` and trailing dots and tries Python's `ipaddress.ip_address` for standard IPv4 or IPv6. If that fails, splits on `.` and checks if 1 to 4 parts are all decimal, octal (leading `0`), or hex (`0x`) numbers. Validates the numeric range (`0..0xFFFFFFFF` for 1-part, `0..255` for leading parts, and fitting the remaining bits for the last part).
  - Why it is written this way: Browsers still accept bizarre encoded IP addresses that hide where you are going from plain-text filters.
  - Example: `http://2130706433` returns `"decimal/hex IPv4"`; `http://0x7f.0.0.1` returns `"obfuscated IPv4"`; `http://127.1` returns `"obfuscated IPv4"`.

- **Lines 651-667:** `_detect_confusable_scripts(host)`.
  - What it does: Walks every character's Unicode code number (`ord(ch)`) and tags which alphabet scripts are present: Cyrillic (`0x0400-0x04FF`), Greek (`0x0370-0x03FF`), Armenian (`0x0530-0x058F`), Cherokee (`0x13A0-0x13FF`), Fullwidth (`0xFF21-0xFF5A`), and Latin (`a-z`/`A-Z`).
  - Why it is written this way: Normal English web addresses do not mix Cyrillic or Greek letters with Latin letters.
  - Example: `pаypal.com` (Cyrillic `а`) returns `['Cyrillic', 'Latin']`.

- **Lines 670-752:** `_brand_checks(host, *, context_text="")`.
  - Lines 670-680: Splits the hostname into labels, finds `reg` (registrable domain), separates `sub_labels` (everything left of the registered domain) and `sld` (the main name just before `.com`/`.co.uk`), and checks `_BRAND_CONTEXT_RE` against host + path/query.
  - Lines 682-702 (Subdomain spoofing): For each of the 40 brands (skipping official domains), checks every token inside every subdomain label using `_fold_confusables`. Matches exact brand names or brands of 5+ letters glued inside a subdomain (like `paypalsupport`). Applies `_CONTEXT_REQUIRED_BRANDS` for `origin`/`steam` (unless the next subdomain label looks like a TLD like `steam.com.evil.invalid`), and skips harmless fruit words (`pineapple`, `grapple`, `dapple`, `snapple`) for `apple`.
  - Lines 704-727 (SLD token/substring check): Splits `sld` into tokens and checks exact/folded matches and 4+-letter substrings. Distinguishes `paypal.xyz` (`"lookalike"`) from `paypal-verify.invalid` (`"sld_token"`). Skips `pineapple`/`grapple`/`dapple`/`snapple` for `apple` and bay place names (`thebay`, `eastbay`, `montegobay`, `hudsonbay`, `tampabay`, `greenbay`) for `ebay`.
  - Lines 729-750 (Fuzzy edit-distance check): Skips `_NO_FUZZY_BRANDS` and brands of 4 letters or shorter (`sbi`, `ebay`, `xbox` etc.) to prevent noisy false positives. Allows edit distance `<= 2` for brands with 8+ letters (like `microsoft`) and `<= 1` for 5-7 letters (like `paypal`).
  - Line 752: Returns `(None, None, None)` if no brand is spoofed.
  - Example: `https://st3am.invalid/login.php` matches `steam` in SLD (`folded == "steam"` with `.php` context).

- **Lines 755-821:** `_extract_extension_findings(path_text, source)`.
  - What it does: Multi-decodes the URL path (up to 3 rounds), takes the last filename after `/`, splits on dots to read `ext` (final extension) and `prev_ext` (second-to-last extension). Checks three cases: double extension (`prev_ext` in `DECOY_EXTENSIONS` and `ext` in `HIGH_RISK_EXTENSIONS`) -> HIGH/28; single `HIGH_RISK_EXTENSIONS` -> HIGH/28; `ARCHIVE_EXTENSIONS` -> MEDIUM/14.
  - Why it is written this way: Spots malware downloads disguised behind percent-encoding or fake `.pdf.exe` names.
  - Example: `/files/invoice.pdf%2eexe` decodes to `invoice.pdf.exe` and triggers the double-extension HIGH alert.

- **Lines 824-843:** `_make_finding(...)`.
  - What it does: Convenience wrapper that builds a `Finding` card with category `"url"`, placeholder id `"SD-0000"` (later numbered by the risk engine), and runs `sanitize_display` on `evidence` (max 240 chars) and `source` (max 160 chars).
  - Why it is written this way: Ensures no unsafe control characters or giant strings ever leak into reports or the UI.

### The Main Function: `scan_url(url, *, source="url")` (Lines 846-1548)
- **Lines 846-879 (Input guard):** Sanitizes `source` and checks if `url` is actually a non-empty string. If not, returns a single LOW (score 5) finding and an empty `metadata` dictionary.
- **Lines 881-896 (Length cap):** If the link is longer than `MAX_URL_LENGTH` (2,048), adds MEDIUM (14) `"Excessively long URL"` and trims `working` to 2,048 characters.
- **Lines 898-912 (Hidden characters & defang):** Checks `_CTRL_OR_BIDI_RE`. If found, raises HIGH (28) `"URL contains hidden control or bidi characters"` (showing `repr()` so invisible characters become visible!). Then strips those characters and runs `_normalize_defanged`.
- **Lines 914-934 (Early scheme check & metadata init):** Extracts `raw_scheme` using `_SCHEME_PREFIX_RE` BEFORE full URL parsing (so tricks like `java\tscript:` are caught after control-char stripping). Initializes the `metadata` dictionary.
- **Lines 936-948 (Dangerous schemes):** If `raw_scheme` is in `DANGEROUS_SCHEMES` (like `javascript:` or `file:`), records HIGH (36) and returns immediately — there is no web host left to inspect.
- **Lines 950-961 (Unusual schemes):** If `raw_scheme` is in `UNUSUAL_SCHEMES` (like `ftp:` or `telnet:`), records MEDIUM (14) and keeps inspecting.
- **Lines 963-977 (Fullwidth/ideographic dots):** Checks for `。`, `．`, `｡` (`_IDNA_FULLWIDTH_DOTS`). If present, adds HIGH (28) and replaces them with regular ASCII `.` so later domain checks work properly. Example: `paypal。com。evil.invalid` becomes `paypal.com.evil.invalid`.
- **Lines 979-1006 (Authority backslash confusion):** Looks for `\` inside the host section (before the first `/`, `?`, or `#`). If found, sets `has_authority_backslash = True`, extracts the domain *before* the backslash into `pre_backslash_host` (stripping any `user@` prefix and `:port`), adds HIGH (28) `"Backslash in URL host authority"`, and normalizes `scheme:/\` or `scheme:\\` to `scheme://`.
  - Why it is written this way: Different browsers and parsers disagree about whether a backslash ends the hostname or acts like a slash.
  - Example: In `https://evil.example\@facebook.com/login.php`, `authority_probe` is `evil.example\@facebook.com`, so `pre_backslash_host` captures `evil.example` (the attacker's real server!).
- **Lines 1008-1027 (URL parsing):** Adds `"http://"` temporarily if there was no scheme so `urlsplit` can parse bare domains like `evil.example/login`. If `urlsplit` or `parsed.port` raises `ValueError` (for example invalid port `:99999`), adds MEDIUM (14) `"Malformed URL structure"` and returns.
- **Lines 1029-1059 (Missing authority check):** Saves `scheme`, `port`, and sanitized `path` in `metadata`. If `parsed.netloc` is empty, flags either `"Malformed HTTP/HTTPS URL missing valid authority"` (like `https:///evil.invalid`) or `"Non-standard or schemeless URL"` as MEDIUM (14) and returns.
- **Lines 1061-1075 (`@` userinfo disguise check):** Checks if the link has a username, password, or literal `@` in `raw_netloc`. If so, adds HIGH (32) `"URL uses '@' userinfo to disguise real host"`.
  - Example: In `https://paypal.com@evil.example/`, browsers ignore `paypal.com@` as a fake username and send you straight to `evil.example`.
- **Lines 1077-1098 (Real hostname selection):** Gets `parsed.hostname`. If `has_authority_backslash` is true and `pre_backslash_host` contains a dot, **overrides** `host = pre_backslash_host` (so in `https://evil.example\@facebook.com/login.php`, the scanner analyzes `evil.example` instead of letting Python's parser fool it into seeing `facebook.com`!). Strips any trailing dot, refuses empty hostnames (MEDIUM/14), and sets `host_source`.
- **Lines 1100-1112 (Non-standard port):** If an explicit port is given and it is not `80` (HTTP) or `443` (HTTPS), adds MEDIUM (14). Example: `https://evil.example:8443/login`.
- **Lines 1114-1129 (IP address host):** Calls `_detect_ip_kind(host)`. If the host is an IPv4, IPv6, decimal, hex, octal, or shortened IP, sets `metadata["is_ip_host"] = True` and adds HIGH (28).
- **Lines 1131-1134 (Labels & TLD):** Splits `host` on `.` into `labels`, records `label_count`, and grabs `tld` (only for domain names, not IP addresses).
- **Lines 1136-1156 (Punycode decoding):** Checks if any label starts with `xn--`. If so, decodes it using IDNA (`encode("ascii").decode("idna")`) to reveal the real foreign letters, saves `decoded_host`, and adds HIGH (28). Example: `xn--pple-43d.com` decodes to `аpple.com`.
- **Lines 1158-1171 (Confusable scripts):** Runs `_detect_confusable_scripts(decoded_host)`. If any non-Latin script (Cyrillic, Greek, Armenian, Cherokee, Fullwidth) is present, adds HIGH (28). Example: `pаypal.com` triggers `scripts: Cyrillic, Latin`.
- **Lines 1173-1187 (URL shorteners):** Computes `reg_domain` and flags exact or registrable matches in `URL_SHORTENERS` as MEDIUM (14).
- **Lines 1189-1206 (Risky TLDs):** Flags endings in `RISKY_TLDS` as MEDIUM (14), adding an extra note for `.zip` and `.mov` because they mimic file extensions.
- **Lines 1208-1220 (Excessive subdomains):** If a non-IP hostname has 4 or more dot-separated labels (like `a.b.c.evil.example`), adds MEDIUM (14).
- **Lines 1222-1249 (Brand spoofing):** Calls `_brand_checks(spoof_host, context_text=path + query)`. Flags `"subdomain"` spoofing (like `paypal.com.evil.invalid`) or `"sld_token"`/`"lookalike"` spoofing (like `st3am.invalid/login.php` or `paypa1.invalid`) as HIGH (28).
- **Lines 1251-1277 (Plain HTTP check):** If the scheme is unencrypted `http` (not `https`), checks `_SENSITIVE_KEYWORD_RE`: if login/account words appear, raises MEDIUM (14); otherwise LOW (5).
- **Lines 1279-1337 (Query parameters):** Parses up to 128 key/value pairs (saving up to 32 key names in `metadata["query_keys"]`). Multi-decodes each value and strips hidden control chars. If a key is in `REDIRECT_QUERY_KEYS` and its value starts with a web scheme, `//`, `\\`, `/\`, `hxxp://`, `javascript:`, `data:`, `vbscript:`, or contains `://`, adds MEDIUM (14) open-redirect finding. Otherwise, redirect or `SENSITIVE_QUERY_KEYS` hits raise a single LOW (8) finding.
- **Lines 1339-1352 (Percent-encoding evasion):** Adds MEDIUM (14) if there are 12 or more `%XX` codes, ANY `%XX` inside `parsed.netloc` (the host part), or `%40` (encoded `@`) anywhere in the URL.
- **Lines 1354-1355 (Download extensions):** Runs `_extract_extension_findings(parsed.path, host_source)`.
- **Lines 1357-1387 (Tunnels vs. free hosting):** Checks `EPHEMERAL_TUNNEL_DOMAINS` first (HIGH, 35); otherwise checks `FREE_HOSTING_AND_DDNS_DOMAINS` (MEDIUM, 16).
- **Lines 1389-1432 (Host keywords & auto-generated labels):** Splits the hostname into tokens and checks `_HOST_THREAT_KEYWORDS` (HIGH, 28) else `_HOST_LURE_KEYWORDS` (MEDIUM, 14). Also checks if a subdomain (`len(labels) >= 3`) has 3 or more hyphens and is at least 18 characters long (typical of auto-generated tunnel names like `calm-frog-blue-lake.trycloudflare.com`) -> MEDIUM (14).
- **Lines 1434-1457 (Opaque tracking path):** Matches `_TRACKING_PATH_RE`. If the token mixes upper+lowercase with entropy `>= 2.8`, OR contains digits, length `>= 8`, and entropy `>= 2.6`, adds MEDIUM (16) `"Opaque tracking or short-link path"`. Example: `/t/tB9CnPsA9Z0A`.
- **Lines 1459-1474 (Terse single-letter query params):** Looks for 2 or more 1-letter parameters with 1-to-4-character values like `?s=pr&m=w` (when combined with an opaque path or `<= 4` total parameters). Adds LOW (10 if opaque path hit, else 6).
- **Lines 1476-1493 (Digit-interleaved disposable domain):** If the second-level label (`labels[-2]`) is 18+ characters long and alternates between 2+ digit runs and 2+ letter runs (like `blog1seguimentmydomaine2bra.me`), adds MEDIUM (16).
- **Lines 1495-1519 (Classic PHP harvester paths):** Multi-decodes `parsed.path` (3 rounds). Computes `is_non_ugc_official` — TRUE only if the host is not an IP, has NO `@` userinfo, has NO authority backslash, IS an official brand domain, and is NOT on a multi-tenant UGC host. In `https://evil.example\@facebook.com/login.php`, both `has_userinfo` and `has_authority_backslash` are True, so it is NOT skipped — `/login.php` triggers MEDIUM (16)!
- **Lines 1521-1538 (Social lure path/host tokens):** Searches `_SOCIAL_LURE_PATH_RE` on both the decoded path and `f"/{host}"`. Adds MEDIUM (20) if matched.
- **Lines 1540-1548 (Read-only lookup links & return):** Calls `build_lookup_links(normalized)` from `sentineldesk.reputation` inside a `try/except` to attach passive VirusTotal/urlscan links (still zero network calls!), and returns `(findings, metadata)`.

---

## File: `src/sentineldesk/phish_scanner.py` (1705 lines) — The Email Inspector
- **One-sentence job:** Safely opens a saved email (`.eml`), inspects its sender headers, hidden HTML tricks, social-engineering wording, links (via `url_scanner`), and attachments (via `file_scanner`) completely offline.
- **Line-by-line walkthrough:**

### Imports, Limits, and Pattern Dictionaries (Lines 1-167)
- **Lines 1-32:** Docstring and imports.
  - What it does: Imports Python's built-in email tools (`email`, `email.policy`, `email.utils`, `Message`, `BytesParser`), `HTMLParser` (safe streaming HTML reader), `codecs` (checks character encodings), `Path`, `re`, `Any`, and `urlsplit`. From SentinelDesk it imports `read_regular_bytes`, `safe_sha256`, `sanitize_display`, `Finding`, `ScanReport`, `build_report`, and reuses 11 constants/helpers directly from `url_scanner.py` (including `BRANDS`, `DANGEROUS_SCHEMES`, `HIGH_RISK_EXTENSIONS`, `_fold_confusables`, `_is_official_brand_domain`, `_registrable_domain`, `extract_urls_from_text`, and `scan_url`).
  - Why it is written this way: Reusing `url_scanner` guarantees emails and standalone links obey the exact same anti-spoofing rules instead of drifting apart.

- **Lines 34-43:** Safety caps against email bombs and memory exhaustion.
  - What it does: Sets `MAX_EMAIL_BYTES` (16 MiB), `MAX_MIME_PARTS = 64`, `MAX_MIME_DEPTH = 8`, `MAX_ATTACHMENT_BYTES` (16 MiB), `MAX_TOTAL_ATTACHMENT_BYTES` (24 MiB), `MAX_URLS = MAX_URLS_DEFAULT` (100), `MAX_TEXT_BODY_BYTES` (2 MiB), `MAX_HTML_BODY_BYTES` (2 MiB), `MAX_HEADER_COUNT = 256`, and `MAX_HTML_EVENTS = 10_000`.
  - Why it is written this way: Stops "MIME bomb" emails (messages with hundreds of nested parts or huge hidden HTML) from freezing or crashing the program.
  - Example: An email wrapped inside 15 Russian-doll layers of `message/rfc822` stops at depth 8 and raises a warning.

- **Lines 45-63:** `MACRO_EXTENSIONS`, `ARCHIVE_EXTENSIONS`, and `RISKY_MIME_TYPES`.
  - What it does: Lists 8 macro-enabled Office extensions (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam`), 6 archive formats (`.zip`, `.rar`, `.7z`, `.cab`, `.gz`, `.tar`), and 11 dangerous MIME content-type labels (like `application/x-msdownload`, `application/x-powershell`, `application/hta`, `application/x-iso9660-image`).
  - Why it is written this way: Even if an attachment hides behind a harmless filename, its MIME type can still give away that it is an executable or script.
  - Example: A file labeled `application/x-msdownload` is flagged as risky even if it has no `.exe` ending.

- **Lines 65-92:** Header, email, and hidden-CSS regex patterns.
  - `_AUTH_RESULT_RE` (Lines 65-67): Extracts `spf=...`, `dkim=...`, or `dmarc=...` results (`pass`, `fail`, `softfail`, `hardfail`, `permerror`, `temperror`, `neutral`, `none`, `bestguesspass`).
  - `_RECEIVED_SPF_RE` (Lines 68-70): Reads the leading verdict word from a `Received-SPF` header.
  - `_INLINE_EMAIL_RE` (Line 71): Finds email addresses hidden inside a sender's display name (like `"support@paypal.com" <scam@evil.invalid>`).
  - `_DISPLAY_DOMAIN_RE` (Lines 72-74): Extracts visible domain names shown in clickable HTML link text.
  - `_CSS_COMMENT_RE` through `_CSS_ZERO_HEIGHT_RE` (Lines 75-92): Strips CSS comments (`/* ... */`, which scammers insert to break naive filters like `dis/*x*/play:none`) and detects 8 ways to hide text visually: `opacity:0`, tiny font (`0px`, `1px`, `2px`/`pt`), `display:none`, `visibility:hidden`, off-screen negative positioning (`left:-9999px`), `clip:rect(0,0,0,0)`, white-on-white or zero-alpha `rgba(...,0)` text, and `height:0` / `max-height:0`.
  - Why it is written this way: Scammers stuff invisible words into emails to confuse spam filters or disguise phishing text.
  - Example: `<span style="opacity:0">invisible padding text</span>`.

- **Lines 94-141:** `_SOCIAL_ENG_GROUPS`.
  - What it does: Four regex rules checking for classic psychological pressure tactics:
    1. Urgency or account-suspension (MEDIUM, 14) — including English, Portuguese (`expirando hoje`, `clique aqui`), and Spanish (`vence hoy`, `cuenta suspendida`).
    2. Credential or payment-verification lure (MEDIUM, 14) — like `verify your password` or `enter your otp`.
    3. Financial or reward-lure phrasing (LOW, 10) — like `wire transfer`, `gift card`, `crypto wallet`, `tax refund`, `claim your prize`.
    4. Attachment or macro-enabling lure (LOW, 10) — like `enable macros` or `open the attached`.
  - Example: `"Urgent action required: account will be suspended within 24 hours."`

- **Lines 143-167:** Header-integrity constants.
  - `_SINGLE_VALUE_HEADERS` (Lines 143-151): 7 headers (`From`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Content-Type`, `Content-Transfer-Encoding`) that a normal email should only have once.
  - `_COMP_AUTH_FAIL_RE` (Line 152): Matches Microsoft's composite authentication tag `compauth=fail`, `softfail`, or `none`.
  - `_BCL_RE` (Line 153): Matches Microsoft's Bulk Complaint Level number `BCL:0` through `BCL:9` (and up to 3 digits).
  - `_SINGLE_LABEL_CLOUD_HOST_RE` (Lines 154-156): Matches bare server hostnames with no dots like `ubuntu-s-1vcpu-lon1` or `vps12345678`.
  - `_AUTH_STATUS_RANK` (Lines 157-167): Ranks authentication outcomes from worst (`fail`/`hardfail` = 5, `softfail` = 4, `permerror` = 3, `temperror` = 2, `none`/`neutral` = 1) to best (`pass`/`bestguesspass` = 0).
  - Why it is written this way: If an attacker sneaks a fake `spf=pass` header on top of a real `spf=fail` header, ranking lets the scanner always keep the worst verdict instead of being fooled.
  - Example: `compauth=fail` and `BCL:9` are both caught immediately by these regexes.

### Helper Functions & Safe HTML Parser (Lines 170-426)
- **Lines 170-190:** `_make_email_finding(...)`.
  - What it does: Builds a `Finding` card with placeholder id `"SD-0000"`, sanitizing `evidence` (240 chars) and `source` (160 chars).

- **Lines 193-212:** `_safe_header_values(msg, name)`.
  - What it does: Reads every value for a header name. First tries `msg.get_all(name)`; if Python's email parser crashes on a broken RFC header, falls back to scanning `msg.raw_items()` case-insensitively.
  - Why it is written this way: Attackers deliberately craft broken headers hoping security scanners crash with an exception.

- **Lines 215-237:** `_safe_decode_bytes(payload, declared_charset, max_bytes)`.
  - What it does: Caps the byte length to `max_bytes`, checks whether the email's claimed charset actually exists via `codecs.lookup`, then tries the claimed charset followed by `utf-8` and `latin-1`, using `errors="replace"` so bad bytes never crash decoding. Returns `(text, was_truncated)`.
  - Example: An email claiming a fake charset like `charset="bogus-999"` safely falls back to UTF-8.

- **Lines 240-254:** `_extract_addresses(header_values)`.
  - What it does: Calls `email.utils.getaddresses` safely to turn header strings into `(display_name, email_address)` pairs, dropping empty rows.
  - Example: `"PayPal Support <help@evil.invalid>"` -> `("PayPal Support", "help@evil.invalid")`.

- **Lines 257-262:** `_domain_from_addr(addr)`.
  - What it does: Strips spaces and angle brackets `<>`, splits on the last `@`, lowercases, and trims trailing dots to get just the domain name.
  - Example: `"<user@sub.Evil.Example.>"` -> `"sub.evil.example"`.

- **Lines 265-287:** `_is_hidden_style(style_value)`.
  - What it does: Strips CSS comments and tests each hidden-text regex in order, returning a short human-readable reason (like `"opacity:0"` or `"transparent/white-on-white text"`) or `None`. Notice lines 282-284: white text is only flagged if the style also has `rgba(` (transparent) or a white background, so legitimate white text on a dark button is NOT falsely flagged!

- **Lines 290-426:** `class _SafeEmailHTMLParser(HTMLParser)`.
  - What it does: Reads HTML one tag/piece of text at a time without slow regex backtracking.
  - Lines 293-313 (`__init__` and `_VOID_TAGS`): Sets up counters, stacks for tracking open links (`_link_stack`) and hidden blocks (`_hidden_stack`, `_hidden_text_buf`), output lists (`visible_parts`, `links`, `form_actions`, `hidden_lures`, `iframe_srcs`, `meta_refresh_urls`), and flags for `<script>` and `<iframe>`. `_VOID_TAGS` lists self-closing HTML tags (`br`, `img`, `meta`, `input`, etc.) that never have a closing tag.
  - Lines 315-320 (`_bump`): Counts every HTML event and stops processing if `MAX_HTML_EVENTS` (10,000) is exceeded, setting `self.truncated = True`.
  - Lines 322-368 (`handle_starttag`):
    - **First-wins duplicate attribute defense (Lines 327-332):** If an attacker writes `<a href="https://evil.example" href="https://good.example">`, browsers obey the FIRST `href` (HTML5 rule), whereas naive Python dict conversion overwrites it with the second! SentinelDesk keeps the FIRST value (`if kl not in attr_map`).
    - Records `<script>` / `<style>` (`_ignore_depth` hides their code from visible text), `<iframe>` + `src`, `<a>` (`href` or `xlink:href`), `<form>` `action`, `<meta http-equiv="refresh">` `content`, and hidden attributes/styles.
  - Lines 370-398 (`handle_endtag`): Closes `<script>`/`<style>`, pops `<a>` links and saves `(href, visible_text)`, and walks `_hidden_stack` backwards to match the nearest open tag so broken/unclosed HTML does not break hidden-text tracking. Saves hidden text excerpts of 3+ characters.
  - Lines 400-411 (`handle_data`): Ignores text inside `<script>`/`<style>`, routes text into `_hidden_text_buf` if inside a hidden element or `visible_parts` otherwise, and also appends text to every active `<a>` link.
  - Lines 413-423 (`close`): Flushes any unclosed links or hidden text buffers when the HTML ends.
  - Lines 425-426 (`get_visible_text`): Joins visible parts with clean single spaces.

### Header Inspection: `_check_headers(...)` (Lines 429-865)
- **Lines 429-453 (Header flooding):** Counts `msg.raw_items()`. If over `MAX_HEADER_COUNT` (256), adds a warning and MEDIUM (14) finding.
- **Lines 455-470 (Duplicate headers):** Checks every header in `_SINGLE_VALUE_HEADERS`. More than one copy (like two `From:` headers) raises MEDIUM (14).
- **Lines 472-492 (Extracting core headers):** Reads `From`, `Reply-To`, `Return-Path`, `Subject`, `Date`, and `Message-ID`, extracts addresses, finds `from_domain` and `from_reg` (registrable domain), and stores sanitized previews in `metadata`.
- **Lines 494-506 (Multiple `From` addresses):** If a single `From:` header packs 2+ addresses, raises MEDIUM (14).
- **Lines 508-539 (`Date` checks):** Missing `Date` raises LOW (5); unparseable malformed `Date` adds a warning and raises LOW (5).
- **Lines 541-553 (`Message-ID`):** Missing `Message-ID` raises INFO (0).
- **Lines 555-573 (`Reply-To` mismatch):** If `Reply-To` belongs to a different registrable domain than `From`, raises MEDIUM (14). Example: `From: boss@company.example`, `Reply-To: scammer@evil.example`.
- **Lines 575-593 (`Return-Path` mismatch):** Same check for bounce address `Return-Path` (ignoring empty `<>` bounces).
- **Lines 595-632 (Display-name impersonation):** Checks two tricks inside the sender's human-readable name:
  1. An embedded email address from a different domain (Lines 598-613) -> HIGH (28). Example: `"billing@paypal.com" <attacker@evil.invalid>`.
  2. A brand name from `BRANDS` folded via `_fold_confusables` when `from_domain` is NOT official for that brand (Lines 614-632) -> HIGH (28). Example: `"Pаypal Support" <hi@evil.invalid>`.
- **Lines 634-662 (Reusing `url_scanner` on sender domain):** Calls `scan_url(f"https://{from_domain}/", source="header:From")` and forwards alerts containing keywords like `lookalike`, `spoofing`, `punycode`, `confusable`, `ipv4 address`, `ipv6 address`, or `high-risk top-level` as email findings.
- **Lines 664-712 (Authentication headers with worst-status defense):** Scans `Authentication-Results`, `ARC-Authentication-Results`, and `Received-SPF`. Keeps the WORST rank per mechanism (`spf`, `dkim`, `dmarc`) using `_AUTH_STATUS_RANK`. If two headers disagree in rank (e.g., an attacker prepended `spf=pass` above the server's real `spf=fail`), adds a warning and raises MEDIUM (14) `"Conflicting email authentication results across headers"`.
- **Lines 714-742 (Microsoft `compauth=fail`):** Scans all authentication headers for `_COMP_AUTH_FAIL_RE`. Stops immediately if it ever sees `fail` and raises HIGH (28) `"Composite authentication failed (compauth=fail)"`.
  - Example: `Authentication-Results: spf=none; dkim=none; compauth=fail reason=001`.
- **Lines 744-762 (Exchange SCL score):** Reads `X-MS-Exchange-Organization-SCL`. If `>= 7`, raises HIGH (28); if `>= 5`, raises MEDIUM (16).
- **Lines 764-785 (Microsoft Antispam BCL score):** Scans every `X-Microsoft-Antispam` header for `BCL:<number>` and keeps the **highest** number seen. If `max_bcl >= 7`, raises MEDIUM (14).
  - Example: `X-Microsoft-Antispam: BCL:9;ARA:13230040;` -> flags `BCL=9`!
- **Lines 787-806 (Bare cloud-VPS `Return-Path`):** If a `Return-Path` domain has NO dot and matches `_SINGLE_LABEL_CLOUD_HOST_RE` (like `root@ubuntu-s-1vcpu-nyc1`), raises HIGH (28) because real companies never email customers from a bare throwaway server hostname.
- **Lines 808-865 (SPF/DKIM/DMARC verdicts):** If no auth headers exist at all, raises LOW (5). Otherwise loops over `spf`, `dkim`, `dmarc`: `fail`/`hardfail` -> HIGH (28); `softfail`/`permerror`/`temperror` -> MEDIUM (14); `none`/`neutral` -> LOW (5).

### Link Mismatch & Attachment Helpers (Lines 868-1049)
- **Lines 868-915:** `_check_link_mismatch(href, visible_text, findings)`.
  - What it does: Skips empty link text and `DANGEROUS_SCHEMES` (already handled by `url_scanner`). Searches `visible_text` for something that looks like a domain name (`_DISPLAY_DOMAIN_RE`), ignoring prose like `v1.0` where the ending has digits. Parses `href` — and handles the backslash trick (`Lines 888-892`), pulling the host *before* `\` just like `url_scanner`. If the displayed registrable domain differs from the actual link's registrable domain, raises HIGH (28).
  - Example: `<a href="https://evil.example\@facebook.com/login.php">https://www.paypal.com/verify</a>` displays `www.paypal.com` while linking to `evil.example`.

- **Lines 918-931:** `_is_attachment_part(part, ctype, disp, filename)`.
  - What it does: Decides whether a MIME part is an attachment if any of these are true: `Content-Disposition: attachment`, it has a filename, it is `inline` and not `text/*` or `multipart/*`, its type is in `RISKY_MIME_TYPES`, it is `image/svg+xml` (SVGs can run scripts!), or it is a non-empty `application/octet-stream`.

- **Lines 934-991:** `_scan_attachment_risky_type(att_name, ctype, findings)`.
  - What it does: Checks the filename's final extension (`ext`), second-to-last extension (`prev_ext`), and MIME type. Flags double extensions (`HIGH_RISK` after `DECOY`, e.g., `bill.pdf.exe`) -> HIGH (28); risky executable/script or MIME type -> HIGH (28); Office macro files (`.docm`, `.xlsm`) -> MEDIUM (14); archives (`.zip`, `.rar`, `.7z`) -> MEDIUM (14).

- **Lines 994-1049:** `_auto_scan_attachment(att_bytes, att_name, ctype, blocklist_path)`.
  - What it does: Lazily imports `scan_file_bytes` from `sentineldesk.file_scanner` (lazy import prevents two files from importing each other in an endless circle), hashes the attachment, runs `_scan_attachment_risky_type`, runs the full file scanner on the attachment bytes, prefixes every finding's `source` with `attachment:<name>`, builds a mini `ScanReport` for the attachment, and returns `(merged_findings, att_summary)`.

### Main Email Scanner: `scan_email_bytes(...)` & `scan_email_path(...)` (Lines 1052-1705)
- **Lines 1052-1097 (Setup & input check):** Sanitizes `filename`. If `data` is not `bytes`/`bytearray`, returns a clean LOW (5) report. Otherwise copies to immutable `bytes`, computes SHA-256 hash, and prepares empty `findings`, `warnings`, and `metadata`.
- **Lines 1099-1117 (Size & empty guards):** Refuses emails larger than 16 MiB (HIGH, 28) to prevent memory exhaustion, and returns cleanly on empty emails.
- **Lines 1119-1135 (Parse raw email):** Uses `BytesParser(policy=email.policy.default).parsebytes(raw)`. If Python crashes on horribly corrupted MIME, catches the error and returns a MEDIUM (14) finding.
- **Line 1137 (Headers):** Calls `_check_headers(msg, findings, metadata, warnings)`.
- **Lines 1139-1161 (Iterative MIME stack walk):** Uses an explicit Python list `stack = [(msg, 0)]` instead of deep recursion so deeply nested emails cannot blow Python's call stack. Enforces `MAX_MIME_DEPTH` (8) and `MAX_MIME_PARTS` (64), and safely reads each part's content type.
- **Lines 1163-1271 (Nested `message/rfc822` emails when `depth > 0`):** Extracts raw bytes of attached `.eml` emails (up to 8 list items). Checks single and total attachment size caps (HIGH, 28 if skipped).
  - **Binary spoof check (Lines 1219-1230):** If the nested email starts with executable or PDF magic bytes (`MZ`, `\x7fELF`, `\xfe\xed\xfa`, `\xcf\xfa\xed\xfe`, `%PDF`) OR does not end with `.eml`, scans it as a regular file attachment instead of trusting its `message/rfc822` label!
  - Otherwise, if within depth cap, recursively calls `scan_email_bytes` with `_depth=_depth + depth + 1`, attaches all findings with `source="attachment:<name>"`, and appends a summary to `metadata["attachments"]`.
- **Lines 1273-1282 (Multipart containers):** Pushes child parts onto `stack` in reverse order (`reversed(payload)`) so they pop off in original top-to-bottom order.
- **Lines 1284-1295 (Part headers):** Safely reads `Content-Disposition`, filename, and declared charset.
- **Lines 1297-1437 (Regular attachments):** Decodes attachment bytes (with a fallback for nested `Message` objects). Records skipped entries if undecodable or if single (16 MiB, HIGH/28) or combined (24 MiB, MEDIUM/14) limits are hit. Otherwise increments `total_att_bytes`, runs `_auto_scan_attachment`, and if it is `.eml`/`message/rfc822` within depth limits, recursively scans it as an email and keeps the higher risk score/verdict and merged top findings.
- **Lines 1439-1472 (Fallback `message/rfc822` handler):** Handles any nested `message/rfc822` part that reached this point (for example at `depth == 0`).
- **Lines 1474-1488 (Text & HTML body extraction):** Decodes `text/plain` and `text/html` parts with `_safe_decode_bytes` capped at 2 MiB each, warning if truncated.
- **Lines 1490-1518 (MIME bomb alerts):** Records `mime_parts` (capped at 64). Adds HIGH (28) if `mime_limit_hit` or MEDIUM (14) if `depth_limit_hit`.
- **Lines 1520-1625 (HTML inspection loop):** Defines `_add_url` (ignores `#`, `mailto:`, `cid:`, `tel:`, and duplicates). Feeds each HTML body into `_SafeEmailHTMLParser`, records visible text, checks every link for `_check_link_mismatch`, and flags:
  - Embedded `<form>` (HIGH, 28) — also adds `form` action URLs to be scanned.
  - `<script>` tag (HIGH, 28).
  - Embedded `<iframe>` (MEDIUM, 14) — also adds `iframe` `src` URLs.
  - `<meta http-equiv="refresh">` redirect (MEDIUM, 14) — extracts and queues its `url=...` target.
  - Hidden CSS/attribute text lures (up to 3 per HTML body, MEDIUM, 14).
- **Lines 1627-1647 (Chunked body URL extraction):** Joins all plain text and visible HTML text. If longer than 512,000 characters, slides a 512,000-character window forward by 510,000 each step (a 2,000-character overlap so a URL sitting on a chunk boundary cannot be sliced in half!), capped at 2 MiB. Caps total unique links at `MAX_URLS` (100).
- **Lines 1649-1670 (Scan every collected URL):** Runs `scan_url(u, source="email-body")` on each link, merges findings, and stores a neat summary (normalized URL, host, finding count, and worst severity using `CRITICAL=0 ... INFO=4`).
- **Lines 1672-1689 (Social-engineering scan):** Searches `Subject + combined_body` (capped at 2 MiB) against all 4 `_SOCIAL_ENG_GROUPS` patterns.
- **Lines 1691-1699 (Build report):** Calls `build_report(...)` to compute final risk score/verdict and return the `ScanReport`.
- **Lines 1702-1705 (`scan_email_path`):** Convenience wrapper that safely reads a regular `.eml` file from disk using `read_regular_bytes(path, max_bytes=MAX_EMAIL_BYTES)` (blocking symlinks and oversized files) and passes the bytes to `scan_email_bytes`.

---

## File: `src/sentineldesk/reputation.py` (315 lines) — The Opt-In Live Checker
- **One-sentence job:** Builds harmless offline VirusTotal/urlscan search links and — ONLY when the user explicitly opts in — safely peeks at HTTP redirect hops or checks an existing VirusTotal report without letting attackers trick SentinelDesk into calling private computers.
- **Line-by-line walkthrough:**

### Imports & Safety Limits (Lines 1-24)
- **Lines 1-17:** Docstring and imports.
  - What it does: Makes clear that SentinelDesk stays 100% offline by default and these functions run only on explicit user opt-in (GUI checkbox/button or CLI `--check-online`). Imports `base64`, `http.client`, `ipaddress`, `json`, `math`, `socket`, `ssl`, `Any`, `quote`, `urljoin`, `urlsplit`, plus SentinelDesk's `sanitize_display` and `Finding`.
- **Lines 22-24:** Three safety caps.
  - `MAX_REDIRECT_HOPS = 5`: Never chase an endless chain of redirects.
  - `HTTP_TIMEOUT_SECONDS = 5.0`: Give up quickly if a remote server stalls.
  - `MAX_VT_RESPONSE_BYTES = 128 * 1024`: Refuse VirusTotal replies larger than 128 KiB so memory stays bounded.

### Offline Lookup Link Builder (Lines 27-44)
- **Lines 27-44:** `build_lookup_links(url)`.
  - What it does: Trims `url`, returns `{}` if empty or over 2,048 characters, encodes the URL into URL-safe Base64 without `=` padding (`vt_id`) as required by VirusTotal's website format, extracts the lowercase hostname safely, and returns clickable search links for `virustotal`, `urlscan`, and (when a hostname exists) `urlscan_domain`.
  - Why it is written this way: Never makes any network request! The user can open those read-only search pages in their own browser whenever they want a second opinion.
  - Example: `https://evil.example/login` produces `virustotal` (`https://www.virustotal.com/gui/url/...`) and `urlscan_domain` (`https://urlscan.io/search/#domain%3Aevil.example`).

### Anti-SSRF IP Guards (Lines 47-80)
- **Lines 47-65:** `_is_public_ip(ip_text)`.
  - What it does: Parses `ip_text` with `ipaddress.ip_address`. Rejects invalid strings, requires `ip.is_global` to be `True`, and explicitly rejects `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, and `is_unspecified`. Then, if the address is IPv6, it unwraps and **recursively checks** three hidden-IPv4 wrapper formats: `ip.ipv4_mapped`, `ip.sixtofour`, and both `server` and `client` of `ip.teredo`.
  - Why it is written this way: Blocks Server-Side Request Forgery (SSRF), where an attacker gives you a link that quietly points to your own computer, home router, or cloud metadata service (`169.254.169.254`). Checking `ip.is_global` and unwrapping IPv6 tricks stops sneaky disguises!
  - Concrete examples:
    - `100.64.0.1` (Carrier-Grade NAT / shared internal space): Python's `ip.is_global` returns `False`, so it is blocked immediately.
    - `2002:7f00:0001::` (6to4 IPv6 address hiding `127.0.0.1` in hex `7f00:0001`): `ip.sixtofour` extracts `127.0.0.1`, the recursive call sees it is loopback, and returns `False` (blocked!).

- **Lines 68-80:** `_resolve_public_ip(host, port)`.
  - What it does: Looks up the domain's IP addresses via `socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)`. Returns `None` if lookup fails, returns no results, or if **any** returned IP fails `_is_public_ip`. Only if every single IP is strictly public does it return the first IP string.
  - Why it is written this way: Stops split-DNS attacks where a domain mixes one public IP and one private IP (`127.0.0.1`).

### Safe Redirect-Chain Inspector: `peek_redirect_chain(...)` (Lines 83-209)
- **Lines 83-90 (Setup):** Clamps `safe_hops` between `0` and `MAX_REDIRECT_HOPS` (5), rejecting `bool` so passing `True` cannot turn into `1`. Initializes `chain = [url]`, `findings`, `warnings`, `current = url`, and a strict default TLS verification context (`ssl.create_default_context()`).
- **Lines 92-113 (Per-hop validation & SSRF block):** Splits `current` URL; stops safely if malformed, if scheme is not `http` or `https`, if hostname is missing, if port is outside `1..65535`, or if `_resolve_public_ip` returns `None`.
- **Lines 115-122 (Path hygiene):** Rejects carriage returns, newlines, or null bytes (`\r`, `\n`, `\x00`) in `raw_path` or `raw_query` to block HTTP header-injection attacks, then safely percent-encodes the path and query.
- **Lines 124-132 (`Host` header construction):** Checks if `host` is a raw IP literal (wrapping IPv6 addresses in brackets like `[2001:db8::1]`), and appends `:port` only when using a non-standard port.
- **Lines 134-152 (DNS-rebinding-proof socket connection):** Connects directly to `(resolved_ip, port)` — NOT back to the hostname!
  - Why it is written this way: Stops **DNS rebinding**, where an attacker's DNS server answers with a public IP during our safety check and instantly swaps to `127.0.0.1` a millisecond later when the HTTP library reconnects.
  - For HTTPS (Lines 138-148), wraps that exact already-connected socket with TLS, passing `server_hostname=host` for normal domains (so SNI and SSL certificate verification still work!) and `server_hostname=None` for IP literals. Tracks ownership with `raw_sock = None` and closes `tls_sock` if anything fails so sockets never leak.
- **Lines 154-170 (Header-only `HEAD` request & loop check):** Sends a lightweight `HEAD` request (asks only for headers, reads zero page body), with `User-Agent: SentinelDesk-RedirectPeek/1.3` and `Connection: close`. If the status is a redirect (`301`, `302`, `303`, `307`, `308`) with a `Location` header, resolves relative redirects via `urljoin`. Stops if `next_url` is already in `chain` (redirect loop).
- **Lines 171-184 (Error handling & cleanup):** Catches network/SSL/HTTP/encoding errors into a friendly warning and guarantees both `raw_sock` and `conn` are closed inside `finally`.
- **Lines 186-209 (Summary finding):** If at least one redirect happened (`len(chain) > 1`), compares the starting and ending hostnames. A cross-domain redirect raises MEDIUM (score 18); a same-domain redirect raises LOW (score 6). Returns `(chain, findings, warnings)`.
  - Example: `https://bit.ly/demo` redirecting to `https://evil.example/login.php` produces a MEDIUM (18) cross-domain finding showing `chain`.

### Strict JSON Float Guards & VirusTotal Lookup (Lines 212-315)
- **Lines 212-220:** `_reject_non_finite(val)` and `_check_finite_float(raw)`.
  - What it does: Helper hooks passed to `json.loads` that raise `ValueError` if a JSON reply sneaks in non-standard values like `NaN`, `Infinity`, `-Infinity`, or huge overflowing floats.
  - Why it is written this way: Keeps downstream math and scoring clean and crash-free.

- **Lines 223-315:** `check_virustotal_url(url, api_key)`.
  - **Lines 223-231 (Input checks):** Returns immediately if no API key was given. Rejects `\r`, `\n`, `\x00` inside `key` (blocks HTTP header injection) and rejects URLs longer than 2,048 characters.
  - **Lines 233-243 (Read-only GET request):** Builds `vt_id` (URL-safe Base64 without `=`). Opens a verified HTTPS connection strictly to `www.virustotal.com:443` with a 6-second timeout (`HTTP_TIMEOUT_SECONDS + 1.0`). Sends a read-only `GET /api/v3/urls/{vt_id}` — it **never** uploads or submits a user's private link to be scanned.
  - **Lines 244-249 (Status handling):** Cleanly reports `404` (`not_found`), `401`/`403` (`auth_error`), or any other unexpected HTTP status without crashing.
  - **Lines 251-261 (Size cap & schema check):** Reads at most `MAX_VT_RESPONSE_BYTES + 1` bytes (stops oversized replies at 128 KiB), parses JSON using `_reject_non_finite` and `_check_finite_float`, and confirms the nested path `data -> attributes -> last_analysis_stats` is really a dictionary.
  - **Lines 263-277 (Safe counts):** Uses `_nonneg_int` (rejects `bool` and negative integers!) to read `malicious`, `suspicious`, `harmless`, and `undetected` counts into `meta`.
  - **Lines 279-307 (Findings):** If `mal >= 1`, raises CRITICAL with score `min(90, 45 + mal * 8)`. Otherwise if `sus >= 1`, raises HIGH with score `min(60, 28 + sus * 8)`.
  - **Lines 308-315 (Error handling & cleanup):** Catches network, TLS, JSON, type, and recursion errors — returning only the error class name (so your API key is never leaked in a message) — and always closes `conn` in `finally`.

---

That completes the complete line-by-line walkthrough of all three files:
1. `src/sentineldesk/url_scanner.py` (1548 lines)
2. `src/sentineldesk/phish_scanner.py` (1705 lines)
3. `src/sentineldesk/reputation.py` (315 lines)

Zero files were modified. Every line range, name, constant, and example matches the exact code on disk.

---

# Book III — Judge, Reports, App, Benchmarks & Tests

Welcome! Think of this guide like sitting down next to a patient teacher with a cup of tea and opening every single page of SentinelDesk's code together. You do not need any coding experience — every technical idea is explained in plain English with real line numbers, real names from the files, and tiny concrete examples.

---

## File: `src/sentineldesk/risk_engine.py` (317 lines) — The Scorekeeper and Judge
- **One-sentence job:** It takes a messy pile of raw warning clues from any scanner, cleans them up, removes duplicates, adds up a fair 0–100 risk score with safety floors, picks the final verdict (`SAFE`, `SUSPICIOUS`, or `HIGH_RISK`), and writes a plain-English summary.
- **Line-by-line walkthrough:**
  - **Lines 1–11 (Introduction and borrowing tools):** Line 1 is a short note explaining what the file does. Lines 3–11 import helper tools: `annotations` (for cleaner type hints), `hashlib` (to make short digital fingerprints), `re` (pattern matching), `Any` (a type label meaning "any kind of value"), `__version__`, `sanitize_display` (strips dangerous/invisible characters before showing text), and the data shapes `Finding` and `ScanReport`.
  - **Lines 13–40 (Rulebook constants):**
    - `TOOL_NAME = "SentinelDesk"` (line 13) gives the tool's display name in one place.
    - `SEVERITY_ORDER` (lines 15–21) ranks urgency from most serious (`CRITICAL: 0`) to least serious (`INFO: 4`) so sorting puts the scariest warnings at the top.
    - `SEVERITY_DEFAULT_WEIGHT` (lines 23–29) gives backup point values if a clue arrives with a broken score: `CRITICAL: 45`, `HIGH: 28`, `MEDIUM: 14`, `LOW: 5`, `INFO: 0`.
    - `VALID_CATEGORIES` (lines 31–33) and `VALID_SCAN_TYPES` (line 34) are `frozenset` allowlists (locked lists) so unexpected words cannot sneak in. Categories are `file`, `hash`, `pe`, `script`, `email`, `url`, `attachment`. Scan types are `file`, `email`, `url`, `lab`.
    - `VERDICT_SUSPICIOUS_THRESHOLD = 25` and `VERDICT_HIGH_RISK_THRESHOLD = 60` (lines 36–37) define the score cutoffs: 0–24 is `SAFE`, 25–59 is `SUSPICIOUS`, 60–100 is `HIGH_RISK`.
    - `_SHA256_RE` (line 39) checks that a file fingerprint is exactly 64 hexadecimal characters (`0-9`, `a-f`, `A-F`).
    - `_MAX_INT_BITS = 13_000` (line 40) guards against giant numbers that take too long or crash Python when converted to text. (Python has a built-in safety limit around 4,300 decimal digits, and 13,000 bits is roughly 3,913 digits.)
  - **Lines 43–50 (`_safe_int_str`):** Safely turns any value into text. If someone passes a monstrous integer like `10**5000` (and notice `not isinstance(value, bool)` because in Python `True` and `False` pretend to be integers `1` and `0`!), it returns `"[oversized int]"` instead of crashing with `ValueError`.
  - **Lines 52–67 (Human-friendly labels and verdict sentences):** `_SCAN_TYPE_LABELS` (lines 52–57) turns internal tags like `"email"` into readable phrases like `"email message"`. `_VERDICT_EXPLANATIONS` (lines 59–67) holds the plain-English sentence for each verdict. Notice the `SAFE` message honestly reminds users that offline checking cannot see live website reputation or hidden redirects.
  - **Lines 70–100 (Small cleanup helpers):**
    - `_normalize_severity` (lines 70–72): Trims spaces, uppercases, and falls back to `"INFO"` if the severity is unknown.
    - `_normalize_category` (lines 75–77): Trims spaces, lowercases, and falls back to `"file"` if not in `VALID_CATEGORIES`.
    - `_normalize_score` (lines 80–83): Rejects booleans (`True`/`False`) and non-integers (like floats or text), falling back to `SEVERITY_DEFAULT_WEIGHT`. Valid integers are clamped between `0` and `100` so a single weird number cannot make the score `-50` or `9999`.
    - `_normalize_sha256` (lines 86–92): Ensures the hash is a string matching `_SHA256_RE` and lowercases it; otherwise returns `""`.
    - `_score_to_verdict` (lines 95–100): Converts the final number to `"HIGH_RISK"` (`>= 60`), `"SUSPICIOUS"` (`>= 25`), or `"SAFE"` (`< 25`).
  - **Lines 103–117 (`_sanitize_finding`):** Rebuilds a `Finding` after normalizing its severity, category, and score, and running `sanitize_display` with strict length limits (`title`: 120, `evidence`: 240, `explanation`: 500, `recommendation`: 300, `source`: 160). Why? Long or invisible-character-stuffed evidence cannot break the screen or hide trick text from the user.
  - **Lines 120–171 (`_deduplicate_and_sort`):** This prevents the same clue from being counted twice while making sure two *almost* identical clues do not get wrongly merged.
    - Lines 123–132 compute `raw_digest`: a 16-character SHA-256 fingerprint of the *raw* unsanitized `category`, `title`, `source`, and `evidence` joined with null bytes (`"\x00"`). **Concrete example:** Suppose two warnings have 237 `"A"`s followed by `"ONE"` versus `"TWO"`. After `sanitize_display(..., max_len=240)` trims them, they might look identical — including `raw_digest` in the deduplication key keeps both warnings separate!
    - Lines 133–142 sanitize the finding, build the 5-part key `(item.category, item.title, item.source, item.evidence, raw_digest)`, and if the exact same clue appears twice, keep whichever copy is more urgent (lower `SEVERITY_ORDER` number, or higher score).
    - Lines 144–154 sort all unique findings from most critical to least critical, breaking ties by highest score, then alphabetically.
    - Lines 156–171 renumber them cleanly as `"SD-0001"`, `"SD-0002"`, and so on, so every report has neat, predictable IDs.
  - **Lines 174–197 (`_build_recommended_actions`):** Collects unique advice sentences from all findings using `rec.casefold()` so `"Delete it"` and `"delete it"` are treated as duplicates. If no finding gave advice, it adds a sensible fallback tip depending on whether the verdict is `SAFE` or not.
  - **Lines 200–240 (`_build_summary`):** Writes the executive paragraph. It prints the scan type, target name, verdict, score out of 100, and verdict explanation (lines 208–212), tallies findings by severity (lines 214–222), names the top-priority issue (`findings[0].title`, lines 224–227), notes how many analysis warnings exist with proper singular/plural grammar (`"note"` vs `"notes"`, lines 232–236), and closes with an honest disclaimer that static offline triage does not replace real-time endpoint protection (lines 237–239).
  - **Lines 243–317 (`build_report` — the main entry point):**
    - Lines 253–266 validate `scan_type`, sanitize `target_name` (using `_safe_int_str` so a giant integer cannot crash it), normalize `target_sha256`, and force `target_size` to be a non-negative non-boolean integer (else `0`).
    - Lines 268–275 deduplicate findings, sum their scores capped at `100`, and apply the **severity floor**! **Concrete example:** Suppose a scanner emits a `CRITICAL` finding with a buggy score of `0`. Without the floor, `0` would say `SAFE`! Lines 271–274 guarantee: any `CRITICAL` finding raises the score to at least `VERDICT_HIGH_RISK_THRESHOLD` (`60`, forcing `HIGH_RISK`), and any `HIGH` finding raises it to at least `VERDICT_SUSPICIOUS_THRESHOLD` (`25`, forcing `SUSPICIOUS`).
    - Lines 277–291 safely unpack `warnings`: a single string is wrapped into a 1-item list; `None` or raw bytes become `[]`; any other iterable is capped at `100` items; a non-iterable becomes `[str(warnings)]`; each non-blank entry is sanitized to 240 chars.
    - Lines 292–317 make a shallow copy of `metadata` (if it is a dict), build actions and summary, and return the finished `ScanReport`.

---

## File: `src/sentineldesk/reports.py` (1096 lines) — The Printing Press and Safe Vault
- **One-sentence job:** It turns a `ScanReport` into four polished, attack-proof formats (HTML, JSON, CSV, and Markdown) and saves all four together safely with an all-or-nothing rollback if anything goes wrong mid-write.
- **Line-by-line walkthrough:**
  - **Lines 1–27 (Imports):** Standard tools (`base64`, `csv`, `hashlib`, `html`, `io`, `json`, `math`, `os`, `stat`, `Path`, `Any`) plus SentinelDesk helpers: `SafetyError`, `check_safe_path`, `ensure_distinct_output_dir`, `sanitize_csv_cell`, `sanitize_display`, `sanitize_md_cell`, `write_text_atomic`, and the models.
  - **Lines 29–45 (Safety caps and filenames):**
    - `_VALID_VERDICTS` (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`) and `_VALID_SEVERITIES` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) are locked allowlists.
    - Resource caps prevent giant reports from freezing a browser or filling memory: `_MAX_METADATA_ITEMS = 64`, `_MAX_METADATA_DEPTH = 4`, `_MAX_LIST_ITEMS = 50`, `_MAX_REPORT_FINDINGS = 2000`, `_MAX_ACTIONS = 100`, `_MAX_WARNINGS = 100`.
    - `_GAUGE_RADIUS = 54.0` and `_GAUGE_CIRCUMFERENCE = 2.0 * math.pi * _GAUGE_RADIUS` (about 339.29) power the circular progress ring math in the HTML report.
    - `_BUNDLE_FILENAMES` (lines 40–45) fixes the four output names: `sentineldesk_report.html`, `sentineldesk_report.json`, `sentineldesk_report.csv`, `sentineldesk_report.md`.
  - **Lines 47–368 (`_REPORT_CSS`):** The complete dark-slate visual stylesheet embedded directly in the HTML report so it looks sharp completely offline without fetching fonts or CSS from the internet. It defines color variables (`:root`, lines 48–75), layout grids for the top bar, verdict banner, circular SVG gauge, KPI cards, metadata grid, scrollable findings table, colored severity badges, warning box, empty state, footer, and a `@media (max-width: 720px)` rule so it stacks neatly on narrow screens. `.strip()` at line 368 removes outer blank lines so the exact bytes hashed match the bytes placed inside `<style>...</style>`.
  - **Lines 370–372 (`_REPORT_CSS_SHA256`):** Computes the SHA-256 hash of `_REPORT_CSS` encoded in Base64. **Concrete example:** Suppose the stylesheet hashes to `sha256-AbC123...`. Putting `style-src 'sha256-AbC123...'` in the Content Security Policy (CSP) tells the browser: "Allow *only* this exact unmodified stylesheet — block every injected `<style>` tag and every `<script>` tag!"
  - **Lines 375–428 (Defensive value-formatting helpers):**
    - `_safe_int` (lines 375–405): Rejects `bool`, `None`, `NaN`, and `Inf` (`math.isfinite`), parses numeric strings, and clamps between `min_val` and `max_val`.
    - `_MAX_INT_BITS = 13_000` (line 408) prevents huge integer crashes.
    - `_safe_str` (lines 411–423): Turns `None` into `""`, non-finite floats into `"N/A"`, oversized ints into `"[oversized int]"`, and runs `sanitize_display`.
    - `_safe_esc` (lines 426–428): Runs `_safe_str` and then `html.escape(..., quote=True)` so `<script>`, `"`, and `'` turn into harmless text like `&lt;script&gt;` (stopping XSS attacks).
  - **Lines 431–468 (List & label normalizers):** `_normalize_verdict` (lines 431–436) and `_normalize_severity` (lines 439–444) return both the uppercase display label and a safe lowercase CSS class slug (so untrusted text can never inject CSS class names). `_safe_findings` (lines 447–456) filters to real `Finding` objects up to `_MAX_REPORT_FINDINGS`. `_safe_str_list` (lines 459–468) extracts a bounded list of sanitized non-empty strings.
  - **Lines 471–482 (`_format_size`):** Turns bytes into human-friendly units (`B`, `KiB`, `MiB`). Rejects booleans and non-positives as `"0 B"`, and uses integer floor division `size_bytes // (1024 * 1024)` before converting to float so absurd numbers like `10**4000` safely print `">1,000,000,000,000 MiB (oversized)"` instead of crashing with `OverflowError`.
  - **Lines 485–533 (`_format_metadata_value`):** Safely turns nested metadata (dicts, lists, booleans, floats, ints) into readable text. Notice `_budget = [1_000]`! Why use a shared 1-element list? **Security reason:** A cleverly constructed nested structure (a "DAG blowup", where a list contains 16 copies of another list 8 levels deep) can look tiny in memory yet expand into billions of items when printed. Decreasing `_budget[0]` on every recursive call stops the expansion after 1,000 visits, and `depth >= _MAX_METADATA_DEPTH` (4) stops deep nesting.
  - **Lines 536–551 (`_render_svg_gauge`):** Draws the circular 0–100 risk ring using pure inline SVG math — zero JavaScript and zero inline `style=` attributes (so strict CSP stays happy). `filled = _GAUGE_CIRCUMFERENCE * (clamped / 100.0)` controls how much of the colored ring arc is drawn via `stroke-dasharray`, rotated `-90` degrees so the arc starts at 12 o'clock.
  - **Lines 554–587 (`_render_context_card`):** Renders the optional metadata card with a context-aware heading (`"Email & Attachment Context"`, `"URL / Link Inspection Context"`, or `"File & Analysis Context"`). Limits entries to `_MAX_METADATA_ITEMS` (64), turns keys like `"sender_domain"` into `"Sender Domain"`, and escapes both keys and formatted values.
  - **Lines 590–596 (`_severity_counts`):** Counts how many findings fall into each severity bucket (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
  - **Lines 599–768 (`render_html_report`):** Assembles the complete standalone HTML page.
    - Lines 601–625 escape every single report field (`tool`, `version`, `scan_type`, `target_name`, `target_sha256`, `summary`, etc.) and build the severity breakdown line.
    - Lines 627–630 create the strict CSP header: `default-src 'none'; style-src 'sha256-...' ; base-uri 'none'; form-action 'none'`. That blocks JavaScript, images, frames, network calls, form submissions, and any unauthorized CSS.
    - Lines 631–651 build the gauge, KPI summary grid (Scan Type, Target Size, Total Findings, Severity Breakdown, SHA-256 Digest), and metadata card.
    - Lines 653–695 render the findings table (or a reassuring green empty-state box when there are zero findings). Every cell is escaped, including evidence inside `<code>` tags.
    - Lines 697–719 render optional Recommended Next Steps and Analysis Warnings & Limits cards.
    - Lines 721–768 wrap everything in the HTML document shell (`<!DOCTYPE html>` through `</html>`) with the offline read-only pill and honest footer disclaimer.
  - **Lines 771–774 (`render_json_report`):** Converts the report with `report_to_dict(report)` and outputs formatted JSON with `allow_nan=False` so invalid values like `NaN` or `Infinity` raise an error immediately instead of creating broken JSON.
  - **Lines 777–847 (`render_csv_report`):** Writes a spreadsheet-ready CSV with Windows-friendly `\r\n` line endings. Every header and every cell passes through `sanitize_csv_cell`. **Concrete example:** If a malicious filename or URL starts with `=1+1` or `=CMD|' /C calc'!A0`, Excel would try to run it as a formula! `sanitize_csv_cell` puts a leading apostrophe (`'`) in front so Excel treats it strictly as harmless text. If there are no findings, lines 806–826 write a single summary row so the CSV is never unexpectedly empty.
  - **Lines 850–953 (`render_markdown_report`):** Builds a clean Markdown report suitable for bug tickets or documentation. Every dynamic value passes through `sanitize_md_cell` so sneaky backticks, pipes (`|`), or `<script>` tags cannot break tables or inject HTML when pasted into a ticket viewer. It outputs the title, verdict line, overview table, summary, optional metadata table, findings table (or empty notice), recommended steps, warnings, and footer disclaimer.
  - **Lines 956–1001 (`_preflight_bundle_dest`):** Before creating *any* folder or writing *any* file, checks one destination file to make sure it is safe:
    - Runs `check_safe_path(dest)`.
    - Refuses to overwrite `resolved_source` (the file you just scanned!).
    - Uses `dest.is_symlink()` and `os.lstat(dest)` (which inspects the link itself instead of following it) to refuse symlinks, directories, or special non-regular files (like named pipes).
    - Refuses to overwrite an existing file unless `allow_overwrite=True`.
  - **Lines 1004–1096 (`write_report_bundle` — atomic 4-file writer with rollback):**
    - Lines 1016–1022 render all four formats *in memory first*. Why? If JSON fails validation (e.g. a `NaN` value), it crashes cleanly before touching the disk at all.
    - Lines 1024–1034 ensure the output folder is distinct from the source file's folder (`ensure_distinct_output_dir`), check path safety, and reject symlinked or non-directory output paths.
    - Lines 1043–1053 pre-check *all four* destination files with `_preflight_bundle_dest` before creating the folder or writing anything.
    - Lines 1055–1060 create the directory and re-verify it is a real, non-symlink directory.
    - Lines 1062–1070 back up any existing files into memory (`backups`) if `allow_overwrite=True`.
    - Lines 1072–1095 write each file using `write_text_atomic(..., private_mode=0o600)` (owner read/write only). **Concrete example — rollback on 3rd file failure:** Imagine files 1 (`html`) and 2 (`json`) succeed, and file 3 (`csv`) hits a simulated disk-full error! The `except BaseException:` block loops over `written`: if a file had a backup, it atomically restores the original bytes; if it was brand new, it deletes it with `unlink(missing_ok=True)`. Zero half-written or corrupted bundles are left behind, and the original error is re-raised.

---

---

## File: `src/sentineldesk/cli.py` (393 lines) — The Text-Command Front Desk
- **One-sentence job:** It reads commands typed into a terminal (like `scan-file`, `scan-eml`, `scan-url`, `demo`, or `gui`), validates every input safely, runs the matching scanner, writes the four-file report bundle, and returns a clean exit code for humans or automation scripts.
- **Line-by-line walkthrough:**
  - **Lines 1–26 (Imports):** Brings in `argparse` (parses command-line flags), `os` (reads environment variables like `VT_API_KEY` — critical for `--check-online`), `sys` (prints errors to `stderr`), `Path`, `Sequence`, and all SentinelDesk scanners, safety helpers (including `_EXTRA_INVISIBLE_CHARS`), `generate_synthetic_lab`, `write_report_bundle`, and `build_report`.
  - **Lines 28–38 (Constants):** `_MAX_URL_LEN = 2048` caps pasted URL length. `_VERDICT_RANK` (`SAFE: 0`, `SUSPICIOUS: 1`, `HIGH_RISK: 2`) and `_FAIL_ON_RANK` (`safe: 0`, `suspicious: 1`, `high_risk: 2`) map verdict words to numbers so `--fail-on` can compare them mathematically.
  - **Lines 41–46 (`_evaluate_exit_code`):** If the user did not pass `--fail-on`, always return `0` (success). Otherwise, look up the threshold rank and the report's verdict rank (unknown verdicts default conservatively to `2`, i.e., `HIGH_RISK`!). Return `1` if the verdict meets or exceeds the threshold — handy for CI pipelines or scripts that want to halt on dangerous files.
  - **Lines 49–55 (`_validate_target_file`):** Runs `check_safe_path`, verifies the file exists, and refuses symlinks or directories so only regular files get scanned.
  - **Lines 58–61 (`_require_nonempty_out`):** Refuses empty or whitespace-only `--out` values (like `--out ""` or `--out "   "`). Why? In Python, `Path("")` silently means "the current working directory" — accidentally spraying report files into the user's current folder!
  - **Lines 64–80 (`_validate_url_input`):** Trims spaces, rejects empty URLs and URLs over 2,048 characters, then checks every single character's Unicode number (`ord(ch)`). It rejects ASCII control chars (`< 32` or `127`), C1 control chars (`0x80–0x9F`, such as `\x85` NEL), UTF-16 surrogates (`0xD800–0xDFFF`), and `_EXTRA_INVISIBLE_CHARS` (like bidi override `\u202e` that flips text backward to hide `.exe`).
  - **Lines 83–93 (`_print_single_summary`):** Prints a clean terminal summary showing version, scan type, target, optional SHA-256, verdict and score, finding count, summary, and paths to all 4 generated reports (`html`, `json`, `csv`, `md`). Every printed field passes through `sanitize_display` so malicious filenames cannot inject terminal escape codes.
  - **Lines 96–116 (`_cmd_scan_file`) and Lines 119–139 (`_cmd_scan_eml`):** These follow the exact same safe 5-step recipe for files and `.eml` emails: (1) validate target file, (2) validate optional `--blocklist` (rejecting whitespace-only paths), (3) require non-empty `--out` and ensure it is distinct from the source file's folder (`ensure_distinct_output_dir`), (4) run `scan_file_path` or `scan_email_path` and call `write_report_bundle`, (5) print the summary and return `_evaluate_exit_code`.
  - **Lines 142–183 (`_cmd_scan_url`):** Validates the URL and output folder, then runs offline `scan_url(url, source="url")`.
    - Lines 149–165 handle the **opt-in** `--check-online` flag (strictly OFF by default!). Notice it only imports `sentineldesk.reputation` inside the `if` block so offline runs never even load networking code. If enabled, it runs `peek_redirect_chain(url)` (SSRF-blocked HTTPS `HEAD` only). If there was a redirect (`len(chain) > 1`), it saves the chain in metadata and *re-scans the final destination URL* through offline heuristics too (`source="redirect-final"`). If a VirusTotal key was supplied via `--vt-key` or `VT_API_KEY` env var, it runs `check_virustotal_url`.
    - Lines 167–183 build the `ScanReport`, write the 4-file bundle (`source_path=None` since there is no local input file), print the summary, and return the exit code.
  - **Lines 186–194 (`_read_lab_url`):** Safely reads the synthetic phishing URL file from the demo lab with a tight `max_bytes=4096` cap, picks the first non-empty line, and runs `_validate_url_input` on it.
  - **Lines 197–268 (`_cmd_demo`):** Powers the one-command beginner demo.
    - Lines 198–209 validate `--out` (rejecting symlinks or existing non-directories), define `lab_dir` (`<out>/synthetic_lab`) and `reports_root` (`<out>/reports`), and generate the 6 harmless synthetic artifacts via `generate_synthetic_lab`.
    - Lines 210–239 build scan jobs for all 6 samples: `suspicious_ps1`, `double_ext_pe`, `phish_eml`, `phish_url`, `clean_eml`, and `clean_txt`.
    - Lines 241–268 print a neat table showing sample name, type, score, verdict, finding count, and HTML report path, and return `0`.
  - **Lines 271–280 (`_cmd_gui`):** Optionally validates `--load-report` (rejecting empty strings and non-regular files), then lazily imports `launch_gui` inside the function so headless CLI servers without Tkinter installed still run `scan-file`/`scan-url` cleanly.
  - **Lines 283–372 (`_build_parser`):** Defines the `sentineldesk` CLI structure with `--version` and 5 required subcommands: `scan-file`, `scan-eml`, `scan-url`, `demo`, and `gui`. Note `100%%` on line 356 — `argparse` treats a single `%` as a format placeholder, so doubling it prints `100%`. Also notice the helpful security note on `--vt-key` recommending the `VT_API_KEY` environment variable on shared hosts (so API keys do not appear in process lists).
  - **Lines 375–393 (`main`):** Runs `_build_parser()`, parses arguments (converting `SystemExit` cleanly so `--help` returns `0` and bad flags return `2`), runs the chosen subcommand handler, and catches `(SafetyError, ValueError, OSError)` to print a sanitized `ERROR:` line to `stderr` and return exit code `2`. Never dumps raw scary Python tracebacks for normal user or safety errors.

---

## File: `src/sentineldesk/gui.py` (1410 lines) — The Desktop Control Room
- **One-sentence job:** It provides a dark-slate, offline-by-default Tkinter desktop window with three tabs (Scan File, Scan Email / Link, Results & Report) that runs scans in background threads so the window never freezes, strictly validates loaded JSON reports, and safely opens exported HTML reports or verified VirusTotal lookup pages.
- **Line-by-line walkthrough:**
  - **Lines 1–33 (Imports):** Standard GUI and safety tools (`json`, `math`, `os`, `queue`, `re`, `stat`, `threading`, `tkinter`, `webbrowser`, `datetime`, `Path`, `filedialog`, `messagebox`, `ttk`, `Any`) plus SentinelDesk scanners, `write_report_bundle`, and `build_report`.
  - **Lines 35–63 (Caps and dark-slate color palette):** `_MAX_JSON_REPORT_BYTES = 16 * 1024 * 1024` (16 MiB cap on loaded JSON reports) and `_MAX_URL_LEN = 2048`. Lines 39–63 define the dark-slate color scheme matching `reports.py` (`_BG = "#0b1220"`, `_SURFACE`, `_ACCENT = "#38bdf8"`, etc.), `_VERDICT_COLORS` (green/amber/rose pairs), and `_SEV_TAG_COLORS` for coloring rows in the findings table.
  - **Lines 66–90 (Strict JSON field validators):**
    - `_reject_json_constant` (lines 66–67): Rejects non-standard JSON tokens like `NaN`, `Infinity`, or `-Infinity`.
    - `_reject_non_finite_float` (lines 70–74): Rejects floats that overflow to infinity (like `1e999999`).
    - `_strict_int` (lines 77–84): Demands a real non-boolean integer inside `[min_val, max_val]`.
    - `_strict_str` (lines 87–90): Demands a real string and runs `sanitize_display`.
  - **Lines 93–98 (Allowlists and regexes):** `_VT_URL_RE` locks VirusTotal paths to `/gui/url/...` or `/gui/file/...` with only safe characters (`A-Za-z0-9_-`, 1–2048 chars). `_VALID_SCAN_TYPES`, `_VALID_CATEGORIES`, `_VALID_SEVERITIES`, `_SHA256_HEX_RE`, and `_PROTO_KEYS` (`__proto__`, `constructor`, `prototype`) guard against forged schemas and prototype-pollution keys.
  - **Lines 101–125 (`_validate_vt_lookup_url`):** Before calling `webbrowser.open` (which launches the user's browser!), this strictly verifies the URL: max 2048 chars, printable ASCII only with no quotes/backslashes/angle brackets, `https` scheme only, hostname *exactly* `www.virustotal.com`, port `None` or `443`, no username/password, no query string, no fragment, and path matching `_VT_URL_RE`. It rebuilds a fresh clean URL `f"https://www.virustotal.com{parsed.path}"` instead of passing the untrusted string directly. **Concrete example:** `'https://www.virustotal.com/gui/url/abc" --bad'` or `https://evil.invalid/gui/url/abc` are both blocked and return `None`.
  - **Lines 128–148 (`_bound_metadata`):** Recursively sanitizes metadata loaded from a JSON report with a visit budget of `2_000`, max depth `8`, max `200` keys/items per container, max `1024` chars per string, and skips `_PROTO_KEYS`.
  - **Lines 151–254 (`_load_report_json` — strict JSON report importer):**
    - Reads up to 16 MiB using `check_safe_path` + `read_regular_bytes` (no symlinks/devices).
    - Decodes strict UTF-8 and parses JSON with `_reject_json_constant` and `_reject_non_finite_float`, catching `RecursionError` (so a hostile file with `"[" * 5000 + "]" * 5000` raises a clean `ValueError` instead of crashing).
    - Verifies root is a `dict` containing required keys `("verdict", "risk_score", "findings")`.
    - Validates up to `2000` findings, checking every field's type, enum membership, and score range `0–100`.
    - Bounds `metadata`, `recommended_actions` (max 100), `warnings` (max 100).
    - Validates `verdict`, `scan_type`, `target_sha256` (empty or 64 hex chars), `target_size` (`0` to `10**15`).
    - **Consistency check (lines 234–237):** Checks that the claimed `verdict` actually matches `risk_score`! **Concrete example:** A tampered JSON file claiming `{"verdict": "SAFE", "risk_score": 90, "findings": []}` is rejected with `"Inconsistent verdict 'SAFE' for risk_score 90."`
  - **Lines 257–281 (`_verify_safe_html_report`):** Before opening a generated HTML report in the browser, confirms neither the report nor its folder is a symlink, the extension is `.html`, `os.lstat` says it is a regular file, and `resolved_html.relative_to(resolved_dir)` proves it has not escaped outside the report folder (stopping path-traversal tricks).
  - **Lines 284–329 (`SentinelDeskApp.__init__`):** Sets window title, initial size (`1140x740`), minimum size (`1020x660`), dark background, thread-safe `self._work_queue` (so background worker threads safely hand results back to the main UI thread), `_busy` flag, Tk form variables (notice `url_online_var` defaults to `False` — offline by default!), builds styles and layout, optionally preloads a JSON report, and starts polling `_work_queue` every `100` ms.
  - **Lines 330–483 (`_configure_styles`):** Switches Tkinter's `ttk` engine to the `"clam"` theme (which obeys custom colors on Windows) and styles frames, cards, checkboxes, labels, entry boxes, dropdowns, primary/secondary buttons, notebook tabs, the Treeview table, scrollbars, and split-pane dividers in dark slate.
  - **Lines 485–539 (`_build_layout` & `_make_card`):** Creates the header bar (with the `"OFFLINE & READ-ONLY"` badge), the 3-tab `ttk.Notebook` (`"  1. Scan File  "`, `"  2. Scan Email / Link  "`, `"  3. Results & Report  "`), and the bottom status bar with an indeterminate progress bar. `_make_card` draws bordered dark-slate panels cleanly.
  - **Lines 541–644 (`_build_tab_file` — Tab 1):** Shows a blue offline safety guarantee banner, a card with Target File entry + Browse button, Optional SHA-256 Blocklist entry + Browse/Clear buttons, `"Scan File Safely"` and `"Run Synthetic Demo"` action buttons (registered in `self._action_widgets` so they disable during scans), and a short beginner card explaining the synthetic demo.
  - **Lines 646–751 (`_build_tab_email` — Tab 2):** Has two cards: (1) Scan a Saved Email (`.eml`) with file picker, optional attachment blocklist, and `"Scan Email (+ Attachments)"` button; (2) Check a Suspicious Link / URL with an entry box (pressing Enter triggers `_start_url_scan`), `"Check Link Safely"` button, an opt-in live redirect peek checkbox (default OFF), and a masked (`show="*"`) VirusTotal API key field labeled `(not saved)`.
  - **Lines 753–939 (`_build_tab_results` — Tab 3):**
    - Top verdict banner (lines 755–827) with color-coded title, target, metadata line, and a `230x22` `score_canvas` risk bar.
    - Toolbar (lines 829–859) with `"Open HTML Report"`, `"Export All Reports"`, `"Load JSON Report"`, and `"Open in VirusTotal"`.
    - Resizable horizontal `ttk.PanedWindow` (lines 862–938): left pane is a `ttk.Treeview` table (`id`, `severity`, `category`, `title`, `source`) with severity row colors and scrollbars; right pane is a read-only (`state="disabled"`) `tk.Text` widget displaying plain-English explanations, evidence boxes, and advice.
  - **Lines 940–966 (`_draw_score_bar` & `_set_busy`):** `_draw_score_bar` clamps score to `0–100`, fills a colored rectangle proportional to the score, and draws `"{clamped} / 100"` centered on top. `_set_busy` toggles all action buttons disabled/normal, starts/stops the spinner bar, and updates the sanitized status text.
  - **Lines 968–995 (File picker dialogs):** `_browse_scan_file`, `_browse_eml_file`, and `_browse_blocklist` open native OS file dialogs filtered to helpful file extensions.
  - **Lines 997–1011 (`_run_worker`):** Prevents overlapping scans (`if self._busy: return`), locks buttons, and runs the heavy work inside a daemon background `threading.Thread` so the GUI never freezes ("Not Responding"). Errors are sent back safely via `self._work_queue.put(("error", ...))` instead of touching Tk widgets from the wrong thread.
  - **Lines 1013–1109 (`_start_file_scan`, `_start_email_scan`, `_start_url_scan`):** Validate user input on the UI thread, then kick off background jobs. Notice lines 1067–1069: as soon as `_start_url_scan` reads the VirusTotal API key into a local variable, it *immediately clears `self.url_vt_key_var.set("")`* so the secret does not linger in the text box or memory longer than needed!
  - **Lines 1111–1126 (`_open_in_virustotal`):** Looks up `metadata["lookup_links"]["virustotal"]` (or fallback `vt_link`), passes it through `_validate_vt_lookup_url`, and only opens the browser if validation succeeds.
  - **Lines 1128–1163 (`_start_demo`):** Prompts for a folder, creates a timestamped subfolder `sentineldesk_demo_YYYYMMDD_HHMMSS` (so reruns never collide), generates the synthetic lab, scans `phish_eml` with `blocklist`, writes the 4-file report bundle with `allow_overwrite=False`, and opens the results right in Tab 3.
  - **Lines 1165–1232 (`_export_all_reports`, `_open_html_report`, `_browse_and_load_json`, `_load_json_from_path`):** Export checks `ensure_distinct_output_dir` and writes all 4 formats with `allow_overwrite=False`. Opening the HTML report calls `_verify_safe_html_report` first and opens `verified.as_uri()`. Loading JSON calls `_load_report_json` and displays user-friendly error popups if anything fails validation.
  - **Lines 1234–1270 (`_poll_queue`):** Runs every `100` ms on the main UI thread (`self.root.after(100, self._poll_queue)`), draining messages (`"done"`, `"exported"`, `"error"`) from `_work_queue` and updating the UI safely.
  - **Lines 1272–1403 (`_display_report`, `_set_detail_content`, `_render_summary_detail`, `_on_finding_select`):** Populates the banner (handling non-finite scores safely and shortening long SHA-256 hashes to `16` chars + `...`), refills the Treeview rows with severity colors, displays the overall summary/actions/warnings, switches straight to Tab 3, and updates the right-hand detail panel whenever the user clicks a finding row (temporarily unlocking `state="normal"`, inserting tagged text, and locking back to `state="disabled"`).
  - **Lines 1406–1410 (`launch_gui`):** Creates the root `tk.Tk()` window, instantiates `SentinelDeskApp`, and starts Tkinter's event loop (`root.mainloop()`).

---

---

## File: `benchmarks/eval_dataset.py` (205 lines) — The Report Card Exam
- **One-sentence job:** It runs SentinelDesk against 38 labeled benign and risky synthetic test cases (files, emails, and URLs) and computes exact accuracy metrics: TP, TN, FP, FN, Precision, Recall, and F1.
- **Line-by-line walkthrough:**
  - **Lines 1–18 (Docstring and imports):** Explains that all file/email samples are 100% synthetic (zero live malware, zero real victim emails) and URLs are never fetched. Imports `base64`, `dataclass`, `Any`, plus `scan_file_bytes`, `scan_email_bytes`, `build_report`, and `scan_url`.
  - **Lines 21–27 (`EvalCase` dataclass):** A tiny locked blueprint (`frozen=True`) holding one exam question: `name`, `kind` (`"file"`, `"email"`, or `"url"`), expected `label` (`"benign"` or `"risky"`), `payload`, and `filename` (defaults to `"sample"`).
  - **Lines 30–113 (`build_labeled_dataset` payloads):** Prepares the raw synthetic test samples:
    - `benign_bat` (lines 32–45): A legitimate self-running Windows diagnostic `.bat`+PowerShell script that reads OS, disk, Defender, firewall, and network adapter status and runs a Cloudflare speed test. Tests that smart context-aware scoring does not falsely panic!
    - `spoof_bat` (lines 48–53): A sneaky malicious `.bat` trying to trick the scanner with fake `# Get-CimInstance ...` comments while actually running `IEX ... DownloadString('http://evil.invalid/p.ps1')` and `schtasks /create`.
    - `dropper_ps1` (lines 56–59): A classic hidden PowerShell `-EncodedCommand` dropper plus a `Run` registry persistence key.
    - `benign_md` (lines 62–65): A harmless security README mentioning `Invoke-Expression`, `certutil -decode`, and `schtasks /create` purely as documentation.
    - `clean_eml` (lines 68–78): A normal campus library newsletter with passing SPF, DKIM, and DMARC and normal `font-size:14px` HTML.
    - `phish_bank_eml` (lines 81–96): A synthetic bank-points phishing email with a Base64-encoded HTML body, mismatched sender domain, raw cloud-VPS `Return-Path`, `spf=temperror`, `compauth=fail reason=001`, Exchange `SCL: 5`, and `BCL:9`.
    - `forged_auth_eml` (lines 99–109): A spoofed PayPal email with a *fake prepended* `Authentication-Results: ... spf=pass; dkim=pass; dmarc=pass` above a real failing one, plus mismatched link text.
    - `pe_stub` (line 112): A tiny harmless byte stub starting with `MZ` + `PE\x00\x00` containing suspicious API name strings (`VirtualAlloc WriteProcessMemory CreateRemoteThread`).
  - **Lines 114–157 (All 38 `EvalCase` entries):**
    - **18 Benign cases** (lines 115–134): 8 original (`benign_diag_bat`, `benign_readme_md`, `benign_mz_notes_txt`, `benign_clean_eml`, `benign_github_url`, `benign_docs_url`, `benign_univ_url`, `benign_python_script`) plus 10 v1.3.0 official brand and common English-word collision controls (`benign_official_facebook_login`, `benign_official_steam`, `benign_official_reddit`, `benign_official_spotify`, `benign_official_discord`, `benign_word_collision_gitlab`, `benign_word_collision_steam_boiler`, `benign_word_collision_origin_story`, `benign_word_collision_switch`, `benign_word_collision_stream`).
    - **20 Risky cases** (lines 135–156): 10 original (`risky_spoof_comment_bat`, `risky_ps1_dropper`, `risky_double_ext_pe`, `risky_pdf_hex_launch`, `risky_bank_phish_eml`, `risky_forged_auth_eml`, `risky_tunnel_adware_url`, `risky_opaque_tracking_url`, `risky_brand_sub_url`, `risky_digit_domain_url`) plus 10 v1.3.0 inert `.invalid` / phishing-template URLs (`risky_steam_login_php`, `risky_discord_free_nitro`, `risky_snapchat_sub_spoof`, `risky_ebay_signin_php`, `risky_fb_security_verify_php`, `risky_ig_followers_lure`, `risky_google_poll_lure`, `risky_cryptocoinsniper_php`, `risky_protonmail_auth_php`, `risky_ugc_github_io_login_php`).
  - **Lines 160–198 (`evaluate`):** Loops over all cases, runs the matching scanner (`scan_file_bytes`, `scan_email_bytes`, or `scan_url`), marks `pred_risky = rep.verdict in ("SUSPICIOUS", "HIGH_RISK")`, and counts:
    - `tp` (true positive: risky caught as risky),
    - `tn` (true negative: benign passed as safe),
    - `fp` (false positive: benign falsely flagged — bad for trust!),
    - `fn` (false negative: risky missed — bad for safety!).
    Then calculates `precision`, `recall`, and `f1` (safely returning `0.0` if a denominator is zero) and returns a summary dictionary plus every row.
  - **Lines 201–205 (`if __name__ == "__main__":`):** Lets you run the benchmark directly from the command line and prints the scoreboard plus every case's verdict and score.

---

## File: `benchmarks/safe_url_generator.py` (94 lines) — The Harmless URL Factory
- **One-sentence job:** It deterministically generates synthetic phishing-shaped test URLs strictly ending in the reserved RFC 2606 `.invalid` domain so defensive parser tests never touch real websites or live phishing infrastructure.
- **Line-by-line walkthrough:**
  - **Lines 1–14 (Docstring and imports):** States clearly that it never creates live links or resolvable domains. Imports `argparse`, `json`, `urlsplit`, and `BRANDS` from `sentineldesk.url_scanner`.
  - **Lines 16–29 (Constants):** `_INERT_TLD = ".invalid"` (guaranteed by RFC 2606 never to resolve on the real internet), `_PHP_ENDPOINTS` (`login.php`, `signin.php`, `verify.php`, `auth.php`, `otp.php`, `pass.php`, `ip.php`, `post.php`), and `_LURE_PATHS` (`ig_followers`, `ig_verify`, `fb_security`, `fb_messenger`, `google_poll`, `vk_poll`, `free-nitro`, `claim-reward`, `security-check`, `cryptocoinsniper`).
  - **Lines 32–36 (`_require_invalid_host`):** Safety interlock! Parses every generated URL and raises `ValueError` if its hostname does not end with `.invalid`. Even if a future edit accidentally typed `.com`, the generator refuses to emit it.
  - **Lines 39–75 (`generate_inert_test_urls`):** Clamps `limit` between `1` and `200`, cycles through `BRANDS` using `idx % 3` to emit three rotating patterns: `brand_lookalike_php`, `subdomain_brand_spoof`, and `social_lure_php`. If `limit` still has room left, appends `lure_path_only` samples on `portal-test.invalid`. Checks `_require_invalid_host` on every single URL and returns `samples[:cap]`.
  - **Lines 78–94 (`main` & CLI guard):** Adds `--limit` (default `25`) and `--json` flags, prints either a JSON array or aligned plain-text columns, and exits `0`.

---

## File: `tests/test_sentineldesk.py` (1084 lines) — The 30-Part Crash-Test Lab
- **One-sentence job:** It runs 30 automated unit and adversarial regression tests that actively try to break SentinelDesk with fake malware, obfuscated scripts, XSS, CSV formulas, huge integers, simulated disk failures, SSRF IPs, forged headers, and ReDoS inputs to prove every defense actually works.
- **Line-by-line walkthrough:**
  - **Lines 1–46 (Imports):** Imports `pytest`, standard library tools (`base64`, `csv`, `EmailMessage`, `hashlib`, `io`, `json`, `os`, `Path`, `re`, `struct`, `time`, `patch`), and every SentinelDesk module under test.
  - **Lines 49–68 (`_make_pe_with_sections` helper):** Crafts minimal harmless in-memory Windows PE32+ executable byte buffers with custom section tables (names, virtual sizes/addresses, raw sizes/offsets, flags) using `struct.pack`. Why? Lets tests simulate weird or malicious PE layouts without storing any real `.exe` on disk.
  - **Lines 71–93 (`_make_email_bytes` helper):** Builds clean synthetic `.eml` byte messages with optional HTML bodies and custom headers (defaulting to passing SPF/DKIM/DMARC so each test only changes the exact suspicious thing it wants to test).
  - **All 30 `pytest` test functions (lines 101–1084):**
    1. **`test_synthetic_lab_happy_paths` (lines 101–130):** Generates the 6-item synthetic lab and checks every baseline verdict: `suspicious_ps1` is `HIGH_RISK` (`>= 60`), `double_ext_pe` is `HIGH_RISK` (`>= 60`), `phish_eml` is `HIGH_RISK` with its `receipt.pdf.exe` attachment flagged `HIGH_RISK`, `phish_url` is `HIGH_RISK`, and both `clean_eml` and `clean_txt` are `SAFE` (`0/100`).
    2. **`test_ensure_distinct_output_dir_blocks_trailing_space_and_dot` (lines 138–156):** Windows-only (`skipif(os.name != "nt")`). Tries sneaky Windows path variants like `src_folder ` (trailing space) and `src_folder.` (trailing dot) plus subfolders inside them, proving `ensure_distinct_output_dir` blocks all of them while allowing a truly separate folder.
    3. **`test_check_safe_path_rejects_drive_relative` (lines 159–162):** Verifies drive-relative paths (`"C:"`, `"C:relative.txt"`, `"d:foo/bar.txt"`) raise `SafetyError`.
    4. **`test_write_bytes_atomic_validates_private_mode` (lines 165–170):** Verifies invalid permission bits (`-1`, `0o1000`, `0o7777`) raise `SafetyError` and leave no file behind.
    5. **`test_sanitize_csv_cell_huge_int_and_edge_prefixes` (lines 173–186):** Verifies `10**5000` returns `"[oversized int]"` and sneaky spreadsheet formula prefixes — including fullwidth Unicode lookalikes (`\uff1d`, `\uff0b`, `\uff0d`, `\uff20`), invisible variation selector `\ufe0f`, and leading quote/whitespace combos like `'  \ufe0f"=CMD|...'` — all get prefixed with `'`.
    6. **`test_models_json_safe_handles_huge_ints_and_keys` (lines 194–207):** Verifies `_json_safe` and `report_to_dict` convert `10**5000` (in values, dict keys, nested lists, and `target_size`) to `"[oversized int]"` so strict `json.dumps(..., allow_nan=False)` succeeds cleanly.
    7. **`test_hash_blocklist_rejects_overflow_float_and_non_bool_synthetic` (lines 215–229):** Verifies JSON blocklists reject overflow floats (`1e999999`, `-1e999999`) and non-boolean `synthetic_demo_only` values (`"true"`, `1`), while accepting valid `true`.
    8. **`test_pe_overlapping_sections_cached_and_oob_flagged` (lines 237–253):** Builds a sneaky PE with 95 overlapping sections pointing to the same 256 KiB slice (24 MiB of duplicate work without caching!) plus 1 out-of-bounds section. Proves scanning finishes under `3.0` seconds and flags `PE-SEC-OOB`.
    9. **`test_invisible_unicode_double_extension_caught` (lines 256–263):** Tests 5 invisible/blank Unicode tricks (`\u2063`, `\u3164`, `\u2800`, `\u180e`, `\u034f`) stuffed inside `invoice.pdf.<char>exe`, proving both `FILE-INVIS` and `FILE-DBL-EXT` fire.
    10. **`test_pdf_hex_escapes_and_eof_delimiter` (lines 266–277):** Proves hex-escaped `/#4a#53` (`PDF-JS`) and EOF-terminated `/Launch` (`PDF-LAUNCH`) are caught, while a harmless text path `/JS/bundle.js` is NOT falsely flagged.
    11. **`test_script_obfuscation_evasions` (lines 280–301):** Proves PowerShell backticks (`I`E`X`), en-dash abbreviated flags (`\u2013w 1 \u2013ex bypass \u2013e ...`), `.bat` carets (`c^e^r^t^u^t^i^l`), slash flags (`/urlcache`), and wide 200-char gaps are still caught (`SCR-IEX`, `SCR-DL`, `SCR-ENC`, `SCR-BYPASS`, `SCR-CERTUTIL`, `SCR-SCHTASKS`).
    12. **`test_benign_docs_readme_iex_mz_text_zero_fps` (lines 304–324):** Proves benign `README.md`, `notes.txt`, `doc.json`, and HTML prose mentioning `"IEX"` (the stock exchange) or `"MZ"` produce zero false positives.
    13. **`test_extended_decoy_dangerous_exts_and_magic_mismatch` (lines 327–348):** Checks newer dangerous double extensions (`.7z.pyw`, `.docm.xll`, `.html.diagcab`, `.rar.one`, `.xlsm.appref-ms`) and disguised binary magic bytes (PE as `.ps1`, Mach-O as `.pdf`, ISO as `.docx`).
    14. **`test_cli_rejects_empty_out_and_bad_url_chars` (lines 356–371):** Verifies CLI returns exit code `2` on empty/whitespace `--out` across `scan-file`, `scan-url`, and `demo`, and `_validate_url_input` rejects C1 control `\x85`, bidi `\u202e`, and surrogate `\ud800`.
    15. **`test_url_concatenated_brands_idna_dots_and_encoding` (lines 379–398):** Tests glued brand spoofs (`evilpaypal.com`, `paypalverify.com`, `securepaypal.com`, `notamazon.com`), ideographic dot spoofs (`\u3002`), double-encoded extensions (`.pdf%252eexe`), arbitrary netloc percent-encoding (`ex%61mple.org`), and malformed authorities (`http:evil.invalid`, `https:///evil.invalid`).
    16. **`test_url_defanged_extractor_and_query_backslash_non_fp` (lines 401–418):** Proves defanged URLs (`hxxps[://]evil[.]invalid/a`, `hxxps[//]phish[.]invalid/b`) are extracted and normalized accurately, backslashes in query/fragment do *not* false-positive, and backslashes in the authority (`\@evil.invalid`) *do* trigger.
    17. **`test_url_open_redirect_javascript_and_no_typo` (lines 421–426):** Catches double-encoded `javascript%253aalert(1)` open redirects and verifies the octal IP title has no duplicated typo (`"obfuscated obfuscated"`).
    18. **`test_phish_newsletter_normal_font_sizes_zero_fps` (lines 434–450):** Proves normal email font sizes (`14px`, `16px`, `12px`, `11pt`, `20px`, `100%`, `1em`, `0.9rem`) score `0/100` (`SAFE`).
    19. **`test_phish_html_evasions_important_svg_nested_anchors` (lines 453–473):** Catches CSS hiding with `!important` (`opacity:0 !important`, `height:0px !important`), SVG `<a xlink:href=...>`, and nested `<a>` tag tricks, proving both hidden URLs are extracted and flagged.
    20. **`test_phish_forged_prepended_auth_results` (lines 476–488):** Places a fake `spf=pass; dkim=pass; dmarc=pass` above a real `spf=temperror; dkim=none; dmarc=fail`, proving the scanner trusts the real bottom-most result and flags both a finding and a disagreement warning.
    21. **`test_phish_nested_eml_attachment_and_duplicate_content_type` (lines 491–551):** Tests three email tricks: (a) an `.eml` attached as `application/octet-stream`, (b) duplicate `Content-Type` / `Content-Transfer-Encoding` headers, and (c) a nested `message/rfc822` `EmailMessage` attachment. All phishing cues inside the nested emails are caught.
    22. **`test_phish_display_name_zwsp_and_cyrillic_homoglyph` (lines 554–560):** Catches `"Pay\u200bPal Support"` (zero-width space) and `"P\u0430yPal Support"` (Cyrillic `a` lookalike) impersonating PayPal.
    23. **`test_risk_engine_huge_int_and_string_warning` (lines 568–578):** Proves `build_report` converts `target_name=10**5000` to `"[oversized int]"` and wraps a bare string warning into a 1-item list.
    24. **`test_reports_huge_size_and_bundle_rollback` (lines 581–618):** Checks all 4 renderers handle `10**4000` file sizes and `10**5000` metadata cleanly, then uses `patch.object` to make the **3rd** `write_text_atomic` call raise `SafetyError("simulated disk failure")` and asserts `out_dir` is completely empty afterward (rollback worked!).
    25. **`test_html_csp_exact_sha256_and_escaping` (lines 626–659):** Feeds `<script>alert("xss")</script> & =1+1 | \`code\` [link](http://evil.invalid)` into every field, then verifies (a) the HTML CSP `style-src 'sha256-...'` hash *exactly* matches the SHA-256 of the actual `<style>` block, (b) `<script>` is escaped to `&lt;script&gt;`, (c) CSV still parses cleanly as 2 rows, and (d) Markdown strips raw backticks and escapes `<script>`.
    26. **`test_gui_load_report_json_recursion_and_overflow_bounds` (lines 667–687):** Feeds `_load_report_json` 5,000 nested brackets (`RecursionError` guard), `1e999999` (`Non-finite` guard), and `target_size: 10**16` (upper-bound guard), proving all raise clean `ValueError`s.
    27. **`test_v11_tunnel_tracking_and_ssrf_guards` (lines 695–733):** Tests anonymous tunnel scoring (`trycloudflare.com` -> `HIGH_RISK`), opaque tracking path (`khatabook.com/t/...` -> `SUSPICIOUS`), clean URLs staying `0/100`, SSRF blocking on loopback/private/metadata/IPv4-mapped IPv6 (`127.0.0.1`, `10.0.0.5`, `169.254.169.254`, `192.168.1.1`, `::1`, `::ffff:127.0.0.1`) while allowing `8.8.8.8`, and VirusTotal/urlscan lookup link formatting.
    28. **`test_v12_context_aware_scoring_and_eval_benchmark` (lines 741–783):** Runs `eval_dataset.evaluate()` and enforces `fp == 0`, `fn <= 1`, and `precision == 1.0`. Also confirms comment-spoofed malware stays `HIGH_RISK` and bank phishing signals (`compauth=fail`, `raw cloud VPS`, `SCL=5`, `BCL=9`) hit `100/100`.
    29. **`test_v13_phish_module_brands_php_paths_and_redos` (lines 791–858):** Verifies 14 official/common-word URLs stay `0/100`, inert `.invalid` phishing templates trigger expected titles/verdicts, `safe_url_generator.generate_inert_test_urls(limit=50)` emits *only* `.invalid` hosts, and all three v1.3.0 regexes survive a 100 KB hostile ReDoS string in under `0.25` seconds.
    30. **`test_security_audit_high_and_medium_regressions` (lines 866–1084):** The giant master regression suite covering every High, Medium, and Low audit fix across the repo:
        - `[HIGH]` `cli.py scan-url --check-online` runs without `NameError` (confirming `os` is imported).
        - `[HIGH]` PowerShell quoted/colon flags and mixed backticks inside `.bat` are caught.
        - `[MEDIUM]` Block-comment spoofing (`<# ... #>`), dynamic `$w.$m` downloads, and `Invoke-RestMethod` + `IEX` polyglot bypasses are not downgraded.
        - `[MEDIUM]` PE disguised as `.html` and PDF `/JS%comment` or `/JavaScript{` delimiters are caught.
        - `[HIGH]` SSRF blocks CGNAT (`100.64.0.1`), cloud-internal (`100.100.100.200`), mapped IPv6, and 6to4 (`2002:...`) addresses.
        - `[MEDIUM]` Malformed URLs/ports (`:99999`, `http://[bad/`) do not crash `peek_redirect_chain`.
        - `[MEDIUM]` Fake VirusTotal responses (`[]`, `{"data":null}`, `malicious:null`, 2,000-deep brackets) never crash `check_virustotal_url`.
        - `[HIGH]` Backslash authority discrepancy (`evil.example\@facebook.com/login.php`) resolves host as `evil.example`, and Unicode/fullwidth URLs extract cleanly.
        - `[MEDIUM]` Multi-tenant S3 brand spoof + PHP endpoint, percent-encoded `%6cogin.php`, fullwidth `paypal`, concatenated `paypalsupport`, `microsft-login.com.mx`, tab-obfuscated `java%09script:` open redirect, plus non-FP controls `thebay.com` and `myblog.wordpress.com`.
        - `[HIGH]` Duplicate HTML `href` first-wins, `message/rfc822` spoofing `.exe`, 165-char filename `.pdf.exe`, and 5,000-digit `BCL:` DoS header.
        - `[MEDIUM]` `_validate_vt_lookup_url` strictness, DAG metadata blowup capped at `<= 1050` chars, and overwrite-mode rollback restoring the *original* HTML file intact when the 3rd write fails.
        - `[LOW]` `CRITICAL` floor forcing `HIGH_RISK` even with score `0`, extended Unicode CSV formula prefixes (`\uff5c`, `\u2212`, `\ufe66`, `\ufe62`, `\ufe63`, `\ufe6b`), and `raw_digest` preventing truncated 240-char evidence from merging distinct findings.
        - `[MEDIUM]` `_load_report_json` rejecting empty `{}` (missing required fields) and inconsistent `SAFE` + `risk_score: 90`.

That completes all 7 files from top to bottom! Every line number, name, constant, and test function was checked directly against the real files on disk.

---

