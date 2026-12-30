"""Offline static suspicious-file triage scanner (pure Python 3.10+ stdlib)."""

from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import re
import struct
from typing import Any

from sentineldesk.fs_safe import (
    MAX_FILE_BYTES,
    SafetyError,
    _EXTRA_INVISIBLE_CHARS,
    check_safe_path,
    read_regular_bytes,
    safe_sha256,
    sanitize_display,
)
from sentineldesk.hash_check import build_virustotal_link, lookup_sha256
from sentineldesk.models import Finding, ScanReport

MAX_SCAN_TEXT_BYTES: int = 2 * 1024 * 1024
MAX_PE_API_SCAN_BYTES: int = 8 * 1024 * 1024
MAX_PE_SECTION_ENTROPY_BYTES: int = MAX_FILE_BYTES
MAX_PE_SECTIONS: int = 96

# PE section characteristic flags
_IMAGE_SCN_MEM_EXECUTE: int = 0x20000000
_IMAGE_SCN_MEM_WRITE: int = 0x80000000

_PE_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86 (IMAGE_FILE_MACHINE_I386)",
    0x8664: "x64 (IMAGE_FILE_MACHINE_AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}

_KNOWN_PACKER_SECTIONS: frozenset[str] = frozenset(
    {
        "upx0",
        "upx1",
        "upx2",
        ".upx",
        ".aspack",
        ".adata",
        ".mpress",
        ".mpress1",
        ".mpress2",
        ".themida",
        ".vmp0",
        ".vmp1",
        ".petite",
        ".nsp0",
        ".nsp1",
        ".enigma1",
        ".enigma2",
        ".pec1",
        ".pec2",
    }
)

# Extensions commonly used as decoys in double-extension spoofing.
_DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".txt",
        ".rtf",
        ".csv",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".webp",
        ".mp3",
        ".mp4",
        ".wav",
        ".zip",
        ".7z",
        ".rar",
        ".docm",
        ".xlsm",
        ".pptm",
        ".html",
        ".htm",
        ".eml",
    }
)

# Executable / script extensions dangerous behind a decoy extension.
_DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".scr",
        ".pif",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".pyw",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".cpl",
        ".msc",
        ".msi",
        ".msp",
        ".jar",
        ".reg",
        ".lnk",
        ".scf",
        ".url",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".chm",
        ".xll",
        ".diagcab",
        ".appref-ms",
        ".one",
    }
)

_HIGH_RISK_LURE_EXTENSIONS: frozenset[str] = frozenset(
    {".lnk", ".scr", ".hta", ".pif", ".scf", ".url"}
)
_CONTAINER_LURE_EXTENSIONS: frozenset[str] = frozenset(
    {".iso", ".img", ".vhd", ".vhdx", ".chm"}
)
_PE_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".drv", ".efi", ".com"}
)
_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".ps1",
        ".psm1",
        ".psd1",
        ".bat",
        ".cmd",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".py",
        ".sh",
        ".reg",
    }
)
_TEXT_SCANNABLE_EXTENSIONS: frozenset[str] = _SCRIPT_EXTENSIONS | frozenset(
    {".pdf", ".txt", ".log", ".html", ".htm", ".xml", ".svg", ".csv", ".ini", ".cfg", ".json"}
)
_DOCUMENT_OR_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".txt",
        ".rtf",
        ".csv",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".webp",
        ".mp3",
        ".mp4",
        ".wav",
        ".zip",
        ".eml",
        ".md",
        ".docm",
        ".xlsm",
        ".pptm",
        ".html",
        ".htm",
        ".xml",
        ".svg",
        ".json",
    }
)
_DOC_PASSIVE_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".json"})
_POWERSHELL_EXTENSIONS: frozenset[str] = frozenset({".ps1", ".psm1", ".psd1"})
_PS_CONTEXT_RE = re.compile(
    r"(?i)(?:\b(?:powershell|pwsh|downloadstring|downloadfile|downloaddata|webclient|"
    r"frombase64string|new-object|invoke-expression|invoke-webrequest|invoke-restmethod|"
    r"start-process|add-type|iwr|irm)\b|(?:^|[\s|;])iex\s*[\(\"'$]|(?:^|[\s\"'/;-])-(?:enc|ep|exec|executionpolicy|w)\b)"
)
_UNICODE_DASH_RE = re.compile(r"[\u2013-\u2015]")
_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_ZIP_COMPATIBLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip",
        ".docx",
        ".xlsx",
        ".pptx",
        ".docm",
        ".xlsm",
        ".pptm",
        ".jar",
        ".apk",
        ".odt",
        ".ods",
        ".odp",
        ".epub",
        ".nupkg",
        ".whl",
        ".xpi",
    }
)
_IMAGE_EXTENSIONS: frozenset[str] = frozenset({".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"})

# Unicode spoofing characters checked in raw filenames.
_BIDI_SPOOF_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",  # Right-to-Left Override (RLO)
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
_ZERO_WIDTH_SPOOF_CHARS: frozenset[str] = _EXTRA_INVISIBLE_CHARS - _BIDI_SPOOF_CHARS

# Suspicious PE API ASCII names (linear word-boundary regexes, zero backtracking).
_PE_API_SPECS: tuple[tuple[str, str, re.Pattern[bytes]], ...] = (
    ("VirtualAlloc", "injection", re.compile(rb"\bVirtualAlloc(?:Ex)?\b")),
    ("WriteProcessMemory", "injection", re.compile(rb"\bWriteProcessMemory\b")),
    ("CreateRemoteThread", "injection", re.compile(rb"\bCreateRemoteThread(?:Ex)?\b")),
    ("NtUnmapViewOfSection", "injection", re.compile(rb"\bNtUnmapViewOfSection\b")),
    ("QueueUserAPC", "injection", re.compile(rb"\bQueueUserAPC\b")),
    ("SetThreadContext", "injection", re.compile(rb"\bSetThreadContext\b")),
    ("VirtualProtect", "injection", re.compile(rb"\bVirtualProtect(?:Ex)?\b")),
    ("SetWindowsHookEx", "hook", re.compile(rb"\bSetWindowsHookEx(?:A|W)?\b")),
    ("GetAsyncKeyState", "hook", re.compile(rb"\bGetAsyncKeyState\b")),
    ("RegSetValue", "persistence", re.compile(rb"\bRegSet(?:Key)?Value(?:Ex)?(?:A|W)?\b")),
    ("RegCreateKey", "persistence", re.compile(rb"\bRegCreateKey(?:Ex)?(?:A|W)?\b")),
    ("WinExec", "execution", re.compile(rb"\bWinExec\b")),
    ("ShellExecute", "execution", re.compile(rb"\bShellExecute(?:Ex)?(?:A|W)?\b")),
    ("URLDownloadToFile", "download", re.compile(rb"\bURLDownloadToFile(?:A|W)?\b")),
    ("InternetOpen", "download", re.compile(rb"\bInternetOpen(?:Url)?(?:A|W)?\b")),
    ("WinHttpOpen", "download", re.compile(rb"\bWinHttpOpen\b")),
)

# Strictly linear, ReDoS-free script pattern specs:
# (id, severity, score, title, pattern, explanation, recommendation)
_SCRIPT_PATTERNS: tuple[tuple[str, str, int, str, re.Pattern[str], str, str], ...] = (
    (
        "SCR-ENC",
        "HIGH",
        28,
        "PowerShell encoded command flag detected",
        re.compile(
            r"(?i)(?:^|[\s\"'/;-])-(?:encodedcommand|encodedcomman|encodedcomma|encodedcomm|encodedcom|encodedco|encodedc|encoded|encode|encod|enco|enc|en|e)(?:\s+|[:=])\s*[\"']?[A-Za-z0-9+/=_-]{8,}[\"']?",
        ),
        "Attackers commonly use -EncodedCommand / -enc to hide malicious PowerShell commands in Base64.",
        "Do not run this script. Have a security analyst decode and inspect it offline.",
    ),
    (
        "SCR-IEX",
        "HIGH",
        28,
        "Dynamic expression execution (IEX / Invoke-Expression)",
        re.compile(r"(?i)\b(?:invoke-expression|iex)\b"),
        "Invoke-Expression executes dynamically constructed text as code, a common technique for fileless loaders.",
        "Do not execute this script unless you wrote or verified its exact source code.",
    ),
    (
        "SCR-DL",
        "HIGH",
        28,
        "Script downloads remote content (WebClient / DownloadString)",
        re.compile(
            r"(?i)\b(?:downloadstring|downloadfile|downloaddata|net\.webclient|system\.net\.webclient)\b"
        ),
        "This pattern fetches external payloads from the internet during execution.",
        "Do not run this file. Check any referenced domains offline without visiting them.",
    ),
    (
        "SCR-B64",
        "MEDIUM",
        14,
        "Base64 decoding routine (FromBase64String)",
        re.compile(r"(?i)\bfrombase64string\b"),
        "Scripts decoding embedded Base64 blobs often hide secondary commands or payloads.",
        "Inspect what data is being decoded before trusting this file.",
    ),
    (
        "SCR-BYPASS",
        "MEDIUM",
        14,
        "PowerShell execution-policy bypass or hidden window flag",
        re.compile(
            r"(?i)(?:^|[\s\"'/;-])-(?:ex(?:ec(?:utionpolicy)?)?|ep)(?:\s+|[:=])\s*[\"']?(?:bypass|unrestricted)[\"']?\b|"
            r"(?:^|[\s\"'/;-])-(?:w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?)(?:\s+|[:=])\s*[\"']?(?:hidden|1)[\"']?\b"
        ),
        "Bypassing execution policy or hiding the console window is commonly used to conceal script execution.",
        "Treat unexpected scripts using hidden windows or bypass flags as suspicious.",
    ),
    (
        "SCR-CERTUTIL",
        "HIGH",
        28,
        "LOLBin abuse pattern (certutil -urlcache / -decode)",
        re.compile(r"(?i)\bcertutil(?:\.exe)?\b[^\r\n]{0,512}[-/](?:urlcache|decode)\b"),
        "certutil is a built-in Windows utility frequently abused to download or decode malware payloads.",
        "Do not run this command or script; verify whether it came from an authorized IT workflow.",
    ),
    (
        "SCR-BITSADMIN",
        "HIGH",
        28,
        "LOLBin download pattern (bitsadmin /transfer or mshta URL)",
        re.compile(
            r"(?i)(?:\bbitsadmin(?:\.exe)?\b[^\r\n]{0,512}[-/]transfer\b|\bmshta(?:\.exe)?\b[^\r\n]{0,512}https?://)"
        ),
        "bitsadmin /transfer and mshta remote URL calls are common Windows living-off-the-land download techniques.",
        "Do not execute this file and escalate to IT/security if received unexpectedly.",
    ),
    (
        "SCR-SCHTASKS",
        "HIGH",
        28,
        "Scheduled task persistence command (schtasks /create)",
        re.compile(r"(?i)\bschtasks(?:\.exe)?\b[^\r\n]{0,512}[-/]create\b"),
        "Creating a scheduled task allows a script or program to run repeatedly and survive reboots.",
        "Confirm whether this file is authorized to install persistent scheduled tasks.",
    ),
    (
        "SCR-REGRUN",
        "HIGH",
        28,
        "Windows Registry Run-key persistence reference",
        re.compile(
            r"(?i)\b(?:hkcu|hklm|hkey_current_user|hkey_local_machine)\\software\\microsoft\\windows\\currentversion\\run(?:once)?\b"
        ),
        "Modifying Registry Run keys is a classic method to make software start automatically at login.",
        "Do not run this file unless you explicitly intend to add a startup entry.",
    ),
    (
        "SCR-WSCRIPT",
        "MEDIUM",
        14,
        "Windows Script Host automation object (WScript.Shell / ADODB.Stream)",
        re.compile(r"(?i)\b(?:wscript\.shell|shell\.application|adodb\.stream)\b"),
        "These COM objects let scripts launch programs or write dropped files to disk.",
        "Verify the script source before opening it with Windows Script Host.",
    ),
    (
        "SCR-WEBHOOK",
        "HIGH",
        28,
        "Hardcoded Discord or Telegram webhook/bot URL",
        re.compile(
            r"(?i)https?://(?:(?:ptb|canary)\.)?(?:discord(?:app)?\.com/api/webhooks/[0-9A-Za-z_./-]{1,120}|api\.telegram\.org/bot[0-9A-Za-z:_-]{1,120})"
        ),
        "Commodity stealers and malware frequently exfiltrate stolen data via Discord or Telegram bot webhooks.",
        "Do not run this file. Report it to your security team without contacting the URL.",
    ),
)

# Linear byte regexes for PDF structural tags (allow EOF and avoid /JS/bundle.js prose FPs).
_PDF_TAG_PATTERNS: tuple[tuple[str, str, int, str, re.Pattern[bytes], str, str], ...] = (
    (
        "PDF-LAUNCH",
        "CRITICAL",
        45,
        "PDF contains /Launch external-command action",
        re.compile(rb"/Launch(?=[\s/<>\(\)\[\]%{}\r\n]|\Z)"),
        "A /Launch action can attempt to invoke external programs on the system when opened.",
        "Do not open this PDF in a full-featured reader with actions enabled.",
    ),
    (
        "PDF-JS",
        "HIGH",
        28,
        "PDF contains embedded JavaScript (/JavaScript or /JS)",
        re.compile(rb"/(?:JavaScript(?=[\s/<>\(\)\[\]%{}\r\n]|\Z)|JS(?=[\s<>\(\)\[\]%{}\r\n]|\Z|/[A-Z]))"),
        "Embedded JavaScript inside PDFs is commonly abused for phishing redirects or reader exploits.",
        "Inspect this PDF in a sandboxed viewer or disable JavaScript in your PDF reader.",
    ),
    (
        "PDF-OPENACTION",
        "MEDIUM",
        14,
        "PDF contains automatic action (/OpenAction or /AA)",
        re.compile(rb"/(?:OpenAction|AA)(?=[\s/<>\(\)\[\]%{}\r\n]|\Z)"),
        "Automatic actions execute as soon as the PDF opens or a page changes, without user approval.",
        "Be cautious opening this PDF, especially if combined with JavaScript or Launch tags.",
    ),
    (
        "PDF-EMBED",
        "MEDIUM",
        14,
        "PDF contains embedded file attachment (/EmbeddedFile)",
        re.compile(rb"/EmbeddedFile(?=[\s/<>\(\)\[\]%{}\r\n]|\Z)"),
        "Malicious PDFs sometimes hide secondary payloads as embedded attachments inside the document.",
        "Do not open embedded files extracted from untrusted PDFs.",
    ),
)


def _extract_raw_basename(filename: str) -> str:
    """Extract the final component from a filename supporting both / and \\ separators."""
    # Split on both separators so Windows names work uniformly on any OS.
    parts = re.split(r"[\\/]+", filename)
    for part in reversed(parts):
        if part:
            return part
    return filename


def _escape_invisible_for_evidence(raw: str, max_len: int = 120) -> str:
    """Render invisible/bidi/control characters explicitly as <U+XXXX> tags for safe display."""
    out: list[str] = []
    for ch in raw:
        cp = ord(ch)
        if ch in _BIDI_SPOOF_CHARS or ch in _ZERO_WIDTH_SPOOF_CHARS or cp < 0x20 or cp == 0x7F:
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
        if sum(len(s) for s in out) >= max_len:
            break
    return sanitize_display("".join(out), max_len=max_len)


def _extract_extensions(raw_basename: str) -> list[str]:
    """Extract lowercase dot-extensions while ignoring trailing dots/spaces (Windows behavior)."""
    stripped = raw_basename.rstrip(" .")
    if not stripped or stripped.startswith(".") and "." not in stripped[1:]:
        return []
    parts = stripped.split(".")
    if len(parts) < 2:
        return []
    exts: list[str] = []
    for part in parts[1:]:
        cleaned = part.strip().lower()
        if cleaned:
            exts.append("." + cleaned)
    return exts


def _shannon_entropy(data: bytes) -> float:
    """Compute single-pass Shannon entropy (0.0 .. 8.0 bits/byte)."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    inv_n = 1.0 / n
    entropy = 0.0
    for count in counts.values():
        p = count * inv_n
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _has_pe_sig_or_binary_bytes(data: bytes) -> bool:
    """Return True if leading MZ bytes belong to a real/truncated binary rather than plain text."""
    if len(data) >= 64:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return True
    sample = data[:4096]
    non_text = sum(1 for b in sample if b == 0 or (b < 32 and b not in (9, 10, 13)) or b == 127)
    return non_text > 0


def _detect_magic_type(data: bytes) -> str:
    """Detect file type from leading magic bytes without executing or parsing deeply."""
    if not data:
        return "empty"
    if data.startswith(b"MZ") and _has_pe_sig_or_binary_bytes(data):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "macho"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "macho_or_class"
    if data[:1024].find(b"%PDF-") != -1:
        return "pdf"
    if data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"{\\rtf"):
        return "rtf"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if (
        (len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001")
        or (len(data) > 0x8806 and data[0x8801:0x8806] == b"CD001")
        or (len(data) > 0x9006 and data[0x9001:0x9006] == b"CD001")
    ):
        return "iso"

    # Check if sample appears to be UTF-16 or ASCII/UTF-8 text.
    sample = data[:4096]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "text"
    null_ratio = sample.count(0) / len(sample)
    if null_ratio == 0.0:
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 128)
        if printable / len(sample) >= 0.85:
            return "text"
    elif len(sample) >= 8:
        # Heuristic for BOM-less UTF-16LE text scripts common on Windows.
        odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        half = len(sample) // 2
        if (odd_nulls / half >= 0.7 and even_nulls / half < 0.1) or (
            even_nulls / half >= 0.7 and odd_nulls / half < 0.1
        ):
            return "text"

    return "binary"


def _decode_for_text_scan(data: bytes) -> str:
    """Boundedly decode bytes as text (supports UTF-8, UTF-16LE/BE, and latin-1 fallback)."""
    sliced = data[:MAX_SCAN_TEXT_BYTES]
    if sliced.startswith(b"\xff\xfe"):
        return sliced[2:].decode("utf-16-le", errors="replace")
    if sliced.startswith(b"\xfe\xff"):
        return sliced[2:].decode("utf-16-be", errors="replace")
    if len(sliced) >= 8:
        probe = sliced[:2048]
        half = len(probe) // 2
        odd_nulls = sum(1 for i in range(1, len(probe), 2) if probe[i] == 0)
        even_nulls = sum(1 for i in range(0, len(probe), 2) if probe[i] == 0)
        if odd_nulls / half >= 0.7 and even_nulls / half < 0.1:
            return sliced.decode("utf-16-le", errors="replace")
        if even_nulls / half >= 0.7 and odd_nulls / half < 0.1:
            return sliced.decode("utf-16-be", errors="replace")
    try:
        return sliced.decode("utf-8", errors="replace")
    except Exception:
        return sliced.decode("latin-1", errors="replace")


def _check_filename_spoofing(
    raw_basename: str,
    safe_name: str,
    exts: list[str],
    stripped_exts: list[str] | None = None,
) -> tuple[list[Finding], bool]:
    """Check filename for Unicode bidi/RLO spoofing, invisible chars, and double extensions."""
    findings: list[Finding] = []
    double_ext = False

    has_bidi = any(ch in _BIDI_SPOOF_CHARS for ch in raw_basename)
    has_zw = any(ch in _ZERO_WIDTH_SPOOF_CHARS for ch in raw_basename)
    has_ctrl = any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_basename)

    if has_bidi:
        findings.append(
            Finding(
                id="FILE-RLO",
                category="file",
                severity="CRITICAL",
                score=45,
                title="Filename contains hidden bidi/RLO spoofing characters",
                evidence=_escape_invisible_for_evidence(raw_basename, max_len=160),
                explanation=(
                    "Right-to-Left Override (RLO) and related Unicode direction characters "
                    "visually reverse a filename to disguise dangerous extensions (such as "
                    "making an .exe appear to end in .pdf)."
                ),
                recommendation="Do not open or run this file. Quarantine and verify its real extension.",
                source=safe_name,
            )
        )
    elif has_zw:
        findings.append(
            Finding(
                id="FILE-INVIS",
                category="file",
                severity="HIGH",
                score=28,
                title="Filename contains hidden zero-width or invisible characters",
                evidence=_escape_invisible_for_evidence(raw_basename, max_len=160),
                explanation=(
                    "Invisible Unicode characters in a filename are often used to bypass "
                    "simple visual checks or impersonate legitimate documents."
                ),
                recommendation="Do not trust the displayed filename. Inspect the file type before opening.",
                source=safe_name,
            )
        )

    if has_ctrl:
        findings.append(
            Finding(
                id="FILE-CTRL",
                category="file",
                severity="MEDIUM",
                score=14,
                title="Filename contains non-printable control characters",
                evidence=_escape_invisible_for_evidence(raw_basename, max_len=160),
                explanation=(
                    "Control characters in filenames can confuse terminal displays, logs, or users."
                ),
                recommendation="Avoid running or opening files with abnormal control characters in their names.",
                source=safe_name,
            )
        )

    ext_candidates = [exts]
    if stripped_exts is not None and stripped_exts != exts:
        ext_candidates.append(stripped_exts)

    final_ext = (stripped_exts[-1] if stripped_exts else (exts[-1] if exts else ""))
    for cand in ext_candidates:
        if len(cand) >= 2 and cand[-1] in _DANGEROUS_EXTENSIONS:
            prior_exts = cand[:-1]
            decoy_hit = next((e for e in reversed(prior_exts) if e in _DECOY_EXTENSIONS), None)
            if decoy_hit is not None:
                double_ext = True
                findings.append(
                    Finding(
                        id="FILE-DBL-EXT",
                        category="file",
                        severity="CRITICAL",
                        score=45,
                        title=f"Double-extension spoofing detected ({decoy_hit}{cand[-1]})",
                        evidence=f"filename={safe_name}; decoy={decoy_hit}; actual={cand[-1]}",
                        explanation=(
                            "Windows hides known file extensions by default. Naming a dangerous "
                            f"executable or script '{decoy_hit}{cand[-1]}' tricks users into "
                            "thinking it is a safe document or image."
                        ),
                        recommendation="Do not double-click or run this file. Delete or quarantine it.",
                        source=safe_name,
                    )
                )
                break

    if not double_ext and final_ext in _HIGH_RISK_LURE_EXTENSIONS:
        findings.append(
            Finding(
                id="FILE-LURE-EXT",
                category="file",
                severity="HIGH",
                score=28,
                title=f"High-risk Windows lure extension ({final_ext})",
                evidence=f"filename={safe_name}; ext={final_ext}",
                explanation=(
                    f"Files ending in {final_ext} can run commands, scripts, or redirect "
                    "Windows straight to malicious payloads without looking like a standard .exe."
                ),
                recommendation="Do not open unexpected shortcut, screensaver, HTA, or URL files.",
                source=safe_name,
            )
        )
    elif not double_ext and final_ext in _CONTAINER_LURE_EXTENSIONS:
        findings.append(
            Finding(
                id="FILE-CONTAINER-EXT",
                category="file",
                severity="MEDIUM",
                score=14,
                title=f"Risky disk-image/help container extension ({final_ext})",
                evidence=f"filename={safe_name}; ext={final_ext}",
                explanation=(
                    f"Container files like {final_ext} are frequently used in phishing campaigns "
                    "to bypass email filters and Mark-of-the-Web protections."
                ),
                recommendation="Do not mount or open disk images received from untrusted senders.",
                source=safe_name,
            )
        )

    return findings, double_ext


def _check_magic_mismatch(
    file_type: str,
    final_ext: str,
    safe_name: str,
    data_len: int,
) -> list[Finding]:
    """Compare detected magic-byte file type against the declared extension."""
    findings: list[Finding] = []
    if not final_ext:
        return findings

    if file_type == "pe" and (
        final_ext in _DOCUMENT_OR_MEDIA_EXTENSIONS or final_ext in _SCRIPT_EXTENSIONS
    ):
        findings.append(
            Finding(
                id="FILE-MZ-MISMATCH",
                category="file",
                severity="CRITICAL",
                score=45,
                title=f"Executable (MZ/PE) disguised as {final_ext}",
                evidence=f"magic=MZ (Windows PE); declared_ext={final_ext}",
                explanation=(
                    "The file starts with a Windows executable header ('MZ'), even though its "
                    f"filename claims to be a {final_ext}. Disguising programs as documents, "
                    "scripts, or images is a strong malware indicator."
                ),
                recommendation="Do not open or run this file. Quarantine it immediately.",
                source=safe_name,
            )
        )
    elif file_type == "elf" and (
        final_ext in _DOCUMENT_OR_MEDIA_EXTENSIONS or final_ext in _SCRIPT_EXTENSIONS
    ):
        findings.append(
            Finding(
                id="FILE-ELF-MISMATCH",
                category="file",
                severity="HIGH",
                score=28,
                title=f"Linux executable (ELF) disguised as {final_ext}",
                evidence=f"magic=ELF; declared_ext={final_ext}",
                explanation=(
                    f"This file contains a Linux ELF binary header despite claiming to be {final_ext}."
                ),
                recommendation="Do not execute this file and verify its origin.",
                source=safe_name,
            )
        )
    elif (
        (file_type == "macho" and (final_ext in _DOCUMENT_OR_MEDIA_EXTENSIONS or final_ext in _SCRIPT_EXTENSIONS))
        or (
            file_type == "macho_or_class"
            and final_ext not in (".class", ".jar")
            and (final_ext in _DOCUMENT_OR_MEDIA_EXTENSIONS or final_ext in _SCRIPT_EXTENSIONS)
        )
    ):
        findings.append(
            Finding(
                id="FILE-MACHO-MISMATCH",
                category="file",
                severity="HIGH",
                score=28,
                title=f"macOS executable (Mach-O) disguised as {final_ext}",
                evidence=f"magic={file_type}; declared_ext={final_ext}",
                explanation=(
                    f"This file contains a Mach-O binary header despite claiming to be {final_ext}."
                ),
                recommendation="Do not execute this file and verify its origin.",
                source=safe_name,
            )
        )
    elif file_type == "iso" and final_ext not in (".iso", ".img"):
        findings.append(
            Finding(
                id="FILE-ISO-MISMATCH",
                category="file",
                severity="HIGH",
                score=28,
                title=f"Disk image (ISO) disguised as {final_ext}",
                evidence=f"magic=ISO9660 (CD001); declared_ext={final_ext}",
                explanation=(
                    f"This file contains an ISO 9660 disk-image signature despite claiming to be {final_ext}."
                ),
                recommendation="Do not mount or open unexpected disguised disk images.",
                source=safe_name,
            )
        )
    elif file_type == "lnk" and final_ext != ".lnk":
        findings.append(
            Finding(
                id="FILE-LNK-MISMATCH",
                category="file",
                severity="CRITICAL",
                score=45,
                title=f"Windows shortcut (.lnk) disguised as {final_ext}",
                evidence=f"magic=MS-SHLLINK; declared_ext={final_ext}",
                explanation=(
                    "Windows shortcut files can execute arbitrary command lines silently. "
                    f"This file hides a shortcut header behind a {final_ext} extension."
                ),
                recommendation="Do not open or rename this file to run it; quarantine it.",
                source=safe_name,
            )
        )
    elif final_ext == ".pdf" and file_type != "pdf" and data_len >= 8:
        findings.append(
            Finding(
                id="FILE-PDF-INVALID",
                category="file",
                severity="MEDIUM",
                score=14,
                title="File has .pdf extension but lacks PDF header",
                evidence=f"detected_type={file_type}; declared_ext=.pdf",
                explanation=(
                    "Genuine PDF files begin with '%PDF-'. A mismatched header suggests the file "
                    "may be corrupted, misnamed, or masquerading as a document."
                ),
                recommendation="Confirm with the sender before attempting to open this file.",
                source=safe_name,
            )
        )
    elif file_type in ("zip", "rar", "7z") and (
        final_ext in _IMAGE_EXTENSIONS or final_ext in (".pdf", ".txt")
    ):
        findings.append(
            Finding(
                id="FILE-ARC-MISMATCH",
                category="file",
                severity="MEDIUM",
                score=14,
                title=f"Archive ({file_type}) disguised as {final_ext}",
                evidence=f"detected_type={file_type}; declared_ext={final_ext}",
                explanation=(
                    "This file uses a compressed archive signature even though its extension "
                    f"claims to be {final_ext}."
                ),
                recommendation="Do not extract or open unexpected disguised archives.",
                source=safe_name,
            )
        )

    return findings


def _parse_pe_and_apis(
    data: bytes,
    safe_name: str,
) -> tuple[bool, dict[str, Any], list[Finding]]:
    """Safely parse PE32/PE32+ headers, sections, and suspicious ASCII API names."""
    if len(data) < 64 or data[:2] != b"MZ" or not _has_pe_sig_or_binary_bytes(data):
        return False, {}, []

    findings: list[Finding] = []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]

    # Validate PE signature offset with strict bounds checks.
    if e_lfanew < 0x40 or e_lfanew > len(data) - 24:
        findings.append(
            Finding(
                id="PE-MALFORMED-OFF",
                category="pe",
                severity="MEDIUM",
                score=14,
                title="Truncated or malformed PE header offset",
                evidence=f"e_lfanew=0x{e_lfanew:x}; size={len(data)}",
                explanation=(
                    "The file starts with an 'MZ' header, but its PE header pointer lies outside "
                    "the file bounds. Corrupted or intentionally crafted stubs sometimes look like this."
                ),
                recommendation="Do not execute malformed executables.",
                source=safe_name,
            )
        )
        return False, {}, findings

    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return False, {}, []

    coff_off = e_lfanew + 4
    machine, num_sections, _timestamp, _sym_ptr, _num_syms, opt_size, characteristics = (
        struct.unpack_from("<HHIIIHH", data, coff_off)
    )
    is_dll = bool(characteristics & 0x2000)
    opt_off = coff_off + 20
    is_64bit = False
    opt_magic = 0
    if opt_size >= 2 and opt_off + 2 <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        if opt_magic == 0x20B:
            is_64bit = True

    sec_table_off = opt_off + opt_size
    sections_meta: list[dict[str, Any]] = []
    rwx_sections: list[str] = []
    packer_sections: list[str] = []
    high_entropy_exec_sections: list[str] = []
    empty_exec_sections: list[str] = []

    if num_sections == 0 or num_sections > MAX_PE_SECTIONS:
        findings.append(
            Finding(
                id="PE-SEC-COUNT",
                category="pe",
                severity="MEDIUM",
                score=14,
                title=f"Unusual PE section count ({num_sections})",
                evidence=f"section_count={num_sections}; max_normal={MAX_PE_SECTIONS}",
                explanation=(
                    "Normal Windows executables have between 1 and 96 sections. Extreme section "
                    "counts are often a sign of packing, tampering, or malformed binaries."
                ),
                recommendation="Avoid running this binary; analyze it in an isolated environment.",
                source=safe_name,
            )
        )

    capped_sections = min(num_sections, MAX_PE_SECTIONS)
    entropy_cache: dict[tuple[int, int], float] = {}
    entropy_bytes_used = 0
    oob_sections: list[str] = []
    for idx in range(capped_sections):
        entry_off = sec_table_off + idx * 40
        if entry_off + 40 > len(data):
            findings.append(
                Finding(
                    id="PE-SEC-TRUNC",
                    category="pe",
                    severity="MEDIUM",
                    score=14,
                    title="PE section table is truncated",
                    evidence=f"parsed={idx}; declared={num_sections}",
                    explanation=(
                        "The file declares more sections than fit inside the file, indicating a "
                        "truncated or tampered executable."
                    ),
                    recommendation="Do not execute truncated binaries.",
                    source=safe_name,
                )
            )
            break

        raw_name, v_size, v_addr, raw_size, raw_ptr, _reloc, _ln, _nrel, _nln, s_chars = (
            struct.unpack_from("<8sIIIIIIHHI", data, entry_off)
        )
        sec_name = sanitize_display(raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace"), max_len=16) or f"sec_{idx}"
        sec_entropy = 0.0
        if raw_size > 0:
            if raw_ptr + raw_size > len(data):
                oob_sections.append(sec_name)
            else:
                cache_key = (raw_ptr, raw_size)
                cached = entropy_cache.get(cache_key)
                if cached is not None:
                    sec_entropy = cached
                elif entropy_bytes_used + raw_size <= MAX_PE_SECTION_ENTROPY_BYTES:
                    sec_entropy = _shannon_entropy(data[raw_ptr : raw_ptr + raw_size])
                    entropy_cache[cache_key] = sec_entropy
                    entropy_bytes_used += raw_size

        is_exec = bool(s_chars & _IMAGE_SCN_MEM_EXECUTE)
        is_write = bool(s_chars & _IMAGE_SCN_MEM_WRITE)

        if is_exec and is_write:
            rwx_sections.append(sec_name)
        if sec_name.lower() in _KNOWN_PACKER_SECTIONS:
            packer_sections.append(sec_name)
        if is_exec and raw_size >= 512 and sec_entropy >= 7.2:
            high_entropy_exec_sections.append(f"{sec_name}({sec_entropy:.2f})")
        if is_exec and v_size > 0 and raw_size == 0:
            empty_exec_sections.append(sec_name)

        sections_meta.append(
            {
                "name": sec_name,
                "virtual_size": v_size,
                "raw_size": raw_size,
                "entropy": sec_entropy,
                "executable": is_exec,
                "writable": is_write,
            }
        )

    if rwx_sections:
        findings.append(
            Finding(
                id="PE-RWX",
                category="pe",
                severity="HIGH",
                score=28,
                title="PE contains writable and executable (RWX) section",
                evidence=f"sections={', '.join(rwx_sections[:8])}",
                explanation=(
                    "Sections marked both writable and executable allow self-modifying code or "
                    "runtime unpacking, which is rare in modern benign software."
                ),
                recommendation="Treat this executable as suspicious and do not run it directly.",
                source=safe_name,
            )
        )

    if packer_sections:
        findings.append(
            Finding(
                id="PE-PACKER-SEC",
                category="pe",
                severity="MEDIUM",
                score=14,
                title="PE section names match known executable packers",
                evidence=f"sections={', '.join(packer_sections[:8])}",
                explanation=(
                    "Packers compress or obfuscate executable code. While some legitimate tools "
                    "use packers, malware frequently uses them to evade basic inspection."
                ),
                recommendation="Verify the publisher and digital signature before trusting this file.",
                source=safe_name,
            )
        )

    if high_entropy_exec_sections:
        findings.append(
            Finding(
                id="PE-SEC-ENTROPY",
                category="pe",
                severity="HIGH",
                score=28,
                title="High-entropy executable code section (likely packed/encrypted)",
                evidence=f"sections={', '.join(high_entropy_exec_sections[:6])}",
                explanation=(
                    "Random-looking bytes inside an executable code section strongly suggest the "
                    "real payload is compressed or encrypted until runtime."
                ),
                recommendation="Do not run this file unless verified from a trusted official source.",
                source=safe_name,
            )
        )

    if oob_sections:
        findings.append(
            Finding(
                id="PE-SEC-OOB",
                category="pe",
                severity="MEDIUM",
                score=14,
                title="PE section extends past end of file",
                evidence=f"sections={', '.join(oob_sections[:8])}",
                explanation=(
                    "One or more PE sections declare raw data offsets or sizes that fall outside "
                    "the file bounds, indicating a truncated or tampered binary."
                ),
                recommendation="Do not execute malformed or truncated executables.",
                source=safe_name,
            )
        )

    if empty_exec_sections:
        findings.append(
            Finding(
                id="PE-EMPTY-EXEC",
                category="pe",
                severity="MEDIUM",
                score=14,
                title="Executable section has zero raw bytes on disk",
                evidence=f"sections={', '.join(empty_exec_sections[:6])}",
                explanation=(
                    "An executable section that occupies memory without on-disk data is commonly "
                    "used as a staging area by packers or injectors."
                ),
                recommendation="Treat as suspicious and verify the file origin.",
                source=safe_name,
            )
        )

    # Bounded ASCII import / API-name scan.
    scan_buf = data[:MAX_PE_API_SCAN_BYTES]
    matched_apis: list[str] = []
    matched_groups: dict[str, list[str]] = {}
    for api_name, group, pattern in _PE_API_SPECS:
        if pattern.search(scan_buf):
            matched_apis.append(api_name)
            matched_groups.setdefault(group, []).append(api_name)

    api_set = set(matched_apis)
    has_alloc = "VirtualAlloc" in api_set
    has_write = "WriteProcessMemory" in api_set
    has_thread = "CreateRemoteThread" in api_set
    has_download = bool(matched_groups.get("download"))
    has_exec = bool(matched_groups.get("execution"))
    has_hook = bool(matched_groups.get("hook"))
    has_persist = bool(matched_groups.get("persistence"))

    if has_alloc and has_write and has_thread:
        findings.append(
            Finding(
                id="PE-API-INJECT",
                category="pe",
                severity="CRITICAL",
                score=45,
                title="Classic process-injection API trio referenced",
                evidence=f"apis={', '.join(sorted(api_set & {'VirtualAlloc', 'WriteProcessMemory', 'CreateRemoteThread'}))}",
                explanation=(
                    "The combination of VirtualAlloc, WriteProcessMemory, and CreateRemoteThread "
                    "is the classic Windows API sequence used to inject code into another process."
                ),
                recommendation="Do not run this executable. Quarantine and escalate for deeper analysis.",
                source=safe_name,
            )
        )
    elif has_download and has_exec:
        findings.append(
            Finding(
                id="PE-API-DROPPER",
                category="pe",
                severity="HIGH",
                score=28,
                title="Download + execute API combination referenced",
                evidence=f"apis={', '.join(matched_apis[:10])}",
                explanation=(
                    "Referencing both network download APIs and process execution APIs is typical "
                    "of dropper/downloader binaries."
                ),
                recommendation="Verify the publisher carefully before running this executable.",
                source=safe_name,
            )
        )
    elif has_hook and has_persist:
        findings.append(
            Finding(
                id="PE-API-HOOK-PERSIST",
                category="pe",
                severity="HIGH",
                score=28,
                title="Input-hooking + Registry persistence APIs referenced",
                evidence=f"apis={', '.join(matched_apis[:10])}",
                explanation=(
                    "Keyloggers and spyware commonly combine Windows hook APIs with Registry "
                    "persistence calls."
                ),
                recommendation="Do not run this executable unless it is trusted accessibility/input software.",
                source=safe_name,
            )
        )
    elif len(matched_apis) >= 3:
        findings.append(
            Finding(
                id="PE-API-MULTI",
                category="pe",
                severity="HIGH",
                score=28,
                title=f"Multiple risky Windows APIs referenced ({len(matched_apis)})",
                evidence=f"apis={', '.join(matched_apis[:10])}",
                explanation=(
                    "This binary references several sensitive Windows APIs associated with memory "
                    "manipulation, hooking, downloading, persistence, or command execution."
                ),
                recommendation="Confirm the binary comes from a trusted, signed source.",
                source=safe_name,
            )
        )
    elif matched_apis:
        high_signal = api_set & {
            "CreateRemoteThread",
            "WriteProcessMemory",
            "SetWindowsHookEx",
            "URLDownloadToFile",
            "NtUnmapViewOfSection",
        }
        if high_signal:
            findings.append(
                Finding(
                    id="PE-API-SENSITIVE",
                    category="pe",
                    severity="MEDIUM",
                    score=14,
                    title="Sensitive Windows API referenced",
                    evidence=f"apis={', '.join(matched_apis[:8])}",
                    explanation=(
                        "These APIs can be used legitimately by system tools, but also appear in "
                        "malware for injection, hooking, or downloading payloads."
                    ),
                    recommendation="Verify the file's digital signature and origin before executing.",
                    source=safe_name,
                )
            )
        else:
            findings.append(
                Finding(
                    id="PE-API-INFO",
                    category="pe",
                    severity="LOW",
                    score=5,
                    title="Windows execution/registry API names present",
                    evidence=f"apis={', '.join(matched_apis[:8])}",
                    explanation=(
                        "Common administrative/installer API names were found; alone this is weak "
                        "evidence, but useful context alongside other findings."
                    ),
                    recommendation="No action required unless combined with higher-severity alerts.",
                    source=safe_name,
                )
            )

    pe_info: dict[str, Any] = {
        "machine": _PE_MACHINE_NAMES.get(machine, f"0x{machine:04x}"),
        "is_64bit": is_64bit,
        "is_dll": is_dll,
        "optional_magic": f"0x{opt_magic:03x}" if opt_magic else "",
        "section_count": num_sections,
        "sections": sections_meta,
        "suspicious_apis": matched_apis,
    }
    return True, pe_info, findings


def _check_entropy(
    entropy: float,
    data_len: int,
    *,
    is_pe: bool,
    final_ext: str,
    safe_name: str,
    has_pe_section_entropy_hit: bool,
) -> list[Finding]:
    """Flag unusually high Shannon entropy on executables and text scripts."""
    findings: list[Finding] = []
    if is_pe or final_ext in _PE_EXTENSIONS:
        if data_len >= 1024 and entropy >= 7.2 and not has_pe_section_entropy_hit:
            findings.append(
                Finding(
                    id="FILE-ENTROPY-HIGH",
                    category="file",
                    severity="HIGH",
                    score=28,
                    title=f"Very high executable entropy ({entropy:.2f}/8.0)",
                    evidence=f"entropy={entropy:.4f}; size={data_len}",
                    explanation=(
                        "Executables with entropy above 7.2 often contain packed, compressed, or "
                        "encrypted payloads intended to hide their real behavior."
                    ),
                    recommendation="Do not run this executable unless verified from a trusted publisher.",
                    source=safe_name,
                )
            )
        elif data_len >= 1024 and 6.8 <= entropy < 7.2 and not has_pe_section_entropy_hit:
            findings.append(
                Finding(
                    id="FILE-ENTROPY-ELEV",
                    category="file",
                    severity="MEDIUM",
                    score=14,
                    title=f"Elevated executable entropy ({entropy:.2f}/8.0)",
                    evidence=f"entropy={entropy:.4f}; size={data_len}",
                    explanation=(
                        "Elevated randomness in an executable can indicate embedded compressed data "
                        "or partial obfuscation."
                    ),
                    recommendation="Verify the publisher and signature before running.",
                    source=safe_name,
                )
            )
    elif final_ext in _SCRIPT_EXTENSIONS and data_len >= 256 and entropy >= 5.8:
        findings.append(
            Finding(
                id="FILE-ENTROPY-SCRIPT",
                category="script",
                severity="MEDIUM",
                score=14,
                title=f"High entropy in text script ({entropy:.2f}/8.0)",
                evidence=f"entropy={entropy:.4f}; ext={final_ext}",
                explanation=(
                    "Normal human-readable scripts usually have lower entropy. High randomness "
                    "often indicates encoded Base64 blobs or obfuscation."
                ),
                recommendation="Do not execute obfuscated scripts without inspecting the decoded payload.",
                source=safe_name,
            )
        )
    return findings


def _decode_pdf_name_hex_escapes(raw: bytes) -> bytes:
    """Decode PDF #XX name hex escapes within printable ASCII for linear structural scanning."""
    def _repl(match: re.Match[bytes]) -> bytes:
        val = int(match.group(1), 16)
        if 0x20 <= val <= 0x7E:
            return bytes([val])
        return match.group(0)

    return _PDF_HEX_ESCAPE_RE.sub(_repl, raw)


def _normalize_script_text(text: str, final_ext: str) -> str:
    """Normalize obfuscation dashes, backticks (PS/batch/unknown), and carets (.bat/.cmd/cmd)."""
    norm = _UNICODE_DASH_RE.sub("-", text)
    if final_ext in (".bat", ".cmd"):
        norm = norm.replace("^", "").replace("`", "")
    elif final_ext in _POWERSHELL_EXTENSIONS or final_ext not in _DOC_PASSIVE_EXTENSIONS:
        norm = norm.replace("`", "")
    return norm


def _scan_script_and_pdf_patterns(
    data: bytes,
    file_type: str,
    final_ext: str,
    safe_name: str,
) -> list[Finding]:
    """Scan scripts, text files, and PDFs for risky patterns using linear regexes."""
    findings: list[Finding] = []

    if file_type == "pdf" or final_ext == ".pdf":
        pdf_slice = data[:MAX_SCAN_TEXT_BYTES]
        decoded_pdf_slice = _decode_pdf_name_hex_escapes(pdf_slice) if b"#" in pdf_slice else pdf_slice
        for fid, sev, score, title, pat, expl, rec in _PDF_TAG_PATTERNS:
            match = pat.search(pdf_slice) or (
                pat.search(decoded_pdf_slice) if decoded_pdf_slice is not pdf_slice else None
            )
            if match:
                snippet = sanitize_display(match.group(0).decode("latin-1", errors="replace"), max_len=120)
                findings.append(
                    Finding(
                        id=fid,
                        category="script",
                        severity=sev,
                        score=score,
                        title=title,
                        evidence=snippet,
                        explanation=expl,
                        recommendation=rec,
                        source=safe_name,
                    )
                )

    should_text_scan = (
        final_ext not in _DOC_PASSIVE_EXTENSIONS
        and (file_type in ("text", "pdf", "rtf") or final_ext in _TEXT_SCANNABLE_EXTENSIONS)
    )
    if should_text_scan:
        raw_text = _decode_for_text_scan(data)
        norm_text = _normalize_script_text(raw_text, final_ext)
        has_ps_ctx = final_ext in _POWERSHELL_EXTENSIONS or bool(_PS_CONTEXT_RE.search(norm_text))
        for fid, sev, score, title, pat, expl, rec in _SCRIPT_PATTERNS:
            match = pat.search(norm_text)
            if not match:
                continue
            matched_str = match.group(0)
            if fid == "SCR-IEX" and "invoke-expression" not in matched_str.lower() and not has_ps_ctx:
                continue
            if fid == "SCR-ENC":
                flag_match = re.search(r"(?i)-([a-z]+)(?:\s+|[:=])", matched_str)
                flag_tok = flag_match.group(1).lower() if flag_match else ""
                if flag_tok in ("e", "en") and not (
                    has_ps_ctx or final_ext in (".bat", ".cmd", ".vbs", ".js", ".hta")
                ):
                    continue
            snippet = sanitize_display(matched_str, max_len=160)
            findings.append(
                Finding(
                    id=fid,
                    category="script",
                    severity=sev,
                    score=score,
                    title=title,
                    evidence=snippet,
                    explanation=expl,
                    recommendation=rec,
                    source=safe_name,
                )
            )

        # Context-aware risk tuning for legitimate self-contained admin/diagnostic utilities
        # (never relaxes rules when persistence, encoding, AV tampering, or webhooks are present!)
        found_ids = {f.id for f in findings}
        hard_mal_ids = {
            "SCR-ENC", "SCR-B64", "SCR-CERTUTIL", "SCR-BITSADMIN",
            "SCR-SCHTASKS", "SCR-REGRUN", "SCR-WSCRIPT", "SCR-WEBHOOK",
        }
        has_hard_mal = bool(found_ids & hard_mal_ids)

        if not has_hard_mal:
            # Strip PowerShell <# ... #> block comments, #, REM, and :: comments + string literals
            # before counting diagnostic cmdlets so malware cannot spoof admin context.
            uncommented = re.sub(r"<#.*?#>", "\n", norm_text, flags=re.DOTALL)
            code_lines = [
                ln.strip()
                for ln in uncommented.splitlines()
                if ln.strip()
                and not ln.lstrip().startswith("#")
                and not ln.lstrip().startswith("::")
                and not re.match(r"(?i)^rem\b", ln.lstrip())
            ]
            code_text = "\n".join(code_lines)
            # Strip quoted strings solely for diagnostic-cmdlet counting to block string-literal spoofing.
            code_no_strings = re.sub(r"\"[^\r\n\"]*\"|'[^\r\n']*'", " ", code_text)
            code_low = code_no_strings.lower()

            has_remote_loader_any = bool(
                re.search(
                    r"(?i)\b(?:invoke-webrequest|invoke-restmethod|irm|iwr|downloadstring|downloadfile|frombase64string|assembly\]::load)\b",
                    code_text,
                )
            )
            has_dynamic_member_call = bool(re.search(r"\$\w+\.\$\w+\s*\(", code_text))
            has_file_write = bool(
                re.search(r"(?i)\b(?:writeallbytes|out-file|set-content|add-content)\b", code_text)
            )

            self_var_m = re.search(
                r"(?i)\$(\w+)\s*=\s*get-content\s+(?:-literalpath\s+|-path\s+)?\$env:self\b",
                code_text,
            )
            iex_calls = re.findall(r"(?i)\b(?:invoke-expression|iex)\b", code_text)
            iex_split_m = re.search(r"(?i)invoke-expression\s*\(\s*\$(\w+)\s*-split\b", code_text)
            self_polyglot = bool(
                len(iex_calls) == 1
                and self_var_m
                and iex_split_m
                and self_var_m.group(1).lower() == iex_split_m.group(1).lower()
                and not has_remote_loader_any
                and not has_dynamic_member_call
                and not re.search(r"(?i)\bdownloaddata\b", iex_split_m.group(0))
            )
            all_dl_calls = re.findall(r"(?i)\b(?:downloadstring|downloadfile|downloaddata)\s*\(", code_text)
            dl_urls = re.findall(r"(?i)\bdownloaddata\s*\(\s*['\"](https://[^'\"\s]+)['\"]\s*\)", code_text)
            benign_speedtest_hosts = ("speed.cloudflare.com/__down", "cachefly.cachefly.net/", "proof.ovh.net/files/")
            all_dl_benign_speedtest = bool(
                all_dl_calls
                and len(dl_urls) == len(all_dl_calls)
                and all(any(u.lower().startswith("https://" + h) for h in benign_speedtest_hosts) for u in dl_urls)
                and not has_remote_loader_any
                and not has_dynamic_member_call
                and not has_file_write
            )
            diag_cmdlets = (
                "get-ciminstance", "get-physicaldisk", "get-mpcomputerstatus", "get-netfirewallprofile",
                "get-netadapter", "resolve-dnsname", "test-connection", "get-hotfix",
                "convertto-html", "powercfg /batteryreport", "get-scheduledtask", "get-nettcpconnection",
            )
            diag_hits = sum(1 for tok in diag_cmdlets if tok in code_low)
            is_diag_script = diag_hits >= 4
            has_hidden_window = bool(
                re.search(
                    r"(?i)(?:^|[\s\"'/;-])-(?:w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?)(?:\s+|[:=])\s*[\"']?(?:hidden|1)[\"']?\b",
                    code_text,
                )
            )

            tuned: list[Finding] = []
            for f in findings:
                if f.id == "SCR-IEX" and self_polyglot:
                    tuned.append(
                        Finding(
                            id=f.id,
                            category=f.category,
                            severity="LOW",
                            score=6,
                            title="Self-contained batch/PowerShell polyglot runner",
                            evidence=f.evidence,
                            explanation=(
                                "The script reads its own embedded PowerShell block ($env:SELF) instead of executing remote downloaded text. "
                                "Still review the full script before running it as administrator."
                            ),
                            recommendation="Only run self-extracting admin scripts if you trust the exact source.",
                            source=f.source,
                        )
                    )
                elif f.id == "SCR-DL" and all_dl_benign_speedtest:
                    tuned.append(
                        Finding(
                            id=f.id,
                            category=f.category,
                            severity="LOW",
                            score=5,
                            title="In-memory download targets known speed-test endpoint",
                            evidence=sanitize_display(dl_urls[0], 140),
                            explanation=(
                                "Uses WebClient.DownloadData against a known speed-test URL in memory without saving or executing a payload file."
                            ),
                            recommendation="Verify the rest of the script before running with administrator rights.",
                            source=f.source,
                        )
                    )
                elif (
                    f.id == "SCR-BYPASS"
                    and is_diag_script
                    and not has_hidden_window
                    and (self_polyglot or all_dl_benign_speedtest or "SCR-DL" not in found_ids)
                ):
                    tuned.append(
                        Finding(
                            id=f.id,
                            category=f.category,
                            severity="LOW",
                            score=8,
                            title="PowerShell execution-policy bypass (admin diagnostic context)",
                            evidence=f.evidence,
                            explanation=(
                                f"Uses -ExecutionPolicy Bypass alongside {diag_hits} read-only Windows diagnostic cmdlets and no detected persistence or payload-drop indicators."
                            ),
                            recommendation="Review the script briefly before running it elevated.",
                            source=f.source,
                        )
                    )
                else:
                    tuned.append(f)
            findings = tuned

    return findings


def scan_file_bytes(
    data: bytes,
    filename: str,
    *,
    blocklist_path: Path | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run all offline static triage checks on in-memory file bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    if not isinstance(filename, str):
        raise TypeError("filename must be a str")

    raw_size = data.nbytes if isinstance(data, memoryview) else len(data)
    if raw_size > MAX_FILE_BYTES:
        raise SafetyError(
            f"Input exceeds maximum scan size ({raw_size} > {MAX_FILE_BYTES} bytes)"
        )
    payload = bytes(data) if not isinstance(data, bytes) else data

    raw_basename = _extract_raw_basename(filename)
    safe_name = sanitize_display(raw_basename, max_len=240) or "unnamed"
    stripped_basename = "".join(
        ch
        for ch in raw_basename
        if ch not in _BIDI_SPOOF_CHARS
        and ch not in _ZERO_WIDTH_SPOOF_CHARS
        and ord(ch) >= 0x20
        and ord(ch) != 0x7F
    )
    exts = _extract_extensions(raw_basename)
    stripped_exts = _extract_extensions(stripped_basename)
    final_ext = stripped_exts[-1] if stripped_exts else (exts[-1] if exts else "")

    sha256 = safe_sha256(payload)
    vt_link = build_virustotal_link(sha256)
    entropy = _shannon_entropy(payload)
    file_type = _detect_magic_type(payload)

    findings: list[Finding] = []

    # 1. Filename bidi/RLO/invisible/control & double-extension checks.
    name_findings, double_ext = _check_filename_spoofing(
        raw_basename, safe_name, exts, stripped_exts=stripped_exts
    )
    findings.extend(name_findings)

    # 2. SHA-256 blocklist lookup (harmless built-in synthetic demo list + optional local file).
    findings.extend(lookup_sha256(sha256, blocklist_path=blocklist_path))

    # 3. Magic-byte vs extension mismatch checks.
    findings.extend(_check_magic_mismatch(file_type, final_ext, safe_name, len(payload)))

    # 4. Safe pure-stdlib PE32/PE32+ header, section & ASCII API scan.
    is_pe, pe_info, pe_findings = _parse_pe_and_apis(payload, safe_name)
    findings.extend(pe_findings)
    if is_pe:
        file_type = "pe"

    # 5. Single-pass Shannon entropy check.
    has_pe_sec_ent = any(f.id == "PE-SEC-ENTROPY" for f in pe_findings)
    findings.extend(
        _check_entropy(
            entropy,
            len(payload),
            is_pe=is_pe,
            final_ext=final_ext,
            safe_name=safe_name,
            has_pe_section_entropy_hit=has_pe_sec_ent,
        )
    )

    # 6. Script / PowerShell / BAT / VBS / JS / HTA / PDF linear pattern scanner.
    findings.extend(_scan_script_and_pdf_patterns(payload, file_type, final_ext, safe_name))

    metadata: dict[str, Any] = {
        "filename": safe_name,
        "file_type": file_type,
        "size_bytes": len(payload),
        "sha256": sha256,
        "entropy": entropy,
        "is_pe": is_pe,
        "double_ext": double_ext,
        "vt_link": vt_link,
    }
    if pe_info:
        metadata["pe_info"] = pe_info

    return findings, metadata


def scan_file_path(
    path: Path,
    *,
    blocklist_path: Path | None = None,
) -> ScanReport:
    """Safely read a regular file from disk and return a scored ScanReport."""
    target = Path(path) if not isinstance(path, Path) else path
    check_safe_path(target)
    data = read_regular_bytes(target, max_bytes=MAX_FILE_BYTES)
    findings, metadata = scan_file_bytes(data, target.name, blocklist_path=blocklist_path)

    # Imported lazily to avoid circular imports with risk_engine.
    from sentineldesk.risk_engine import build_report

    return build_report(
        scan_type="file",
        target_name=sanitize_display(target.name, max_len=240) or "unnamed",
        target_sha256=metadata["sha256"],
        target_size=len(data),
        findings=findings,
        metadata=metadata,
        warnings=[],
    )
