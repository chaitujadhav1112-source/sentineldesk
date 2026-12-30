"""Local offline SHA-256 blocklist lookup and read-only VirusTotal reference link builder.

NOTE: The built-in SYNTHETIC_DEMO_BLOCKLIST contains ONLY harmless synthetic test marker
hashes generated from inert SentinelDesk placeholder strings. It contains NO live malware
hashes and NO EICAR test string.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
from typing import Any

from sentineldesk.fs_safe import SafetyError, read_regular_bytes, sanitize_display
from sentineldesk.models import Finding, VALID_SEVERITIES

MAX_BLOCKLIST_BYTES: int = 4 * 1024 * 1024
MAX_BLOCKLIST_ENTRIES: int = 50_000

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})

_SEVERITY_DEFAULT_SCORES: dict[str, int] = {
    "CRITICAL": 45,
    "HIGH": 28,
    "MEDIUM": 14,
    "LOW": 5,
    "INFO": 0,
}

# Built-in harmless synthetic test marker hashes ONLY (NOT live malware, NOT EICAR).
# Source marker strings:
#   - "SENTINELDESK-SYNTHETIC-DEMO-MARKER-001"
#   - "SENTINELDESK-SYNTHETIC-DEMO-MARKER-002"
#   - "SENTINELDESK-SYNTHETIC-DEMO-MARKER-003"
SYNTHETIC_DEMO_BLOCKLIST: dict[str, dict[str, str]] = {
    "f1c17ee4f9db6634708e3e8fcbbda265f2dec14987aac4f7c30a29baa6aa18ba": {
        "label": "Synthetic Demo Marker 001 (Harmless Test Hash)",
        "severity": "HIGH",
        "description": "Matches built-in harmless synthetic test marker #001 (not real malware).",
    },
    "5f1e5a1e6f6b69cc4fedd185508be969d5d7616f600e5adc023f3efba3bbc5f1": {
        "label": "Synthetic Demo Marker 002 (Harmless Test Hash)",
        "severity": "CRITICAL",
        "description": "Matches built-in harmless synthetic test marker #002 (not real malware).",
    },
    "88521cff9d20f6761eac313e1fa84e5b0b9f576504bd74a06221474a9af9e80a": {
        "label": "Synthetic Demo Marker 003 (Harmless Test Hash)",
        "severity": "MEDIUM",
        "description": "Matches built-in harmless synthetic test marker #003 (not real malware).",
    },
}


def _validate_sha256(sha256_hex: Any) -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 string."""
    if not isinstance(sha256_hex, str):
        raise SafetyError("SHA-256 value must be a string")
    if sha256_hex != sha256_hex.strip():
        raise SafetyError("SHA-256 value must not contain surrounding whitespace")
    normalized = sha256_hex.lower()
    if not _SHA256_RE.fullmatch(normalized):
        raise SafetyError(
            f"Invalid SHA-256 hex digest: {sanitize_display(sha256_hex, max_len=80)}"
        )
    return normalized


def _reject_json_constant(token: str) -> Any:
    raise SafetyError(f"Invalid JSON constant in blocklist: {sanitize_display(token)}")


def _reject_non_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise SafetyError(f"Non-finite float in blocklist JSON: {sanitize_display(token)}")
    return val


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_lower: set[str] = set()
    for key, val in pairs:
        if not isinstance(key, str):
            raise SafetyError("Blocklist JSON keys must be strings")
        if key in _RESERVED_KEYS:
            raise SafetyError(f"Forbidden key in blocklist JSON: {sanitize_display(key)}")
        key_norm = key.lower()
        if key_norm in seen_lower:
            raise SafetyError(f"Duplicate key in blocklist JSON: {sanitize_display(key)}")
        seen_lower.add(key_norm)
        out[key] = val
    return out


def _normalize_severity(raw_severity: Any, *, default: str = "CRITICAL") -> str:
    if raw_severity is None:
        return default
    if not isinstance(raw_severity, str):
        raise SafetyError("Blocklist entry severity must be a string")
    sev = raw_severity.strip().upper()
    if sev not in VALID_SEVERITIES:
        raise SafetyError(f"Invalid severity in blocklist: {sanitize_display(raw_severity)}")
    return sev


def _parse_entry_value(raw_val: Any) -> dict[str, str]:
    if isinstance(raw_val, str):
        return {
            "label": sanitize_display(raw_val, max_len=120) or "Local blocklist match",
            "severity": "CRITICAL",
            "description": "File SHA-256 matched an entry in the local user blocklist.",
        }
    if isinstance(raw_val, dict):
        label_raw = raw_val.get("label", "Local blocklist match")
        if not isinstance(label_raw, str):
            raise SafetyError("Blocklist entry label must be a string")
        desc_raw = raw_val.get(
            "description",
            "File SHA-256 matched an entry in the local user blocklist.",
        )
        if not isinstance(desc_raw, str):
            raise SafetyError("Blocklist entry description must be a string")
        sev = _normalize_severity(raw_val.get("severity"), default="CRITICAL")
        return {
            "label": sanitize_display(label_raw, max_len=120) or "Local blocklist match",
            "severity": sev,
            "description": sanitize_display(desc_raw, max_len=240)
            or "File SHA-256 matched an entry in the local user blocklist.",
        }
    raise SafetyError("Blocklist entry value must be a string or object")


def _parse_json_blocklist(text: str) -> dict[str, dict[str, str]]:
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_reject_non_finite_float,
            object_pairs_hook=_no_duplicate_object_pairs,
        )
    except SafetyError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SafetyError("Malformed JSON in local blocklist") from exc

    entries: dict[str, dict[str, str]] = {}

    if isinstance(parsed, dict) and set(parsed.keys()) <= {"hashes", "entries", "description", "version", "name", "synthetic_demo_only"}:
        if "synthetic_demo_only" in parsed and not isinstance(parsed["synthetic_demo_only"], bool):
            raise SafetyError("Blocklist field 'synthetic_demo_only' must be a boolean")
        has_hashes = "hashes" in parsed
        has_entries = "entries" in parsed
        if has_hashes and has_entries:
            raise SafetyError("Blocklist JSON must not contain both 'hashes' and 'entries'")
        if has_hashes or has_entries:
            container = parsed["hashes"] if has_hashes else parsed["entries"]
            if container is None:
                raise SafetyError("Blocklist container field must be a list or object")
            parsed = container
        else:
            raise SafetyError("Blocklist wrapper object must contain 'hashes' or 'entries'")

    if isinstance(parsed, list):
        if len(parsed) > MAX_BLOCKLIST_ENTRIES:
            raise SafetyError(
                f"Blocklist exceeds maximum allowed entries ({MAX_BLOCKLIST_ENTRIES})"
            )
        for item in parsed:
            if not isinstance(item, str):
                raise SafetyError("JSON list blocklist entries must be SHA-256 hex strings")
            digest = _validate_sha256(item)
            if digest in entries:
                raise SafetyError(f"Duplicate SHA-256 hash in blocklist: {digest[:16]}...")
            entries[digest] = {
                "label": "Local blocklist match",
                "severity": "CRITICAL",
                "description": "File SHA-256 matched an entry in the local user blocklist.",
            }
        return entries

    if isinstance(parsed, dict):
        if len(parsed) > MAX_BLOCKLIST_ENTRIES:
            raise SafetyError(
                f"Blocklist exceeds maximum allowed entries ({MAX_BLOCKLIST_ENTRIES})"
            )
        for raw_hash, raw_val in parsed.items():
            digest = _validate_sha256(raw_hash)
            if digest in entries:
                raise SafetyError(f"Duplicate SHA-256 hash in blocklist: {digest[:16]}...")
            entries[digest] = _parse_entry_value(raw_val)
        return entries

    raise SafetyError("Unsupported JSON blocklist structure (expected object or list)")


def _parse_text_blocklist(text: str) -> dict[str, dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(entries) >= MAX_BLOCKLIST_ENTRIES:
            raise SafetyError(
                f"Blocklist exceeds maximum allowed entries ({MAX_BLOCKLIST_ENTRIES})"
            )
        # Accept "<sha256>", "<sha256> <label>", or "<sha256>,<label>".
        parts = re.split(r"[\s,;]+", line, maxsplit=1)
        digest = _validate_sha256(parts[0])
        if digest in entries:
            raise SafetyError(
                f"Duplicate SHA-256 hash in blocklist at line {line_no}: {digest[:16]}..."
            )
        label = sanitize_display(parts[1], max_len=120) if len(parts) > 1 else ""
        entries[digest] = {
            "label": label or "Local blocklist match",
            "severity": "CRITICAL",
            "description": "File SHA-256 matched an entry in the local user blocklist.",
        }
    return entries


def _load_blocklist(path: Path) -> dict[str, dict[str, str]]:
    raw = read_regular_bytes(path, max_bytes=MAX_BLOCKLIST_BYTES)
    if b"\x00" in raw:
        raise SafetyError("Local blocklist contains null bytes")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SafetyError("Local blocklist must be valid UTF-8 text or JSON") from exc

    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return {}
    if path.suffix.lower() == ".json" or stripped.startswith("{") or stripped.startswith("["):
        return _parse_json_blocklist(text.lstrip("\ufeff"))
    return _parse_text_blocklist(text.lstrip("\ufeff"))


def lookup_sha256(sha256_hex: str, blocklist_path: Path | None = None) -> list[Finding]:
    """Check a SHA-256 digest against the harmless synthetic demo list and optional local file."""
    digest = _validate_sha256(sha256_hex)
    findings: list[Finding] = []

    demo_hit = SYNTHETIC_DEMO_BLOCKLIST.get(digest)
    if demo_hit is not None:
        severity = demo_hit["severity"]
        score = _SEVERITY_DEFAULT_SCORES.get(severity, 28)
        findings.append(
            Finding(
                id="HASH-DEMO",
                category="hash",
                severity=severity,
                score=score,
                title=f"Synthetic demo hash match: {demo_hit['label']}",
                evidence=f"sha256={digest[:24]}...",
                explanation=(
                    f"{demo_hit['description']} This demonstrates how offline hash "
                    "reputation matching flags known file fingerprints without uploading the file."
                ),
                recommendation=(
                    "Treat hash-matched files with caution. For real triage, verify the "
                    "fingerprint against trusted threat-intelligence sources manually."
                ),
                source="hash:synthetic-demo",
            )
        )

    if blocklist_path is not None:
        target = Path(blocklist_path) if not isinstance(blocklist_path, Path) else blocklist_path
        custom_entries = _load_blocklist(target)
        hit = custom_entries.get(digest)
        if hit is not None:
            severity = hit["severity"]
            score = _SEVERITY_DEFAULT_SCORES.get(severity, 45)
            findings.append(
                Finding(
                    id="HASH-LOCAL",
                    category="hash",
                    severity=severity,
                    score=score,
                    title=f"Local blocklist hash match: {hit['label']}",
                    evidence=f"sha256={digest[:24]}... ({sanitize_display(target.name, max_len=60)})",
                    explanation=hit["description"],
                    recommendation=(
                        "Do not open or execute this file. Quarantine it and escalate "
                        "using your organization's incident-response procedure."
                    ),
                    source="hash:local-blocklist",
                )
            )

    return findings


def build_virustotal_link(sha256_hex: str) -> str:
    """Build a read-only VirusTotal reference URL for a SHA-256 digest. NEVER fetches."""
    digest = _validate_sha256(sha256_hex)
    return f"https://www.virustotal.com/gui/file/{digest}"
