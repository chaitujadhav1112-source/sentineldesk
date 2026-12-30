"""Safe filesystem operations, path validation, atomic writes, and output sanitizers."""

from __future__ import annotations

import errno
import hashlib
import ntpath
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any
import unicodedata

MAX_FILE_BYTES: int = 32 * 1024 * 1024
MAX_EML_BYTES: int = 16 * 1024 * 1024

_READ_CHUNK_BYTES: int = 65536
_FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

# Windows reserved DOS device names (including superscript digits 1-3 recognized by WinNT).
_RESERVED_DOS_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)

# Linear, ReDoS-free terminal escape sequence matchers.
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_DCS_RE = re.compile(r"\x1b[PX^_][^\x1b]*(?:\x1b\\|$)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC_SINGLE_RE = re.compile(r"\x1b[@-Z\\\-_]")
_C1_OSC_RE = re.compile(r"\x9d[^\x07\x9c]*(?:\x07|\x9c|$)")
_C1_DCS_RE = re.compile(r"[\x90\x98\x9e\x9f][^\x9c]*(?:\x9c|$)")
_C1_CSI_RE = re.compile(r"\x9b[0-?]*[ -/]*[@-~]")

# Extra invisible/filler codepoints outside Unicode category "C".
_EXTRA_INVISIBLE_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # Soft hyphen
        "\u034f",  # Combining grapheme joiner
        "\u061c",  # Arabic letter mark
        "\u115f",  # Hangul choseong filler
        "\u1160",  # Hangul jungseong filler
        "\u17b4",  # Khmer vowel inherent aq
        "\u17b5",  # Khmer vowel inherent aa
        "\u180e",  # Mongolian vowel separator
        "\u200b",  # Zero width space
        "\u200c",  # Zero width non-joiner
        "\u200d",  # Zero width joiner
        "\u200e",  # Left-to-right mark
        "\u200f",  # Right-to-left mark
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2060",  # Word joiner
        "\u2061",  # Function application
        "\u2062",  # Invisible times
        "\u2063",  # Invisible separator
        "\u2064",  # Invisible plus
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\u2800",  # Braille pattern blank
        "\u3164",  # Hangul filler
        "\ufeff",  # BOM / ZWNBSP
        "\uffa0",  # Halfwidth Hangul filler
    }
)

_CSV_FORMULA_PREFIXES: tuple[str, ...] = (
    "=",
    "+",
    "-",
    "@",
    "|",
    "\t",
    "\r",
    "\u2212",  # Unicode minus '−'
    "\uff1d",  # Fullwidth '='
    "\uff0b",  # Fullwidth '+'
    "\uff0d",  # Fullwidth '-'
    "\uff20",  # Fullwidth '@'
    "\uff5c",  # Fullwidth '|'
    "\ufe66",  # Small '='
    "\ufe62",  # Small '+'
    "\ufe63",  # Small '-'
    "\ufe6b",  # Small '@'
)
_MAX_INT_BITS_FOR_STR: int = 13_000


def _safe_str_value(value: Any) -> str:
    """Convert value to str without triggering Python 3.11+ int-to-str digit limits."""
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > _MAX_INT_BITS_FOR_STR:
        return "[oversized int]"
    try:
        return str(value)
    except ValueError:
        return "[oversized int]"


def _strip_extended_prefix(path_str: str) -> str:
    """Strip Windows extended-length prefixes (\\\\?\\ and \\\\?\\UNC\\) for comparisons/checks."""
    if path_str.startswith("\\\\?\\UNC\\") or path_str.startswith("\\\\?\\unc\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def _normalize_win_compare_path(path_str: str) -> Path:
    """Normalize a resolved path for containment checks across Windows trailing dots/spaces."""
    cleaned = _strip_extended_prefix(path_str)
    drive, rest = ntpath.splitdrive(cleaned)
    norm_parts: list[str] = []
    for part in re.split(r"[\\/]+", rest):
        if not part:
            continue
        stripped = part.rstrip(" .")
        norm_parts.append(stripped if stripped else part)
    if drive:
        is_rooted = bool(rest) and rest[0] in ("\\", "/")
        base = f"{drive}{os.sep}" if is_rooted else drive
        rebuilt = os.path.join(base, *norm_parts) if norm_parts else base
    elif rest.startswith(("\\", "/")):
        rebuilt = os.path.join(os.sep, *norm_parts) if norm_parts else os.sep
    else:
        rebuilt = os.path.join(*norm_parts) if norm_parts else ""
    return Path(os.path.normcase(rebuilt))


class SafetyError(ValueError):
    """Raised when a path, file, size cap, or write operation violates safety invariants."""


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    """Return True if stat metadata indicates a symlink or NTFS reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return True
    return False


def _check_reserved_component(component: str) -> None:
    """Reject Windows reserved DOS device names in a single path component."""
    if not component or component in (".", ".."):
        return
    # Strip trailing spaces/dots and inspect base name before the first dot.
    head = component.split(".", 1)[0].rstrip(" .")
    normalized = head.upper()
    if normalized in _RESERVED_DOS_NAMES:
        raise SafetyError(
            f"Refusing Windows reserved device name in path: {sanitize_display(component)}"
        )
    # Also check full stripped name (handles trailing dots/spaces on CONIN$, etc.).
    full_norm = component.rstrip(" .").upper()
    if full_norm in _RESERVED_DOS_NAMES:
        raise SafetyError(
            f"Refusing Windows reserved device name in path: {sanitize_display(component)}"
        )


def _check_stat_prefixes(raw_path: str) -> None:
    """Walk existing path prefixes via os.lstat to reject symlinks and reparse points."""
    drive, rest = ntpath.splitdrive(raw_path)
    # Normalize only separator splitting; do NOT collapse '..' before inspecting prefixes.
    parts = [p for p in re.split(r"[\\/]+", rest) if p]
    is_rooted = bool(rest) and rest[0] in ("\\", "/")

    if drive:
        current = f"{drive}{os.sep}" if is_rooted else drive
    elif is_rooted:
        current = os.sep
    else:
        current = ""

    prefixes: list[str] = []
    if current:
        prefixes.append(current)
    for part in parts:
        if current:
            current = os.path.join(current, part)
        else:
            current = part
        prefixes.append(current)

    for prefix in prefixes:
        try:
            st = os.lstat(prefix)
        except FileNotFoundError:
            # Ancestor or target does not exist yet; nothing further down can exist.
            break
        except NotADirectoryError as exc:
            raise SafetyError(
                f"Invalid path component (not a directory): {sanitize_display(prefix)}"
            ) from exc
        except OSError as exc:
            # Bare drive roots on Windows can return ENOENT/EINVAL; fail closed on non-root EINVAL.
            if exc.errno == errno.ENOENT:
                break
            if exc.errno == errno.EINVAL and len(prefix.rstrip("\\/")) <= 2 and prefix.endswith((":", ":\\", ":/")):
                continue
            raise SafetyError(
                f"Unable to safely inspect path component: {sanitize_display(prefix)}"
            ) from exc

        if _is_reparse_or_symlink(st):
            raise SafetyError(
                f"Refusing symlink or NTFS reparse point: {sanitize_display(prefix)}"
            )


def check_safe_path(path: Path) -> None:
    """Validate that a path satisfies all offline safety invariants.

    Refuses null bytes, UNC/device prefixes, Windows reserved DOS names,
    NTFS Alternate Data Streams, symlinks, and NTFS reparse points.
    """
    if not isinstance(path, (Path, str)):
        raise SafetyError("Path must be a pathlib.Path or str")

    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise SafetyError("Invalid path object") from exc

    if not isinstance(raw, str):
        raise SafetyError("Bytes paths are not supported")
    if not raw or not raw.strip():
        raise SafetyError("Empty path is not allowed")
    if "\x00" in raw:
        raise SafetyError("Path contains null byte")

    # Refuse UNC and device namespace prefixes before normalization.
    if (
        raw.startswith("\\\\")
        or raw.startswith("//")
        or raw.startswith("\\/")
        or raw.startswith("/\\")
        or raw.startswith("\\??\\")
        or raw.startswith("/??/")
    ):
        raise SafetyError(f"Refusing UNC or device path: {sanitize_display(raw)}")

    bs_raw = raw.replace("/", "\\")
    if bs_raw.startswith("\\\\") or bs_raw.startswith("\\??\\"):
        raise SafetyError(f"Refusing UNC or device path: {sanitize_display(raw)}")

    # Strip at most one Windows drive letter prefix (e.g., "C:\") and reject drive-relative or ADS ':'.
    if len(raw) >= 2 and raw[0].isascii() and raw[0].isalpha() and raw[1] == ":":
        remainder = raw[2:]
        if not remainder or remainder[0] not in ("\\", "/"):
            raise SafetyError(
                f"Refusing drive-relative path: {sanitize_display(raw)}"
            )
    else:
        remainder = raw

    if ":" in remainder:
        raise SafetyError(
            f"Refusing path containing ':' (NTFS ADS or device syntax): {sanitize_display(raw)}"
        )

    # Check every component for Windows reserved DOS device names.
    for component in re.split(r"[\\/]+", remainder):
        _check_reserved_component(component)

    # Inspect raw prefixes first so symlinks before '..' are caught immediately.
    _check_stat_prefixes(raw)

    # Also inspect the lexically normalized absolute prefixes (covers cwd ancestors for relative paths).
    try:
        abs_raw = os.path.abspath(raw)
    except (OSError, ValueError) as exc:
        raise SafetyError(f"Invalid path: {sanitize_display(raw)}") from exc
    if abs_raw != raw:
        _check_stat_prefixes(abs_raw)


def read_regular_bytes(path: Path, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Safely read a regular file into memory using a single file descriptor and hard cap."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise SafetyError("max_bytes must be a non-negative integer")

    target = Path(path) if not isinstance(path, Path) else path
    check_safe_path(target)

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )

    try:
        pre_lstat = os.lstat(str(target))
    except FileNotFoundError as exc:
        raise SafetyError(f"File not found: {sanitize_display(str(target))}") from exc
    except OSError as exc:
        raise SafetyError(
            f"Cannot inspect file safely: {sanitize_display(str(target))}"
        ) from exc

    if _is_reparse_or_symlink(pre_lstat):
        raise SafetyError(
            f"Refusing symlink or NTFS reparse point: {sanitize_display(str(target))}"
        )
    if not stat.S_ISREG(pre_lstat.st_mode):
        raise SafetyError(
            f"Refusing non-regular file: {sanitize_display(str(target))}"
        )

    fd: int | None = None
    try:
        fd = os.open(str(target), flags)
        st = os.fstat(fd)
        if _is_reparse_or_symlink(st) or not stat.S_ISREG(st.st_mode):
            raise SafetyError(
                f"Refusing non-regular file or reparse point: {sanitize_display(str(target))}"
            )
        # Detect swap between lstat and open (where inode metadata is meaningful).
        if pre_lstat.st_ino and st.st_ino:
            if (pre_lstat.st_dev, pre_lstat.st_ino) != (st.st_dev, st.st_ino):
                raise SafetyError(
                    f"File changed while opening: {sanitize_display(str(target))}"
                )
        if st.st_size > max_bytes:
            raise SafetyError(
                f"File exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes): "
                f"{sanitize_display(target.name)}"
            )

        buf = bytearray()
        total = 0
        while True:
            remaining = max_bytes - total + 1
            to_read = min(_READ_CHUNK_BYTES, remaining)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SafetyError(
                    f"File exceeded maximum allowed size ({max_bytes} bytes) while reading: "
                    f"{sanitize_display(target.name)}"
                )
            buf.extend(chunk)
        return bytes(buf)
    except SafetyError:
        raise
    except OSError as exc:
        raise SafetyError(
            f"Failed to read file safely: {sanitize_display(str(target))}"
        ) from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def ensure_distinct_output_dir(source_path: Path | None, out_dir: Path) -> Path:
    """Validate out_dir and ensure it is not the same as or inside source_path's folder."""
    out_path = Path(out_dir) if not isinstance(out_dir, Path) else out_dir
    check_safe_path(out_path)

    out_resolved_raw = out_path.resolve(strict=False)
    out_resolved = Path(_strip_extended_prefix(str(out_resolved_raw)))
    check_safe_path(out_resolved)
    if out_resolved.exists() and not out_resolved.is_dir():
        raise SafetyError(
            f"Output path exists and is not a directory: {sanitize_display(str(out_dir))}"
        )

    if source_path is not None:
        src_path = Path(source_path) if not isinstance(source_path, Path) else source_path
        check_safe_path(src_path)
        src_resolved = Path(_strip_extended_prefix(str(src_path.resolve(strict=False))))
        src_dir = src_resolved if src_resolved.is_dir() else src_resolved.parent

        norm_out = _normalize_win_compare_path(str(out_resolved))
        norm_src_dir = _normalize_win_compare_path(str(src_dir))

        is_same_or_inside = False
        try:
            norm_out.relative_to(norm_src_dir)
            is_same_or_inside = True
        except ValueError:
            is_same_or_inside = False

        if is_same_or_inside:
            raise SafetyError(
                f"Output directory must be distinct from the source input folder: "
                f"{sanitize_display(str(out_dir))}"
            )

    return out_resolved


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write all bytes in data to an open OS file descriptor."""
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write (0 bytes written)")
        written += n


def write_bytes_atomic(
    dest: Path,
    data: bytes,
    *,
    allow_overwrite: bool = False,
    private_mode: int = 0o600,
) -> Path:
    """Atomically write bytes to dest without following symlinks or accidentally overwriting."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SafetyError("data must be bytes-like")
    if isinstance(private_mode, bool) or not isinstance(private_mode, int) or not (0 <= private_mode <= 0o777):
        raise SafetyError("private_mode must be an integer between 0 and 0o777")

    payload = bytes(data) if not isinstance(data, bytes) else data
    target = Path(dest) if not isinstance(dest, Path) else dest
    check_safe_path(target)

    parent = target.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SafetyError(
            f"Cannot create output directory: {sanitize_display(str(parent))}"
        ) from exc

    # Re-check parent and target after mkdir to block symlink/reparse races.
    check_safe_path(parent)
    check_safe_path(target)

    try:
        existing_st = os.lstat(str(target))
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        raise SafetyError(
            f"Cannot inspect destination: {sanitize_display(str(target))}"
        ) from exc

    if existing_st is not None:
        if _is_reparse_or_symlink(existing_st):
            raise SafetyError(
                f"Refusing symlink or NTFS reparse point destination: "
                f"{sanitize_display(target.name)}"
            )
        if not stat.S_ISREG(existing_st.st_mode):
            raise SafetyError(
                f"Destination exists and is not a regular file: "
                f"{sanitize_display(target.name)}"
            )
        if not allow_overwrite:
            raise SafetyError(
                f"Refusing to overwrite existing file: {sanitize_display(target.name)}"
            )

    tmp_name: str | None = None
    tmp_fd: int | None = None
    tmp_consumed = False
    try:
        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=".sentineldesk-",
            suffix=".tmp",
            dir=str(parent),
        )
        _write_all_fd(tmp_fd, payload)
        if os.name != "nt" and hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, private_mode)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None

        if allow_overwrite:
            check_safe_path(target)
            os.replace(tmp_name, str(target))
            tmp_consumed = True
            return target

        # Non-overwrite atomic publish via hard link.
        check_safe_path(parent)
        check_safe_path(target)
        try:
            os.link(tmp_name, str(target))
            return target
        except FileExistsError as exc:
            raise SafetyError(
                f"Refusing to overwrite existing file: {sanitize_display(target.name)}"
            ) from exc
        except OSError as link_exc:
            # Fallback only when hard links are unsupported on the filesystem
            # (on Windows, restricted sandboxes/policies may also raise EACCES/WinError 5 for os.link).
            allowed_link_errnos = (
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                errno.ENOSYS,
                errno.EXDEV,
                errno.EINVAL,
            ) + ((errno.EACCES,) if os.name == "nt" else ())
            if link_exc.errno not in allowed_link_errnos:
                raise SafetyError(
                    f"Atomic link failed for destination: {sanitize_display(target.name)}"
                ) from link_exc

        # O_CREAT | O_EXCL fallback with partial-file cleanup on failure.
        check_safe_path(parent)
        check_safe_path(target)
        excl_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        excl_fd: int | None = None
        created = False
        try:
            try:
                excl_fd = os.open(str(target), excl_flags, private_mode)
                created = True
            except FileExistsError as exc:
                raise SafetyError(
                    f"Refusing to overwrite existing file: {sanitize_display(target.name)}"
                ) from exc
            _write_all_fd(excl_fd, payload)
            if os.name != "nt" and hasattr(os, "fchmod"):
                os.fchmod(excl_fd, private_mode)
            os.fsync(excl_fd)
            os.close(excl_fd)
            excl_fd = None
            return target
        except SafetyError:
            raise
        except OSError as exc:
            if excl_fd is not None:
                try:
                    os.close(excl_fd)
                except OSError:
                    pass
                excl_fd = None
            if created:
                try:
                    os.unlink(str(target))
                except OSError:
                    pass
            raise SafetyError(
                f"Failed to write file atomically: {sanitize_display(target.name)}"
            ) from exc
    except SafetyError:
        raise
    except OSError as exc:
        raise SafetyError(
            f"Failed to write file safely: {sanitize_display(target.name)}"
        ) from exc
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None and not tmp_consumed:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def write_text_atomic(
    dest: Path,
    text: str,
    *,
    allow_overwrite: bool = False,
    private_mode: int = 0o600,
) -> Path:
    """Atomically write UTF-8 text to dest without following symlinks or accidental overwrite."""
    if not isinstance(text, str):
        raise SafetyError("text must be a str")
    data = text.encode("utf-8", errors="replace")
    return write_bytes_atomic(
        dest,
        data,
        allow_overwrite=allow_overwrite,
        private_mode=private_mode,
    )


def sanitize_display(text: str, max_len: int = 240) -> str:
    """Strip ANSI/OSC/DCS escapes, controls, bidi/invisible Unicode, and lone surrogates."""
    if max_len <= 0:
        return ""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else _safe_str_value(text)

    # Strip lone surrogates cleanly before escape/control filtering.
    raw = "".join(ch for ch in raw if not (0xD800 <= ord(ch) <= 0xDFFF))

    # Strip terminal escape sequences (linear regexes only).
    raw = _OSC_RE.sub("", raw)
    raw = _DCS_RE.sub("", raw)
    raw = _CSI_RE.sub("", raw)
    raw = _C1_OSC_RE.sub("", raw)
    raw = _C1_DCS_RE.sub("", raw)
    raw = _C1_CSI_RE.sub("", raw)
    raw = _ESC_SINGLE_RE.sub("", raw)

    cleaned_chars: list[str] = []
    for ch in raw:
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
            continue
        if ch in _EXTRA_INVISIBLE_CHARS:
            continue
        cat = unicodedata.category(ch)
        if cat.startswith("C"):
            continue
        cleaned_chars.append(ch)

    result = "".join(cleaned_chars).strip()
    if len(result) > max_len:
        if max_len >= 4:
            return result[: max_len - 3] + "..."
        return result[:max_len]
    return result


def sanitize_csv_cell(value: Any) -> str:
    """Sanitize a CSV cell and neutralize spreadsheet formula injection."""
    if value is None:
        return ""
    cleaned = sanitize_display(_safe_str_value(value), max_len=4096)

    # Strip leading whitespace, Unicode space/format/variation chars, and quotes to detect hidden formulas.
    idx = 0
    while idx < len(cleaned):
        ch = cleaned[idx]
        if (
            ch.isspace()
            or ch in ("\ufe0f", '"')
            or unicodedata.category(ch) in ("Zs", "Cf", "Cc", "Mn")
        ):
            idx += 1
            continue
        break

    if idx < len(cleaned):
        head = cleaned[idx]
        norm_head = unicodedata.normalize("NFKC", head)
        if head in _CSV_FORMULA_PREFIXES or norm_head in _CSV_FORMULA_PREFIXES:
            return "'" + cleaned
    return cleaned


def sanitize_md_cell(value: Any) -> str:
    """Sanitize a Markdown table cell by stripping backticks and escaping special chars."""
    if value is None:
        return ""
    cleaned = sanitize_display(_safe_str_value(value), max_len=4096)
    cleaned = cleaned.replace("`", "")
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace("&", "&amp;")
    cleaned = cleaned.replace("<", "&lt;")
    cleaned = cleaned.replace(">", "&gt;")
    cleaned = cleaned.replace("|", "\\|")
    cleaned = cleaned.replace("[", "\\[")
    cleaned = cleaned.replace("]", "\\]")
    return cleaned


def safe_sha256(data: bytes) -> str:
    """Compute lowercase 64-character hex SHA-256 digest of bytes-like data."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SafetyError("data must be bytes-like")
    return hashlib.sha256(data).hexdigest()
