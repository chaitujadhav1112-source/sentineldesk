"""Offline phishing email (.eml) analyzer with HTML inspection and automatic attachment triage."""

from __future__ import annotations

import codecs
import email
import email.policy
import email.utils
from email.message import Message
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from sentineldesk.fs_safe import read_regular_bytes, safe_sha256, sanitize_display
from sentineldesk.models import Finding, ScanReport
from sentineldesk.risk_engine import build_report
from sentineldesk.url_scanner import (
    BRANDS,
    DANGEROUS_SCHEMES,
    DECOY_EXTENSIONS,
    HIGH_RISK_EXTENSIONS,
    MAX_URL_LENGTH,
    MAX_URLS_DEFAULT,
    _fold_confusables,
    _is_official_brand_domain,
    _registrable_domain,
    extract_urls_from_text,
    scan_url,
)

MAX_EMAIL_BYTES = 16 * 1024 * 1024
MAX_MIME_PARTS = 64
MAX_MIME_DEPTH = 8
MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 24 * 1024 * 1024
MAX_URLS = MAX_URLS_DEFAULT
MAX_TEXT_BODY_BYTES = 2 * 1024 * 1024
MAX_HTML_BODY_BYTES = 2 * 1024 * 1024
MAX_HEADER_COUNT = 256
MAX_HTML_EVENTS = 10_000

MACRO_EXTENSIONS: frozenset[str] = frozenset(
    {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam"}
)
ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip", ".rar", ".7z", ".cab", ".gz", ".tar"})
RISKY_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-dosexec",
        "application/x-msi",
        "application/x-bat",
        "application/x-sh",
        "application/x-powershell",
        "application/x-vbs",
        "application/javascript",
        "application/hta",
        "application/x-iso9660-image",
    }
)

_AUTH_RESULT_RE = re.compile(
    r"(?i)\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|hardfail|permerror|temperror|neutral|none|bestguesspass)\b"
)
_RECEIVED_SPF_RE = re.compile(
    r"(?i)^\s*(pass|fail|softfail|permerror|temperror|neutral|none)\b"
)
_INLINE_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9.\-]{1,253})")
_DISPLAY_DOMAIN_RE = re.compile(
    r"(?i)\b(?:https?://)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)(?:/[^\s]*)?"
)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_OPACITY_ZERO_RE = re.compile(r"(?i)\bopacity\s*:\s*(?:0(?:\.0+)?|\.0+)\s*(?:!important\s*)?(?:;|$)")
_CSS_FONT_TINY_RE = re.compile(
    r"(?i)\bfont-size\s*:\s*(?:0+(?:\.0+)?\s*(?:px|pt|em|rem|%)?|(?:0*(?:\.\d+)|1(?:\.\d+)?|2(?:\.0+)?)\s*(?:px|pt))(?=\s*(?:!important\b|;|$))"
)
_CSS_DISPLAY_NONE_RE = re.compile(r"(?i)\bdisplay\s*:\s*none\b")
_CSS_VIS_HIDDEN_RE = re.compile(r"(?i)\bvisibility\s*:\s*hidden\b")
_CSS_OFFSCREEN_RE = re.compile(
    r"(?i)\b(?:text-indent|left|margin-left)\s*:\s*-\d{3,}"
)
_CSS_CLIP_ZERO_RE = re.compile(r"(?i)\bclip\s*:\s*rect\s*\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)")
_CSS_COLOR_WHITE_RE = re.compile(
    r"(?i)(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))"
)
_CSS_BG_WHITE_RE = re.compile(
    r"(?i)\bbackground(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
)
_CSS_ZERO_HEIGHT_RE = re.compile(r"(?i)\b(?:max-)?height\s*:\s*(?:0(?:\.0+)?|\.0+)(?:px|pt|em|rem|%)?\s*(?:!important\s*)?(?:;|$)")

_SOCIAL_ENG_GROUPS: tuple[tuple[str, str, int, re.Pattern[str], str], ...] = (
    (
        "Urgency or account-suspension language",
        "MEDIUM",
        14,
        re.compile(
            r"(?i)\b(?:urgent action required|immediate action required|final warning|"
            r"within 24 hours|within 48 hours|act now|account (?:will be |has been )?"
            r"(?:suspended|locked|closed|disabled|terminated|restricted)|expire[sd]? today|"
            r"avoid suspension|expirando hoje|expiram hoje|expira hoje|resgatar? agora|"
            r"clique aqui|evite a perda|vence hoy|cuenta suspendida|verificar ahora)\b"
        ),
        "Phishing messages create artificial urgency so you act before checking if the request is real.",
    ),
    (
        "Credential or payment-verification lure",
        "MEDIUM",
        14,
        re.compile(
            r"(?i)\b(?:verify your (?:account|identity|password|email|payment|wallet)|"
            r"confirm your (?:password|identity|card|bank|account)|reset your password|"
            r"update your (?:billing|payment|card|account)|unusual sign-?in activity|"
            r"enter your (?:credentials|password|otp|pin|cvv)|"
            r"sign in (?:now )?to (?:keep|avoid|unlock|verify|restore))\b"
        ),
        "Legitimate organizations rarely ask you to verify passwords or card details through an unsolicited email link.",
    ),
    (
        "Financial or reward-lure phrasing",
        "LOW",
        10,
        re.compile(
            r"(?i)\b(?:wire transfer|gift card|bitcoin|crypto wallet|unpaid invoice|"
            r"overdue payment|tax refund|claim your prize|lottery winner|urgent transfer)\b"
        ),
        "Payment-pressure and unexpected reward terms are commonly used in fraud and business-email-compromise scams.",
    ),
    (
        "Attachment or macro-enabling lure",
        "LOW",
        10,
        re.compile(
            r"(?i)\b(?:enable (?:macros|content|editing)|open the attached|"
            r"view (?:the )?attached (?:invoice|receipt|document|file))\b"
        ),
        "Prompts to open unexpected attachments or enable macros are a frequent malware delivery tactic.",
    ),
)

_SINGLE_VALUE_HEADERS: tuple[str, ...] = (
    "From",
    "Reply-To",
    "Return-Path",
    "Subject",
    "Date",
    "Content-Type",
    "Content-Transfer-Encoding",
)
_COMP_AUTH_FAIL_RE = re.compile(r"(?i)\bcompauth\s*=\s*(fail|softfail|none)\b")
_BCL_RE = re.compile(r"(?i)\bBCL\s*:\s*(\d{1,3})\b")
_SINGLE_LABEL_CLOUD_HOST_RE = re.compile(
    r"(?i)^(?:ubuntu|debian|centos|kali|vps|droplet|ec2|node|srv|server|mail|host|ip)[a-z0-9-]{8,}$"
)
_AUTH_STATUS_RANK: dict[str, int] = {
    "fail": 5,
    "hardfail": 5,
    "softfail": 4,
    "permerror": 3,
    "temperror": 2,
    "none": 1,
    "neutral": 1,
    "pass": 0,
    "bestguesspass": 0,
}


def _make_email_finding(
    category: str,
    severity: str,
    score: int,
    title: str,
    evidence: str,
    explanation: str,
    recommendation: str,
    source: str,
) -> Finding:
    return Finding(
        id="SD-0000",
        category=category,
        severity=severity,
        score=score,
        title=title,
        evidence=sanitize_display(evidence, max_len=240),
        explanation=explanation,
        recommendation=recommendation,
        source=sanitize_display(source, max_len=160),
    )


def _safe_header_values(msg: Message, name: str) -> list[str]:
    """Read all values for a header without crashing on malformed RFC headers."""
    values: list[str] = []
    try:
        raw = msg.get_all(name)
        if raw:
            for item in raw:
                values.append(str(item))
            return values
    except (ValueError, TypeError, IndexError, KeyError, AttributeError):
        pass

    target = name.lower()
    try:
        for k, v in msg.raw_items():
            if k.lower() == target:
                values.append(str(v))
    except (ValueError, TypeError, IndexError, KeyError, AttributeError):
        pass
    return values


def _safe_decode_bytes(payload: bytes, declared_charset: str | None, max_bytes: int) -> tuple[str, bool]:
    """Decode bytes safely with bounded length and charset fallback."""
    truncated = len(payload) > max_bytes
    chunk = payload[:max_bytes]

    candidates: list[str] = []
    if declared_charset:
        cleaned = declared_charset.strip().strip('"').strip("'").lower()
        try:
            codecs.lookup(cleaned)
            candidates.append(cleaned)
        except (LookupError, ValueError):
            pass
    for fallback in ("utf-8", "latin-1"):
        if fallback not in candidates:
            candidates.append(fallback)

    for enc in candidates:
        try:
            return chunk.decode(enc, errors="replace"), truncated
        except (LookupError, UnicodeError, ValueError):
            continue
    return chunk.decode("latin-1", errors="replace"), truncated


def _extract_addresses(header_values: list[str]) -> list[tuple[str, str]]:
    """Safely extract (display_name, email_address) pairs."""
    if not header_values:
        return []
    try:
        pairs = email.utils.getaddresses(header_values)
    except (ValueError, TypeError, IndexError):
        pairs = []
    result: list[tuple[str, str]] = []
    for name, addr in pairs:
        clean_addr = (addr or "").strip()
        clean_name = (name or "").strip()
        if clean_addr or clean_name:
            result.append((clean_name, clean_addr))
    return result


def _domain_from_addr(addr: str) -> str:
    cleaned = addr.strip().strip("<>").strip()
    if "@" not in cleaned:
        return ""
    domain = cleaned.rsplit("@", 1)[-1].strip().lower().rstrip(".")
    return domain


def _is_hidden_style(style_value: str) -> str | None:
    if not style_value:
        return None
    cleaned = _CSS_COMMENT_RE.sub("", style_value)
    if _CSS_OPACITY_ZERO_RE.search(cleaned):
        return "opacity:0"
    tiny_match = _CSS_FONT_TINY_RE.search(cleaned)
    if tiny_match:
        return f"tiny font-size ({tiny_match.group(0).strip()})"
    if _CSS_DISPLAY_NONE_RE.search(cleaned):
        return "display:none"
    if _CSS_VIS_HIDDEN_RE.search(cleaned):
        return "visibility:hidden"
    if _CSS_OFFSCREEN_RE.search(cleaned):
        return "off-screen positioning"
    if _CSS_CLIP_ZERO_RE.search(cleaned):
        return "clip:rect(0)"
    if _CSS_COLOR_WHITE_RE.search(cleaned):
        if "rgba(" in cleaned.lower() or _CSS_BG_WHITE_RE.search(cleaned):
            return "transparent/white-on-white text"
    if _CSS_ZERO_HEIGHT_RE.search(cleaned):
        return "zero-height container"
    return None


class _SafeEmailHTMLParser(HTMLParser):
    """Non-backtracking HTML parser extracting visible text, links, forms, and hidden lures."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._events = 0
        self.truncated = False
        self._ignore_depth = 0
        self._link_stack: list[tuple[str, list[str]]] = []
        self._hidden_stack: list[tuple[str, str | None]] = []
        self._hidden_text_buf: list[tuple[str, str, list[str]]] = []

        self.visible_parts: list[str] = []
        self.links: list[tuple[str, str]] = []  # (href, visible_text)
        self.form_actions: list[str] = []
        self.hidden_lures: list[tuple[str, str]] = []  # (reason, text_excerpt)
        self.has_script_tag = False
        self.has_iframe_tag = False
        self.iframe_srcs: list[str] = []
        self.meta_refresh_urls: list[str] = []

    _VOID_TAGS: frozenset[str] = frozenset(
        {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
    )

    def _bump(self) -> bool:
        self._events += 1
        if self._events > MAX_HTML_EVENTS:
            self.truncated = True
            return False
        return True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._bump():
            return
        t = tag.lower()
        # HTML5 first-wins semantics on duplicate attributes (prevents last-wins URL hiding).
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            if k:
                kl = k.lower()
                if kl not in attr_map:
                    attr_map[kl] = v or ""

        if t == "script":
            self.has_script_tag = True
            self._ignore_depth += 1
            return
        if t == "style":
            self._ignore_depth += 1
            return
        if t == "iframe":
            self.has_iframe_tag = True
            iframe_src = attr_map.get("src", "").strip()
            if iframe_src:
                self.iframe_srcs.append(iframe_src[:MAX_URL_LENGTH])

        if t == "a":
            if self.visible_parts and not self.visible_parts[-1].endswith((" ", "\n", "\t")):
                self.visible_parts.append(" ")
            href = (attr_map.get("href") or attr_map.get("xlink:href") or "").strip()
            if href:
                self._link_stack.append((href[:MAX_URL_LENGTH], []))

        if t == "form":
            action = attr_map.get("action", "").strip()
            self.form_actions.append(action[:MAX_URL_LENGTH])

        if t == "meta" and attr_map.get("http-equiv", "").strip().lower() == "refresh":
            content = attr_map.get("content", "").strip()
            if content:
                self.meta_refresh_urls.append(content[:240])

        style = attr_map.get("style", "")
        hidden_reason = "html hidden attribute" if "hidden" in attr_map else _is_hidden_style(style)
        if t not in self._VOID_TAGS:
            self._hidden_stack.append((t, hidden_reason))
            if hidden_reason:
                self._hidden_text_buf.append((t, hidden_reason, []))

    def handle_endtag(self, tag: str) -> None:
        if not self._bump():
            return
        t = tag.lower()
        if t in ("script", "style"):
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return

        if t == "a":
            if self._link_stack:
                href, chunks = self._link_stack.pop()
                text = " ".join("".join(chunks).split())
                self.links.append((href, text[:240]))
            if self.visible_parts and not self.visible_parts[-1].endswith((" ", "\n", "\t")):
                self.visible_parts.append(" ")

        if self._hidden_stack:
            # Match the nearest open tag so stray/unclosed tags don't break hidden-text tracking.
            for idx in range(len(self._hidden_stack) - 1, -1, -1):
                open_tag, reason = self._hidden_stack[idx]
                if open_tag == t:
                    del self._hidden_stack[idx:]
                    if reason and self._hidden_text_buf and self._hidden_text_buf[-1][0] == t:
                        _, buf_reason, chunks = self._hidden_text_buf.pop()
                        excerpt = " ".join("".join(chunks).split())
                        if len(excerpt) >= 3:
                            self.hidden_lures.append((buf_reason, excerpt[:200]))
                    break

    def handle_data(self, data: str) -> None:
        if not self._bump() or not data:
            return
        if self._ignore_depth > 0:
            return
        if self._hidden_text_buf:
            self._hidden_text_buf[-1][2].append(data)
        else:
            self.visible_parts.append(data)
        if self._link_stack:
            for _href, chunks in self._link_stack:
                chunks.append(data)

    def close(self) -> None:
        super().close()
        while self._link_stack:
            href, chunks = self._link_stack.pop()
            text = " ".join("".join(chunks).split())
            self.links.append((href, text[:240]))
        while self._hidden_text_buf:
            _, buf_reason, chunks = self._hidden_text_buf.pop()
            excerpt = " ".join("".join(chunks).split())
            if len(excerpt) >= 3:
                self.hidden_lures.append((buf_reason, excerpt[:200]))

    def get_visible_text(self) -> str:
        return " ".join("".join(self.visible_parts).split())


def _check_headers(
    msg: Message,
    findings: list[Finding],
    metadata: dict[str, Any],
    warnings: list[str],
) -> None:
    try:
        total_headers = len(msg.raw_items())
    except (ValueError, TypeError, IndexError):
        total_headers = 0

    if total_headers > MAX_HEADER_COUNT:
        warnings.append(f"Email contained {total_headers} headers (cap {MAX_HEADER_COUNT}).")
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                "Abnormally large number of email headers",
                f"{total_headers} headers",
                "Header flooding is sometimes used to confuse email security parsers or hide spoofed routing details.",
                "Treat this message with caution.",
                "headers",
            )
        )

    # Duplicate single-value headers
    for hdr in _SINGLE_VALUE_HEADERS:
        vals = _safe_header_values(msg, hdr)
        if len(vals) > 1:
            findings.append(
                _make_email_finding(
                    "email",
                    "MEDIUM",
                    14,
                    f"Duplicate '{hdr}' header detected",
                    f"{len(vals)} occurrences of {hdr}",
                    "Legitimate emails carry only one copy of this header. Duplicate headers are a classic spoofing trick.",
                    "Do not trust the displayed sender without out-of-band verification.",
                    f"header:{hdr}",
                )
            )

    from_vals = _safe_header_values(msg, "From")
    reply_to_vals = _safe_header_values(msg, "Reply-To")
    return_path_vals = _safe_header_values(msg, "Return-Path")
    subject_vals = _safe_header_values(msg, "Subject")
    date_vals = _safe_header_values(msg, "Date")
    msgid_vals = _safe_header_values(msg, "Message-ID")

    from_addrs = _extract_addresses(from_vals)
    reply_to_addrs = _extract_addresses(reply_to_vals)
    return_path_addrs = _extract_addresses(return_path_vals)

    primary_from_name, primary_from_addr = from_addrs[0] if from_addrs else ("", "")
    from_domain = _domain_from_addr(primary_from_addr)
    from_reg = _registrable_domain(from_domain) if from_domain else ""

    metadata["from"] = sanitize_display(from_vals[0], max_len=160) if from_vals else ""
    metadata["from_domain"] = sanitize_display(from_domain, max_len=160)
    metadata["reply_to"] = sanitize_display(reply_to_vals[0], max_len=160) if reply_to_vals else ""
    metadata["return_path"] = sanitize_display(return_path_vals[0], max_len=160) if return_path_vals else ""
    metadata["subject"] = sanitize_display(subject_vals[0], max_len=160) if subject_vals else ""
    metadata["date"] = sanitize_display(date_vals[0], max_len=80) if date_vals else ""

    if len(from_addrs) > 1:
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                "Multiple sender addresses in 'From' header",
                ", ".join(a or n for n, a in from_addrs[:4]),
                "Multiple 'From' entries can hide which sender actually sent the message.",
                "Inspect the full email source or verify with the claimed sender.",
                "header:From",
            )
        )

    if not date_vals:
        findings.append(
            _make_email_finding(
                "email",
                "LOW",
                5,
                "Missing 'Date' header",
                "No Date header present",
                "Legitimate mail servers normally include a Date header; missing dates are common in forged messages.",
                "Be cautious if this email was unexpected.",
                "header:Date",
            )
        )
    else:
        try:
            parsed_dt = email.utils.parsedate_to_datetime(date_vals[0])
            if parsed_dt is None:
                raise ValueError("unparseable date")
        except (ValueError, TypeError, IndexError, OverflowError):
            warnings.append("Email 'Date' header could not be parsed.")
            findings.append(
                _make_email_finding(
                    "email",
                    "LOW",
                    5,
                    "Malformed 'Date' header",
                    date_vals[0],
                    "The email timestamp is malformed, which can occur in crudely crafted phishing messages.",
                    "Verify the message origin independently.",
                    "header:Date",
                )
            )

    if not msgid_vals:
        findings.append(
            _make_email_finding(
                "email",
                "INFO",
                0,
                "Missing 'Message-ID' header",
                "No Message-ID header present",
                "Some bulk/forged scripts omit Message-ID headers.",
                "Review sender authentication and content carefully.",
                "header:Message-ID",
            )
        )

    # Reply-To domain mismatch
    if from_reg and reply_to_addrs:
        for _, raddr in reply_to_addrs:
            rdom = _domain_from_addr(raddr)
            rreg = _registrable_domain(rdom) if rdom else ""
            if rreg and rreg != from_reg:
                findings.append(
                    _make_email_finding(
                        "email",
                        "MEDIUM",
                        14,
                        "Reply-To domain does not match From domain",
                        f"From: {from_domain} vs Reply-To: {rdom}",
                        "If you hit Reply, your message goes to a completely different domain than the displayed sender.",
                        "Do not reply directly; contact the organization via a known official address.",
                        "header:Reply-To",
                    )
                )
                break

    # Return-Path domain mismatch (skip empty bounce <>)
    if from_reg and return_path_addrs:
        for _, rpaddr in return_path_addrs:
            rpdom = _domain_from_addr(rpaddr)
            rpreg = _registrable_domain(rpdom) if rpdom else ""
            if rpreg and rpreg != from_reg:
                findings.append(
                    _make_email_finding(
                        "email",
                        "MEDIUM",
                        14,
                        "Return-Path domain does not match From domain",
                        f"From: {from_domain} vs Return-Path: {rpdom}",
                        "The server handling bounces belongs to a different domain than the 'From' address, a common sign of spoofing.",
                        "Check SPF/DKIM/DMARC results and verify the sender.",
                        "header:Return-Path",
                    )
                )
                break

    # Display-name impersonation (brand name or embedded email address)
    if primary_from_name and from_domain:
        clean_name = sanitize_display(primary_from_name, max_len=240).lower()
        embedded_match = _INLINE_EMAIL_RE.search(clean_name)
        if embedded_match:
            embedded_dom = embedded_match.group(1).lower().rstrip(".")
            if _registrable_domain(embedded_dom) != from_reg:
                findings.append(
                    _make_email_finding(
                        "email",
                        "HIGH",
                        28,
                        "Display name embeds a different email address",
                        f"{primary_from_name} <{primary_from_addr}>",
                        "Attackers place a fake email address inside the display name to conceal the real sending address.",
                        "Ignore the display name and distrust this email.",
                        "header:From",
                    )
                )
        folded_names = _fold_confusables(clean_name)
        for brand in BRANDS:
            if _is_official_brand_domain(brand, from_domain):
                continue
            brand_pat = re.compile(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])")
            if any(brand_pat.search(variant) for variant in folded_names):
                findings.append(
                    _make_email_finding(
                        "email",
                        "HIGH",
                        28,
                        f"Sender display name impersonates {brand.title()}",
                        f"{primary_from_name} <{primary_from_addr}>",
                        f"The sender name claims to represent {brand.title()}, but the real email domain '{from_domain}' is not an official {brand.title()} domain.",
                        f"Do not click links or reply. Check your {brand.title()} account directly in a browser.",
                        "header:From",
                    )
                )
                break

    # Reuse url_scanner on sender domain to catch lookalike / punycode / IP / homoglyph domains
    if from_domain:
        dom_findings, _ = scan_url(f"https://{from_domain}/", source="header:From")
        for df in dom_findings:
            if any(
                kw in df.title.lower()
                for kw in (
                    "lookalike",
                    "spoofing",
                    "punycode",
                    "confusable",
                    "raw or obfuscated",
                    "ipv4 address",
                    "ipv6 address",
                    "high-risk top-level",
                )
            ):
                findings.append(
                    _make_email_finding(
                        "email",
                        df.severity,
                        df.score,
                        f"Sender domain alert: {df.title}",
                        df.evidence,
                        df.explanation,
                        "Verify the sender's real domain before trusting this email.",
                        "header:From",
                    )
                )

    # Authentication-Results & Received-SPF (strict worst-status ranking so prepended pass cannot mask worse status)
    auth_results: dict[str, str] = {}
    auth_seen: dict[str, set[str]] = {}
    auth_headers = _safe_header_values(msg, "Authentication-Results") + _safe_header_values(
        msg, "ARC-Authentication-Results"
    )
    for ah in auth_headers:
        for match in _AUTH_RESULT_RE.finditer(ah):
            mech = match.group(1).lower()
            res = match.group(2).lower()
            auth_seen.setdefault(mech, set()).add(res)
            cur_rank = _AUTH_STATUS_RANK.get(auth_results.get(mech, ""), -1)
            new_rank = _AUTH_STATUS_RANK.get(res, -1)
            if mech not in auth_results or new_rank > cur_rank:
                auth_results[mech] = res

    rspf_headers = _safe_header_values(msg, "Received-SPF")
    for rspf in rspf_headers:
        m = _RECEIVED_SPF_RE.match(rspf)
        if m:
            res = m.group(1).lower()
            auth_seen.setdefault("spf", set()).add(res)
            cur_rank = _AUTH_STATUS_RANK.get(auth_results.get("spf", ""), -1)
            new_rank = _AUTH_STATUS_RANK.get(res, -1)
            if "spf" not in auth_results or new_rank > cur_rank:
                auth_results["spf"] = res

    disagreements = [
        f"{mech}={','.join(sorted(vals))}"
        for mech, vals in sorted(auth_seen.items())
        if len({_AUTH_STATUS_RANK.get(v, -1) for v in vals}) > 1
    ]
    if disagreements:
        warn_msg = f"Multiple authentication headers disagreed: {'; '.join(disagreements)}"
        warnings.append(warn_msg)
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                "Conflicting email authentication results across headers",
                "; ".join(disagreements),
                "Attackers sometimes prepend a forged 'pass' Authentication-Results header above the real server header. SentinelDesk uses the worst reported status.",
                "Do not trust the claimed sender without independent verification.",
                "header:Authentication-Results",
            )
        )

    metadata["auth"] = auth_results

    # Check Microsoft compauth=fail (worst across all occurrences), Exchange SCL>=5,
    # Antispam BCL>=7 (max across all occurrences, DoS-bounded), and bare cloud-VPS Return-Path.
    worst_compauth = ""
    worst_compauth_ev = ""
    for ah in auth_headers:
        for cm in _COMP_AUTH_FAIL_RE.finditer(ah):
            st = cm.group(1).lower()
            if st == "fail":
                worst_compauth = "fail"
                worst_compauth_ev = sanitize_display(cm.group(0), 80)
                break
            if not worst_compauth:
                worst_compauth = st
                worst_compauth_ev = sanitize_display(cm.group(0), 80)
        if worst_compauth == "fail":
            break
    if worst_compauth == "fail":
        findings.append(
            _make_email_finding(
                "email",
                "HIGH",
                28,
                "Composite authentication failed (compauth=fail)",
                worst_compauth_ev,
                "The receiving mail server's composite authenticity check (SPF+DKIM+DMARC) explicitly failed.",
                "Treat this email as likely spoofed or phishing.",
                "header:Authentication-Results",
            )
        )

    for scl_val in _safe_header_values(msg, "X-MS-Exchange-Organization-SCL"):
        try:
            scl_num = int(scl_val.strip())
        except ValueError:
            continue
        if scl_num >= 5:
            findings.append(
                _make_email_finding(
                    "email",
                    "HIGH" if scl_num >= 7 else "MEDIUM",
                    28 if scl_num >= 7 else 16,
                    f"Mail server flagged high spam confidence (SCL={scl_num})",
                    f"X-MS-Exchange-Organization-SCL: {scl_num}",
                    "Microsoft Exchange / Outlook assigns SCL 5-9 to messages it strongly suspects are spam or phishing.",
                    "Verify the sender independently before trusting links or offers.",
                    "header:X-MS-Exchange-Organization-SCL",
                )
            )
            break

    max_bcl = -1
    for anti in _safe_header_values(msg, "X-Microsoft-Antispam"):
        for bm in _BCL_RE.finditer(anti):
            try:
                val = int(bm.group(1))
            except ValueError:
                continue
            if val > max_bcl:
                max_bcl = val
    if max_bcl >= 7:
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                f"Mail server flagged high bulk-complaint level (BCL={max_bcl})",
                f"BCL:{max_bcl}",
                "A high Bulk Complaint Level (7-9) means mail from this sender frequently triggers user spam/phishing complaints.",
                "Avoid clicking links or claiming unsolicited rewards in this message.",
                "header:X-Microsoft-Antispam",
            )
        )

    ret_vals = _safe_header_values(msg, "Return-Path")
    for rv in ret_vals:
        if "@" in rv:
            r_local, r_dom = rv.strip(" <>\t\r\n").rsplit("@", 1)
            r_local = r_local.lower()
            r_dom = r_dom.lower().strip(" <>")
            if "." not in r_dom and _SINGLE_LABEL_CLOUD_HOST_RE.match(r_dom):
                findings.append(
                    _make_email_finding(
                        "email",
                        "HIGH",
                        28,
                        "Email originated from a raw cloud VPS hostname (no real domain)",
                        sanitize_display(f"{r_local}@{r_dom}", 120),
                        "Legitimate banks and companies never send customer emails from a bare server hostname like 'root@ubuntu-...'. This is a textbook sign of a throwaway phishing server.",
                        "Do NOT click links or share any personal or card information.",
                        "header:Return-Path",
                    )
                )
                break

    if not auth_headers and not rspf_headers:
        findings.append(
            _make_email_finding(
                "email",
                "LOW",
                5,
                "Missing email authentication headers",
                "No Authentication-Results or Received-SPF header found",
                "Without SPF, DKIM, or DMARC results it is harder to confirm that the sender is authorized to use this domain.",
                "Be extra cautious with links or attachments in this message.",
                "header:Authentication-Results",
            )
        )
    else:
        for mech in ("spf", "dkim", "dmarc"):
            res = auth_results.get(mech)
            if not res or res in ("pass", "bestguesspass"):
                continue
            label = mech.upper()
            if res in ("fail", "hardfail"):
                findings.append(
                    _make_email_finding(
                        "email",
                        "HIGH",
                        28,
                        f"{label} authentication failed ({res})",
                        f"{mech}={res}",
                        f"The sending server failed the {label} check, strongly suggesting the sender address may be forged.",
                        "Treat this email as suspicious and verify through a separate trusted channel.",
                        "header:Authentication-Results",
                    )
                )
            elif res in ("softfail", "permerror", "temperror"):
                findings.append(
                    _make_email_finding(
                        "email",
                        "MEDIUM",
                        14,
                        f"{label} authentication weak or errored ({res})",
                        f"{mech}={res}",
                        f"The {label} check returned '{res}', meaning sender authenticity could not be confirmed.",
                        "Verify the sender independently before acting on this message.",
                        "header:Authentication-Results",
                    )
                )
            elif res in ("none", "neutral"):
                findings.append(
                    _make_email_finding(
                        "email",
                        "LOW",
                        5,
                        f"{label} authentication missing ({res})",
                        f"{mech}={res}",
                        f"No valid {label} record confirmed the sender for this domain.",
                        "Be cautious with sensitive requests.",
                        "header:Authentication-Results",
                    )
                )


def _check_link_mismatch(href: str, visible_text: str, findings: list[Finding]) -> None:
    if not visible_text:
        return
    href_l = href.strip().lower()
    if any(href_l.startswith(f"{s}:") for s in DANGEROUS_SCHEMES):
        return

    match = _DISPLAY_DOMAIN_RE.search(visible_text)
    if not match:
        return

    shown_host = match.group(1).lower().rstrip(".")
    # Filter out accidental prose like "e.g." or "v1.0"
    if "." not in shown_host or any(part.isdigit() for part in shown_host.split(".")[-1:]):
        return

    try:
        href_norm = f"http:{href}" if href.startswith("//") else (href if "://" in href else f"http://{href}")
        parsed_href = urlsplit(href_norm)
        raw_netloc_l = (parsed_href.netloc or "").lower()
        if "\\" in raw_netloc_l:
            pre_bs = raw_netloc_l.split("\\", 1)[0]
            if "@" in pre_bs:
                pre_bs = pre_bs.rsplit("@", 1)[-1]
            actual_host = pre_bs.split(":", 1)[0].strip().rstrip(".")
        else:
            actual_host = (parsed_href.hostname or "").lower().rstrip(".")
    except ValueError:
        return

    if not actual_host:
        return

    shown_reg = _registrable_domain(shown_host)
    actual_reg = _registrable_domain(actual_host)
    if shown_reg and actual_reg and shown_reg != actual_reg:
        findings.append(
            _make_email_finding(
                "email",
                "HIGH",
                28,
                "HTML link text does not match actual destination",
                f"Displays '{shown_host}' but links to '{actual_host}'",
                "Attackers display a trusted web address as link text while pointing the hidden clickable destination to a malicious site.",
                "Never click mismatched links. Type the official address manually.",
                "html:anchor",
            )
        )


def _is_attachment_part(part: Message, ctype: str, disp: str | None, filename: str | None) -> bool:
    if disp == "attachment":
        return True
    if filename:
        return True
    if disp == "inline" and not ctype.startswith(("text/", "multipart/")):
        return True
    if ctype in RISKY_MIME_TYPES:
        return True
    if ctype == "image/svg+xml" or (
        ctype == "application/octet-stream" and bool(part.get_payload())
    ):
        return True
    return False


def _scan_attachment_risky_type(att_name: str, ctype: str, findings: list[Finding]) -> None:
    lower_name = att_name.lower().rstrip(" .")
    parts = lower_name.split(".")
    ext = f".{parts[-1]}" if len(parts) >= 2 else ""
    prev_ext = f".{parts[-2]}" if len(parts) >= 3 else ""

    if ext in HIGH_RISK_EXTENSIONS and prev_ext in DECOY_EXTENSIONS:
        findings.append(
            _make_email_finding(
                "attachment",
                "HIGH",
                28,
                f"Deceptive double-extension attachment ({prev_ext}{ext})",
                att_name,
                "This attachment disguises an executable or script behind a harmless-looking document extension.",
                "Do not open or save this attachment.",
                f"attachment:{att_name}",
            )
        )
    elif ext in HIGH_RISK_EXTENSIONS or ctype in RISKY_MIME_TYPES:
        findings.append(
            _make_email_finding(
                "attachment",
                "HIGH",
                28,
                f"Risky executable/script attachment ({ext or ctype})",
                att_name,
                "Executable and script attachments can run harmful code as soon as they are opened.",
                "Do not run this attachment unless you explicitly expected it and verified the sender.",
                f"attachment:{att_name}",
            )
        )
    elif ext in MACRO_EXTENSIONS:
        findings.append(
            _make_email_finding(
                "attachment",
                "MEDIUM",
                14,
                f"Macro-enabled Office attachment ({ext})",
                att_name,
                "Macro-enabled documents can contain automated code frequently abused to drop malware.",
                "Do not click 'Enable Content' or 'Enable Macros' on unexpected documents.",
                f"attachment:{att_name}",
            )
        )
    elif ext in ARCHIVE_EXTENSIONS:
        findings.append(
            _make_email_finding(
                "attachment",
                "MEDIUM",
                14,
                f"Compressed archive attachment ({ext})",
                att_name,
                "Attackers wrap executables inside archives to evade email filters.",
                "Verify the sender before extracting or opening files inside this archive.",
                f"attachment:{att_name}",
            )
        )


def _auto_scan_attachment(
    att_bytes: bytes,
    att_name: str,
    ctype: str,
    blocklist_path: Path | None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run SentinelDesk's file scanner automatically on an extracted email attachment."""
    from sentineldesk.file_scanner import scan_file_bytes  # lazy import prevents cycles

    att_sha = safe_sha256(att_bytes)
    att_findings: list[Finding] = []
    _scan_attachment_risky_type(att_name, ctype, att_findings)

    raw_file_findings, _file_meta = scan_file_bytes(
        att_bytes,
        att_name,
        blocklist_path=blocklist_path,
    )

    prefixed_source = sanitize_display(f"attachment:{att_name}", max_len=160)
    merged_findings: list[Finding] = list(att_findings)
    for f in raw_file_findings:
        merged_findings.append(
            Finding(
                id=f.id,
                category=f.category,
                severity=f.severity,
                score=f.score,
                title=f.title,
                evidence=f.evidence,
                explanation=f.explanation,
                recommendation=f.recommendation,
                source=prefixed_source,
            )
        )

    att_report = build_report(
        scan_type="file",
        target_name=att_name,
        target_sha256=att_sha,
        target_size=len(att_bytes),
        findings=merged_findings,
    )

    att_summary: dict[str, Any] = {
        "filename": sanitize_display(att_name, max_len=160),
        "content_type": sanitize_display(ctype, max_len=80),
        "size": len(att_bytes),
        "sha256": att_sha,
        "risk_score": att_report.risk_score,
        "verdict": att_report.verdict,
        "finding_count": len(att_report.findings),
        "top_findings": [f.title for f in att_report.findings[:3]],
        "skipped": False,
    }
    return merged_findings, att_summary


def scan_email_bytes(
    data: bytes,
    filename: str = "message.eml",
    *,
    blocklist_path: Path | None = None,
    _depth: int = 0,
) -> ScanReport:
    """Safely parse and analyze raw .eml bytes offline, including links and attachments."""
    safe_name = sanitize_display(str(filename or "message.eml"), max_len=240)
    if not isinstance(data, (bytes, bytearray)):
        return build_report(
            scan_type="email",
            target_name=safe_name,
            target_sha256="",
            target_size=0,
            findings=[
                _make_email_finding(
                    "email",
                    "LOW",
                    5,
                    "Invalid email input type",
                    type(data).__name__,
                    "Email scanner expects raw byte content.",
                    "Select a valid .eml file.",
                    safe_name,
                )
            ],
            warnings=["Input was not bytes."],
        )

    raw = bytes(data)
    sha256_hex = safe_sha256(raw)
    findings: list[Finding] = []
    warnings: list[str] = []
    metadata: dict[str, Any] = {
        "from": "",
        "from_domain": "",
        "reply_to": "",
        "return_path": "",
        "subject": "",
        "date": "",
        "auth": {},
        "mime_parts": 0,
        "urls": [],
        "attachments": [],
    }

    if len(raw) > MAX_EMAIL_BYTES:
        warnings.append(f"Email size ({len(raw)} bytes) exceeds cap of {MAX_EMAIL_BYTES} bytes.")
        findings.append(
            _make_email_finding(
                "email",
                "HIGH",
                28,
                "Email exceeds maximum safe scan size (16 MiB)",
                f"{len(raw)} bytes",
                "Oversized emails are refused to protect against memory exhaustion and mail-bomb attacks.",
                "Do not open oversized suspicious emails directly.",
                safe_name,
            )
        )
        return build_report("email", safe_name, sha256_hex, len(raw), findings, metadata, warnings)

    if not raw.strip():
        warnings.append("Email content is empty.")
        return build_report("email", safe_name, sha256_hex, len(raw), findings, metadata, warnings)

    try:
        msg = BytesParser(policy=email.policy.default).parsebytes(raw)
    except Exception as exc:  # noqa: BLE001 - untrusted malformed MIME fallback
        warnings.append(f"Email parser fallback triggered: {sanitize_display(str(exc), max_len=120)}")
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                "Malformed email structure could not be fully parsed",
                type(exc).__name__,
                "Malformed MIME formatting can be used to hide malicious content from scanners.",
                "Treat this email as suspicious.",
                safe_name,
            )
        )
        return build_report("email", safe_name, sha256_hex, len(raw), findings, metadata, warnings)

    _check_headers(msg, findings, metadata, warnings)

    # Iterative bounded MIME walk (no recursion overflow)
    stack: list[tuple[Message, int]] = [(msg, 0)]
    part_count = 0
    total_att_bytes = 0
    plain_texts: list[str] = []
    html_bodies: list[str] = []
    mime_limit_hit = False
    depth_limit_hit = False

    while stack:
        part, depth = stack.pop()
        if depth > MAX_MIME_DEPTH:
            depth_limit_hit = True
            continue
        part_count += 1
        if part_count > MAX_MIME_PARTS:
            mime_limit_hit = True
            break

        try:
            ctype = (part.get_content_type() or "application/octet-stream").lower()
        except (ValueError, TypeError, AttributeError):
            ctype = "application/octet-stream"

        if ctype == "message/rfc822" and depth > 0:
            try:
                raw_fname = part.get_filename()
            except (ValueError, TypeError, AttributeError):
                raw_fname = None
            raw_att_name = sanitize_display(raw_fname or "nested.eml", max_len=2048)
            att_name = sanitize_display(raw_fname or "nested.eml", max_len=160)
            nested_items: list[bytes] = []
            try:
                nested_payload = part.get_payload()
            except (ValueError, TypeError, AttributeError):
                nested_payload = None
            if isinstance(nested_payload, Message):
                try:
                    nested_items.append(nested_payload.as_bytes())
                except (ValueError, TypeError, LookupError, OSError):
                    pass
            elif isinstance(nested_payload, list):
                for item_msg in nested_payload[:8]:
                    if isinstance(item_msg, Message):
                        try:
                            nested_items.append(item_msg.as_bytes())
                        except (ValueError, TypeError, LookupError, OSError):
                            pass
            elif isinstance(nested_payload, (bytes, bytearray)):
                nested_items.append(bytes(nested_payload))
            if not nested_items:
                try:
                    decoded = part.get_payload(decode=True)
                    if isinstance(decoded, (bytes, bytearray)):
                        nested_items.append(bytes(decoded))
                except (ValueError, TypeError, AttributeError):
                    pass
            if not nested_items:
                warnings.append(f"Could not decode nested email '{att_name}'.")
                continue

            for nested_bytes in nested_items:
                if len(nested_bytes) > MAX_ATTACHMENT_BYTES or (
                    total_att_bytes + len(nested_bytes) > MAX_TOTAL_ATTACHMENT_BYTES
                ):
                    warnings.append(f"Nested email '{att_name}' exceeds attachment size limit; skipped.")
                    findings.append(
                        _make_email_finding(
                            "attachment",
                            "HIGH",
                            28,
                            "Oversized nested email skipped",
                            f"{att_name} ({len(nested_bytes)} bytes)",
                            "Very large nested email attachments may attempt to exhaust analysis resources.",
                            "Do not open unexpected oversized email attachments.",
                            f"attachment:{att_name}",
                        )
                    )
                    continue

                # If filename is not .eml or bytes start with binary executable magic, scan as attachment first!
                is_binary_spoof = nested_bytes.startswith((b"MZ", b"\x7fELF", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe", b"%PDF"))
                if (raw_fname and not raw_att_name.lower().rstrip(" .").endswith(".eml")) or is_binary_spoof:
                    total_att_bytes += len(nested_bytes)
                    _scan_attachment_risky_type(raw_att_name, ctype, findings)
                    att_findings, att_summary = _auto_scan_attachment(
                        nested_bytes, raw_att_name, ctype, blocklist_path
                    )
                    findings.extend(att_findings)
                    att_summary["filename"] = att_name
                    metadata["attachments"].append(att_summary)
                    continue

                if _depth + depth >= MAX_MIME_DEPTH:
                    depth_limit_hit = True
                    continue
                total_att_bytes += len(nested_bytes)
                nested_report = scan_email_bytes(
                    nested_bytes,
                    filename=raw_att_name,
                    blocklist_path=blocklist_path,
                    _depth=_depth + depth + 1,
                )
                nested_src = sanitize_display(f"attachment:{att_name}", max_len=160)
                warnings.extend(nested_report.warnings[:20])
                for nf in nested_report.findings:
                    findings.append(
                        Finding(
                            id=nf.id,
                            category=nf.category,
                            severity=nf.severity,
                            score=nf.score,
                            title=nf.title,
                            evidence=nf.evidence,
                            explanation=nf.explanation,
                            recommendation=nf.recommendation,
                            source=nested_src,
                        )
                    )
                metadata["attachments"].append(
                    {
                        "filename": att_name,
                        "content_type": "message/rfc822",
                        "size": len(nested_bytes),
                        "sha256": safe_sha256(nested_bytes),
                        "risk_score": nested_report.risk_score,
                        "verdict": nested_report.verdict,
                        "finding_count": len(nested_report.findings),
                        "top_findings": [f.title for f in nested_report.findings[:3]],
                        "skipped": False,
                    }
                )
            continue

        if part.is_multipart():
            try:
                payload = part.get_payload()
            except (ValueError, TypeError, AttributeError):
                payload = None
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
            continue

        try:
            disp = part.get_content_disposition()
        except (ValueError, TypeError, AttributeError):
            disp = None
        try:
            raw_fname = part.get_filename()
        except (ValueError, TypeError, AttributeError):
            raw_fname = None
        try:
            declared_charset = part.get_content_charset()
        except (ValueError, TypeError, AttributeError):
            declared_charset = None

        if _is_attachment_part(part, ctype, disp, raw_fname):
            raw_att_name = sanitize_display(raw_fname or "attachment.bin", max_len=2048)
            att_name = sanitize_display(raw_fname or "attachment.bin", max_len=160)
            try:
                att_bytes = part.get_payload(decode=True)
            except (ValueError, TypeError, AttributeError):
                att_bytes = None
            if att_bytes is None and (ctype == "message/rfc822" or raw_att_name.lower().endswith(".eml")):
                try:
                    raw_nested = part.get_payload()
                except (ValueError, TypeError, AttributeError):
                    raw_nested = None
                if isinstance(raw_nested, Message):
                    try:
                        att_bytes = raw_nested.as_bytes()
                    except (ValueError, TypeError, LookupError, OSError):
                        att_bytes = None
                elif isinstance(raw_nested, list) and raw_nested and isinstance(raw_nested[0], Message):
                    try:
                        att_bytes = raw_nested[0].as_bytes()
                    except (ValueError, TypeError, LookupError, OSError):
                        att_bytes = None
            if not isinstance(att_bytes, (bytes, bytearray)):
                warnings.append(f"Could not decode attachment '{att_name}'.")
                metadata["attachments"].append(
                    {
                        "filename": att_name,
                        "content_type": sanitize_display(ctype, max_len=80),
                        "size": 0,
                        "sha256": "",
                        "risk_score": 0,
                        "verdict": "SAFE",
                        "finding_count": 0,
                        "top_findings": [],
                        "skipped": True,
                    }
                )
                continue

            att_data = bytes(att_bytes)
            if len(att_data) > MAX_ATTACHMENT_BYTES:
                warnings.append(f"Attachment '{att_name}' exceeds 16 MiB limit; skipped deep scan.")
                findings.append(
                    _make_email_finding(
                        "attachment",
                        "HIGH",
                        28,
                        "Oversized attachment skipped (exceeds 16 MiB)",
                        f"{att_name} ({len(att_data)} bytes)",
                        "Very large attachments may be used to overwhelm scanners or evade inspection.",
                        "Do not open this unexpected oversized attachment.",
                        f"attachment:{att_name}",
                    )
                )
                metadata["attachments"].append(
                    {
                        "filename": att_name,
                        "content_type": sanitize_display(ctype, max_len=80),
                        "size": len(att_data),
                        "sha256": safe_sha256(att_data[:MAX_ATTACHMENT_BYTES]),
                        "risk_score": 28,
                        "verdict": "SUSPICIOUS",
                        "finding_count": 1,
                        "top_findings": ["Oversized attachment skipped"],
                        "skipped": True,
                    }
                )
                continue

            if total_att_bytes + len(att_data) > MAX_TOTAL_ATTACHMENT_BYTES:
                warnings.append(
                    f"Total attachment limit (24 MiB) reached; skipped '{att_name}'."
                )
                findings.append(
                    _make_email_finding(
                        "attachment",
                        "MEDIUM",
                        14,
                        "Total attachment size limit reached (24 MiB)",
                        f"{att_name} ({len(att_data)} bytes)",
                        "Emails containing excessive combined attachment data may attempt to exhaust analysis resources.",
                        "Review attachments carefully before opening.",
                        f"attachment:{att_name}",
                    )
                )
                metadata["attachments"].append(
                    {
                        "filename": att_name,
                        "content_type": sanitize_display(ctype, max_len=80),
                        "size": len(att_data),
                        "sha256": safe_sha256(att_data),
                        "risk_score": 14,
                        "verdict": "SAFE",
                        "finding_count": 1,
                        "top_findings": ["Total attachment limit reached"],
                        "skipped": True,
                    }
                )
                continue

            total_att_bytes += len(att_data)
            att_findings, att_summary = _auto_scan_attachment(
                att_data, raw_att_name, ctype, blocklist_path
            )
            att_summary["filename"] = att_name
            findings.extend(att_findings)
            if (ctype == "message/rfc822" or raw_att_name.lower().endswith(".eml")) and _depth + depth < MAX_MIME_DEPTH:
                nested_report = scan_email_bytes(
                    att_data,
                    filename=raw_att_name,
                    blocklist_path=blocklist_path,
                    _depth=_depth + depth + 1,
                )
                warnings.extend(nested_report.warnings[:20])
                nested_src = sanitize_display(f"attachment:{att_name}", max_len=160)
                for nf in nested_report.findings:
                    findings.append(
                        Finding(
                            id=nf.id,
                            category=nf.category,
                            severity=nf.severity,
                            score=nf.score,
                            title=nf.title,
                            evidence=nf.evidence,
                            explanation=nf.explanation,
                            recommendation=nf.recommendation,
                            source=nested_src,
                        )
                    )
                if nested_report.risk_score > att_summary["risk_score"]:
                    att_summary["risk_score"] = nested_report.risk_score
                    att_summary["verdict"] = nested_report.verdict
                att_summary["finding_count"] = max(
                    att_summary["finding_count"], len(nested_report.findings)
                )
                combined_titles = list(att_summary["top_findings"]) + [
                    f.title for f in nested_report.findings[:3]
                ]
                att_summary["top_findings"] = list(dict.fromkeys(combined_titles))[:3]
            metadata["attachments"].append(att_summary)
            continue

        # Handle nested message/rfc822 parts safely
        if ctype == "message/rfc822":
            try:
                nested = part.get_payload()
            except (ValueError, TypeError, AttributeError):
                nested = None
            if isinstance(nested, list):
                for child in reversed(nested):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
            elif isinstance(nested, Message):
                stack.append((nested, depth + 1))
            elif isinstance(nested, (bytes, bytearray)) and _depth < MAX_MIME_DEPTH:
                nested_report = scan_email_bytes(
                    bytes(nested),
                    filename="nested.eml",
                    blocklist_path=blocklist_path,
                    _depth=_depth + 1,
                )
                for nf in nested_report.findings:
                    findings.append(
                        Finding(
                            id=nf.id,
                            category=nf.category,
                            severity=nf.severity,
                            score=nf.score,
                            title=nf.title,
                            evidence=nf.evidence,
                            explanation=nf.explanation,
                            recommendation=nf.recommendation,
                            source="attachment:nested.eml",
                        )
                    )
            continue

        # Decode text/plain and text/html bodies
        if ctype in ("text/plain", "text/html"):
            try:
                body_bytes = part.get_payload(decode=True)
            except (ValueError, TypeError, AttributeError):
                body_bytes = None
            if isinstance(body_bytes, (bytes, bytearray)):
                cap = MAX_HTML_BODY_BYTES if ctype == "text/html" else MAX_TEXT_BODY_BYTES
                decoded, was_trunc = _safe_decode_bytes(bytes(body_bytes), declared_charset, cap)
                if was_trunc:
                    warnings.append(f"Large {ctype} body truncated to {cap} bytes for safe inspection.")
                if ctype == "text/html":
                    html_bodies.append(decoded)
                else:
                    plain_texts.append(decoded)

    metadata["mime_parts"] = min(part_count, MAX_MIME_PARTS)
    if mime_limit_hit:
        warnings.append(f"MIME part count exceeded cap ({MAX_MIME_PARTS}); stopped traversal.")
        findings.append(
            _make_email_finding(
                "email",
                "HIGH",
                28,
                "MIME structure exceeds safe part limit (possible MIME bomb)",
                f">{MAX_MIME_PARTS} MIME parts",
                "Deeply fragmented MIME messages are used to slow down or bypass email scanners.",
                "Do not open this suspicious email.",
                safe_name,
            )
        )
    if depth_limit_hit:
        warnings.append(f"MIME nesting depth exceeded cap ({MAX_MIME_DEPTH}).")
        findings.append(
            _make_email_finding(
                "email",
                "MEDIUM",
                14,
                "MIME nesting depth exceeds safe limit",
                f">{MAX_MIME_DEPTH} nested levels",
                "Excessively nested email parts can disguise malicious payloads from inspection tools.",
                "Treat this email with caution.",
                safe_name,
            )
        )

    # Parse HTML parts safely (zero regex backtracking)
    candidate_urls: list[str] = []
    seen_urls: set[str] = set()
    visible_html_texts: list[str] = []

    def _add_url(u: str) -> None:
        cleaned = (u or "").strip()
        if not cleaned or cleaned.startswith(("#", "mailto:", "cid:", "tel:")):
            return
        if cleaned not in seen_urls:
            seen_urls.add(cleaned)
            candidate_urls.append(cleaned)

    for html_doc in html_bodies:
        parser = _SafeEmailHTMLParser()
        try:
            parser.feed(html_doc)
            parser.close()
        except Exception:  # noqa: BLE001 - malformed HTML tolerance
            warnings.append("Malformed HTML encountered during email parsing.")

        if parser.truncated:
            warnings.append("HTML body exceeded safe tag/event cap; inspection truncated.")

        visible_html_texts.append(parser.get_visible_text())

        for href, link_text in parser.links:
            _add_url(href)
            _check_link_mismatch(href, link_text, findings)

        if parser.form_actions:
            findings.append(
                _make_email_finding(
                    "email",
                    "HIGH",
                    28,
                    "HTML email contains embedded form",
                    parser.form_actions[0] or "<form>",
                    "Embedded login or submission forms inside emails are strongly associated with credential phishing.",
                    "Never type passwords or personal information into a form inside an email.",
                    "html:form",
                )
            )
            for action in parser.form_actions:
                _add_url(action)

        if parser.has_script_tag:
            findings.append(
                _make_email_finding(
                    "email",
                    "HIGH",
                    28,
                    "HTML email contains <script> tag",
                    "<script>",
                    "Legitimate emails should never contain executable script tags.",
                    "Do not open this email in a browser or bypass mail-client protections.",
                    "html:script",
                )
            )

        if parser.has_iframe_tag:
            for iframe_src in parser.iframe_srcs:
                _add_url(iframe_src)
            findings.append(
                _make_email_finding(
                    "email",
                    "MEDIUM",
                    14,
                    "HTML email contains embedded <iframe>",
                    sanitize_display(parser.iframe_srcs[0], 120) if parser.iframe_srcs else "<iframe>",
                    "Iframes inside emails can attempt to load deceptive remote pages.",
                    "Avoid interacting with embedded frames in email.",
                    "html:iframe",
                )
            )

        for meta_refresh in parser.meta_refresh_urls:
            meta_url_m = re.search(r"(?i)\burl\s*=\s*['\"]?([^'\"\s;>]+)", meta_refresh)
            if meta_url_m:
                _add_url(meta_url_m.group(1))
            findings.append(
                _make_email_finding(
                    "email",
                    "MEDIUM",
                    14,
                    "HTML email uses meta-refresh redirect",
                    meta_refresh,
                    "Automatic redirects inside emails are uncommon and often hide malicious destinations.",
                    "Do not follow automatic email redirects.",
                    "html:meta",
                )
            )

        for reason, excerpt in parser.hidden_lures[:3]:
            findings.append(
                _make_email_finding(
                    "email",
                    "MEDIUM",
                    14,
                    f"Hidden text detected in HTML email ({reason})",
                    excerpt,
                    "Hidden zero-opacity, tiny-font, or invisible text is used to confuse spam filters and security tools.",
                    "Treat this email cautiously and verify the sender.",
                    "html:style",
                )
            )

    # Extract URLs from plain text and HTML visible text (bounded chunking past 512 KB!)
    combined_body = "\n".join(plain_texts + visible_html_texts)
    if len(combined_body) > 512_000:
        # Scan in overlapping 512 KB chunks up to MAX_TEXT_BODY_BYTES so trailing URLs aren't hidden by padding.
        scan_cap = min(len(combined_body), MAX_TEXT_BODY_BYTES)
        if len(combined_body) > MAX_TEXT_BODY_BYTES:
            warnings.append("Email body exceeded 2 MiB URL-scan cap; tail omitted.")
        pos = 0
        while pos < scan_cap and len(candidate_urls) < MAX_URLS:
            for extracted in extract_urls_from_text(combined_body[pos : pos + 512_000], max_urls=MAX_URLS):
                _add_url(extracted)
            pos += 510_000
    else:
        for extracted in extract_urls_from_text(combined_body, max_urls=MAX_URLS):
            _add_url(extracted)

    if len(candidate_urls) > MAX_URLS:
        warnings.append(
            f"Found {len(candidate_urls)} URLs; scanned first {MAX_URLS}."
        )
    urls_to_scan = candidate_urls[:MAX_URLS]

    url_summaries: list[dict[str, Any]] = []
    for u in urls_to_scan:
        u_findings, u_meta = scan_url(u, source="email-body")
        findings.extend(u_findings)
        url_summaries.append(
            {
                "url": u_meta.get("normalized_url") or sanitize_display(u, max_len=240),
                "host": u_meta.get("host", ""),
                "finding_count": len(u_findings),
                "max_severity": (
                    min(
                        u_findings,
                        key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(
                            x.severity, 9
                        ),
                    ).severity
                    if u_findings
                    else "INFO"
                ),
            }
        )
    metadata["urls"] = url_summaries

    # Social-engineering phrasing across Subject + visible body
    subject_text = metadata.get("subject", "")
    analysis_text = f"{subject_text}\n{combined_body}"[:MAX_TEXT_BODY_BYTES]
    for title, severity, score, pattern, explanation in _SOCIAL_ENG_GROUPS:
        match = pattern.search(analysis_text)
        if match:
            findings.append(
                _make_email_finding(
                    "email",
                    severity,
                    score,
                    title,
                    match.group(0),
                    explanation,
                    "Pause and verify the request directly through an official website or phone number.",
                    "body",
                )
            )

    return build_report(
        scan_type="email",
        target_name=safe_name,
        target_sha256=sha256_hex,
        target_size=len(raw),
        findings=findings,
        metadata=metadata,
        warnings=warnings,
    )


def scan_email_path(path: Path, *, blocklist_path: Path | None = None) -> ScanReport:
    """Read an .eml file safely under strict path/size caps and return a ScanReport."""
    data = read_regular_bytes(path, max_bytes=MAX_EMAIL_BYTES)
    return scan_email_bytes(data, filename=path.name, blocklist_path=blocklist_path)
