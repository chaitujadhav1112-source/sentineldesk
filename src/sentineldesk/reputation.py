"""Strictly opt-in, SSRF-safe live URL reputation & redirect-chain inspector.

SentinelDesk stays 100% offline by default. Functions here are only called when
the user explicitly opts in via GUI checkbox/button or CLI --check-online flag.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import math
import socket
import ssl
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from sentineldesk.fs_safe import sanitize_display
from sentineldesk.models import Finding

MAX_REDIRECT_HOPS = 5
HTTP_TIMEOUT_SECONDS = 5.0
MAX_VT_RESPONSE_BYTES = 128 * 1024


def build_lookup_links(url: str) -> dict[str, str]:
    """Build safe read-only external reputation lookup URLs (never fetches)."""
    raw = str(url or "").strip()
    if not raw or len(raw) > 2048:
        return {}
    vt_id = base64.urlsafe_b64encode(raw.encode("utf-8", errors="replace")).decode("ascii").rstrip("=")
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        host = ""
    links = {
        "virustotal": f"https://www.virustotal.com/gui/url/{vt_id}",
        "urlscan": f"https://urlscan.io/search/#page.url%3A%22{quote(raw, safe='')}%22",
    }
    if host:
        links["urlscan_domain"] = f"https://urlscan.io/search/#domain%3A{quote(host, safe='')}"
    return links


def _is_public_ip(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if not ip.is_global:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and not _is_public_ip(str(ip.ipv4_mapped)):
            return False
        if ip.sixtofour is not None and not _is_public_ip(str(ip.sixtofour)):
            return False
        if ip.teredo is not None:
            server, client = ip.teredo
            if not _is_public_ip(str(server)) or not _is_public_ip(str(client)):
                return False
    return True


def _resolve_public_ip(host: str, port: int) -> str | None:
    """Resolve hostname to a strictly public IP (blocks SSRF to LAN/localhost/metadata)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    for info in infos:
        ip_str = info[4][0]
        if not _is_public_ip(ip_str):
            return None
    return infos[0][4][0]


def peek_redirect_chain(url: str, *, max_hops: int = MAX_REDIRECT_HOPS) -> tuple[list[str], list[Finding], list[str]]:
    """Follow up to max_hops HTTP/HTTPS HEAD redirects safely (SSRF-blocked, zero body read)."""
    safe_hops = max(0, min(int(max_hops) if not isinstance(max_hops, bool) else MAX_REDIRECT_HOPS, MAX_REDIRECT_HOPS))
    chain: list[str] = [url]
    findings: list[Finding] = []
    warnings: list[str] = []
    current = url
    ssl_ctx = ssl.create_default_context()

    for hop in range(safe_hops):
        try:
            parsed = urlsplit(current)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            warnings.append("Stopped redirect peek: malformed URL or invalid port.")
            break
        if scheme not in ("http", "https"):
            warnings.append(f"Stopped redirect peek at unsupported scheme '{sanitize_display(scheme, 20)}'.")
            break
        if not host:
            warnings.append("Stopped redirect peek: missing hostname.")
            break
        if port < 1 or port > 65535:
            warnings.append("Stopped redirect peek: invalid port.")
            break
        resolved_ip = _resolve_public_ip(host, port)
        if resolved_ip is None:
            warnings.append(f"Redirect peek blocked or DNS failed for '{sanitize_display(host, 80)}' (non-public IP or offline).")
            break

        raw_path = parsed.path or "/"
        raw_query = parsed.query
        if any(ch in raw_path or ch in raw_query for ch in "\r\n\x00"):
            warnings.append("Stopped redirect peek: unsafe control chars in redirect path.")
            break
        path = quote(raw_path, safe="/:@!$&'()*+,;=-._~%")
        if raw_query:
            path = f"{path}?{quote(raw_query, safe='/:@!$&()*+,;=-._~%?=')}"

        is_ip_literal = False
        try:
            ipaddress.ip_address(host)
            is_ip_literal = True
        except ValueError:
            pass
        host_header = f"[{host}]" if is_ip_literal and ":" in host else host
        if port not in (80, 443):
            host_header = f"{host_header}:{port}"

        raw_sock: socket.socket | None = None
        conn: http.client.HTTPConnection | None = None
        try:
            raw_sock = socket.create_connection((resolved_ip, port), timeout=HTTP_TIMEOUT_SECONDS)
            if scheme == "https":
                # Connect to resolved public IP directly (prevents DNS-rebinding SSRF),
                # preserving SNI + certificate verification for DNS hostnames (omit SNI for IP literals).
                tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=None if is_ip_literal else host)
                raw_sock = None  # Owned by tls_sock
                try:
                    conn = http.client.HTTPSConnection(host, port=port, timeout=HTTP_TIMEOUT_SECONDS, context=ssl_ctx)
                    conn.sock = tls_sock
                except BaseException:
                    tls_sock.close()
                    raise
            else:
                conn = http.client.HTTPConnection(host, port=port, timeout=HTTP_TIMEOUT_SECONDS)
                conn.sock = raw_sock
                raw_sock = None  # Owned by conn

            conn.putrequest("HEAD", path, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", "SentinelDesk-RedirectPeek/1.3")
            conn.putheader("Connection", "close")
            conn.endheaders()
            resp = conn.getresponse()
            status = int(resp.status)
            location = resp.getheader("Location")
            if status in (301, 302, 303, 307, 308) and location:
                next_url = urljoin(current, location.strip())
                if next_url in chain:
                    warnings.append("Redirect loop detected during live peek.")
                    break
                chain.append(next_url)
                current = next_url
                continue
            break
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, UnicodeError) as exc:
            warnings.append(f"Live HEAD peek stopped at hop {hop + 1} ({sanitize_display(type(exc).__name__, 40)}).")
            break
        finally:
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    if len(chain) > 1:
        start_host = (urlsplit(chain[0]).hostname or "").lower()
        end_host = (urlsplit(chain[-1]).hostname or "").lower()
        cross = start_host and end_host and start_host != end_host
        findings.append(
            Finding(
                id="",
                category="url",
                severity="MEDIUM" if cross else "LOW",
                score=18 if cross else 6,
                title=(
                    f"Link redirects to a different domain ({end_host})"
                    if cross
                    else f"Link performs {len(chain) - 1} redirect hop(s)"
                ),
                evidence=sanitize_display(" -> ".join(chain[:6]), 240),
                explanation=(
                    "Attackers commonly hide malicious destinations behind redirect hops so the first link looks harmless."
                ),
                recommendation="Check the final destination domain before opening this link in a browser.",
                source=f"live-peek:{end_host or start_host}",
            )
        )
    return chain, findings, warnings


def _reject_non_finite(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {val}")


def _check_finite_float(raw: str) -> float:
    f = float(raw)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite float: {raw}")
    return f


def check_virustotal_url(url: str, api_key: str) -> tuple[list[Finding], dict[str, Any], list[str]]:
    """Read-only VirusTotal API v3 lookup of an EXISTING URL report (never submits/uploads)."""
    key = (api_key or "").strip()
    if not key:
        return [], {}, []
    if any(ch in key for ch in "\r\n\x00"):
        return [], {}, ["Invalid VirusTotal API key characters."]
    if not url or len(url) > 2048:
        return [], {"vt_status": "invalid_url"}, ["URL length exceeds VirusTotal lookup limit."]

    vt_id = base64.urlsafe_b64encode(url.encode("utf-8", errors="replace")).decode("ascii").rstrip("=")
    ctx = ssl.create_default_context()
    conn: http.client.HTTPSConnection | None = None
    try:
        conn = http.client.HTTPSConnection("www.virustotal.com", port=443, timeout=HTTP_TIMEOUT_SECONDS + 1.0, context=ctx)
        conn.request(
            "GET",
            f"/api/v3/urls/{vt_id}",
            headers={"x-apikey": key, "Accept": "application/json", "User-Agent": "SentinelDesk/1.3"},
        )
        resp = conn.getresponse()
        if resp.status == 404:
            return [], {"vt_status": "not_found"}, ["VirusTotal has no prior report for this exact URL."]
        if resp.status == 401 or resp.status == 403:
            return [], {"vt_status": "auth_error"}, ["VirusTotal rejected the supplied API key (401/403)."]
        if resp.status != 200:
            return [], {"vt_status": f"http_{resp.status}"}, [f"VirusTotal returned HTTP {resp.status}."]

        raw = resp.read(MAX_VT_RESPONSE_BYTES + 1)
        if len(raw) > MAX_VT_RESPONSE_BYTES:
            return [], {"vt_status": "oversized"}, ["VirusTotal response exceeded safety cap."]
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite, parse_float=_check_finite_float)
        if not isinstance(data, dict):
            return [], {"vt_status": "malformed"}, ["Unexpected VirusTotal response schema."]
        d_obj = data.get("data")
        attrs = d_obj.get("attributes") if isinstance(d_obj, dict) else None
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
        if not isinstance(stats, dict):
            return [], {"vt_status": "malformed"}, ["Unexpected VirusTotal response schema."]

        def _nonneg_int(val: Any) -> int:
            return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else 0

        mal = _nonneg_int(stats.get("malicious", 0))
        sus = _nonneg_int(stats.get("suspicious", 0))
        harmless = _nonneg_int(stats.get("harmless", 0))
        undetected = _nonneg_int(stats.get("undetected", 0))

        meta = {
            "vt_status": "ok",
            "vt_malicious": mal,
            "vt_suspicious": sus,
            "vt_harmless": harmless,
            "vt_undetected": undetected,
        }
        findings: list[Finding] = []
        if mal >= 1:
            findings.append(
                Finding(
                    id="",
                    category="url",
                    severity="CRITICAL",
                    score=min(90, 45 + mal * 8),
                    title=f"VirusTotal flagged URL as malicious ({mal} engine(s))",
                    evidence=f"malicious={mal}, suspicious={sus}, harmless={harmless}, undetected={undetected}",
                    explanation="Multiple independent threat-intelligence engines on VirusTotal have already classified this URL as malicious.",
                    recommendation="Do NOT open this link. Block it and warn the sender/recipient if relevant.",
                    source="virustotal-api",
                )
            )
        elif sus >= 1:
            findings.append(
                Finding(
                    id="",
                    category="url",
                    severity="HIGH",
                    score=min(60, 28 + sus * 8),
                    title=f"VirusTotal flagged URL as suspicious ({sus} engine(s))",
                    evidence=f"malicious={mal}, suspicious={sus}, harmless={harmless}, undetected={undetected}",
                    explanation="Security vendors on VirusTotal consider this URL suspicious.",
                    recommendation="Avoid opening this link until verified through a trusted channel.",
                    source="virustotal-api",
                )
            )
        return findings, meta, []
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, TypeError, AttributeError, RecursionError, json.JSONDecodeError) as exc:
        return [], {"vt_status": "error"}, [f"VirusTotal lookup failed ({sanitize_display(type(exc).__name__, 40)})."]
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
