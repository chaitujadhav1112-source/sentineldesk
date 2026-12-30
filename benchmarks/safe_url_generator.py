"""Generate strictly inert RFC 2606 (.invalid) synthetic test URLs for SentinelDesk.

This helper NEVER creates live links, phishing pages, HTML/PHP templates, or
resolvable domains. Every emitted URL uses the reserved `.invalid` TLD so it
can be safely used in unit tests and defensive parser benchmarks.
"""

from __future__ import annotations

import argparse
import json
from urllib.parse import urlsplit

from sentineldesk.url_scanner import BRANDS

_INERT_TLD = ".invalid"
_PHP_ENDPOINTS = ("login.php", "signin.php", "verify.php", "auth.php", "otp.php", "pass.php", "ip.php", "post.php")
_LURE_PATHS = (
    "ig_followers",
    "ig_verify",
    "fb_security",
    "fb_messenger",
    "google_poll",
    "vk_poll",
    "free-nitro",
    "claim-reward",
    "security-check",
    "cryptocoinsniper",
)


def _require_invalid_host(url: str) -> None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if not host.endswith(_INERT_TLD):
        raise ValueError(f"Refusing non-RFC-2606 URL: {url}")


def generate_inert_test_urls(*, limit: int = 25) -> list[dict[str, str]]:
    """Return deterministic, non-resolvable synthetic test URLs (.invalid only)."""
    cap = max(1, min(int(limit), 200))
    samples: list[dict[str, str]] = []

    for idx, brand in enumerate(BRANDS):
        if len(samples) >= cap:
            break
        endpoint = _PHP_ENDPOINTS[idx % len(_PHP_ENDPOINTS)]
        pattern = idx % 3
        if pattern == 0:
            url = f"http://{brand}-verify{_INERT_TLD}/{endpoint}"
            kind = "brand_lookalike_php"
        elif pattern == 1:
            url = f"https://{brand}.com.security-check{_INERT_TLD}/login"
            kind = "subdomain_brand_spoof"
        else:
            lure = _LURE_PATHS[idx % len(_LURE_PATHS)]
            url = f"http://{brand}-portal{_INERT_TLD}/{lure}/{endpoint}"
            kind = "social_lure_php"
        _require_invalid_host(url)
        samples.append({"kind": kind, "brand": brand, "url": url})

    for lure in _LURE_PATHS:
        if len(samples) >= cap:
            break
        url = f"http://portal-test{_INERT_TLD}/{lure}/"
        _require_invalid_host(url)
        samples.append(
            {
                "kind": "lure_path_only",
                "brand": "generic",
                "url": url,
            }
        )

    return samples[:cap]


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit strictly inert RFC 2606 .invalid URLs for defensive testing.")
    parser.add_argument("--limit", type=int, default=25, help="Maximum number of synthetic URLs (1-200).")
    parser.add_argument("--json", action="store_true", help="Output as JSON array.")
    args = parser.parse_args()

    rows = generate_inert_test_urls(limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(f"{row['kind']:22s}  {row['url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
