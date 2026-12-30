"""Offline static URL safety analyzer and defanged-link extractor (zero network access)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from sentineldesk.fs_safe import sanitize_display
from sentineldesk.models import Finding

MAX_URL_LENGTH = 2048
MAX_URLS_DEFAULT = 100
MAX_URLS_HARD_CAP = 500
MAX_TEXT_SCAN_CHARS = 512_000

# Linear ReDoS-free URL extractor for http(s), defanged hxxp(s), IDN, and fullwidth-dot links.
_EXTRACT_URL_RE = re.compile(
    r"(?i)\b(?:https?|hxxps?)(?:\[://\]|\[//\]|(?::|\[:\])(?://|\[//\]))[^\s<>\"'\\`]{1,2048}"
)
_IDNA_FULLWIDTH_DOTS: tuple[str, ...] = ("\u3002", "\uff0e", "\uff61")
_DEFANG_SCHEME_LOOKAHEAD = r"(?=(?:\[://\]|\[//\]|(?::|\[:\])(?://|\[//\])))"
_CTRL_OR_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u061c]"
)
_SCHEME_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+\-.]{0,31}):")
_DECIMAL_OR_OCT_OR_HEX_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SENSITIVE_KEYWORD_RE = re.compile(
    r"(?i)(?:login|log-in|signin|sign-in|verify|verification|account|password|passwd|"
    r"credential|auth|secure|update|banking|wallet|reset|confirm|billing|unlock|suspend|webmail)"
)
_PERCENT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TRAILING_PUNCT = ".,;:!?'\"`>}"
_TRACKING_PATH_RE = re.compile(r"^/(?:t|r|l|go|s|c|u|click|track|redirect|link|share|msg|dl|d|v)/([A-Za-z0-9_-]{6,64})(?:/|$)")

# Ephemeral anonymous tunnel providers heavily abused for throwaway phishing & C2 demos.
EPHEMERAL_TUNNEL_DOMAINS: frozenset[str] = frozenset(
    {
        "trycloudflare.com",
        "ngrok.io",
        "ngrok-free.app",
        "ngrok.app",
        "ngrok.dev",
        "loca.lt",
        "localtunnel.me",
        "serveo.net",
        "localhost.run",
        "pinggy.link",
        "pinggy.io",
        "bore.pub",
        "zrok.io",
        "telebit.io",
        "expose.sh",
        "pagekite.me",
        "tryretool.com",
        "tunnelto.dev",
        "localhost.so",
    }
)

# Free dynamic DNS & shared cloud hosting (legitimate for apps, also widely abused for phishing).
FREE_HOSTING_AND_DDNS_DOMAINS: frozenset[str] = frozenset(
    {
        "duckdns.org",
        "no-ip.org",
        "no-ip.biz",
        "ddns.net",
        "hopto.org",
        "zapto.org",
        "sytes.net",
        "myftp.org",
        "serveftp.com",
        "dynu.com",
        "freeddns.org",
        "workers.dev",
        "pages.dev",
        "web.app",
        "firebaseapp.com",
        "sites.google.com",
        "weebly.com",
        "wixsite.com",
        "blogspot.com",
        "vercel.app",
        "netlify.app",
        "onrender.com",
        "glitch.me",
        "github.io",
        "r2.dev",
        "ipfs.io",
        "storage.googleapis.com",
        "blob.core.windows.net",
        "s3.amazonaws.com",
        "tilda.ws",
    }
)

_HOST_THREAT_KEYWORDS: frozenset[str] = frozenset(
    {
        "adware", "malware", "ransom", "ransomware", "trojan", "spyware",
        "stealer", "keylogger", "phish", "phishing", "drainer", "crack",
        "keygen", "warez", "dropper", "loader", "payload", "botnet", "exploit",
        "rootkit", "cryptojack", "rat",
    }
)
_HOST_LURE_KEYWORDS: frozenset[str] = frozenset(
    {
        "airdrop", "kyc", "claim", "prize", "winner", "refund", "giveaway",
        "urgent", "suspended", "locked", "otp", "cvv", "seedphrase", "webmail",
        "login-verify", "verify-account", "secure-update", "billing-alert",
    }
)


def _str_entropy(text: str) -> float:
    if not text:
        return 0.0
    from collections import Counter
    import math
    n = len(text)
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

DANGEROUS_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "file", "vbscript", "blob", "ms-msdt", "search-ms"}
)
UNUSUAL_SCHEMES: frozenset[str] = frozenset({"ftp", "ftps", "telnet", "gopher", "ws", "wss"})

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "rb.gy",
        "ow.ly",
        "goo.gl",
        "shorturl.at",
        "cutt.ly",
        "buff.ly",
        "tiny.cc",
        "rebrand.ly",
        "s.id",
        "lnkd.in",
        "t.ly",
        "v.gd",
        "trib.al",
        "short.io",
        "bl.ink",
    }
)

RISKY_TLDS: frozenset[str] = frozenset(
    {
        "zip",
        "mov",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "work",
        "loan",
        "buzz",
        "rest",
        "quest",
        "icu",
        "cam",
        "cfd",
        "sbs",
        "cyou",
        "support",
    }
)

BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.me", "paypalobjects.com", "paypal.co.uk", "paypal.in"}),
    "bradesco": frozenset({"bradesco.com.br", "banco.bradesco", "bradescoseguros.com.br"}),
    "livelo": frozenset({"livelo.com.br"}),
    "itau": frozenset({"itau.com.br"}),
    "santander": frozenset({"santander.com", "santander.com.br", "santander.co.uk"}),
    "nubank": frozenset({"nubank.com.br", "nu.com.br"}),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "azure.com",
            "sharepoint.com",
            "windows.net",
            "msn.com",
            "skype.com",
        }
    ),
    "google": frozenset(
        {
            "google.com",
            "google.co.in",
            "google.co.uk",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "gmail.com",
            "youtube.com",
            "youtu.be",
            "g.co",
        }
    ),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.in",
            "amazon.co.uk",
            "amazon.de",
            "amazon.ca",
            "amazon.com.au",
            "amazonaws.com",
            "aws.amazon.com",
            "primevideo.com",
            "amzn.to",
        }
    ),
    "apple": frozenset({"apple.com", "icloud.com", "me.com", "mac.com", "itunes.com", "apple.co"}),
    "netflix": frozenset({"netflix.com", "nflxext.com", "nflximg.net"}),
    "github": frozenset({"github.com", "github.io", "githubusercontent.com", "githubassets.com", "git.io"}),
    "linkedin": frozenset({"linkedin.com", "licdn.com", "lnkd.in"}),
    "sbi": frozenset({"onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "yonosbi.sbi"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfcbank.net", "hdfc.com"}),
    "icici": frozenset({"icicibank.com", "icicibank.co.in", "icicigroup.com"}),
    "instagram": frozenset({"instagram.com", "cdninstagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "whatsapp.net", "wa.me"}),
    "dropbox": frozenset({"dropbox.com", "dropboxusercontent.com", "db.tt"}),
    "adobe": frozenset({"adobe.com", "adobe.io", "acrobat.com", "adobelogin.com"}),
    "facebook": frozenset({"facebook.com", "fb.com", "fbcdn.net", "messenger.com", "meta.com"}),
    "twitter": frozenset({"twitter.com", "x.com", "twimg.com", "t.co"}),
    "snapchat": frozenset({"snapchat.com", "snap.com"}),
    "spotify": frozenset({"spotify.com", "scdn.co", "spoti.fi"}),
    "steam": frozenset({"steampowered.com", "steamcommunity.com", "steamstatic.com"}),
    "twitch": frozenset({"twitch.tv", "jtvnw.net"}),
    "reddit": frozenset({"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"}),
    "pinterest": frozenset({"pinterest.com", "pinimg.com", "pin.it"}),
    "ebay": frozenset({"ebay.com", "ebay.in", "ebay.co.uk", "ebay.de", "ebay.com.au", "ebay.ca", "ebay.fr", "ebay.it", "ebaystatic.com"}),
    "yahoo": frozenset({"yahoo.com", "yahoo.co.in", "yahoo.co.uk", "yimg.com"}),
    "yandex": frozenset({"yandex.com", "yandex.ru", "ya.ru"}),
    "protonmail": frozenset({"protonmail.com", "proton.me", "pm.me"}),
    "wordpress": frozenset({"wordpress.com", "wordpress.org", "wp.com"}),
    "stackoverflow": frozenset({"stackoverflow.com", "stackexchange.com", "sstatic.net"}),
    "playstation": frozenset({"playstation.com", "sony.com", "sonyentertainmentnetwork.com"}),
    "xbox": frozenset({"xbox.com", "microsoft.com", "live.com"}),
    "origin": frozenset({"origin.com", "ea.com"}),
    "deviantart": frozenset({"deviantart.com", "wixmp.com"}),
    "badoo": frozenset({"badoo.com"}),
    "discord": frozenset({"discord.com", "discordapp.com", "discord.gg"}),
}

_PHISH_KIT_PATH_RE = re.compile(
    r"(?i)/(?:login|signin|sign-in|log-in|auth|verify|post|capture|otp|submit|ip|pass|cred|secure|login2)\.php(?:[/?#]|$)"
)
_SOCIAL_LURE_PATH_RE = re.compile(
    r"(?i)(?:/|_|-|\.)(ig[-_]?followers|ig[-_]?verify|fb[-_]?security|fb[-_]?messenger|free[-_]?followers|"
    r"blue[-_]?tick|verify[-_]?badge|security[-_]?check|account[-_]?verify|"
    r"google[-_]?poll|vk[-_]?poll|vote[-_]?poll|claim[-_]?reward|free[-_]?nitro|cryptocoinsniper)(?:[/?#._-]|$)"
)
_NO_FUZZY_BRANDS: frozenset[str] = frozenset(
    {"steam", "twitch", "reddit", "origin", "ebay", "yahoo", "badoo", "xbox", "apple", "adobe"}
)
_CONTEXT_REQUIRED_BRANDS: frozenset[str] = frozenset({"origin", "steam"})
_BRAND_CONTEXT_RE = re.compile(
    r"(?i)(?:login|signin|sign-in|log-in|verify|auth|account|secure|security|support|"
    r"billing|wallet|store|community|games|reward|claim|gift|free|pass|otp|update|password|\.php\b)"
)
_UGC_OFFICIAL_DOMAINS: frozenset[str] = frozenset(
    {
        "github.io",
        "githubusercontent.com",
        "dropboxusercontent.com",
        "wordpress.com",
        "wordpress.org",
        "wp.com",
        "blob.core.windows.net",
        "web.core.windows.net",
        "windows.net",
        "s3.amazonaws.com",
        "amazonaws.com",
        "storage.googleapis.com",
        "googleapis.com",
        "googleusercontent.com",
        "sites.google.com",
    }
)

BRANDS: tuple[str, ...] = tuple(BRAND_OFFICIAL_DOMAINS.keys())

_MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "co.in", "net.in", "org.in", "gov.in", "ac.in",
        "com.au", "net.au", "org.au",
        "co.jp", "co.nz", "com.br", "co.za",
        "com.mx", "com.cn", "com.sg", "com.ar", "com.tr",
        "co.kr", "co.id", "com.hk", "com.tw", "com.pl",
        "co.th", "com.my", "com.ph", "com.vn", "com.eg",
        "com.pk", "com.ng", "co.ke", "com.co", "com.pe",
    }
)

REDIRECT_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "redir",
        "next",
        "return",
        "return_to",
        "returnurl",
        "url",
        "goto",
        "target",
        "dest",
        "destination",
        "continue",
        "callback",
        "out",
    }
)

SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "auth",
        "login",
        "session",
        "sessionid",
        "password",
        "passwd",
        "pwd",
        "otp",
        "pin",
    }
)

HIGH_RISK_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".lnk",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".msi",
        ".msp",
        ".dll",
        ".cpl",
        ".jar",
        ".pif",
        ".reg",
        ".com",
    }
)

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip", ".rar", ".7z", ".cab", ".gz", ".tar"})

DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".csv"}
)

# Common Cyrillic / Greek confusable homoglyphs mapped to ASCII Latin equivalents.
_HOMOGLYPH_MAP: dict[int, str] = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic e
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic r (looks like p)
        "\u0441": "c",  # Cyrillic s (looks like c)
        "\u0443": "y",  # Cyrillic u (looks like y)
        "\u0445": "x",  # Cyrillic kh (looks like x)
        "\u0456": "i",  # Cyrillic i
        "\u0455": "s",  # Cyrillic dze (looks like s)
        "\u0458": "j",  # Cyrillic je
        "\u04bb": "h",  # Cyrillic shha
        "\u0410": "a",  # Cyrillic A
        "\u0412": "b",  # Cyrillic B
        "\u0415": "e",  # Cyrillic E
        "\u041a": "k",  # Cyrillic K
        "\u041c": "m",  # Cyrillic M
        "\u041d": "h",  # Cyrillic H
        "\u041e": "o",  # Cyrillic O
        "\u0420": "p",  # Cyrillic P
        "\u0421": "c",  # Cyrillic C
        "\u0422": "t",  # Cyrillic T
        "\u0425": "x",  # Cyrillic X
        "\u03b1": "a",  # Greek alpha
        "\u03b5": "e",  # Greek epsilon
        "\u03b9": "i",  # Greek iota
        "\u03bf": "o",  # Greek omicron
        "\u03c1": "p",  # Greek rho
        "\u03c5": "u",  # Greek upsilon
        "\u03c7": "x",  # Greek chi
        "\u0391": "a",  # Greek Alpha
        "\u0392": "b",  # Greek Beta
        "\u0395": "e",  # Greek Epsilon
        "\u0397": "h",  # Greek Eta
        "\u0399": "i",  # Greek Iota
        "\u039a": "k",  # Greek Kappa
        "\u039c": "m",  # Greek Mu
        "\u039d": "n",  # Greek Nu
        "\u039f": "o",  # Greek Omicron
        "\u03a1": "p",  # Greek Rho
        "\u03a4": "t",  # Greek Tau
        "\u03a7": "x",  # Greek Chi
        "\u0261": "g",  # Latin script g
        "\u04cf": "l",  # Cyrillic palochka
    }
)


def _unquote_multi(value: str, rounds: int = 3) -> str:
    """Decode percent-encoding up to `rounds` times to catch double/triple encoding."""
    cur = value
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _normalize_defanged(raw: str) -> tuple[str, bool]:
    """Convert common defanged URL syntax back to parseable form without touching the network."""
    text = raw
    defanged = False

    replaced = re.sub(rf"(?i)^hxxps{_DEFANG_SCHEME_LOOKAHEAD}", "https", text)
    if replaced != text:
        defanged = True
        text = replaced
    replaced = re.sub(rf"(?i)^hxxp{_DEFANG_SCHEME_LOOKAHEAD}", "http", text)
    if replaced != text:
        defanged = True
        text = replaced

    for needle, repl in (("[://]", "://"), ("[:][//]", "://"), ("[:]", ":"), ("[//]", "://"), ("[.]", "."), ("(.)", ".")):
        if needle in text:
            defanged = True
            if needle == "[//]" and "://" in text.replace("[//]", "://", 1):
                text = text.replace("[//]", "//")
            else:
                text = text.replace(needle, repl)

    return text, defanged


def _strip_trailing_url_punct(candidate: str) -> str:
    url = candidate
    while url:
        last = url[-1]
        if last in _TRAILING_PUNCT:
            url = url[:-1]
            continue
        if last == ")" and url.count(")") > url.count("("):
            url = url[:-1]
            continue
        if last == "]" and url.count("]") > url.count("["):
            url = url[:-1]
            continue
        break
    return url


def extract_urls_from_text(text: str, max_urls: int = MAX_URLS_DEFAULT) -> list[str]:
    """Extract unique http(s) and defanged hxxp(s) URLs using a linear ReDoS-free regex."""
    if not isinstance(text, str) or not text:
        return []
    if isinstance(max_urls, bool) or not isinstance(max_urls, int):
        limit = MAX_URLS_DEFAULT
    else:
        limit = max(0, min(max_urls, MAX_URLS_HARD_CAP))
    if limit == 0:
        return []

    bounded_text = text[:MAX_TEXT_SCAN_CHARS]
    found: list[str] = []
    seen: set[str] = set()

    for match in _EXTRACT_URL_RE.finditer(bounded_text):
        raw = _strip_trailing_url_punct(match.group(0))
        if not raw or len(raw) > MAX_URL_LENGTH:
            raw = raw[:MAX_URL_LENGTH]
        if not raw or raw in seen:
            continue
        seen.add(raw)
        found.append(raw)
        if len(found) >= limit:
            break

    return found


def _registrable_domain(host: str) -> str:
    labels = [lbl for lbl in host.lower().strip(".").split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    tail2 = ".".join(labels[-2:])
    if tail2 in _MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def _is_official_brand_domain(brand: str, host: str) -> bool:
    reg = _registrable_domain(host)
    official = BRAND_OFFICIAL_DOMAINS.get(brand, frozenset())
    host_l = host.lower().strip(".")
    # Multi-tenant cloud/UGC hosts are attacker-controllable: don't let them suppress spoofing of
    # other brands (e.g. amazon-verify.s3.amazonaws.com), while allowing a platform's own domain
    # (e.g. user.github.io is not a "github" lookalike; /login.php is still checked independently).
    _PLATFORM_OWN_UGC = {
        "github": frozenset({"github.io"}),
        "wordpress": frozenset({"wordpress.com", "wordpress.org", "wp.com"}),
    }
    if any(host_l == ugc or host_l.endswith("." + ugc) for ugc in _UGC_OFFICIAL_DOMAINS):
        own_ugcs = _PLATFORM_OWN_UGC.get(brand, frozenset())
        return any(host_l == d or host_l.endswith("." + d) for d in own_ugcs)
    for dom in official:
        if reg == dom or host_l == dom or host_l.endswith("." + dom):
            return True
    return False


def _levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Levenshtein distance returning max_dist + 1 if exceeded."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    if len(a) > len(b):
        a, b = b, a
    prev = list(range(len(a) + 1))
    for j, cb in enumerate(b, start=1):
        curr = [j]
        row_min = j
        for i, ca in enumerate(a, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost)
            curr.append(val)
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _fold_confusables(token: str) -> list[str]:
    """Produce normalized ASCII variants covering fullwidth, Cyrillic/Greek, and leet substitutions."""
    nfkc = unicodedata.normalize("NFKC", token)
    base = nfkc.lower().translate(_HOMOGLYPH_MAP)
    leet_i = (
        base.replace("0", "o")
        .replace("1", "i")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )
    leet_l = leet_i.replace("1", "l")
    base_l = (
        base.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )
    variants = []
    for v in (base, leet_i, leet_l, base_l):
        if v not in variants:
            variants.append(v)
    return variants


def _detect_ip_kind(host: str) -> str | None:
    """Detect standard IPv4/IPv6 or obfuscated hex/octal/decimal/short IPv4 hostnames."""
    cleaned = host.strip("[]").rstrip(".")
    if not cleaned:
        return None

    try:
        ip = ipaddress.ip_address(cleaned)
        return "IPv4" if ip.version == 4 else "IPv6"
    except ValueError:
        pass

    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4 and all(_DECIMAL_OR_OCT_OR_HEX_RE.match(p) for p in parts):
        parsed_vals: list[int] = []
        used_obfuscation = len(parts) < 4
        for p in parts:
            pl = p.lower()
            try:
                if pl.startswith("0x"):
                    val = int(pl, 16)
                    used_obfuscation = True
                elif len(pl) > 1 and pl.startswith("0"):
                    val = int(pl, 8)
                    used_obfuscation = True
                else:
                    val = int(pl, 10)
            except ValueError:
                return None
            parsed_vals.append(val)

        if len(parsed_vals) == 1:
            if 0 <= parsed_vals[0] <= 0xFFFFFFFF:
                return "decimal/hex IPv4"
            return None
        if all(0 <= v <= 255 for v in parsed_vals[:-1]) and 0 <= parsed_vals[-1] <= (
            (1 << (8 * (5 - len(parsed_vals)))) - 1
        ):
            return "obfuscated IPv4" if used_obfuscation else "IPv4"

    return None


def _detect_confusable_scripts(host: str) -> list[str]:
    scripts: set[str] = set()
    for ch in host:
        code = ord(ch)
        if 0x0400 <= code <= 0x04FF:
            scripts.add("Cyrillic")
        elif 0x0370 <= code <= 0x03FF:
            scripts.add("Greek")
        elif 0x0530 <= code <= 0x058F:
            scripts.add("Armenian")
        elif 0x13A0 <= code <= 0x13FF:
            scripts.add("Cherokee")
        elif 0xFF21 <= code <= 0xFF5A:
            scripts.add("Fullwidth")
        elif ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            scripts.add("Latin")
    return sorted(scripts)


def _brand_checks(host: str, *, context_text: str = "") -> tuple[str | None, str | None, str | None]:
    """Return (kind, brand, matched_token) if host spoofs a curated brand."""
    labels = [lbl for lbl in host.lower().strip(".").split(".") if lbl]
    if len(labels) < 2:
        return None, None, None

    reg = _registrable_domain(host)
    reg_label_count = len(reg.split("."))
    sub_labels = labels[:-reg_label_count]
    sld = labels[-reg_label_count]
    has_auth_context = bool(_BRAND_CONTEXT_RE.search(f"{host} {context_text}"))

    # 1. Brand appearing explicitly or concatenated inside subdomains (e.g. paypal.com.evil.invalid, paypalsupport.evil.invalid)
    for brand in BRANDS:
        if _is_official_brand_domain(brand, host):
            continue
        for idx, sub in enumerate(sub_labels):
            next_is_tld = idx + 1 < len(sub_labels) and sub_labels[idx + 1] in (
                "com", "net", "org", "in", "co", "io", "me", "tv", "gg", "ru",
            )
            tokens = [t for t in _TOKEN_SPLIT_RE.split(unicodedata.normalize("NFKC", sub).lower()) if t]
            for tok in tokens:
                for folded in _fold_confusables(tok):
                    if folded == brand:
                        if brand in _CONTEXT_REQUIRED_BRANDS and not (has_auth_context or next_is_tld):
                            continue
                        return "subdomain", brand, sub
                    if len(brand) >= 5 and brand in folded:
                        if brand in _CONTEXT_REQUIRED_BRANDS and not has_auth_context:
                            continue
                        if brand == "apple" and folded in ("pineapple", "grapple", "dapple", "snapple"):
                            continue
                        return "subdomain", brand, sub

    # 2. Lookalike or brand-in-SLD (e.g. paypa1-verify.invalid, micros0ft.invalid)
    sld_tokens = [t for t in _TOKEN_SPLIT_RE.split(unicodedata.normalize("NFKC", sld).lower()) if t]
    for brand in BRANDS:
        if _is_official_brand_domain(brand, host):
            continue

        # Exact, homoglyph-folded, or concatenated brand inside SLD (e.g., paypa1-verify, evilpaypal)
        for tok in sld_tokens:
            for folded in _fold_confusables(tok):
                if folded == brand:
                    if tok == brand and sld == brand:
                        # Different TLD from official domain (e.g. paypal.invalid / paypal.xyz)
                        return "lookalike", brand, sld
                    if brand in _CONTEXT_REQUIRED_BRANDS and not (has_auth_context or tok != brand):
                        continue
                    return "sld_token", brand, tok
                if len(brand) >= 4 and brand in folded:
                    if brand in _CONTEXT_REQUIRED_BRANDS and not has_auth_context:
                        continue
                    if brand == "apple" and folded in ("pineapple", "grapple", "dapple", "snapple"):
                        continue
                    if brand == "ebay" and folded in ("thebay", "eastbay", "montegobay", "hudsonbay", "tampabay", "greenbay"):
                        continue
                    return "sld_token", brand, tok

        # Edit-distance lookalike check (skip short/common English-word brands to avoid noisy FPs)
        if brand in _NO_FUZZY_BRANDS:
            continue
        if len(brand) >= 8:
            max_dist = 2
        elif len(brand) >= 5:
            max_dist = 1
        else:
            # Skip fuzzy edit-distance on <=4-letter brands (e.g. sbi, ebay) to prevent noisy FPs.
            continue

        for tok in sld_tokens:
            if len(tok) < 3:
                continue
            for folded in _fold_confusables(tok):
                if folded == brand:
                    return "lookalike", brand, tok
                dist = _levenshtein(folded, brand, max_dist=max_dist)
                if 1 <= dist <= max_dist:
                    # Avoid tiny unrelated matches like 'aple' vs 'apple' if length ratio is fine.
                    if abs(len(folded) - len(brand)) <= max_dist:
                        return "lookalike", brand, tok

    return None, None, None


def _extract_extension_findings(path_text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    decoded_path = _unquote_multi(path_text, rounds=3)
    segment = decoded_path.rsplit("/", 1)[-1].strip()
    if not segment or "." not in segment:
        return findings

    lower_seg = segment.lower().rstrip(" .")
    dot_parts = lower_seg.split(".")
    if len(dot_parts) < 2:
        return findings

    ext = "." + dot_parts[-1]
    prev_ext = "." + dot_parts[-2] if len(dot_parts) >= 3 else ""

    if ext in HIGH_RISK_EXTENSIONS and prev_ext in DECOY_EXTENSIONS:
        findings.append(
            Finding(
                id="SD-0000",
                category="url",
                severity="HIGH",
                score=28,
                title="URL points to deceptive double-extension file",
                evidence=sanitize_display(segment, max_len=240),
                explanation=(
                    "The link appears to download an executable or script disguised behind a "
                    f"document extension ({prev_ext}{ext})."
                ),
                recommendation="Do not download or open this file.",
                source=source,
            )
        )
    elif ext in HIGH_RISK_EXTENSIONS:
        findings.append(
            Finding(
                id="SD-0000",
                category="url",
                severity="HIGH",
                score=28,
                title=f"URL links directly to risky file type ({ext})",
                evidence=sanitize_display(segment, max_len=240),
                explanation=(
                    f"Downloading and opening a {ext} file from an untrusted link can run "
                    "malicious code on your computer."
                ),
                recommendation="Do not download or run this file unless verified from an official source.",
                source=source,
            )
        )
    elif ext in ARCHIVE_EXTENSIONS:
        findings.append(
            Finding(
                id="SD-0000",
                category="url",
                severity="MEDIUM",
                score=14,
                title=f"URL links directly to archive download ({ext})",
                evidence=sanitize_display(segment, max_len=240),
                explanation=(
                    f"Attackers frequently distribute malware inside {ext} archives to bypass "
                    "simple attachment filters."
                ),
                recommendation="Verify the sender before downloading or extracting this archive.",
                source=source,
            )
        )
    return findings


def _make_finding(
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
        category="url",
        severity=severity,
        score=score,
        title=title,
        evidence=sanitize_display(evidence, max_len=240),
        explanation=explanation,
        recommendation=recommendation,
        source=sanitize_display(source, max_len=160),
    )


def scan_url(url: str, *, source: str = "url") -> tuple[list[Finding], dict[str, Any]]:
    """Perform strictly offline static phishing/safety analysis on a single URL string."""
    findings: list[Finding] = []
    safe_source = sanitize_display(str(source or "url"), max_len=160)

    if not isinstance(url, str) or not url.strip():
        findings.append(
            _make_finding(
                "LOW",
                5,
                "Empty or invalid URL input",
                str(url)[:80],
                "The URL string was empty or not valid text.",
                "Double-check the link before proceeding.",
                safe_source,
            )
        )
        return findings, {
            "raw_url": "",
            "normalized_url": "",
            "scheme": "",
            "host": "",
            "decoded_host": "",
            "port": None,
            "path": "",
            "has_userinfo": False,
            "is_ip_host": False,
            "is_punycode": False,
            "is_shortener": False,
            "is_defanged": False,
            "tld": "",
            "label_count": 0,
            "query_keys": [],
        }

    raw_url = url
    if len(raw_url) > MAX_URL_LENGTH:
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                "Excessively long URL",
                f"Length {len(raw_url)} chars (limit {MAX_URL_LENGTH})",
                "Overly long URLs are often used to hide the true destination or overwhelm inspection tools.",
                "Do not click this link; navigate directly to the site instead.",
                safe_source,
            )
        )
        working = raw_url[:MAX_URL_LENGTH]
    else:
        working = raw_url

    if _CTRL_OR_BIDI_RE.search(working):
        findings.append(
            _make_finding(
                "HIGH",
                28,
                "URL contains hidden control or bidi characters",
                repr(working[:120]),
                "Invisible control, zero-width, or bidirectional override characters can disguise where a link leads.",
                "Do not click or copy-paste this obfuscated link.",
                safe_source,
            )
        )

    cleaned = _CTRL_OR_BIDI_RE.sub("", working).strip()
    normalized, is_defanged = _normalize_defanged(cleaned)

    # Check scheme BEFORE full parsing so tricks like java\tscript: are caught immediately.
    scheme_match = _SCHEME_PREFIX_RE.match(normalized)
    raw_scheme = scheme_match.group(1).lower() if scheme_match else ""

    metadata: dict[str, Any] = {
        "raw_url": sanitize_display(raw_url, max_len=240),
        "normalized_url": sanitize_display(normalized, max_len=240),
        "scheme": raw_scheme,
        "host": "",
        "decoded_host": "",
        "port": None,
        "path": "",
        "has_userinfo": False,
        "is_ip_host": False,
        "is_punycode": False,
        "is_shortener": False,
        "is_defanged": is_defanged,
        "tld": "",
        "label_count": 0,
        "query_keys": [],
    }

    if raw_scheme in DANGEROUS_SCHEMES:
        findings.append(
            _make_finding(
                "HIGH",
                36,
                f"Dangerous URL scheme ({raw_scheme}:)",
                normalized,
                f"Links using the '{raw_scheme}:' scheme can execute scripts, embed deceptive content, or access local files instead of opening a normal website.",
                "Never open this link.",
                safe_source,
            )
        )
        return findings, metadata

    if raw_scheme in UNUSUAL_SCHEMES:
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                f"Unusual non-web URL scheme ({raw_scheme}:)",
                normalized,
                f"The '{raw_scheme}:' scheme is uncommon in everyday emails and may bypass normal browser protections.",
                "Verify why this non-HTTP link was sent before opening it.",
                safe_source,
            )
        )

    # Normalize fullwidth/ideographic dots in authority (e.g. paypal\u3002com\u3002evil.invalid)
    if any(dot in normalized for dot in _IDNA_FULLWIDTH_DOTS):
        findings.append(
            _make_finding(
                "HIGH",
                28,
                "URL uses fullwidth or ideographic dot separator",
                normalized,
                "Alternative Unicode dots (such as '。' or '．') can spoof domain boundaries and bypass simple filters.",
                "Do not click this obfuscated link.",
                safe_source,
            )
        )
        for dot in _IDNA_FULLWIDTH_DOTS:
            normalized = normalized.replace(dot, ".")

    has_authority_backslash = False
    pre_backslash_host = ""
    if "\\" in normalized:
        # Backslash in URL authority (including scheme:/\ or scheme:\\) causes browser parser confusion.
        if re.match(r"(?i)^[a-z][a-z0-9+\-.]{0,31}:[/\\]{1,2}", normalized):
            after_scheme = re.sub(r"(?i)^[a-z][a-z0-9+\-.]{0,31}:[/\\]{1,2}", "", normalized, count=1)
        else:
            after_scheme = normalized.split("://", 1)[-1]
        authority_probe = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
        if "\\" in authority_probe:
            has_authority_backslash = True
            pre_bs = authority_probe.split("\\", 1)[0]
            if "@" in pre_bs:
                pre_bs = pre_bs.rsplit("@", 1)[-1]
            pre_backslash_host = pre_bs.split(":", 1)[0].strip().lower().rstrip(".")
            findings.append(
                _make_finding(
                    "HIGH",
                    28,
                    "Backslash in URL host authority",
                    normalized,
                    "Backslashes inside a URL host can trick humans or parsers into trusting the wrong domain.",
                    "Do not open this link.",
                    safe_source,
                )
            )
            # Normalize leading scheme:/\ or scheme:\\ so downstream checks analyze the pre-backslash host.
            normalized = re.sub(r"(?i)^([a-z][a-z0-9+\-.]{0,31}):[/\\]{2}", r"\1://", normalized, count=1)

    parse_target = normalized
    if not raw_scheme:
        parse_target = "http://" + normalized.lstrip("/")

    try:
        parsed = urlsplit(parse_target)
        explicit_port = parsed.port
    except ValueError:
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                "Malformed URL structure",
                normalized,
                "The URL could not be cleanly parsed, which may indicate intentional obfuscation.",
                "Avoid opening malformed links.",
                safe_source,
            )
        )
        return findings, metadata

    scheme = parsed.scheme.lower() if raw_scheme else ""
    metadata["scheme"] = scheme
    metadata["port"] = explicit_port
    metadata["path"] = sanitize_display(parsed.path, max_len=160)

    if not parsed.netloc:
        if raw_scheme in ("http", "https"):
            findings.append(
                _make_finding(
                    "MEDIUM",
                    14,
                    "Malformed HTTP/HTTPS URL missing valid authority",
                    normalized,
                    "An HTTP/HTTPS link without a proper '://' hostname authority (such as 'http:evil.invalid' or 'https:///evil.invalid') may exploit parser quirks.",
                    "Do not open malformed links.",
                    safe_source,
                )
            )
        else:
            findings.append(
                _make_finding(
                    "MEDIUM",
                    14,
                    "Non-standard or schemeless URL",
                    normalized,
                    "This string does not contain a normal web host.",
                    "Confirm the full official web address before visiting.",
                    safe_source,
                )
            )
        return findings, metadata

    raw_netloc = parsed.netloc
    has_userinfo = (parsed.username is not None) or (parsed.password is not None) or ("@" in raw_netloc)
    metadata["has_userinfo"] = has_userinfo
    if has_userinfo:
        findings.append(
            _make_finding(
                "HIGH",
                32,
                "URL uses '@' userinfo to disguise real host",
                raw_netloc,
                "Everything before '@' in a web address is treated as a username, so attackers put a trusted site name there to hide the real server after '@'.",
                "Do not click this link; inspect only the domain after '@'.",
                safe_source,
            )
        )

    host = (parsed.hostname or "").strip().lower()
    if has_authority_backslash and pre_backslash_host and "." in pre_backslash_host:
        host = pre_backslash_host
    if host.endswith("."):
        host = host.rstrip(".")
    metadata["host"] = sanitize_display(host, max_len=160)

    if not host:
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                "URL is missing a hostname",
                normalized,
                "No valid server hostname could be extracted from this link.",
                "Do not open this link.",
                safe_source,
            )
        )
        return findings, metadata

    host_source = safe_source if safe_source != "url" else sanitize_display(host, max_len=160)

    # Non-standard port check
    if explicit_port is not None and explicit_port not in (80, 443):
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                f"URL uses non-standard port ({explicit_port})",
                f"{host}:{explicit_port}",
                "Legitimate consumer login pages almost always use standard web ports (80 or 443). Unusual ports can indicate temporary phishing or command servers.",
                "Verify why a custom port is required before visiting.",
                host_source,
            )
        )

    # IP host check (IPv4, IPv6, hex, decimal, octal, shortened)
    ip_kind = _detect_ip_kind(host)
    if ip_kind is not None:
        metadata["is_ip_host"] = True
        ip_desc = f"an {ip_kind}" if "obfuscated" in ip_kind else f"a raw {ip_kind}"
        findings.append(
            _make_finding(
                "HIGH",
                28,
                f"URL host is {ip_desc} address",
                host,
                "Legitimate services rarely ask users to sign in via a numeric IP address. Attackers use raw or encoded IPs to hide the destination.",
                "Do not enter credentials on an IP-address link.",
                host_source,
            )
        )

    labels = [lbl for lbl in host.split(".") if lbl]
    metadata["label_count"] = len(labels)
    tld = labels[-1] if len(labels) >= 2 and ip_kind is None else ""
    metadata["tld"] = sanitize_display(tld, max_len=32)

    # IDN Punycode & homoglyph confusable detection
    decoded_host = host
    is_punycode = any(lbl.startswith("xn--") for lbl in labels)
    metadata["is_punycode"] = is_punycode
    if is_punycode:
        try:
            decoded_host = host.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            decoded_host = host
        metadata["decoded_host"] = sanitize_display(decoded_host, max_len=160)
        findings.append(
            _make_finding(
                "HIGH",
                28,
                "URL uses IDN punycode domain (xn--)",
                f"{host} -> {decoded_host}",
                "Punycode domains let attackers display foreign-alphabet characters that look almost identical to trusted brand names.",
                "Check the exact ASCII domain carefully before trusting this link.",
                host_source,
            )
        )

    scripts = _detect_confusable_scripts(decoded_host)
    non_latin = [s for s in scripts if s != "Latin"]
    if non_latin:
        findings.append(
            _make_finding(
                "HIGH",
                28,
                "URL hostname contains confusable non-Latin characters",
                f"{decoded_host} (scripts: {', '.join(scripts)})",
                "Characters from scripts like Cyrillic or Greek can visually imitate Latin letters to spoof trusted domains.",
                "Do not click or sign in through this lookalike link.",
                host_source,
            )
        )

    # URL shorteners
    reg_domain = _registrable_domain(host) if ip_kind is None else ""
    if ip_kind is None and (host in URL_SHORTENERS or reg_domain in URL_SHORTENERS):
        metadata["is_shortener"] = True
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                "URL uses a link shortener that hides the destination",
                host,
                "Shortened links obscure the real website address, making it hard to tell if a link is safe before clicking.",
                "Preview the expanded destination safely or request the full official link.",
                host_source,
            )
        )

    # Risky TLDs
    if tld and tld in RISKY_TLDS:
        extra = (
            " Note: '.zip' and '.mov' TLDs can be confused with file extensions."
            if tld in ("zip", "mov")
            else ""
        )
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                f"URL uses high-risk top-level domain (.{tld})",
                host,
                f"The '.{tld}' domain ending is frequently abused in phishing and malware campaigns.{extra}",
                "Confirm this website is legitimate via an official bookmark or search.",
                host_source,
            )
        )

    # Excessive subdomains
    if ip_kind is None and len(labels) >= 4:
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                f"URL has excessive subdomain depth ({len(labels)} labels)",
                host,
                "Phishing links often stack multiple subdomains (such as a brand name) in front of an attacker-controlled domain.",
                "Read the domain from right to left and trust only the final registered domain.",
                host_source,
            )
        )

    # Brand lookalike and brand-in-subdomain spoofing
    if ip_kind is None:
        spoof_host = decoded_host if decoded_host else host
        kind, brand, matched = _brand_checks(spoof_host, context_text=f"{parsed.path or ''} {parsed.query or ''}")
        if kind == "subdomain" and brand and matched:
            findings.append(
                _make_finding(
                    "HIGH",
                    28,
                    f"Brand spoofing in subdomain ({brand})",
                    f"{spoof_host} (registered domain: {reg_domain})",
                    f"The URL puts '{brand}' inside a subdomain, but the actual site is '{reg_domain}', which is not an official {brand.title()} domain.",
                    f"Do not sign in here. Visit the official {brand.title()} website directly.",
                    host_source,
                )
            )
        elif kind in ("sld_token", "lookalike") and brand and matched:
            findings.append(
                _make_finding(
                    "HIGH",
                    28,
                    f"Possible brand lookalike domain ({brand})",
                    f"{spoof_host} (matched '{matched}')",
                    f"This domain closely resembles '{brand}' but is not a known official {brand.title()} domain.",
                    f"Do not enter credentials. Navigate manually to {brand.title()}'s official site.",
                    host_source,
                )
            )

    # Plain HTTP with sensitive/login keywords
    combined_for_kw = f"{host}{parsed.path}?{parsed.query}"
    if scheme == "http":
        if _SENSITIVE_KEYWORD_RE.search(combined_for_kw):
            findings.append(
                _make_finding(
                    "MEDIUM",
                    14,
                    "Unencrypted HTTP link contains login or account keywords",
                    normalized,
                    "Sensitive pages should always use encrypted HTTPS. Plain HTTP exposes passwords and session data in transit and is common on disposable phishing pages.",
                    "Never enter passwords or personal details on an HTTP page.",
                    host_source,
                )
            )
        else:
            findings.append(
                _make_finding(
                    "LOW",
                    5,
                    "Unencrypted HTTP connection",
                    normalized,
                    "Traffic over plain HTTP is not encrypted.",
                    "Avoid submitting sensitive data over HTTP.",
                    host_source,
                )
            )

    # Suspicious query parameters
    if parsed.query:
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)[:128]
        q_keys = [sanitize_display(k, max_len=40) for k, _ in q_pairs[:32]]
        metadata["query_keys"] = q_keys
        open_redirect_hits: list[str] = []
        sensitive_param_hits: list[str] = []

        for k, v in q_pairs:
            kl = k.lower()
            vl = _CTRL_OR_BIDI_RE.sub("", _unquote_multi(v, rounds=3)).strip().lower()
            if kl in REDIRECT_QUERY_KEYS:
                if (
                    vl.startswith(
                        (
                            "http://",
                            "https://",
                            "//",
                            "\\\\",
                            "/\\",
                            "hxxp://",
                            "hxxps://",
                            "javascript:",
                            "data:",
                            "vbscript:",
                        )
                    )
                    or "://" in vl
                ):
                    open_redirect_hits.append(f"{k}={v[:60]}")
                else:
                    sensitive_param_hits.append(k)
            elif kl in SENSITIVE_QUERY_KEYS:
                sensitive_param_hits.append(k)

        if open_redirect_hits:
            findings.append(
                _make_finding(
                    "MEDIUM",
                    14,
                    "URL contains suspicious open-redirect parameter",
                    ", ".join(open_redirect_hits[:3]),
                    "Redirect parameters pointing to another web address are commonly abused to bounce victims to phishing sites.",
                    "Check where the redirect parameter points before clicking.",
                    host_source,
                )
            )
        elif sensitive_param_hits:
            findings.append(
                _make_finding(
                    "LOW",
                    8,
                    "URL contains sensitive login/token query parameter",
                    ", ".join(dict.fromkeys(sensitive_param_hits[:4])),
                    "Passing login, redirect, or token parameters in links is frequently seen in credential-harvesting emails.",
                    "Verify the destination domain before clicking.",
                    host_source,
                )
            )

    # Heavy percent-encoding evasion (flag ANY %XX inside netloc)
    enc_count = len(_PERCENT_ENC_RE.findall(normalized))
    if enc_count >= 12 or bool(_PERCENT_ENC_RE.search(parsed.netloc)) or ("%40" in normalized.lower()):
        findings.append(
            _make_finding(
                "MEDIUM",
                14,
                "URL uses heavy or suspicious percent-encoding",
                normalized,
                "Excessive URL encoding can disguise characters such as '@', '.', or script payloads.",
                "Do not click heavily encoded links from untrusted messages.",
                host_source,
            )
        )

    # Dangerous download extensions in URL path
    findings.extend(_extract_extension_findings(parsed.path, host_source))

    # Ephemeral anonymous tunnel domains (heavily abused for throwaway phishing & malware hosting)
    if ip_kind is None and (reg_domain in EPHEMERAL_TUNNEL_DOMAINS or any(host.endswith("." + d) for d in EPHEMERAL_TUNNEL_DOMAINS)):
        findings.append(
            _make_finding(
                "HIGH",
                35,
                f"Ephemeral anonymous tunnel domain ({reg_domain})",
                host,
                (
                    f"'{reg_domain}' lets anyone expose a temporary website from their laptop in seconds with zero identity verification. "
                    "Legitimate for quick dev demos, but heavily abused for throwaway phishing and malware links."
                ),
                "Treat unexpected tunnel links as high risk. Do NOT enter passwords or download files from them.",
                host_source,
            )
        )
    elif ip_kind is None and (
        reg_domain in FREE_HOSTING_AND_DDNS_DOMAINS
        or any(host.endswith("." + d) for d in FREE_HOSTING_AND_DDNS_DOMAINS)
    ):
        findings.append(
            _make_finding(
                "MEDIUM",
                16,
                f"Free shared hosting or dynamic DNS domain ({reg_domain})",
                host,
                "Anyone can publish pages under this free shared domain, so the root brand does not vouch for this specific link.",
                "Verify the exact subdomain and sender carefully before trusting or logging in.",
                host_source,
            )
        )

    # Threat / lure words & auto-generated multi-hyphen labels in hostname
    if ip_kind is None:
        host_tokens = [tok for tok in _TOKEN_SPLIT_RE.split(host.lower()) if tok]
        threat_hits = sorted({t for t in host_tokens if t in _HOST_THREAT_KEYWORDS})
        lure_hits = sorted({t for t in host_tokens if t in _HOST_LURE_KEYWORDS})
        if threat_hits:
            findings.append(
                _make_finding(
                    "HIGH",
                    28,
                    f"Malware or threat keyword in hostname ({', '.join(threat_hits[:3])})",
                    host,
                    f"The hostname contains high-risk security term(s): {', '.join(threat_hits[:4])}.",
                    "Do NOT visit or download anything from this link unless strictly inside an isolated lab.",
                    host_source,
                )
            )
        elif lure_hits:
            findings.append(
                _make_finding(
                    "MEDIUM",
                    14,
                    f"Social-engineering lure keyword in hostname ({', '.join(lure_hits[:3])})",
                    host,
                    f"The hostname contains urgency/lure term(s) frequently used in phishing campaigns: {', '.join(lure_hits[:4])}.",
                    "Verify independently by opening the official app or website directly.",
                    host_source,
                )
            )
        # Auto-generated 3+ hyphen subdomain label (e.g., random-word-word-word.trycloudflare.com)
        if len(labels) >= 3:
            sub_label = labels[0]
            if sub_label.count("-") >= 3 and len(sub_label) >= 18:
                findings.append(
                    _make_finding(
                        "MEDIUM",
                        14,
                        f"Auto-generated multi-hyphen subdomain ({sub_label.count('-')} hyphens)",
                        sub_label,
                        "Subdomains built from 4+ random hyphenated words are a common signature of auto-generated tunnel URLs and disposable phishing pages.",
                        "Treat randomly generated subdomains from unsolicited messages with suspicion.",
                        host_source,
                    )
                )

    # Opaque tracking / short-link redirect path (e.g., /t/tB9CnPsA9Z0A, /r/a8F2k9Q1)
    tp_match = _TRACKING_PATH_RE.match(parsed.path or "")
    opaque_path_hit = False
    if tp_match:
        tok = tp_match.group(1)
        has_mix = any(c.islower() for c in tok) and any(c.isupper() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        tok_ent = _str_entropy(tok)
        if (has_mix and tok_ent >= 2.8) or (has_digit and len(tok) >= 8 and tok_ent >= 2.6):
            opaque_path_hit = True
            findings.append(
                _make_finding(
                    "MEDIUM",
                    16,
                    f"Opaque tracking or short-link path ({parsed.path[:32]})",
                    f"{host}{parsed.path[:48]} (token entropy {tok_ent:.2f})",
                    (
                        "A short path prefix with a random-looking token hides the real destination page. "
                        "Used in both marketing share links and WhatsApp/SMS payment lures or phishing redirects."
                    ),
                    "Do not rely on the visible link alone — preview the final destination with Online Check or VirusTotal before opening.",
                    host_source,
                )
            )

    # Terse single-letter obfuscated query tracking parameters (e.g., ?s=pr&m=w)
    if parsed.query:
        q_pairs_short = parse_qsl(parsed.query, keep_blank_values=True)[:16]
        terse_pairs = [(k, v) for k, v in q_pairs_short if len(k) == 1 and k.isalpha() and 1 <= len(v) <= 4]
        if len(terse_pairs) >= 2 and (opaque_path_hit or len(q_pairs_short) <= 4):
            findings.append(
                _make_finding(
                    "LOW",
                    10 if opaque_path_hit else 6,
                    "Terse single-letter tracking parameters in link",
                    ", ".join(f"{k}={v}" for k, v in terse_pairs[:4]),
                    "Multiple 1-letter query parameters (like ?s=pr&m=w) are commonly used to track shared/forwarded SMS or WhatsApp links.",
                    "Confirm who sent this link and inspect its live destination before clicking.",
                    host_source,
                )
            )

    # Alphanumeric-stuffed disposable domain heuristic (e.g., blog1seguimentmydomaine2bra.me)
    if ip_kind is None and len(labels) >= 2:
        sld_label = labels[-2]
        if len(sld_label) >= 18:
            digit_runs = len(re.findall(r"\d+", sld_label))
            alpha_runs = len(re.findall(r"[a-z]+", sld_label))
            if digit_runs >= 2 and alpha_runs >= 2:
                findings.append(
                    _make_finding(
                        "MEDIUM",
                        16,
                        "Long digit-interleaved domain name (disposable phishing pattern)",
                        host,
                        "Attackers routinely insert digits between words in long throwaway domains to bypass blocklists and imitate legitimate services.",
                        "Verify this domain carefully before clicking or entering any details.",
                        host_source,
                    )
                )

    # Classic PHP credential-harvester endpoints (decode percent-encoding first to block evasion).
    # Skip exact non-UGC official brand domains without userinfo/backslash ambiguity.
    decoded_path_for_match = _unquote_multi(parsed.path or "", rounds=3)
    is_non_ugc_official = (
        ip_kind is None
        and not has_userinfo
        and not has_authority_backslash
        and any(_is_official_brand_domain(b, host) for b in BRANDS)
        and not any(host == d or host.endswith(f".{d}") for d in _UGC_OFFICIAL_DOMAINS)
    )
    if not is_non_ugc_official and _PHISH_KIT_PATH_RE.search(decoded_path_for_match):
        findings.append(
            _make_finding(
                "MEDIUM",
                16,
                "Classic credential-harvester PHP endpoint in path",
                sanitize_display(decoded_path_for_match[:80], max_len=80),
                (
                    "Paths like '/login.php', '/post.php', '/ip.php', or '/verify.php' are commonly used by "
                    "automated phishing kits to collect submitted usernames, passwords, and visitor IP addresses."
                ),
                "Verify the registered domain before entering any credentials on this page.",
                host_source,
            )
        )

    # Social-engineering lure path tokens (followers, verification badge, security poll templates)
    lure_path_m = _SOCIAL_LURE_PATH_RE.search(decoded_path_for_match) or _SOCIAL_LURE_PATH_RE.search(f"/{host}")
    if lure_path_m:
        lure_token = lure_path_m.group(1)
        findings.append(
            _make_finding(
                "MEDIUM",
                20,
                f"Phishing template lure token detected ({lure_token})",
                sanitize_display(f"{host}{parsed.path[:48]}", max_len=100),
                (
                    "Terms such as free followers, verification badges, security-check portals, or voting polls "
                    "are classic lures used by pre-built social-media phishing templates."
                ),
                "Do NOT sign in through promotional, follower, or poll links from messages.",
                host_source,
            )
        )

    # Attach one-click read-only external reputation links (zero network requests!)
    try:
        from sentineldesk.reputation import build_lookup_links

        metadata["lookup_links"] = build_lookup_links(normalized)
    except Exception:
        pass

    return findings, metadata
