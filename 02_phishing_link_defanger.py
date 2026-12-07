"""
Tool 2: Phishing Link & URL Defanger & Analyzer
Defangs suspicious URLs, parses domain and protocol, and checks for typosquatting,
open-redirects, dangerous schemes, and embedded credentials/public IP redaction.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import ipaddress
import re
import sys
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlparse

TRUSTED_ROOTS = ("google.com", "microsoft.com", "apple.com", "github.com")
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly", "ow.ly", "goo.gl", "rebrand.ly"}
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".xyz", ".click", ".work", ".support")
DANGEROUS_SCHEMES = {"javascript", "vbscript", "data", "ms-msdt", "ms-appinstaller", "search-ms"}
REDIRECT_KEYS = {"redirect", "redirect_url", "next", "url", "return", "returnurl", "continue", "dest", "target"}

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}(?:[A-Fa-f0-9]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9_:])"
)
_URL_AUTH_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+)@")
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:access_token|refresh_token|auth_token|api[_-]?key|x-api-key|x-goog-api-key|client_secret|secret_key|password|token|secret)\s*[:=]\s*[\"']?)(?!\[REDACTED\b)([^\s,;\"'&]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|\[REDACTED-USER\])(?:[\\/]|$))([^\\/\r\n\"'&]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!\[REDACTED-USER\])([^/\s\\:*?\"<>|\r\n&]+)"
)


def _redact_secrets_and_ips(text: str) -> str:
    """Scrub URL auth credentials, query/KV secrets, modern API tokens, paths, and public IPv4/IPv6 literals."""
    if not text:
        return text
    cleaned = _URL_AUTH_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v4(match: re.Match[str]) -> str:
        raw_ip = match.group(1)
        try:
            addr = ipaddress.IPv4Address(raw_ip)
            if any(addr in net for net in _LOCAL_IPV4_NETS):
                return raw_ip
        except ValueError:
            return raw_ip
        return "[REDACTED-IP]"

    def _sub_v6(match: re.Match[str]) -> str:
        raw_ip = match.group(0)
        bare = raw_ip.split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(bare)
        except ValueError:
            return raw_ip
        if addr.ipv4_mapped is not None:
            return raw_ip if any(addr.ipv4_mapped in net for net in _LOCAL_IPV4_NETS) else "[REDACTED-IP]"
        return raw_ip if any(addr in net for net in _LOCAL_IPV6_NETS) else "[REDACTED-IP]"

    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def _is_trusted_host(hostname: str) -> bool:
    """Verify exact root domain or proper subdomain match (no substring bypass)."""
    host = hostname.strip(".").lower()
    return any(host == root or host.endswith(f".{root}") for root in TRUSTED_ROOTS)


def analyze_and_defang_url(url: str) -> Dict[str, Any]:
    """Defang URL, extract authority safely, and analyze modern phishing indicators."""
    raw = (url or "").strip()
    scheme_m = re.match(r"^([a-z][a-z0-9+.-]*):", raw, flags=re.IGNORECASE)
    explicit_scheme = scheme_m.group(1).lower() if scheme_m else ""

    flags: List[str] = []
    if explicit_scheme in DANGEROUS_SCHEMES:
        flags.append(f"Dangerous non-HTTP execution scheme ({explicit_scheme}:)")
        safe_orig = _redact_secrets_and_ips(raw)
        defanged = f"[BLOCKED-SCHEME:{explicit_scheme}]:{safe_orig[len(explicit_scheme) + 1:].replace('.', '[.]').replace('@', '[at]')}"
        return {
            "original": safe_orig,
            "defanged": defanged,
            "domain": "",
            "suspicious_flags": flags,
            "risk_level": "SUSPICIOUS / HIGH",
        }

    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    domain = parsed.netloc or parsed.path.split("/")[0]
    hostname = (parsed.hostname or domain.split(":")[0]).lower()

    if any(ch in raw for ch in ("\r", "\n", "\x00")) or "%0d" in raw.lower() or "%0a" in raw.lower() or "%00" in raw.lower():
        flags.append("Contains CRLF or control-character injection payload")

    if "@" in (parsed.netloc or ""):
        flags.append("Contains '@' in authority (credential injection / redirect trick)")
    try:
        ipaddress.ip_address(hostname.strip("[]").split("%", 1)[0])
        flags.append("Host is a raw IP address instead of domain name")
    except ValueError:
        pass
    if "xn--" in hostname:
        flags.append("Punycode/IDN homograph indicator ('xn--')")
    elif any(ord(ch) > 127 for ch in hostname):
        flags.append("Non-ASCII Unicode homograph characters in hostname")
    if hostname in SHORTENER_DOMAINS:
        flags.append("URL shortener hides final destination")
    if hostname.endswith(SUSPICIOUS_TLDS):
        flags.append("High-risk/abused TLD detected")
    if hostname.count("-") > 2:
        flags.append("Excessive hyphens in domain (possible brand spoofing)")
    if (
        any(k in hostname for k in ("secure", "login", "update", "verify", "banking", "account"))
        and not _is_trusted_host(hostname)
    ):
        flags.append("Urgent security/banking keyword in untrusted domain")

    if parsed.query:
        for key, val in parse_qsl(parsed.query, keep_blank_values=True):
            v_low = val.strip().lower()
            if key.lower() in REDIRECT_KEYS and v_low.startswith(("http://", "https://", "//", "javascript:")):
                flags.append(f"Open-redirect style target in '{key}' query parameter")
                break

    safe_orig = _redact_secrets_and_ips(raw)
    defanged = re.sub(
        r"\b(https?)(://)",
        lambda m: ("hxxps" if m.group(1).lower() == "https" else "hxxp") + m.group(2),
        safe_orig,
        flags=re.IGNORECASE,
    )
    defanged = defanged.replace(".", "[.]").replace("@", "[at]")

    return {
        "original": safe_orig,
        "defanged": defanged,
        "domain": _redact_secrets_and_ips(domain),
        "suspicious_flags": flags,
        "risk_level": "SUSPICIOUS / HIGH" if flags else "LOW / NEUTRAL",
    }


def defang_file(file_path: str) -> List[Dict[str, Any]]:
    """Analyze and defang all non-empty URLs from a text file."""
    results: List[Dict[str, Any]] = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            u = line.strip()
            if u and not u.startswith("#"):
                results.append(analyze_and_defang_url(u))
    return results


def main() -> None:
    if len(sys.argv) > 2 and sys.argv[1] == "--file":
        for res in defang_file(sys.argv[2]):
            print(f"[{res['risk_level']}] {res['defanged']} | flags={len(res['suspicious_flags'])}")
        return
    target = sys.argv[1] if len(sys.argv) > 1 else "http://login-verify-account.bank-update.com@192.168.1.1/invoice.pdf"
    res = analyze_and_defang_url(target)
    print("\n" + "=" * 55)
    print("      PHISHING LINK DEFANGER & ANALYZER")
    print("=" * 55)
    print(f"Original:    {res['original']}")
    print(f"Defanged:    {res['defanged']}")
    print(f"Domain:      {res['domain']}")
    print(f"Risk Rating: {res['risk_level']}")
    if res["suspicious_flags"]:
        print("Flags Detected:")
        for f in res["suspicious_flags"]:
            print(f"  [!] {f}")
    print("=" * 55 + "\n")


if __name__ == "__main__":
    main()
