"""
Tool 2: Phishing Link & URL Defanger & Analyzer
Defangs suspicious URLs, parses domain and protocol, and checks for typosquatting,
open-redirects, dangerous schemes, and embedded credentials/public IP redaction.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import stat
import sys
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlparse

TRUSTED_ROOTS = ("google.com", "microsoft.com", "apple.com", "github.com")
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly", "ow.ly", "goo.gl", "rebrand.ly"}
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".xyz", ".click", ".work", ".support")
DANGEROUS_SCHEMES = {
    "javascript",
    "vbscript",
    "data",
    "file",
    "ms-msdt",
    "ms-appinstaller",
    "ms-cxh",
    "ms-cxh-full",
    "search-ms",
    "ms-officecmd",
    "ms-word",
    "ms-excel",
    "ms-powerpoint",
    "ms-visio",
    "ms-project",
    "ms-access",
    "powershell",
    "jscript",
    "cmd",
    "smb",
    "mhtml",
    "search",
}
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
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9._-]+)?\]")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}(?:[A-Fa-f0-9]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9_:])"
)
_URL_AUTH_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\b(?:x-auth-token|x-csrf-token|x-xsrf-token|x-goog-api-key|x-api-key|api-key)[\"']?\s*:\s*[\"']?"
    r"|"
    r"(?<!-)\bBearer\s+"
    r"|"
    r"(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|"
    r"(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_KV_SECRET_KEYS = (
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|id[_-]?token|csrf[_-]?token|"
    r"x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|"
    r"api[_-]?key|apikey|x-api-key|x-goog-api-key|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|password|passwd|pwd|token|secret|auth"
)
_KV_SECRET_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r"|pass)\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s,;\"'&\]\)}]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b|(?:bearer|basic|token|apikey|api-key)\s+\[REDACTED\b)([^\s,;\"'&\]\)}]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;&)\s]|$))([^\\/:*?\"<>|\r\n\"'&;\]\}),]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;&')\s]))([^/\s\\:*?\"<>|\r\n&;\]\}),]+)"
)


def _redact_secrets_and_ips(text: str) -> str:
    """Scrub URL auth credentials, query/KV secrets, modern API tokens, paths, and public IPv4/IPv6 literals."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text
    cleaned = _URL_AUTH_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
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
        bare = (match.group(1) if match.lastindex else raw_ip).split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(bare)
        except ValueError:
            return raw_ip
        if addr.ipv4_mapped is not None:
            return raw_ip if any(addr.ipv4_mapped in net for net in _LOCAL_IPV4_NETS) else "[REDACTED-IP]"
        return raw_ip if any(addr in net for net in _LOCAL_IPV6_NETS) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_sub_v6, cleaned)
    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def _is_trusted_host(hostname: str) -> bool:
    """Verify exact root domain or proper subdomain match (no substring bypass)."""
    host = hostname.strip(".").lower()
    return any(host == root or host.endswith(f".{root}") for root in TRUSTED_ROOTS)


def analyze_and_defang_url(url: str) -> Dict[str, Any]:
    """Defang URL, extract authority safely, and analyze modern phishing indicators."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")
    orig_raw = url or ""
    low_orig = orig_raw.lower()
    has_raw_ctl = any(ord(ch) < 32 or ord(ch) == 127 for ch in orig_raw) or any(
        tok in low_orig for tok in ("%0d", "%0a", "%00", "%09")
    )
    raw = orig_raw.strip()
    scheme_m = re.match(r"^([a-z][a-z0-9+.-]*):", raw, flags=re.IGNORECASE)
    explicit_scheme = scheme_m.group(1).lower() if scheme_m else ""

    flags: List[str] = []
    if has_raw_ctl:
        flags.append("Contains CRLF or control-character injection payload")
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

    if has_raw_ctl and "Contains CRLF or control-character injection payload" not in flags:
        flags.append("Contains CRLF or control-character injection payload")

    if "@" in (parsed.netloc or ""):
        flags.append("Contains '@' in authority (credential injection / redirect trick)")
    ip_lit = hostname.strip("[]").split("%", 1)[0]
    is_raw_ip = False
    try:
        ipaddress.ip_address(ip_lit)
        is_raw_ip = True
    except ValueError:
        if ip_lit and not any(ch.isspace() for ch in ip_lit):
            try:
                socket.inet_aton(ip_lit)
                is_raw_ip = True
            except OSError:
                pass
    if is_raw_ip:
        flags.append("Host is a raw IP address instead of domain name")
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
            if key.lower() in REDIRECT_KEYS and v_low.startswith(
                ("http://", "https://", "//", "\\\\", "javascript:", "vbscript:", "data:", "ms-msdt:", "ms-cxh:", "ms-cxh-full:", "ms-officecmd:", "file:", "smb:")
            ):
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


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Coerce str/PathLike via os.fspath; return None on non-PathLike, empty, or control-char inputs."""
    if path is None:
        return None
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str):
        return None
    if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    return raw


def _is_reparse_or_symlink(path: object) -> bool:
    s = _coerce_safe_path_str(path)
    if s is None:
        return True
    try:
        if os.path.islink(s):
            return True
    except OSError:
        return True
    try:
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_reparse_ancestor(path: object) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        cur = os.path.abspath(raw)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not cur or parent == cur:
            break
        if _is_reparse_or_symlink(cur):
            return True
        cur = parent
    return False


def defang_file(file_path: str) -> List[Dict[str, Any]]:
    """Analyze and defang all non-empty URLs from a regular text file (bounded to 32 MiB, symlink & TOCTOU-safe)."""
    limit = 32 * 1024 * 1024
    raw = _coerce_safe_path_str(file_path)
    if raw is None:
        raise ValueError("Invalid file path.")
    if _is_reparse_or_symlink(raw) or _has_reparse_ancestor(raw):
        raise ValueError(f"Refusing symlink or reparse file: {_redact_secrets_and_ips(raw)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        raise FileNotFoundError(f"URL list file not found: {_redact_secrets_and_ips(raw)}")
    except OSError as exc:
        raise ValueError(f"Unable to inspect URL list file {_redact_secrets_and_ips(raw)}: {_redact_secrets_and_ips(str(exc))}") from exc
    st_mode = getattr(st, "st_mode", None)
    if isinstance(st_mode, int) and not stat.S_ISREG(st_mode):
        raise ValueError(f"Refusing non-regular file: {_redact_secrets_and_ips(raw)}")
    if getattr(st, "st_size", 0) > limit or os.path.getsize(raw) > limit:
        raise ValueError(f"URL list file exceeds 32 MiB cap: {_redact_secrets_and_ips(raw)}")
    try:
        with open(raw, "rb") as f:
            fst = os.fstat(f.fileno())
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular file descriptor: {_redact_secrets_and_ips(raw)}")
            if hasattr(st, "st_dev") and hasattr(st, "st_ino") and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                raise ValueError(f"URL list file changed between validation and open (TOCTOU): {_redact_secrets_and_ips(raw)}")
            if getattr(fst, "st_size", 0) > limit:
                raise ValueError(f"URL list file exceeds 32 MiB cap: {_redact_secrets_and_ips(raw)}")
            raw_bytes = f.read(limit + 1)
    except OSError as exc:
        raise OSError(f"Unable to read URL list file {_redact_secrets_and_ips(raw)}: {_redact_secrets_and_ips(str(exc))}") from exc
    if len(raw_bytes) > limit:
        raise ValueError(f"URL list file exceeds 32 MiB cap: {_redact_secrets_and_ips(raw)}")
    text = raw_bytes.decode("utf-8-sig", errors="ignore")
    results: List[Dict[str, Any]] = []
    for line in text.splitlines():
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
