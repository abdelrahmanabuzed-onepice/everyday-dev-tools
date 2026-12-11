"""
Tool 6: Port Pulse Checker
Rapid concurrent multi-port scanner with latency timing, banner peek, exposure risk grading,
and strict [REDACTED-IP] privacy masking.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP Alt",
}

_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9._-]+)?\]")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}(?:[A-Fa-f0-9]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9_:])"
)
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
_IMDS_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "metadata.azure.internal", "metadata.tencentyun.com", "instance-data", "metadata"}
)
_IMDS_IPS = frozenset(
    {"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254"}
)

_HIGH_RISK_PORTS: Dict[int, str] = {
    21: "Plaintext FTP credentials",
    23: "Unencrypted Telnet remote shell",
    445: "Exposed SMB file sharing",
    3389: "Exposed Windows RDP",
    5900: "Exposed VNC remote desktop",
}
_MEDIUM_RISK_PORTS: Dict[int, str] = {
    22: "SSH management endpoint",
    25: "SMTP relay port",
    3306: "MySQL database port",
    5432: "PostgreSQL database port",
    6379: "Redis cache port",
    27017: "MongoDB database port",
}


_URL_AUTH_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_BANNER_AUTH_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._~+/=-]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._~+/=-]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_BANNER_KV_KEYS = (
    r"x-goog-api-key|x-api-key|api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|password|passwd|pwd|secret|token|auth"
)
_BANNER_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _BANNER_KV_KEYS + r"|pass)\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _BANNER_KV_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _BANNER_KV_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s&,;'\"\]\)}]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_BANNER_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|AQ\.[A-Za-z0-9_-]{12,}|SG\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?|hf_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;)\s]|$))([^\\/:*?\"<>|\r\n';\]\}),]+)",
    re.IGNORECASE,
)


def _sanitize_banner_text(text: str) -> str:
    """Scrub auth headers, KV/API tokens, user paths, and public IPs from raw socket banners."""
    cleaned = redact_public_ips(text)
    if not cleaned:
        return cleaned
    cleaned = _URL_AUTH_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _BANNER_AUTH_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _BANNER_KV_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _BANNER_TOKEN_RE.sub("[REDACTED-SECRET]", cleaned)
    return _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)


def redact_public_ips(text: str) -> str:
    """Replace non-local IPv4/IPv6 addresses with [REDACTED-IP] while preserving RFC1918/loopback/unspecified."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text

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

    cleaned = _BRACKETED_IPV6_RE.sub(_sub_v6, text)
    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def validate_scan_target(host: str) -> str:
    """Reject non-str, CRLF/NUL/control chars, delimiters, cloud IMDS targets, 0.0.0.0/8, and DNS rebinding."""
    if not isinstance(host, str):
        raise ValueError("Target host must be a string")
    raw = host
    low_raw = raw.lower()
    if (
        any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
        or any(tok in low_raw for tok in ("%0d", "%0a", "%00", "%09"))
    ):
        raise ValueError("Target host contains forbidden control characters")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty")
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    if any(ch.isspace() or ch in ("@", "/", "\\", "?", "#") for ch in unbracketed):
        raise ValueError("Target host contains forbidden whitespace or URL/path delimiters")
    low = unbracketed.rstrip(".").lower()
    if not low or low in _IMDS_HOSTS or low.endswith((".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")):
        raise ValueError(f"Blocked restricted metadata/internal host: {redact_public_ips(low)}")

    _unspec_v4 = ipaddress.ip_network("0.0.0.0/8")

    def _check_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        if (
            str(addr) in _IMDS_IPS
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or (isinstance(addr, ipaddress.IPv4Address) and addr in _unspec_v4)
        ):
            raise ValueError(f"Blocked metadata/link-local/multicast/unspecified target IP: {redact_public_ips(str(addr))}")

    lit = low.split("%", 1)[0]
    try:
        _check_addr(ipaddress.ip_address(lit))
        return unbracketed
    except ValueError as exc:
        if "Blocked " in str(exc):
            raise
    if not any(ch.isspace() for ch in lit):
        try:
            packed = socket.inet_aton(lit)
            _check_addr(ipaddress.IPv4Address(packed))
            return unbracketed
        except OSError:
            pass

    try:
        infos = socket.getaddrinfo(unbracketed, None, type=socket.SOCK_STREAM)
    except OSError:
        infos = []
    pinned_ip: Optional[str] = None
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            _check_addr(ipaddress.ip_address(raw_ip))
            if pinned_ip is None:
                pinned_ip = raw_ip
        except ValueError as exc:
            if "Blocked " in str(exc):
                raise
    return pinned_ip or unbracketed


def _is_reparse_or_symlink(path: object) -> bool:
    import stat as _stat
    if not isinstance(path, (str, os.PathLike)):
        return True
    s = os.fspath(path)
    if not s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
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
    if _stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_reparse_ancestor(path: object) -> bool:
    if not isinstance(path, (str, os.PathLike)):
        return True
    raw = os.fspath(path)
    if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return True
    try:
        cur = os.path.abspath(raw)
    except (OSError, ValueError):
        return True
    while cur:
        if _is_reparse_or_symlink(cur):
            return True
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return False


def classify_port_risk(port: int) -> Tuple[str, str]:
    """Return defensive exposure tier (HIGH/MEDIUM/INFO) and rationale for an open port."""
    if port in _HIGH_RISK_PORTS:
        return "HIGH", _HIGH_RISK_PORTS[port]
    if port in _MEDIUM_RISK_PORTS:
        return "MEDIUM", _MEDIUM_RISK_PORTS[port]
    return "INFO", "Standard service or application port"


def parse_port_spec(spec: str) -> Dict[int, str]:
    """Parse comma-separated ports or ranges (e.g. '80,443,8000-8002') into a port map."""
    parsed: Dict[int, str] = {}
    for token in (spec or "").split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
            if lo > hi:
                lo, hi = hi, lo
            for p in range(max(1, lo), min(65535, hi) + 1):
                parsed[p] = COMMON_PORTS.get(p, "Custom")
        else:
            p = int(part)
            if 1 <= p <= 65535:
                parsed[p] = COMMON_PORTS.get(p, "Custom")
    return parsed


def _probe_single_port(
    host: str,
    port: int,
    timeout: float = 1.5,
    grab_banner: bool = False,
) -> Dict[str, Any]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            banner = ""
            if grab_banner:
                try:
                    ready, _, _ = select.select([sock], [], [], min(0.35, max(0.05, float(timeout))))
                    if ready:
                        raw = sock.recv(512)
                        banner = _sanitize_banner_text(raw.decode("utf-8", errors="replace").strip())
                except OSError:
                    banner = ""
            risk, note = classify_port_risk(port)
            return {
                "port": port,
                "service": COMMON_PORTS.get(port, "Custom"),
                "open": True,
                "latency_ms": latency_ms,
                "risk": risk,
                "risk_note": note,
                "banner": banner,
            }
    except OSError:
        return {
            "port": port,
            "service": COMMON_PORTS.get(port, "Custom"),
            "open": False,
            "latency_ms": None,
            "risk": "INFO",
            "risk_note": "",
            "banner": "",
        }


def check_port_latency(host: str, port: int, timeout: float = 1.5) -> Optional[float]:
    """Return TCP connect latency in ms if open, otherwise None."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port (expected int 1..65535): {port!r}")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not (float(timeout) > 0 and float(timeout) < float("inf"))
    ):
        raise ValueError(f"Invalid timeout (expected positive finite seconds): {timeout!r}")
    clean_host = validate_scan_target(host)
    probe = _probe_single_port(clean_host, port, timeout=timeout, grab_banner=False)
    return probe["latency_ms"]


def check_port(host: str, port: int, timeout: float = 1.5) -> bool:
    """Test whether a single TCP host:port accepts a connection."""
    return check_port_latency(host, port, timeout=timeout) is not None


def probe_ports_detailed(
    host: str,
    ports: Optional[Dict[int, str]] = None,
    timeout: float = 1.5,
    grab_banner: bool = False,
) -> Dict[str, Any]:
    """Concurrently probe target ports and return redacted detailed telemetry & risk findings."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    clean_host = validate_scan_target(host)
    target_ports = ports or COMMON_PORTS
    for p in target_ports:
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
            raise ValueError(f"Invalid TCP port in port list: {p!r}")
    results: Dict[int, Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(target_ports)))) as pool:
        futs = {
            pool.submit(_probe_single_port, clean_host, p, timeout, grab_banner): p
            for p in target_ports
        }
        for fut in as_completed(futs):
            port_num = futs[fut]
            item = fut.result()
            item["service"] = target_ports.get(port_num, item["service"])
            results[port_num] = item

    ordered = [results[p] for p in sorted(target_ports)]
    open_items = [item for item in ordered if item["open"]]
    return {
        "target": redact_public_ips(host),
        "total_checked": len(ordered),
        "open_count": len(open_items),
        "open_ports": open_items,
        "results": ordered,
    }


def scan_host(
    host: str,
    ports: Optional[Dict[int, str]] = None,
    timeout: float = 1.5,
    *,
    quiet: bool = False,
) -> List[Tuple[int, str]]:
    """Concurrently scan target ports and return open (port, service) pairs."""
    report = probe_ports_detailed(host, ports=ports, timeout=timeout, grab_banner=False)
    safe_target = report["target"]

    if not quiet:
        print("\n" + "=" * 55)
        print(f"      PORT PULSE CHECKER: {safe_target}")
        print("=" * 55)

        for item in report["results"]:
            is_open = item["open"]
            status = f"OPEN ({item['latency_ms']} ms, {item['risk']})" if is_open else "CLOSED/FILTERED"
            indicator = "[+]" if is_open else "[-]"
            print(f"  {indicator} Port {item['port']:<5} ({item['service']:<18}) : {status}")

        print("-" * 55)
        print(f"[+] Scan Complete: Found {report['open_count']} OPEN ports on {safe_target}.")
        print("=" * 55 + "\n")

    return [(int(item["port"]), str(item["service"])) for item in report["open_ports"]]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Concurrent TCP Port Pulse Checker")
    parser.add_argument("host", nargs="?", default="127.0.0.1", help="Target host or IP")
    parser.add_argument("--ports", type=str, help="Comma-separated ports/ranges (e.g. 80,443,8000-8002)")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds (default: 1.5)")
    parser.add_argument("--banner", action="store_true", help="Peek initial service banner on open ports")
    parser.add_argument("--out", type=str, help="Save redacted JSON scan report to file path")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output only")
    args = parser.parse_args(argv)

    custom_ports = parse_port_spec(args.ports) if args.ports else None
    report = probe_ports_detailed(args.host, ports=custom_ports, timeout=args.timeout, grab_banner=args.banner)

    if args.out:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in args.out):
            raise ValueError("Invalid control character in output path.")
        out_path = Path(args.out)
        if _has_reparse_ancestor(out_path):
            raise ValueError(f"Refusing symlink/reparse output path: {redact_public_ips(args.out)}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if _has_reparse_ancestor(out_path):
            raise ValueError(f"Refusing symlink/reparse output path: {redact_public_ips(args.out)}")
        fd, tmp_p = tempfile.mkstemp(dir=str(out_path.parent), prefix=".pulse_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(report, indent=2, ensure_ascii=False))
                f.flush()
                os.fsync(f.fileno())
            if _has_reparse_ancestor(out_path):
                raise ValueError(f"Refusing symlink/reparse output path: {redact_public_ips(args.out)}")
            os.replace(tmp_p, out_path)
        except Exception:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
            raise

    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        safe_target = report["target"]
        print("\n" + "=" * 55)
        print(f"      PORT PULSE CHECKER: {safe_target}")
        print("=" * 55)
        for item in report["results"]:
            if item["open"]:
                b_txt = f" | banner={item['banner']}" if item["banner"] else ""
                print(
                    f"  [+] Port {item['port']:<5} ({item['service']:<18}) : "
                    f"OPEN ({item['latency_ms']} ms, {item['risk']}){b_txt}"
                )
            else:
                print(f"  [-] Port {item['port']:<5} ({item['service']:<18}) : CLOSED/FILTERED")
        print("-" * 55)
        print(f"[+] Scan Complete: Found {report['open_count']} OPEN ports on {safe_target}.")
        print("=" * 55 + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
