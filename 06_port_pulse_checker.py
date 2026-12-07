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
from pathlib import Path
import re
import select
import socket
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

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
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
_IMDS_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "instance-data", "metadata"})
_IMDS_IPS = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"})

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


def redact_public_ips(text: str) -> str:
    """Replace non-local IPv4/IPv6 addresses with [REDACTED-IP] while preserving RFC1918/loopback/unspecified."""
    if not text:
        return text

    def _sub_v4(match: re.Match[str]) -> str:
        raw_ip = match.group(0)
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

    cleaned = _IPV6_RE.sub(_sub_v6, text)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def validate_scan_target(host: str) -> str:
    """Reject CRLF/NUL control chars, cloud IMDS metadata targets, unspecified IPs, and IMDS DNS rebinding."""
    raw = host or ""
    low_raw = raw.lower()
    if any(ch in raw for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        raise ValueError("Target host contains forbidden control characters")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty")
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    low = unbracketed.rstrip(".").lower()
    if not low or low in _IMDS_HOSTS or low.endswith((".internal", ".onion")):
        raise ValueError(f"Blocked restricted metadata/internal host: {redact_public_ips(low)}")

    def _check_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        if str(addr) in _IMDS_IPS or addr.is_link_local or addr.is_unspecified:
            raise ValueError(f"Blocked metadata/link-local/unspecified target IP: {redact_public_ips(str(addr))}")

    lit = low.split("%", 1)[0]
    try:
        _check_addr(ipaddress.ip_address(lit))
        return unbracketed
    except ValueError as exc:
        if "Blocked " in str(exc):
            raise

    try:
        infos = socket.getaddrinfo(unbracketed, None, type=socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            _check_addr(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            if "Blocked " in str(exc):
                raise
    return unbracketed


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
                        banner = redact_public_ips(raw.decode("utf-8", errors="replace").strip())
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
    clean_host = validate_scan_target(host)
    target_ports = ports or COMMON_PORTS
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Concurrent TCP Port Pulse Checker")
    parser.add_argument("host", nargs="?", default="127.0.0.1", help="Target host or IP")
    parser.add_argument("--ports", type=str, help="Comma-separated ports/ranges (e.g. 80,443,8000-8002)")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds (default: 1.5)")
    parser.add_argument("--banner", action="store_true", help="Peek initial service banner on open ports")
    parser.add_argument("--out", type=str, help="Save redacted JSON scan report to file path")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output only")
    args = parser.parse_args()

    custom_ports = parse_port_spec(args.ports) if args.ports else None
    report = probe_ports_detailed(args.host, ports=custom_ports, timeout=args.timeout, grab_banner=args.banner)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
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
