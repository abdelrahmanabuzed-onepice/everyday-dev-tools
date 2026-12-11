"""
Tool 4: Fastest DNS Benchmark & Latency Tester
Benchmarks popular public DNS resolvers concurrently and recommends the fastest server for your connection.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import socket
import time
from typing import List, Tuple

DNS_SERVERS: List[Tuple[str, str]] = [
    ("Cloudflare", "1.1.1.1"),
    ("Cloudflare Security", "1.1.1.2"),
    ("Google", "8.8.8.8"),
    ("Quad9 Security", "9.9.9.9"),
    ("OpenDNS", "208.67.222.222"),
    ("AdGuard DNS", "94.140.14.14"),
    ("Level3", "4.2.2.2"),
]


_DNS_BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
}
_DNS_BLOCKED_SUFFIXES = (".local", ".internal", ".localdomain", ".onion", ".home.arpa", ".lan", ".arpa", ".invalid")


def _validate_dns_target_and_args(ip: str, port: int, runs: int, timeout: float) -> str:
    """Validate DNS server target and benchmark options against SSRF/IMDS and invalid numeric args."""
    import ipaddress
    import math

    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid DNS port (expected int 1..65535): {port!r}")
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < 1:
        raise ValueError(f"Invalid DNS benchmark run count (expected int >= 1): {runs!r}")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0
    ):
        raise ValueError(f"Invalid DNS timeout (expected positive finite seconds): {timeout!r}")

    raw = ip if isinstance(ip, str) else ""
    low_raw = raw.lower()
    if any(ch in raw for ch in ("\r", "\n", "\x00", "\t")) or any(
        tok in low_raw for tok in ("%0d", "%0a", "%00", "%09")
    ):
        raise ValueError("DNS target contains forbidden control characters")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("DNS target cannot be empty")
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    if any(ch.isspace() for ch in unbracketed):
        raise ValueError("DNS target contains forbidden whitespace")
    low = unbracketed.rstrip(".").lower()
    if not low or low in _DNS_BLOCKED_HOSTS or low.endswith(_DNS_BLOCKED_SUFFIXES):
        raise ValueError("Blocked restricted metadata or internal DNS target")

    try:
        ip_obj = ipaddress.ip_address(unbracketed.split("%", 1)[0])
    except ValueError:
        return cleaned

    ip_obj = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        raise ValueError("Blocked link-local, unspecified, or multicast DNS target")
    if str(ip_obj) in ("100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254"):
        raise ValueError("Blocked restricted cloud metadata DNS target")
    return cleaned


def test_dns_latency(ip: str, port: int = 53, runs: int = 3, timeout: float = 2.0) -> float:
    clean_ip = _validate_dns_target_and_args(ip, port=port, runs=runs, timeout=timeout)
    latencies = []
    for _ in range(runs):
        start = time.time()
        try:
            with socket.create_connection((clean_ip, port), timeout=timeout):
                lat = (time.time() - start) * 1000.0
                latencies.append(lat)
        except Exception:
            pass
        time.sleep(0.05)

    if latencies:
        return round(sum(latencies) / len(latencies), 1)
    return 9999.0


def benchmark_servers(
    servers: List[Tuple[str, str]] | None = None,
    port: int = 53,
    runs: int = 3,
    timeout: float = 2.0,
) -> list[dict]:
    """Benchmark DNS servers concurrently and return sorted results."""
    if servers is not None and (isinstance(servers, (str, bytes)) or not isinstance(servers, (list, tuple))):
        raise ValueError("servers must be a list or tuple of (name, host) pairs.")
    targets = servers if servers is not None else DNS_SERVERS
    _validate_dns_target_and_args("127.0.0.1", port=port, runs=runs, timeout=timeout)
    validated_targets = [
        (name, _validate_dns_target_and_args(ip, port=port, runs=runs, timeout=timeout))
        for name, ip in targets
    ]
    targets = validated_targets

    def _probe(item: Tuple[str, str]) -> dict:
        name, ip = item
        avg_ms = test_dns_latency(ip, port=port, runs=runs, timeout=timeout)
        return {"name": name, "ip": ip, "latency_ms": avg_ms, "reachable": avg_ms < 9000.0}

    with ThreadPoolExecutor(max_workers=min(8, max(1, len(targets)))) as pool:
        results = list(pool.map(_probe, targets))

    return sorted(results, key=lambda r: (not r["reachable"], r["latency_ms"]))


def run_benchmark(runs: int = 3, as_json: bool = False):
    results = benchmark_servers(runs=runs)
    if as_json:
        print(json.dumps(results, indent=2))
        return results

    print("\n" + "=" * 55)
    print("      FASTEST DNS RESOLVER BENCHMARK")
    print("=" * 55)

    reachable = [r for r in results if r["reachable"]]
    for r in results:
        status = f"{r['latency_ms']:>6.1f} ms" if r["reachable"] else " TIMEOUT"
        print(f"[*] {r['name']:<20} ({r['ip']:<15}) -> {status}")

    print("-" * 55)
    if reachable:
        fastest = reachable[0]
        print(f"🏆 FASTEST RESOLVER: {fastest['name']} ({fastest['ip']}) with {fastest['latency_ms']} ms latency!")
    else:
        print("[!] No DNS servers responded.")
    print("=" * 55 + "\n")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Concurrent DNS Latency Benchmark")
    parser.add_argument("--runs", type=int, default=3, help="Number of probes per server (default: 3)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()
    run_benchmark(runs=args.runs, as_json=args.as_json)
