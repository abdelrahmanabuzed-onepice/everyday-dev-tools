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


def test_dns_latency(ip: str, port: int = 53, runs: int = 3, timeout: float = 2.0) -> float:
    latencies = []
    for _ in range(runs):
        start = time.time()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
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
    targets = servers if servers is not None else DNS_SERVERS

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
