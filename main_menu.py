"""
Everyday Dev Tools - Unified Master Launcher
Interactive terminal menu & CLI dispatcher for 10 productivity & security utilities.
Author: Abdelrahman Abouzed
"""

import argparse
import json
import os
import subprocess
import sys

TOOLS = [
    ("1", "Windows Turbo Cache & Temp Purger", "01_win_turbo_cleaner.py"),
    ("2", "Phishing Link & Suspicious URL Defanger", "02_phishing_link_defanger.py"),
    ("3", "Smart Desktop & Downloads Sorter", "03_smart_folder_sorter.py"),
    ("4", "Fastest DNS Benchmark & Ping Tester", "04_fastest_dns_benchmark.py"),
    ("5", "Offline PDF Toolkit (Extract, Inspect, Merge)", "05_pdf_text_extractor_merger.py"),
    ("6", "Port Pulse Checker (Multi-Service Scanner)", "06_port_pulse_checker.py"),
    ("7", "CSV & Excel (.xlsx) Deduplicator / Cleaner", "07_csv_excel_deduper.py"),
    ("8", "Windows Startup & Persistence Guard", "08_autorun_persistence_guard.py"),
    ("9", "Password Shannon Entropy & Security Auditor", "09_password_entropy_auditor.py"),
    ("10", "Differential Smart File Backup (SHA-256)", "10_smart_file_backup.py"),
]


def _configure_stdio() -> None:
    """Prevent UnicodeEncodeError under Windows cp1252 streams."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def print_banner():
    print("\n===========================================================")
    print("  EVERYDAY DEV & SYSADMIN TOOLKIT by Abdelrahman Abouzed")
    print("  10 High-Demand Automation, Diagnostics & Security Tools")
    print("===========================================================")
    for num, name, _ in TOOLS:
        print(f"  [{num:>2}] {name}")
    print("  [ 0] Exit")
    print("=" * 59)


def run_tool_by_id(choice: str, extra_args=None) -> int:
    """Run one registered tool by ID and return its exit code."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    matched = [t for t in TOOLS if t[0] == choice]
    if not matched:
        print("[!] Invalid selection. Please choose a number from 1 to 10.")
        return 1
    _, tool_name, script_file = matched[0]
    script_path = os.path.join(script_dir, script_file)
    cmd = [sys.executable, script_path] + (extra_args or [])
    print(f"\n[*] Launching: {tool_name}...\n")
    return subprocess.run(cmd).returncode


def check_tools_health() -> list[dict]:
    """Verify all 10 registered tool scripts exist and parse cleanly."""
    import ast
    script_dir = os.path.dirname(os.path.abspath(__file__))
    report = []
    for num, name, script_file in TOOLS:
        path = os.path.join(script_dir, script_file)
        ok = False
        err = ""
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    ast.parse(f.read(), filename=script_file)
                ok = True
            except SyntaxError as exc:
                err = str(exc)
        else:
            err = "Missing script file"
        report.append({"id": num, "name": name, "script": script_file, "ok": ok, "error": err})
    return report


def main():
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Everyday Dev Tools - CLI & Interactive Launcher")
    parser.add_argument("--list", action="store_true", help="List available tools non-interactively")
    parser.add_argument("--check", action="store_true", help="Verify all 10 tool scripts exist and have valid syntax")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output tool list/check as JSON")
    parser.add_argument("--run", type=str, metavar="ID", help="Run tool by numeric ID (1-10)")
    parser.add_argument("extra_args", nargs=argparse.REMAINDER, help="Extra arguments forwarded to the tool")
    args = parser.parse_args()

    if args.check:
        health = check_tools_health()
        if args.as_json:
            print(json.dumps(health, indent=2))
        else:
            for item in health:
                tag = "[OK]" if item["ok"] else f"[FAIL: {item['error']}]"
                print(f"  {tag} [{item['id']:>2}] {item['script']}")
        sys.exit(0 if all(h["ok"] for h in health) else 1)

    if args.list:
        if args.as_json:
            print(json.dumps([{"id": i, "name": n, "script": s} for i, n, s in TOOLS], indent=2))
        else:
            print_banner()
        return

    if args.run:
        sys.exit(run_tool_by_id(args.run.strip(), args.extra_args))

    while True:
        print_banner()
        try:
            choice = input("\n[?] Select a tool to launch [0-10]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nGoodbye!")
            break

        if choice in ("0", "q", "quit", "exit"):
            print("Exiting. Have a great day!")
            break

        try:
            run_tool_by_id(choice)
        except Exception as e:
            print(f"[!] Error running tool: {e}")

        input("\n[Press Enter to return to main menu...]")


if __name__ == "__main__":
    main()
