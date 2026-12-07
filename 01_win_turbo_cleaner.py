"""
Tool 1: Windows Turbo Cache & Temp Purger
Cleans temporary junk caches safely with dry-run preview, age filtering, and reparse-point guards.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import tempfile
import time
from typing import Dict

_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n';]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"';<>]+)"
)


def _scrub_user_path(text: str) -> str:
    if not text:
        return ""
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    return _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)


def _is_reparse_point(path: str) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return os.path.islink(path) or bool(attrs & 0x400)
    except OSError:
        return True


def get_dir_size_mb(path: str) -> float:
    total_bytes = 0
    if not os.path.exists(path) or _is_reparse_point(path):
        return 0.0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not _is_reparse_point(os.path.join(root, d))]
        for f in files:
            fp = os.path.join(root, f)
            try:
                if os.path.isfile(fp) and not _is_reparse_point(fp):
                    total_bytes += os.path.getsize(fp)
            except OSError:
                pass
    return round(total_bytes / (1024 * 1024), 2)


def clean_directory(path: str, dry_run: bool = False, older_than_days: int = 0) -> Dict[str, float | int | bool]:
    """Safely purge temp items older than `older_than_days` (or preview with `dry_run=True`)."""
    if not os.path.exists(path) or _is_reparse_point(path):
        return {"freed_mb": 0.0, "items_matched": 0, "dry_run": dry_run}

    try:
        safe_days = 0 if isinstance(older_than_days, bool) else max(0, int(older_than_days))
    except (TypeError, ValueError):
        safe_days = 0
    cutoff = time.time() - (safe_days * 86400)
    before_mb = get_dir_size_mb(path)
    matched = 0
    matched_bytes = 0

    for item in os.listdir(path):
        item_path = os.path.join(path, item)
        if _is_reparse_point(item_path):
            continue
        try:
            st = os.lstat(item_path)
            if safe_days > 0 and st.st_mtime > cutoff:
                continue
            matched += 1
            if dry_run:
                if stat.S_ISDIR(st.st_mode):
                    matched_bytes += int(get_dir_size_mb(item_path) * 1024 * 1024)
                else:
                    matched_bytes += st.st_size
                continue
            if stat.S_ISDIR(st.st_mode):
                shutil.rmtree(item_path, ignore_errors=True)
            else:
                os.unlink(item_path)
        except OSError:
            pass

    if dry_run:
        return {"freed_mb": round(matched_bytes / (1024 * 1024), 2), "items_matched": matched, "dry_run": True}

    after_mb = get_dir_size_mb(path)
    return {"freed_mb": round(max(0.0, before_mb - after_mb), 2), "items_matched": matched, "dry_run": False}


def run_cleaner(dry_run: bool = False, older_than_days: int = 1, as_json: bool = False):
    targets = [
        ("User Temp Directory", tempfile.gettempdir()),
        ("Windows Temp", r"C:\Windows\Temp"),
    ]
    report = []
    total_freed = 0.0
    for name, path in targets:
        res = clean_directory(path, dry_run=dry_run, older_than_days=older_than_days)
        total_freed += float(res["freed_mb"])
        report.append({"name": name, "path": _scrub_user_path(path), **res})

    if as_json:
        print(json.dumps({"dry_run": dry_run, "older_than_days": older_than_days, "total_freed_mb": round(total_freed, 2), "targets": report}, indent=2))
        return report

    print("\n" + "=" * 55)
    mode_tag = " [DRY-RUN]" if dry_run else ""
    print(f"      WINDOWS TURBO CACHE & TEMP PURGER{mode_tag}")
    print("=" * 55)
    for r in report:
        print(f"[*] {r['name']} ({r['path']}) -> {r['items_matched']} items, {r['freed_mb']:.2f} MB")
    print("-" * 55)
    print(f"[+] Total Disk Space {'Reclaimable' if dry_run else 'Reclaimed'}: {total_freed:.2f} MB")
    print("=" * 55 + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe Windows Temp & Cache Cleaner")
    parser.add_argument("--dry-run", action="store_true", help="Preview reclaimable space without deleting files")
    parser.add_argument("--days", type=int, default=1, help="Only purge items older than N days (default: 1)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary")
    args = parser.parse_args()
    run_cleaner(dry_run=args.dry_run, older_than_days=args.days, as_json=args.as_json)
