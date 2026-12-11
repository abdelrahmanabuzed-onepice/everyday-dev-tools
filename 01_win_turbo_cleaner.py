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
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;\s]|$))([^\\/:*?\"<>|\r\n';\]\},]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;'\s]))([^/\r\n\s\"';<>\]\},]+)"
)


def _scrub_user_path(text: str) -> str:
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return ""
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    return _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)


def _is_reparse_point(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(getattr(st, "st_mode", 0)):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & 0x400:
            tag = getattr(st, "st_reparse_tag", 0)
            return tag in (0, 0xA0000003, 0xA000000C)
        return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _has_reparse_ancestor(path: str) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    if not isinstance(path, str) or not path.strip():
        return True
    try:
        cur = os.path.abspath(path)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not cur or parent == cur:
            break
        if _is_reparse_point(cur):
            return True
        cur = parent
    return False


def get_dir_size_mb(path: str) -> float:
    total_bytes = 0
    if not isinstance(path, str) or not os.path.exists(path) or _has_reparse_ancestor(path):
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
    if not isinstance(path, str) or not os.path.exists(path) or _has_reparse_ancestor(path):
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
                _remove_tree_no_reparse(item_path)
            else:
                os.unlink(item_path)
        except OSError:
            pass

    if dry_run:
        return {"freed_mb": round(matched_bytes / (1024 * 1024), 2), "items_matched": matched, "dry_run": True}

    after_mb = get_dir_size_mb(path)
    return {"freed_mb": round(max(0.0, before_mb - after_mb), 2), "items_matched": matched, "dry_run": False}


def _remove_tree_no_reparse(tree_path: str) -> None:
    """Recursively remove a directory tree without following nested junctions or symlinks."""
    try:
        st = os.lstat(tree_path)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or (
        bool(getattr(st, "st_file_attributes", 0) & 0x400)
        and getattr(st, "st_reparse_tag", 0) in (0, 0xA0000003, 0xA000000C)
    ):
        try:
            os.unlink(tree_path)
        except OSError:
            try:
                os.rmdir(tree_path)
            except OSError:
                pass
        return
    if not stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(tree_path)
        except OSError:
            pass
        return
    try:
        with os.scandir(tree_path) as it:
            entries = list(it)
    except OSError:
        return
    for entry in entries:
        try:
            child_st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        is_reparse = stat.S_ISLNK(child_st.st_mode) or (
            bool(getattr(child_st, "st_file_attributes", 0) & 0x400)
            and getattr(child_st, "st_reparse_tag", 0) in (0, 0xA0000003, 0xA000000C)
        )
        if is_reparse or not stat.S_ISDIR(child_st.st_mode):
            try:
                os.unlink(entry.path)
            except OSError:
                try:
                    os.rmdir(entry.path)
                except OSError:
                    pass
        else:
            _remove_tree_no_reparse(entry.path)
    try:
        os.rmdir(tree_path)
    except OSError:
        pass


def run_cleaner(dry_run: bool = False, older_than_days: int = 1, as_json: bool = False):
    if isinstance(older_than_days, bool) or older_than_days < 0:
        raise ValueError("older_than_days must be a non-negative integer")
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
