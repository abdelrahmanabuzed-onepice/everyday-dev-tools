"""
Tool 10: Differential Smart File Backup with SHA-256 Verification
Only backs up new or modified files, guards against recursive self-copy,
supports dry-run preview, exclude patterns, standalone integrity verification,
and JSON automation output.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import logging
import os
import shutil
import stat
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Tuple

logger = logging.getLogger("everyday_dev_tools.backup")

DEFAULT_EXCLUDES: Tuple[str, ...] = (".git", "__pycache__", "node_modules", ".pytest_cache")


def _is_reparse_or_symlink(path: object) -> bool:
    """Return True (fail-closed on invalid/blank/control/OSError paths) if path is a symlink or NTFS junction."""
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return True
    try:
        if os.path.islink(path):
            return True
    except OSError:
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_reparse_ancestor(path: str) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return True
    try:
        cur = os.path.abspath(path)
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


def get_file_hash(filepath: str) -> str:
    hasher = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError as exc:
        logger.debug("Failed to hash file %s: %s", filepath, exc)
        return ""


def _is_excluded(name: str, rel_path: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        if not pat:
            continue
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat):
            return True
    return False


def _needs_copy(src_file: str, dst_file: str) -> Tuple[bool, str]:
    if not os.path.exists(dst_file):
        return True, ""
    if os.path.getsize(src_file) != os.path.getsize(dst_file):
        return True, ""
    src_hash = get_file_hash(src_file)
    dst_hash = get_file_hash(dst_file)
    if not src_hash or not dst_hash or src_hash != dst_hash:
        return True, src_hash
    return False, src_hash


def run_backup(
    source_dir: str,
    backup_dir: str,
    dry_run: bool = False,
    exclude: Iterable[str] = (),
    quiet: bool = False,
) -> Dict[str, Any]:
    if (
        not isinstance(source_dir, str)
        or not isinstance(backup_dir, str)
        or any(ord(c) < 32 or ord(c) == 127 for c in source_dir)
        or any(ord(c) < 32 or ord(c) == 127 for c in backup_dir)
    ):
        raise ValueError("Source and backup directories must be clean non-control strings.")
    if (
        _is_reparse_or_symlink(source_dir)
        or _is_reparse_or_symlink(backup_dir)
        or _has_reparse_ancestor(source_dir)
        or _has_reparse_ancestor(backup_dir)
    ):
        raise ValueError("Source and backup roots cannot be symlinks or NTFS junctions.")
    if not os.path.isdir(source_dir):
        if not quiet:
            print(f"Source directory not found: {source_dir}")
        return {
            "copied": 0,
            "skipped": 0,
            "verified_failed": 0,
            "excluded": 0,
            "total_bytes": 0,
            "dry_run": dry_run,
            "error": "Source directory not found",
        }

    src_real = os.path.realpath(source_dir)
    dst_real = os.path.realpath(backup_dir)
    if src_real == dst_real or src_real.startswith(dst_real + os.sep):
        raise ValueError("Source directory cannot equal or reside inside the backup directory.")

    exclude_patterns = tuple(exclude)
    if not dry_run:
        os.makedirs(backup_dir, exist_ok=True)

    if not quiet:
        mode = "DRY-RUN PREVIEW" if dry_run else "SHA-256 VERIFIED"
        print("\n" + "=" * 55)
        print(f"      DIFFERENTIAL FILE BACKUP ({mode})")
        print("=" * 55)
        print(f"Source: {source_dir}")
        print(f"Dest:   {backup_dir}\n")

    copied_count = 0
    skipped_count = 0
    verified_failed = 0
    excluded_count = 0
    reparse_skipped = 0
    total_bytes = 0
    planned_files: List[str] = []

    for root, dirs, files in os.walk(source_dir):
        # Prune backup_dir, reparse/symlink directories, and excluded directories
        kept_dirs = []
        for d in dirs:
            d_path = os.path.join(root, d)
            if _is_reparse_or_symlink(d_path):
                reparse_skipped += 1
                continue
            d_real = os.path.realpath(d_path)
            if d_real == dst_real or d_real.startswith(dst_real + os.sep):
                continue
            rel_d = os.path.relpath(d_path, source_dir)
            if _is_excluded(d, rel_d, exclude_patterns):
                excluded_count += 1
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        rel_path = os.path.relpath(root, source_dir)
        target_root = backup_dir if rel_path == "." else os.path.join(backup_dir, rel_path)

        for f in files:
            src_file = os.path.join(root, f)
            if _is_reparse_or_symlink(src_file):
                reparse_skipped += 1
                continue
            rel_file = f if rel_path == "." else os.path.join(rel_path, f)
            if _is_excluded(f, rel_file, exclude_patterns):
                excluded_count += 1
                continue

            dst_file = os.path.join(target_root, f)
            needs_copy, src_hash = _needs_copy(src_file, dst_file)

            if needs_copy:
                file_size = os.path.getsize(src_file)
                if dry_run:
                    if not quiet:
                        print(f"  [~] Would Copy: {rel_file}")
                    copied_count += 1
                    total_bytes += file_size
                    planned_files.append(rel_file)
                    continue

                if _is_reparse_or_symlink(target_root) or _is_reparse_or_symlink(dst_file) or _has_reparse_ancestor(dst_file):
                    reparse_skipped += 1
                    continue
                os.makedirs(target_root, exist_ok=True)
                if _is_reparse_or_symlink(target_root) or _has_reparse_ancestor(dst_file):
                    reparse_skipped += 1
                    continue
                if not src_hash:
                    src_hash = get_file_hash(src_file)
                tmp_fd, tmp_dst = tempfile.mkstemp(prefix=".bak_", suffix=".tmp", dir=target_root)
                os.close(tmp_fd)
                try:
                    shutil.copy2(src_file, tmp_dst)
                    dst_hash = get_file_hash(tmp_dst)
                    if _is_reparse_or_symlink(dst_file) or _has_reparse_ancestor(dst_file):
                        if os.path.exists(tmp_dst):
                            os.remove(tmp_dst)
                        reparse_skipped += 1
                        continue
                    if src_hash and dst_hash == src_hash:
                        os.replace(tmp_dst, dst_file)
                        if not quiet:
                            print(f"  [+] Copied & Verified: {rel_file}")
                        copied_count += 1
                        total_bytes += file_size
                        planned_files.append(rel_file)
                    else:
                        if os.path.exists(tmp_dst):
                            os.remove(tmp_dst)
                        if not quiet:
                            print(f"  [!] Hash Mismatch: {rel_file}")
                        verified_failed += 1
                except BaseException as exc:
                    if os.path.exists(tmp_dst):
                        try:
                            os.remove(tmp_dst)
                        except OSError:
                            pass
                    if not isinstance(exc, OSError):
                        raise
                    logger.debug("Backup copy error for %s: %s", rel_file, exc)
                    verified_failed += 1
            else:
                skipped_count += 1

    if not quiet:
        print("-" * 55)
        action_word = "would copy" if dry_run else "verified"
        print(
            f"[+] Backup Complete: {copied_count} {action_word}, {skipped_count} unchanged skipped, "
            f"{excluded_count} excluded, {reparse_skipped} reparse skipped, {verified_failed} hash mismatches."
        )
        print("=" * 55 + "\n")

    return {
        "copied": copied_count,
        "skipped": skipped_count,
        "verified_failed": verified_failed,
        "excluded": excluded_count,
        "reparse_skipped": reparse_skipped,
        "total_bytes": total_bytes,
        "dry_run": dry_run,
        "files": planned_files,
    }


def verify_backup(
    source_dir: str,
    backup_dir: str,
    exclude: Iterable[str] = (),
    quiet: bool = False,
) -> Dict[str, Any]:
    """Audit an existing backup folder against source_dir using SHA-256 without modifying disk."""
    if (
        not isinstance(source_dir, str)
        or not isinstance(backup_dir, str)
        or any(ord(c) < 32 or ord(c) == 127 for c in source_dir)
        or any(ord(c) < 32 or ord(c) == 127 for c in backup_dir)
    ):
        raise ValueError("Source and backup directories must be clean non-control strings.")
    if (
        _is_reparse_or_symlink(source_dir)
        or _is_reparse_or_symlink(backup_dir)
        or _has_reparse_ancestor(source_dir)
        or _has_reparse_ancestor(backup_dir)
    ):
        raise ValueError("Source and backup roots cannot be symlinks or NTFS junctions.")
    if not os.path.isdir(source_dir) or not os.path.isdir(backup_dir):
        return {
            "ok": False,
            "matched": 0,
            "missing": [],
            "mismatched": [],
            "error": "Source or backup directory not found",
        }

    dst_real = os.path.realpath(backup_dir)
    exclude_patterns = tuple(exclude)
    matched = 0
    missing: List[str] = []
    mismatched: List[str] = []

    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [
            d for d in dirs
            if not _is_reparse_or_symlink(os.path.join(root, d))
            and os.path.realpath(os.path.join(root, d)) != dst_real
            and not os.path.realpath(os.path.join(root, d)).startswith(dst_real + os.sep)
            and not _is_excluded(d, os.path.relpath(os.path.join(root, d), source_dir), exclude_patterns)
        ]
        rel_path = os.path.relpath(root, source_dir)
        target_root = backup_dir if rel_path == "." else os.path.join(backup_dir, rel_path)

        for f in files:
            src_file = os.path.join(root, f)
            if _is_reparse_or_symlink(src_file):
                continue
            rel_file = f if rel_path == "." else os.path.join(rel_path, f)
            if _is_excluded(f, rel_file, exclude_patterns):
                continue
            dst_file = os.path.join(target_root, f)
            if not os.path.exists(dst_file):
                missing.append(rel_file)
            elif get_file_hash(src_file) != get_file_hash(dst_file):
                mismatched.append(rel_file)
            else:
                matched += 1

    ok = (len(missing) == 0 and len(mismatched) == 0)
    if not quiet:
        print(f"[*] Backup Integrity Verify: matched={matched}, missing={len(missing)}, mismatched={len(mismatched)}, ok={ok}")
    return {"ok": ok, "matched": matched, "missing": missing, "mismatched": mismatched}


def _parse_excludes(raw: List[str]) -> Tuple[str, ...]:
    items: List[str] = []
    for entry in raw:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return tuple(items)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Differential Smart File Backup with SHA-256 verification")
    parser.add_argument("source", help="Source directory path")
    parser.add_argument("backup", help="Backup destination directory path")
    parser.add_argument("--dry-run", action="store_true", help="Preview files to copy without modifying disk")
    parser.add_argument("--verify", action="store_true", help="Audit backup integrity against source via SHA-256")
    parser.add_argument("--exclude", action="append", default=[], help="Glob/folder pattern to exclude (repeatable or comma-separated)")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    args = parser.parse_args(argv)

    excludes = _parse_excludes(args.exclude)
    if args.verify:
        result = verify_backup(args.source, args.backup, exclude=excludes, quiet=args.json)
    else:
        result = run_backup(args.source, args.backup, dry_run=args.dry_run, exclude=excludes, quiet=args.json)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    if result.get("error") or (args.verify and result.get("ok") is False):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
