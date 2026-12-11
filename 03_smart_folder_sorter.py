"""
Tool 3: Smart Desktop & Downloads Sorter
Automatically sorts messy folders into clean, organized subfolders by file category without overwriting.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
from typing import Any, Dict, List

CATEGORIES = {
    "Documents": [".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".txt", ".csv", ".rtf"],
    "Images": [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp", ".ico"],
    "Archives": [".zip", ".rar", ".7z", ".tar", ".gz", ".iso"],
    "Installers": [".exe", ".msi", ".bat", ".cmd"],
    "Code_Scripts": [".py", ".js", ".html", ".css", ".json", ".sql", ".ps1", ".cpp", ".java"],
    "Media_Audio_Video": [".mp4", ".mkv", ".mp3", ".wav", ".avi", ".mov"],
}


def _is_reparse_or_symlink(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _is_within_root(path: str, root_real: str) -> bool:
    """Ensure resolved path stays strictly inside target folder root."""
    cand_real = os.path.realpath(path)
    return cand_real == root_real or cand_real.startswith(root_real + os.sep)


def _unique_dest_path(dest_dir: str, filename: str) -> str:
    """Resolve a collision-free destination path using incremental _copyN suffixes."""
    candidate = os.path.join(dest_dir, filename)
    if not os.path.exists(candidate):
        return candidate
    base, ext_part = os.path.splitext(filename)
    counter = 1
    while True:
        candidate = os.path.join(dest_dir, f"{base}_copy{counter}{ext_part}")
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def organize_folder(folder_path: str, dry_run: bool = False, quiet: bool = False) -> Dict[str, Any]:
    if not isinstance(folder_path, str) or not folder_path.strip() or any(ord(c) < 32 or ord(c) == 127 for c in folder_path):
        raise ValueError("Invalid folder path.")
    if _is_reparse_or_symlink(folder_path):
        raise ValueError("Refusing symlink or NTFS junction root folder.")
    if not os.path.isdir(folder_path):
        if not quiet:
            print(f"Error: {folder_path} is not a valid directory.")
        return {"moved": 0, "categories": {}, "error": "Invalid directory"}

    if not quiet:
        print(f"\n[*] Scanning & Sorting: {folder_path} (Dry Run: {dry_run})")
    moved_count = 0
    category_counts: Dict[str, int] = {}
    moves: List[Dict[str, str]] = []

    for item in sorted(os.listdir(folder_path)):
        if item == ".sort_manifest.json":
            continue
        src_path = os.path.join(folder_path, item)
        if os.path.isdir(src_path) or _is_reparse_or_symlink(src_path):
            continue

        ext = os.path.splitext(item)[1].lower()
        if not ext:
            continue

        target_category = "Other_Files"
        for cat_name, extensions in CATEGORIES.items():
            if ext in extensions:
                target_category = cat_name
                break

        dest_dir = os.path.join(folder_path, target_category)

        if not dry_run:
            os.makedirs(dest_dir, exist_ok=True)
            dest_path = _unique_dest_path(dest_dir, item)
            shutil.move(src_path, dest_path)
            moves.append({"src": src_path, "dest": dest_path})

        if not quiet:
            print(f"  -> [{target_category}] {item}")
        moved_count += 1
        category_counts[target_category] = category_counts.get(target_category, 0) + 1

    if not dry_run and moves:
        manifest_path = os.path.join(folder_path, ".sort_manifest.json")
        if _is_reparse_or_symlink(manifest_path):
            raise ValueError("Refusing symlink .sort_manifest.json destination.")
        fd, tmp_manifest = tempfile.mkstemp(prefix=".sort_", suffix=".tmp", dir=folder_path)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as mf:
                json.dump(moves, mf, indent=2, ensure_ascii=False)
                mf.flush()
                os.fsync(mf.fileno())
            os.replace(tmp_manifest, manifest_path)
        except Exception:
            try:
                os.unlink(tmp_manifest)
            except OSError:
                pass
            raise

    if not quiet:
        print(f"\n[+] Total items sorted: {moved_count}\n")
    return {"moved": moved_count, "categories": category_counts, "dry_run": dry_run}


def undo_sort(folder_path: str) -> Dict[str, Any]:
    """Revert the most recent organize_folder() run safely using .sort_manifest.json."""
    if not isinstance(folder_path, str) or not folder_path.strip() or any(ord(c) < 32 or ord(c) == 127 for c in folder_path):
        raise ValueError("Invalid folder path.")
    if _is_reparse_or_symlink(folder_path):
        raise ValueError("Refusing symlink or NTFS junction root folder.")
    root_real = os.path.realpath(folder_path)
    manifest_path = os.path.join(folder_path, ".sort_manifest.json")
    if _is_reparse_or_symlink(manifest_path):
        raise ValueError("Refusing symlink .sort_manifest.json file.")
    if not os.path.isfile(manifest_path):
        return {"restored": 0, "skipped_unsafe": 0, "error": "No .sort_manifest.json found"}

    with open(manifest_path, "r", encoding="utf-8") as mf:
        moves = json.load(mf)
    if not isinstance(moves, list):
        raise ValueError("Corrupted .sort_manifest.json: expected a JSON array of move records.")

    restored = 0
    skipped_unsafe = 0
    for entry in reversed(moves):
        src = entry.get("src", "")
        dest = entry.get("dest", "")
        if not dest or not src:
            continue
        if not (_is_within_root(src, root_real) and _is_within_root(dest, root_real)):
            skipped_unsafe += 1
            continue
        if _is_reparse_or_symlink(dest):
            skipped_unsafe += 1
            continue
        if os.path.exists(dest) and not os.path.exists(src):
            shutil.move(dest, src)
            restored += 1
    os.remove(manifest_path)
    return {"restored": restored, "skipped_unsafe": skipped_unsafe}


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smart Folder Sorter with Undo Manifest")
    parser.add_argument("folder", nargs="?", default=".", help="Target folder path")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without moving files")
    parser.add_argument("--undo", action="store_true", help="Revert the last sort operation")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)
    res = undo_sort(args.folder) if args.undo else organize_folder(args.folder, dry_run=args.dry_run, quiet=args.as_json)
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
