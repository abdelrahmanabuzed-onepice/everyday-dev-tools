"""
Tool 7: Fast CSV & Lead Deduplicator & Cleaner
Trims whitespace, fixes broken encodings, removes duplicate rows, and reports clean yield.
Author: Abdelrahman Abouzed
"""

import argparse
import csv
import io
import json
import os
import stat
import sys
import tempfile
from typing import Any, Dict, Optional

_MAX_TABULAR_BYTES = 64 * 1024 * 1024


def _is_symlink_or_reparse(path: object) -> bool:
    if not isinstance(path, str) or not path:
        return False
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_symlink_or_reparse_ancestor(path: str) -> bool:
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
        if _is_symlink_or_reparse(cur):
            return True
        cur = parent
    return False


def _csv_safe_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection characters while keeping multiline/benign text intact."""
    s = "" if value is None else str(value).replace("\r\n", "\n").replace("\r", "\n")
    stripped = s.lstrip(" \t\r\n\x0b\x0c")
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r", "\x0b", "\x0c") or (stripped and stripped[0] in ("=", "+", "-", "@"))):
        return f"'{s}"
    return s


def clean_csv(
    input_path: str,
    output_path: Optional[str] = None,
    key_column: Optional[str] = None,
    sanitize_formulas: bool = True,
) -> Optional[Dict[str, Any]]:
    """Deduplicate and normalize a CSV file while preserving quoted multi-line cells."""
    if not isinstance(input_path, str) or not input_path.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in input_path):
        raise ValueError("Invalid input CSV path.")
    if _is_symlink_or_reparse(input_path) or _has_symlink_or_reparse_ancestor(input_path):
        raise ValueError("Refusing symlink or reparse input CSV path.")
    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return None
    if os.path.getsize(input_path) > _MAX_TABULAR_BYTES:
        raise ValueError("Input CSV exceeds maximum allowed file size.")

    if not output_path:
        base, ext = os.path.splitext(input_path)
        output_path = f"{base}_deduped{ext}"
    if (
        not isinstance(output_path, str)
        or not output_path.strip()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in output_path)
        or _is_symlink_or_reparse(output_path)
        or _has_symlink_or_reparse_ancestor(output_path)
    ):
        raise ValueError("Refusing symlink, reparse, or invalid output CSV path.")

    encodings_to_try = ["utf-8-sig", "utf-8", "windows-1256", "latin1"]
    content = None
    used_encoding = "utf-8"

    for enc in encodings_to_try:
        try:
            with open(input_path, "r", encoding=enc, newline="") as f:
                content = f.read()
                used_encoding = enc
                break
        except UnicodeDecodeError:
            continue

    if content is None:
        print("[!] Could not decode file with standard encodings.")
        return None

    reader = csv.reader(io.StringIO(content, newline=""))
    header = next(reader, None)
    if not header:
        print("[!] Empty CSV file.")
        return None

    clean_header = [h.strip() for h in header]
    key_idx = 0
    if key_column:
        norm_map = {h.lower(): idx for idx, h in enumerate(clean_header)}
        lookup = key_column.strip().lower()
        if lookup not in norm_map:
            raise ValueError(f"Key column '{key_column}' not found in CSV headers: {clean_header}")
        key_idx = norm_map[lookup]

    seen_keys = set()
    cleaned_rows = [clean_header]
    total_rows = 0
    duplicate_rows = 0

    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        total_rows += 1
        norm_row = [cell.replace("\r\n", "\n").strip() for cell in row]
        identifier = norm_row[key_idx].lower() if key_idx < len(norm_row) else tuple(norm_row)
        if identifier in seen_keys:
            duplicate_rows += 1
            continue
        seen_keys.add(identifier)
        cleaned_rows.append(norm_row)

    out_dir = os.path.dirname(os.path.abspath(output_path)) or "."
    if _is_symlink_or_reparse(out_dir) or _has_symlink_or_reparse_ancestor(out_dir):
        raise ValueError("Refusing symlink or reparse output directory.")
    os.makedirs(out_dir, exist_ok=True)
    if _is_symlink_or_reparse(out_dir) or _has_symlink_or_reparse_ancestor(out_dir) or _is_symlink_or_reparse(output_path):
        raise ValueError("Refusing symlink or reparse output directory.")
    out_rows = (
        [cleaned_rows[0]] + [[_csv_safe_cell(cell) for cell in r] for r in cleaned_rows[1:]]
        if sanitize_formulas
        else cleaned_rows
    )
    fd, tmp_csv = tempfile.mkstemp(prefix=".csv_clean_", suffix=".tmp", dir=out_dir)
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerows(out_rows)
            f.flush()
            os.fsync(f.fileno())
        if _is_symlink_or_reparse(output_path):
            raise ValueError("Refusing symlink or reparse output CSV path.")
        os.replace(tmp_csv, output_path)
    except BaseException:
        try:
            os.unlink(tmp_csv)
        except OSError:
            pass
        raise

    stats = {
        "source": input_path,
        "encoding": used_encoding,
        "total_rows": total_rows,
        "duplicates_removed": duplicate_rows,
        "clean_rows": len(cleaned_rows) - 1,
        "output": output_path,
    }
    print("\n" + "=" * 55)
    print("      CSV DEDUPLICATOR & CLEANER REPORT")
    print("=" * 55)
    print(f"Source File:       {input_path} ({used_encoding})")
    print(f"Total Rows Scanned: {total_rows}")
    print(f"Duplicates Removed: {duplicate_rows}")
    print(f"Clean Rows Kept:   {stats['clean_rows']}")
    print(f"Cleaned Output:    {output_path}")
    print("=" * 55 + "\n")
    return stats


def clean_excel(
    input_path: str,
    output_path: Optional[str] = None,
    key_column: Optional[str] = None,
    sanitize_formulas: bool = True,
) -> Optional[Dict[str, Any]]:
    """Deduplicate an .xlsx Excel workbook while preserving the header row."""
    if (
        not isinstance(input_path, str)
        or not input_path.strip()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in input_path)
        or _is_symlink_or_reparse(input_path)
        or _has_symlink_or_reparse_ancestor(input_path)
    ):
        raise ValueError("Refusing symlink, reparse, or invalid input Excel path.")
    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return None
    if os.path.getsize(input_path) > _MAX_TABULAR_BYTES:
        raise ValueError("Input Excel file exceeds maximum allowed file size.")
    try:
        import openpyxl  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Excel (.xlsx) deduplication requires `openpyxl` (`pip install openpyxl`).") from exc

    if not output_path:
        base, ext = os.path.splitext(input_path)
        output_path = f"{base}_deduped{ext}"
    if not isinstance(output_path, str) or not output_path.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in output_path) or _is_symlink_or_reparse(output_path):
        raise ValueError("Refusing symlink, reparse, or invalid output Excel path.")

    wb = openpyxl.load_workbook(input_path)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    header = next(rows_iter, None)
    if not header:
        return None

    clean_header = [str(h or "").strip() for h in header]
    key_idx = 0
    if key_column:
        norm_map = {h.lower(): idx for idx, h in enumerate(clean_header)}
        lookup = key_column.strip().lower()
        if lookup not in norm_map:
            raise ValueError(f"Key column '{key_column}' not found in Excel headers: {clean_header}")
        key_idx = norm_map[lookup]

    seen_keys = set()
    cleaned_rows = [clean_header]
    total_rows = 0
    duplicate_rows = 0
    for row in rows_iter:
        if not row or not any(str(c or "").strip() for c in row):
            continue
        total_rows += 1
        norm_row = [str(c).replace("\r\n", "\n").strip() if c is not None else "" for c in row]
        identifier = norm_row[key_idx].lower() if key_idx < len(norm_row) else tuple(norm_row)
        if identifier in seen_keys:
            duplicate_rows += 1
            continue
        seen_keys.add(identifier)
        cleaned_rows.append(norm_row)

    out_wb = openpyxl.Workbook()
    out_ws = out_wb.active
    for row_idx, r in enumerate(cleaned_rows):
        out_ws.append(r if (row_idx == 0 or not sanitize_formulas) else [_csv_safe_cell(c) for c in r])
    out_dir = os.path.dirname(os.path.abspath(output_path)) or "."
    if _is_symlink_or_reparse(out_dir):
        raise ValueError("Refusing symlink or reparse output directory.")
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp_xlsx = tempfile.mkstemp(prefix=".xlsx_clean_", suffix=".xlsx", dir=out_dir)
    os.close(fd)
    try:
        out_wb.save(tmp_xlsx)
        os.replace(tmp_xlsx, output_path)
    except Exception:
        try:
            os.unlink(tmp_xlsx)
        except OSError:
            pass
        raise

    return {
        "source": input_path,
        "encoding": "xlsx",
        "total_rows": total_rows,
        "duplicates_removed": duplicate_rows,
        "clean_rows": len(cleaned_rows) - 1,
        "output": output_path,
    }


def clean_tabular(input_path: str, output_path: Optional[str] = None, key_column: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Auto-dispatch CSV or Excel (.xlsx) deduplication by file extension."""
    if input_path.lower().endswith(".xlsx"):
        return clean_excel(input_path, output_path, key_column=key_column)
    return clean_csv(input_path, output_path, key_column=key_column)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CSV & Excel (.xlsx) Deduplicator & Cleaner")
    parser.add_argument("input_file", help="Input .csv or .xlsx path")
    parser.add_argument("output_file", nargs="?", default=None, help="Optional output path")
    parser.add_argument("--column", dest="key_column", default=None, help="Key column name for deduplication")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON stats")
    args = parser.parse_args()
    res = clean_tabular(args.input_file, args.output_file, key_column=args.key_column)
    if args.as_json and res is not None:
        print(json.dumps(res, indent=2, ensure_ascii=False))
