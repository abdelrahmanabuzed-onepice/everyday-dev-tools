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
import sys
from typing import Any, Dict, Optional


def clean_csv(input_path: str, output_path: Optional[str] = None, key_column: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Deduplicate and normalize a CSV file while preserving quoted multi-line cells."""
    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return None

    if not output_path:
        base, ext = os.path.splitext(input_path)
        output_path = f"{base}_deduped{ext}"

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

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerows(cleaned_rows)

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


def clean_excel(input_path: str, output_path: Optional[str] = None, key_column: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Deduplicate an .xlsx Excel workbook while preserving the header row."""
    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return None
    try:
        import openpyxl  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Excel (.xlsx) deduplication requires `openpyxl` (`pip install openpyxl`).") from exc

    if not output_path:
        base, ext = os.path.splitext(input_path)
        output_path = f"{base}_deduped{ext}"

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
    for r in cleaned_rows:
        out_ws.append(r)
    out_wb.save(output_path)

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
        print(json.dumps(res, indent=2))
