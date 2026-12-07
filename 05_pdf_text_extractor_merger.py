"""
Tool 5: Offline PDF Quick Toolkit
Extracts clean text (including FlateDecode compressed streams), inspects metadata & security triggers, and merges PDFs locally.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import importlib
import json
import logging
import os
import re
import sys
import tempfile
from urllib.parse import unquote
import zlib
from typing import Any, Dict, List

logger = logging.getLogger("everyday_dev_tools.pdf")

_PDF_RISK_TOKENS: Dict[bytes, str] = {
    b"/JS": "javascript_action",
    b"/JavaScript": "javascript_action",
    b"/OpenAction": "open_action",
    b"/AA": "additional_action",
    b"/Launch": "launch_action",
    b"/SubmitForm": "submit_form_action",
    b"/EmbeddedFiles": "embedded_files",
    b"/GoToR": "remote_goto",
    b"/GoToE": "embedded_goto",
    b"/ImportData": "import_data",
    b"/XFA": "xfa_forms",
    b"/RichMedia": "rich_media",
}
_DANGEROUS_URI_SCHEMES = (
    "javascript:",
    "vbscript:",
    "data:",
    "file:",
    "ms-msdt:",
    "ms-appinstaller:",
    "search-ms:",
    "smb:",
    "cmd:",
)
_METADATA_URI_RE = re.compile(
    r"(?i)(?:(?:::ffff:)?169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.goog|instance-data)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n';]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"';<>]+)"
)


def _scrub_path(text: str) -> str:
    if not text:
        return ""
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    return _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)


def _load_pdf_backend() -> Any:
    """Safely load optional pypdf or PyPDF2 without dynamic __import__ calls."""
    for mod_name in ("pypdf", "PyPDF2"):
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    return None


def _extract_tj_chunks(raw_bytes: bytes) -> List[str]:
    chunks: List[str] = []
    for m in re.findall(rb'\(([^\)]{2,})\)\s*(?:Tj|TJ|\')', raw_bytes):
        decoded = m.decode("utf-8", errors="ignore").strip()
        if len(decoded) > 2 and any(c.isalnum() for c in decoded):
            chunks.append(decoded)
    return chunks


def extract_text_simple(pdf_path: str) -> str:
    """Extract readable text from uncompressed and FlateDecode-compressed PDF streams."""
    if not os.path.exists(pdf_path):
        return "File not found."

    mod = _load_pdf_backend()
    if mod is not None:
        try:
            reader = mod.PdfReader(pdf_path)
            pages = [p.extract_text() or "" for p in reader.pages]
            joined = "\n".join(t.strip() for t in pages if t.strip())
            if joined:
                return joined
        except Exception as exc:
            logger.debug("Backend PDF text extraction fell back to stream parser: %s", exc)

    with open(pdf_path, "rb") as f:
        content = f.read()

    text_chunks = _extract_tj_chunks(content)

    for stream in re.findall(rb'stream\r?\n(.*?)\r?\nendstream', content, flags=re.DOTALL):
        try:
            decompressed = zlib.decompress(stream)
            text_chunks.extend(_extract_tj_chunks(decompressed))
        except zlib.error as exc:
            logger.debug("Skipping non-FlateDecode PDF stream: %s", exc)
            continue

    return "\n".join(text_chunks) if text_chunks else "No plain or FlateDecode text streams found."


def inspect_pdf_metadata(pdf_path: str) -> Dict[str, Any]:
    """Return PDF file size, page/stream estimates, and active-trigger / URI security indicators."""
    safe_path = _scrub_path(pdf_path)
    if not os.path.isfile(pdf_path):
        raise FileNotFoundError(f"PDF not found: {safe_path}")
    with open(pdf_path, "rb") as f:
        data = f.read()

    pages = len(re.findall(rb'/Type\s*/Page\b(?!s)', data))
    streams = len(re.findall(rb'\bstream\r?\n', data))

    risk_set = set()
    scan_blobs = [data]
    for stream in re.findall(rb'stream\r?\n(.*?)\r?\nendstream', data, flags=re.DOTALL):
        try:
            scan_blobs.append(zlib.decompress(stream))
        except zlib.error:
            pass

    for blob in scan_blobs:
        for token, label in _PDF_RISK_TOKENS.items():
            if re.search(re.escape(token) + rb"(?![A-Za-z0-9_])", blob):
                risk_set.add(label)
        for raw_uri_bytes in re.findall(rb'/URI\s*\(([^)]+)\)', blob):
            raw_uri = raw_uri_bytes.decode("utf-8", errors="ignore").strip()
            decoded_uri = unquote(raw_uri)
            compact_uri = re.sub(r"[\s\x00-\x1f]+", "", decoded_uri).lower()
            if any(compact_uri.startswith(scheme) for scheme in _DANGEROUS_URI_SCHEMES):
                risk_set.add("dangerous_uri")
            if _METADATA_URI_RE.search(decoded_uri) or _METADATA_URI_RE.search(raw_uri):
                risk_set.add("metadata_uri")

    indicators = sorted(risk_set)
    return {
        "file": safe_path,
        "size_bytes": len(data),
        "estimated_pages": pages,
        "stream_count": streams,
        "risk_indicators": indicators,
        "is_clean": len(indicators) == 0,
    }


def merge_pdfs(input_paths: List[str], output_path: str) -> str:
    """Merge multiple PDF files locally using pypdf or PyPDF2 with atomic write safety."""
    if not input_paths:
        raise ValueError("At least one input PDF path is required.")
    out_real = os.path.realpath(output_path)
    if any(os.path.realpath(p) == out_real for p in input_paths):
        raise ValueError("Output PDF path cannot overwrite an active input PDF.")
    mod = _load_pdf_backend()
    if mod is None:
        raise RuntimeError("Merging PDFs requires `pypdf` or `PyPDF2` (`pip install pypdf`).")
    writer = mod.PdfWriter()
    for p in input_paths:
        reader = mod.PdfReader(p)
        for page in reader.pages:
            writer.add_page(page)
    out_dir = os.path.dirname(out_real) or "."
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".merge_", suffix=".pdf", dir=out_dir)
    os.close(fd)
    try:
        with open(tmp_path, "wb") as out_f:
            writer.write(out_f)
        os.replace(tmp_path, output_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    return output_path


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline PDF Quick Toolkit (Extract, Inspect, Merge)")
    parser.add_argument("inputs", nargs="+", help="Input PDF path(s)")
    parser.add_argument("-o", "--out", type=str, help="Output file path (.txt or merged .pdf)")
    parser.add_argument("--info", action="store_true", help="Inspect PDF metadata and risk triggers as JSON")
    parser.add_argument("--merge", action="store_true", help="Merge multiple input PDFs into --out")
    args = parser.parse_args(argv)

    if args.info:
        print(json.dumps(inspect_pdf_metadata(args.inputs[0]), indent=2, ensure_ascii=False))
        return 0

    if args.merge:
        out_pdf = args.out or "merged_output.pdf"
        merged = merge_pdfs(args.inputs, out_pdf)
        print(f"[+] Merged {len(args.inputs)} PDF(s) -> {merged}")
        return 0

    pdf_file = args.inputs[0]
    out_file = args.out or os.path.splitext(pdf_file)[0] + "_extracted.txt"
    print(f"[*] Extracting text from: {pdf_file}...")
    txt = extract_text_simple(pdf_file)
    with open(out_file, "w", encoding="utf-8") as out:
        out.write(txt)
    print(f"[+] Text extracted and saved to: {out_file} ({len(txt)} chars)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
