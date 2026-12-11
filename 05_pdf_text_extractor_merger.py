"""
Tool 5: Offline PDF Quick Toolkit
Extracts clean text (including FlateDecode compressed streams), inspects metadata & security triggers, and merges PDFs locally.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import importlib
import io
import json
import logging
import os
import re
import stat
import sys
import tempfile
from urllib.parse import unquote
import zlib
from typing import Any, Dict, List, Optional

logger = logging.getLogger("everyday_dev_tools.pdf")

_PDF_RISK_TOKENS: Dict[bytes, str] = {
    b"/JS": "javascript_action",
    b"/JavaScript": "javascript_action",
    b"/OpenAction": "open_action",
    b"/AA": "additional_action",
    b"/Launch": "launch_action",
    b"/SubmitForm": "submit_form_action",
    b"/EmbeddedFiles": "embedded_files",
    b"/FileAttachment": "file_attachment",
    b"/Screen": "screen_media",
    b"/Rendition": "rendition_media",
    b"/Movie": "movie_media",
    b"/Sound": "sound_media",
    b"/PieceInfo": "piece_info_metadata",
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
    "ms-cxh:",
    "ms-cxh-full:",
    "ms-officecmd:",
    "ms-word:",
    "ms-excel:",
    "ms-powerpoint:",
    "ms-visio:",
    "ms-project:",
    "ms-access:",
    "powershell:",
    "jscript:",
    "search-ms:",
    "mhtml:",
    "search:",
    "smb:",
    "cmd:",
)
_METADATA_URI_RE = re.compile(
    r"(?i)(?:(?:::ffff:)?(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|168\.63\.129\.16|192\.0\.0\.192)|fd00:ec2::254|metadata\.google\.internal|metadata\.goog|metadata\.azure\.internal|metadata\.tencentyun\.com|instance-data)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;)\s]|$))([^\\/:*?\"<>|\r\n';\]\}),]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;')\s]))([^/\r\n\s\"';<>\]\}),]+)"
)


_MAX_PDF_BYTES = 64 * 1024 * 1024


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


def _has_symlink_or_reparse_ancestor(path: object) -> bool:
    if not isinstance(path, str) or not path.strip():
        return False
    cur = os.path.abspath(path)
    while cur:
        if _is_symlink_or_reparse(cur):
            return True
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return False


def _close_pdf_reader(reader: Any) -> None:
    stream = getattr(reader, "stream", None)
    if stream is not None and hasattr(stream, "close"):
        try:
            stream.close()
        except OSError:
            pass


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


def _read_safe_pdf_bytes(pdf_path: str, *, missing_ok: bool = False) -> Optional[bytes]:
    """Read regular PDF bytes with fail-closed symlink/reparse checks, size caps, and lstat/fstat TOCTOU pinning."""
    safe_path = _scrub_path(pdf_path if isinstance(pdf_path, str) else "")
    if (
        not isinstance(pdf_path, str)
        or not pdf_path.strip()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in pdf_path)
        or _is_symlink_or_reparse(pdf_path)
        or _has_symlink_or_reparse_ancestor(pdf_path)
    ):
        raise ValueError(f"Unsafe or symlink PDF path: {safe_path}")
    limit = int(_MAX_PDF_BYTES)
    try:
        st = os.lstat(pdf_path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise FileNotFoundError(f"PDF not found: {safe_path}")
    except OSError as exc:
        raise ValueError(f"Unable to inspect PDF {safe_path}: {_scrub_path(str(exc))}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular PDF path: {safe_path}")
    if getattr(st, "st_size", 0) > limit:
        raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {safe_path}")
    with open(pdf_path, "rb") as f:
        fst = os.fstat(f.fileno())
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular PDF descriptor: {safe_path}")
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError(f"PDF changed between validation and open (TOCTOU): {safe_path}")
        if getattr(fst, "st_size", 0) > limit:
            raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {safe_path}")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {safe_path}")
    return data


def extract_text_simple(pdf_path: str) -> str:
    """Extract readable text from uncompressed and FlateDecode-compressed PDF streams."""
    content = _read_safe_pdf_bytes(pdf_path, missing_ok=True)
    if content is None:
        return "File not found."

    mod = _load_pdf_backend()
    if mod is not None:
        reader = None
        try:
            reader = mod.PdfReader(io.BytesIO(content))
            pages = [p.extract_text() or "" for p in reader.pages]
            joined = "\n".join(t.strip() for t in pages if t.strip())
            if joined:
                return joined
        except Exception as exc:
            logger.debug("Backend PDF text extraction fell back to stream parser: %s", exc)
        finally:
            _close_pdf_reader(reader)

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
    safe_path = _scrub_path(pdf_path if isinstance(pdf_path, str) else "")
    data = _read_safe_pdf_bytes(pdf_path, missing_ok=False)
    assert data is not None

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
        raw_uris: List[str] = [
            re.sub(rb"\\([()\\])", rb"\1", raw_uri_bytes).decode("utf-8", errors="ignore").strip()
            for raw_uri_bytes in re.findall(rb'/URI\s*\(((?:\\.|[^\\)])+)\)', blob)
        ]
        for hex_uri_bytes in re.findall(rb'/URI\s*<([0-9A-Fa-f\s]+)>', blob):
            hex_clean = re.sub(rb'\s+', b'', hex_uri_bytes).decode("ascii", errors="ignore")
            if len(hex_clean) % 2 == 1:
                hex_clean += "0"
            try:
                raw_uris.append(bytes.fromhex(hex_clean).decode("utf-8", errors="ignore").strip())
            except ValueError:
                continue
        for raw_uri in raw_uris:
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
    for cand in list(input_paths) + [output_path]:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in (cand or "")) or _has_symlink_or_reparse_ancestor(cand):
            raise ValueError(f"Unsafe or symlink PDF path: {_scrub_path(cand)}")
    out_real = os.path.realpath(output_path)
    if any(os.path.realpath(p) == out_real for p in input_paths):
        raise ValueError("Output PDF path cannot overwrite an active input PDF.")
    mod = _load_pdf_backend()
    if mod is None:
        raise RuntimeError("Merging PDFs requires `pypdf` or `PyPDF2` (`pip install pypdf`).")
    writer = mod.PdfWriter()
    readers: List[Any] = []
    try:
        for p in input_paths:
            raw_pdf = _read_safe_pdf_bytes(p, missing_ok=False)
            assert raw_pdf is not None
            reader = mod.PdfReader(io.BytesIO(raw_pdf))
            readers.append(reader)
            for page in reader.pages:
                writer.add_page(page)
        out_dir = os.path.dirname(out_real) or "."
        if _is_symlink_or_reparse(out_dir):
            raise ValueError(f"Refusing symlink output directory: {_scrub_path(out_dir)}")
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".merge_", suffix=".pdf", dir=out_dir)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as out_f:
                writer.write(out_f)
                out_f.flush()
                os.fsync(out_f.fileno())
            if _is_symlink_or_reparse(output_path) or _has_symlink_or_reparse_ancestor(output_path):
                raise ValueError(f"Refusing symlink or reparse output PDF path: {_scrub_path(output_path)}")
            os.replace(tmp_path, output_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
    finally:
        for r in readers:
            _close_pdf_reader(r)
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
    out_dir = os.path.dirname(os.path.abspath(out_file)) or "."
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in out_file) or _has_symlink_or_reparse_ancestor(out_file):
        raise ValueError(f"Refusing symlink or unsafe output file: {_scrub_path(out_file)}")
    print(f"[*] Extracting text from: {pdf_file}...")
    txt = extract_text_simple(pdf_file)
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp_txt = tempfile.mkstemp(prefix=".pdf_txt_", suffix=".tmp", dir=out_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(txt)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_txt, out_file)
    except Exception:
        try:
            os.unlink(tmp_txt)
        except OSError:
            pass
        raise
    print(f"[+] Text extracted and saved to: {out_file} ({len(txt)} chars)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
