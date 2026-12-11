"""
Tool 8: Windows Autorun & Persistence Guard
Inspects Windows Registry Run/RunOnce/WOW6432Node keys and Startup entries (read-only)
to identify autostart programs, flag stealth persistence indicators, and redact public IPs.
Author: Abdelrahman Abouzed
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import os
import re
import subprocess
from typing import Dict, List

logger = logging.getLogger(__name__)

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}(?:[A-Fa-f0-9]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9_:])"
)
_URL_AUTH_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|"
    r"(?<!-)\bBearer\s+"
    r"|"
    r"(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|"
    r"(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_KV_SECRET_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:x-goog-api-key|x-api-key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|password|passwd|pwd|secret|token|auth)\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:x-goog-api-key|x-api-key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|password|passwd|pwd|secret|token|auth)[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:x-goog-api-key|x-api-key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|password|passwd|pwd|secret|token|auth)[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s&,;'\"\]\)}]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;)\s]|$))([^\\/:*?\"<>|\r\n';\]\}),]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;')\s]))([^/\s\\:*?\"<>|\r\n;\]\}),]+)"
)

_SUSPICIOUS_AUTORUN_RULES = (
    ("lsass_or_credential_dump", re.compile(r"(?i)(?:procdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass|rundll32(?:\.exe)?\b[^\r\n]*comsvcs\.dll[^\r\n]*minidump|sekurlsa::|\bmimikatz\b|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|reg(?:\.exe)?\s+add\s+[^\r\n]*Control\\Lsa[^\r\n]*\bRunAsPPL\b[^\r\n]*\/d\s+0\b|reg(?:\.exe)?\s+add\s+[^\r\n]*SecurityProviders\\WDigest[^\r\n]*\bUseLogonCredential\b[^\r\n]*\/d\s+1\b|ntdsutil(?:\.exe)?\b[^\r\n]*\bifm\b|vssadmin(?:\.exe)?\s+create\s+shadow\b)")),
    ("defender_or_shadow_tamper", re.compile(r"(?i)(?:\b(?:Set-MpPreference\s+.*-(?:Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ArchiveScanning|ScriptScanning)|PUAProtection\s+(?:0|Disabled)\b|EnableControlledFolderAccess\s+(?:0|Disabled)\b)|Add-MpPreference\s+.*-Exclusion(?:Path|Process|Extension)|Stop-Service\s+(?:WinDefend|Sense|WdNisSvc|MpsSvc)\b|taskkill(?:\.exe)?\s+[^\r\n]*\/im\s+MsMpEng\.exe\b|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+.*recoveryenabled\s+no|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+set\s+[^\r\n]*state\s+off)|reg(?:\.exe)?\s+add\s+[^\r\n]*Windows\s+Defender[^\r\n]*\b(?:Disable(?:RealtimeMonitoring|AntiSpyware|BehaviorMonitoring|IOAVProtection|ArchiveScanning|ScriptScanning)|TamperProtection|(?:PUAProtection|EnableControlledFolderAccess)\b[^\r\n]*\/d\s+0)\b)")),
    ("wmi_persistence", re.compile(r"(?i)\b(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b")),
    ("encoded_or_bypass_powershell", re.compile(r"(?i)(?:powershell|pwsh).*(-ec\b|-en\b|-enc|-encodedcommand|bypass|hidden|iex|invoke-expression|irm|iwr|invoke-restmethod|invoke-webrequest|frombase64string|downloadstring)")),
    ("temp_or_public_path", re.compile(r"(?i)(\\temp\\|\\users\\public\\|\\appdata\\local\\temp\\|\\programdata\\)")),
    ("script_host_persistence", re.compile(r"(?i)\b(wscript|cscript|mshta|regsvr32|rundll32)(?:\.exe)?\b|\.(?:hta|vbs|vbe|ps1)\b")),
    ("certutil_or_bitsadmin_download", re.compile(r"(?i)\b(certutil|bitsadmin)(?:\.exe)?\b.*(-urlcache|-split|/transfer)")),
    ("registry_or_schtask_chaining", re.compile(r"(?i)\b(?:reg(?:\.exe)?\s+add|schtasks(?:\.exe)?\s+/create)\b")),
    ("msiexec_or_forfiles_exec", re.compile(r"(?i)\b(?:msiexec(?:\.exe)?\s+/(?:i|q).*https?://|forfiles(?:\.exe)?\s+.*(?:/c|-c)\s+)")),
    ("lolbin_uri_or_reverse_shell", re.compile(r"(?i)(?:\b(?:ms-msdt|ms-appinstaller|ms-cxh|ms-cxh-full|ms-officecmd|search-ms|mhtml|powershell|jscript):|\b(?:hh(?:\.exe)?\s+https?:|(?:nc|ncat|socat)(?:\.exe)?\b[^\r\n]*(?:\s-[el]|\bEXEC:)))")),
    ("remote_unc_or_http_exec", re.compile(r"(?i)(https?://|\\\\\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\\)")),
)


def _sanitize_command(text: str) -> str:
    """Scrub URL auth credentials, Bearer/KV/API tokens, Windows user paths, and public IPv4/IPv6 addresses."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return ""
    cleaned = _URL_AUTH_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v4(match: re.Match[str]) -> str:
        cand = match.group(1)
        try:
            addr = ipaddress.IPv4Address(cand)
            if any(addr in net for net in _LOCAL_IPV4_NETS):
                return cand
        except ValueError:
            return cand
        return "[REDACTED-IP]"

    def _sub_v6(match: re.Match[str]) -> str:
        cand = match.group(0)
        bare = cand.split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(bare)
        except ValueError:
            return cand
        if addr.ipv4_mapped is not None:
            return cand if any(addr.ipv4_mapped in net for net in _LOCAL_IPV4_NETS) else "[REDACTED-IP]"
        return cand if any(addr in net for net in _LOCAL_IPV6_NETS) else "[REDACTED-IP]"

    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def _deobfuscate_command(command: str) -> str:
    """Strip common CMD caret (^), empty intra-token quote, and PowerShell backtick (`) obfuscation."""
    deobf = re.sub(r"(?<=[A-Za-z0-9-])(?:''|\"\")(?=[A-Za-z0-9-])", "", command)
    deobf = re.sub(r"\^([A-Za-z0-9_.:/\\=-])", r"\1", deobf)
    return re.sub(r"`(.)", r"\1", deobf)


def flag_suspicious_autorun(command: str) -> List[str]:
    """Return matched risk labels for raw and de-obfuscated autorun command strings."""
    if not isinstance(command, str) or not command:
        return []
    deobf = _deobfuscate_command(command)
    hits: List[str] = []
    for label, pat in _SUSPICIOUS_AUTORUN_RULES:
        if pat.search(command) or (deobf != command and pat.search(deobf)):
            hits.append(label)
    return hits


def get_startup_entries(timeout: int = 15) -> List[Dict[str, str]]:
    if isinstance(timeout, bool):
        safe_timeout = 15
    else:
        try:
            raw_t = float(timeout)
            safe_timeout = max(1, min(int(raw_t), 120)) if math.isfinite(raw_t) else 15
        except (TypeError, ValueError, OverflowError):
            safe_timeout = 15
    ps_cmd = """
    $entries = @()
    $paths = @(
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) {
            $props = (Get-ItemProperty $p).PSObject.Properties
            foreach ($pr in $props) {
                if ($pr.Name -notmatch "^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$") {
                    $entries += [PSCustomObject]@{
                        Location = $p
                        Name = $pr.Name
                        Command = [string]$pr.Value
                    }
                }
            }
        }
    }
    $entries | ConvertTo-Json -Compress
    """
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=safe_timeout,
        )
        cleaned_out = out.lstrip("\ufeff").strip()
        if cleaned_out:
            data = json.loads(cleaned_out)
            raw_entries = data if isinstance(data, list) else [data]
            entries = [e for e in raw_entries if isinstance(e, dict)]
            for e in entries:
                raw_cmd = str(e.get("Command") or "")
                e["Flags"] = flag_suspicious_autorun(raw_cmd)
                e["Command"] = _sanitize_command(raw_cmd)
            return entries
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.debug("Registry autorun inspection failed: %s", exc)
    return []


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Coerce str/PathLike via os.fspath; return None on non-PathLike, empty, or control-char inputs."""
    if path is None:
        return None
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str):
        return None
    if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    return raw


def _is_reparse_or_symlink(path: object) -> bool:
    import stat as _stat
    s = _coerce_safe_path_str(path)
    if s is None:
        return True
    try:
        if os.path.islink(s):
            return True
    except OSError:
        return True
    try:
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if _stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_reparse_ancestor(path: object) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        cur = os.path.abspath(raw)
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


def scan_startup_folder(folder_path: str | None = None) -> List[Dict[str, str]]:
    """Inspect Windows user Startup folder for autostart shortcuts or scripts."""
    target = folder_path or os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")
    results: List[Dict[str, str]] = []
    if (
        not isinstance(target, str)
        or _is_reparse_or_symlink(target)
        or _has_reparse_ancestor(target)
        or not os.path.isdir(target)
    ):
        return results
    try:
        with os.scandir(target) as it:
            for entry in it:
                if entry.name.lower() == "desktop.ini" or _is_reparse_or_symlink(entry.path):
                    continue
                results.append({
                    "Location": "StartupFolder",
                    "Name": _sanitize_command(entry.name),
                    "Command": _sanitize_command(entry.path),
                    "Flags": flag_suspicious_autorun(entry.path),
                })
    except OSError as exc:
        logger.debug("Startup folder scan failed for %s: %s", target, exc)
    return results


def audit_autoruns(as_json: bool = False) -> List[Dict[str, str]]:
    entries = get_startup_entries() + scan_startup_folder()
    if as_json:
        print(json.dumps(entries, indent=2))
        return entries

    print("\n" + "=" * 55)
    print("      WINDOWS AUTORUN & STARTUP PERSISTENCE AUDITOR")
    print("=" * 55)
    print(f"[*] Found {len(entries)} configured Startup / Run entries:\n")

    for idx, e in enumerate(entries, 1):
        name = e.get("Name", "Unknown")
        cmd = e.get("Command", "Unknown")
        loc_raw = e.get("Location", "")
        loc = "StartupFolder" if loc_raw == "StartupFolder" else ("User" if "HKCU" in loc_raw else "System (HKLM)")
        flags = e.get("Flags") or []
        tag = f" [ALERT: {', '.join(flags)}]" if flags else ""
        print(f" [{idx}] [{loc}] {name}{tag}")
        print(f"     Path: {cmd}")

    print("=" * 55 + "\n")
    return entries


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Windows Autorun & Persistence Auditor")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()
    audit_autoruns(as_json=args.as_json)
