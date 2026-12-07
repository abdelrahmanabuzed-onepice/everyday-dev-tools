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
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}(?:[A-Fa-f0-9]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9_:])"
)
_URL_AUTH_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+)@")
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|"
    r"\bBearer\s+"
    r"|"
    r"\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-+/=]+"
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?:--|\b)(?:x-goog-api-key|x-api-key|api[_-]?key|apikey|client_secret|secret_key|access_token|refresh_token|auth_token|password|passwd|pwd|secret|token|auth)[\"']?\s*[:=]\s*[\"']?)"
    r"(?!\[REDACTED\b)([^\s,;'\"]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/\r\n\"']+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!\[REDACTED-USER\])([^/\s\\:*?\"<>|\r\n]+)"
)

_SUSPICIOUS_AUTORUN_RULES = (
    ("lsass_or_credential_dump", re.compile(r"(?i)(?:procdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass|rundll32(?:\.exe)?\b[^\r\n]*comsvcs\.dll[^\r\n]*minidump|sekurlsa::|\bmimikatz\b|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|ntdsutil(?:\.exe)?\b[^\r\n]*\bifm\b|vssadmin(?:\.exe)?\s+create\s+shadow\b)")),
    ("defender_or_shadow_tamper", re.compile(r"(?i)\b(?:Set-MpPreference\s+.*-Disable(?:Realtime|Behavior|IOAV)Monitoring|Add-MpPreference\s+.*-Exclusion(?:Path|Process)|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+.*recoveryenabled\s+no|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+set\s+[^\r\n]*state\s+off)")),
    ("wmi_persistence", re.compile(r"(?i)\b(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b")),
    ("encoded_or_bypass_powershell", re.compile(r"(?i)(?:powershell|pwsh).*(-enc|-encodedcommand|bypass|hidden|iex|invoke-expression|irm|iwr|invoke-restmethod|invoke-webrequest|frombase64string|downloadstring)")),
    ("temp_or_public_path", re.compile(r"(?i)(\\temp\\|\\users\\public\\|\\appdata\\local\\temp\\|\\programdata\\)")),
    ("script_host_persistence", re.compile(r"(?i)\b(wscript|cscript|mshta|regsvr32|rundll32)(?:\.exe)?\b|\.(?:hta|vbs|vbe|ps1)\b")),
    ("certutil_or_bitsadmin_download", re.compile(r"(?i)\b(certutil|bitsadmin)(?:\.exe)?\b.*(-urlcache|-split|/transfer)")),
    ("registry_or_schtask_chaining", re.compile(r"(?i)\b(?:reg(?:\.exe)?\s+add|schtasks(?:\.exe)?\s+/create)\b")),
    ("msiexec_or_forfiles_exec", re.compile(r"(?i)\b(?:msiexec(?:\.exe)?\s+/(?:i|q).*https?://|forfiles(?:\.exe)?\s+.*(?:/c|-c)\s+)")),
    ("remote_unc_or_http_exec", re.compile(r"(?i)(https?://|\\\\\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\\)")),
)


def _sanitize_command(text: str) -> str:
    """Scrub URL auth credentials, Bearer/KV/API tokens, Windows user paths, and public IPv4/IPv6 addresses."""
    if not text:
        return ""
    cleaned = _URL_AUTH_RE.sub(r"\1[REDACTED-SECRET]@", text)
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


def flag_suspicious_autorun(command: str) -> List[str]:
    """Return matched risk labels for an autorun command string."""
    if not command:
        return []
    return [label for label, pat in _SUSPICIOUS_AUTORUN_RULES if pat.search(command)]


def get_startup_entries(timeout: int = 15) -> List[Dict[str, str]]:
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
            timeout=timeout,
        )
        if out.strip():
            data = json.loads(out)
            entries = data if isinstance(data, list) else [data]
            for e in entries:
                raw_cmd = str(e.get("Command") or "")
                e["Flags"] = flag_suspicious_autorun(raw_cmd)
                e["Command"] = _sanitize_command(raw_cmd)
            return entries
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.debug("Registry autorun inspection failed: %s", exc)
    return []


def scan_startup_folder(folder_path: str | None = None) -> List[Dict[str, str]]:
    """Inspect Windows user Startup folder for autostart shortcuts or scripts."""
    target = folder_path or os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")
    results: List[Dict[str, str]] = []
    if not os.path.isdir(target):
        return results
    try:
        with os.scandir(target) as it:
            for entry in it:
                if entry.name.lower() == "desktop.ini":
                    continue
                results.append({
                    "Location": "StartupFolder",
                    "Name": entry.name,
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
