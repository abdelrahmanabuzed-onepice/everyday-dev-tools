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


def test_password_entropy_auditor_and_generator():
    mod = _load_script("09_password_entropy_auditor.py")
    assert mod.calculate_entropy("") == 0.0
    assert mod.calculate_entropy("aaaa") == 0.0
    strong = mod.generate_secure_password(16)
    assert len(strong) == 16
    assert mod.calculate_entropy(strong) > 40.0
