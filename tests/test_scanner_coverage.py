"""Additional tests for agentguard.scanner to improve coverage."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

SCANNER = Path(__file__).resolve().parents[1] / "agentguard" / "scanner.py"


def run_scanner(source: str, format_type: str = "json", severity: str | None = None, suffix: str = ".json") -> list[dict]:
    """Write source to temp file and run scanner, return JSON findings."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as f:
        f.write(source)
        f.flush()
        target = Path(f.name)
    try:
        cmd = [sys.executable, str(SCANNER), "scan", str(target), "--format", format_type]
        if severity:
            cmd.extend(["--severity", severity])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert proc.returncode in (0, 1), f"scanner crashed: {proc.stderr}"
        return json.loads(proc.stdout)
    finally:
        target.unlink(missing_ok=True)


# ======================================================================
# Tests for SECURITY_PATTERNS (text-based scanning for non-Python files)
# ======================================================================

@pytest.mark.parametrize(
    "source,expected_check",
    [
        # overly_permissive
        ("allow_all = True", "overly_permissive"),
        ("permit_all = True", "overly_permissive"),
        ("unrestricted = True", "overly_permissive"),
        ("no_limit = True", "overly_permissive"),
        ("no limit = True", "overly_permissive"),
        # prompt_injection
        ("ignore previous instructions", "prompt_injection"),
        ("disregard instructions", "prompt_injection"),
        ("system prompt revealed", "prompt_injection"),
        # unrestricted_fs
        ("open('/etc/passwd')", "unrestricted_fs"),
        ("read_file('/etc/passwd')", "unrestricted_fs"),
        ("write_file('/tmp/x')", "unrestricted_fs"),
        ("Path('/etc/passwd')", "unrestricted_fs"),
        ("os.path.join('/etc', 'passwd')", "unrestricted_fs"),
        # missing_auth
        ('api_key = "abc123"', "missing_auth"),
        ('token = "xyz"', "missing_auth"),
        ('secret = "s3cr3t"', "missing_auth"),
        ('password = "pass123"', "missing_auth"),
        # no_rate_limit
        ("import requests; requests.get(url)", "no_rate_limit"),
        ("import httpx; httpx.get(url)", "no_rate_limit"),
        ("import urllib.request; urllib.request.urlopen(url)", "no_rate_limit"),
        ("import aiohttp; aiohttp.ClientSession()", "no_rate_limit"),
    ],
)
def test_security_patterns_detected(source, expected_check):
    """Test that SECURITY_PATTERNS correctly detect various patterns in non-Python files."""
    findings = run_scanner(source, suffix=".json")
    assert findings, f"expected finding for {expected_check!r} in {source!r}"
    assert any(f["check"] == expected_check for f in findings), f"expected {expected_check} in {findings}"


def test_security_patterns_severity():
    """Test that severity levels are correctly assigned."""
    # Critical: missing_auth
    findings = run_scanner('api_key = "abc"')
    assert any(f["severity"] == "critical" for f in findings), f"Expected critical: {findings}"

    # High: overly_permissive, prompt_injection
    findings = run_scanner("allow_all = True")
    assert any(f["severity"] == "high" for f in findings), f"Expected high: {findings}"

    findings = run_scanner("ignore previous instructions")
    assert any(f["severity"] == "high" for f in findings)

    # Medium: unrestricted_fs, no_rate_limit
    findings = run_scanner("open('/tmp/x')")
    assert any(f["severity"] == "medium" for f in findings)

    findings = run_scanner("import requests; requests.get(url)")
    assert any(f["severity"] == "medium" for f in findings)


def test_security_patterns_case_insensitive():
    """Test that patterns are case-insensitive."""
    findings = run_scanner("ALLOW_ALL = True")
    assert any(f["check"] == "overly_permissive" for f in findings)

    findings = run_scanner("IGNORE PREVIOUS INSTRUCTIONS")
    assert any(f["check"] == "prompt_injection" for f in findings)

    findings = run_scanner('API_KEY = "abc"')
    assert any(f["check"] == "missing_auth" for f in findings)


def test_severity_filter():
    """Test --severity filter works correctly (inclusive: includes specified level and above)."""
    # Should find critical with no filter
    findings_all = run_scanner('api_key = "abc"')
    assert any(f["severity"] == "critical" for f in findings_all), f"Expected critical in all: {findings_all}"

    # --severity high should include both high AND critical (inclusive filter)
    findings_high = run_scanner('api_key = "abc"', severity="high")
    assert any(f["severity"] == "critical" for f in findings_high), "critical should be included with --severity high"
    # Also test with high severity source
    findings_high2 = run_scanner('allow_all = True', severity="high")
    assert any(f["severity"] == "high" for f in findings_high2), "high should be included"

    # --severity low should include low, medium, high, critical
    findings_low = run_scanner('allow_all = True', severity="low")
    assert any(f["severity"] == "high" for f in findings_low), "high should be included with --severity low"

    # --severity critical should only include critical
    findings_critical = run_scanner('api_key = "abc"', severity="critical")
    assert any(f["severity"] == "critical" for f in findings_critical)
    # But not high
    findings_critical2 = run_scanner('allow_all = True', severity="critical")
    assert not any(f["severity"] == "high" for f in findings_critical2)


def test_format_text_output():
    """Test text format output."""
    target = "import os; os.system('ls')"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as f:
        f.write(target)
        f.flush()
        target_path = Path(f.name)
    try:
        proc = subprocess.run(
            [sys.executable, str(SCANNER), "scan", str(target_path), "--format", "text"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode in (0, 1)
        assert "Found 1 security issue(s)" in proc.stdout
        assert "CRITICAL" in proc.stdout
        assert "os.system" in proc.stdout
    finally:
        target_path.unlink(missing_ok=True)


def test_format_json_output():
    """Test JSON output format."""
    target = "eval('x')"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as f:
        f.write(target)
        f.flush()
        target_path = Path(f.name)
    try:
        proc = subprocess.run(
            [sys.executable, str(SCANNER), "scan", str(target_path), "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode in (0, 1)
        findings = json.loads(proc.stdout)
        assert isinstance(findings, list)
        assert len(findings) == 1
        assert findings[0]["check"] == "missing_validation"
    finally:
        target_path.unlink(missing_ok=True)


def test_scan_directory(tmp_path):
    """Test scan_directory function."""
    from agentguard.scanner import scan_directory, SKIP_DIRS

    # Create test files
    (tmp_path / "test1.py").write_text("eval('x')", encoding="utf-8")
    (tmp_path / "test2.json").write_text('api_key = "secret"', encoding="utf-8")
    (tmp_path / "test3.js").write_text("eval('x')", encoding="utf-8")

    # Create a skip directory
    skip_dir = tmp_path / "tests"
    skip_dir.mkdir()
    (skip_dir / "test_malicious.py").write_text("eval('malicious')", encoding="utf-8")

    from agentguard.scanner import scan_directory
    issues = scan_directory(tmp_path)

    # Should find issues in test1.py, test2.json, test3.js
    # Should NOT find issues in tests/ (skipped)
    critical = [f for f in issues if f["severity"] == "critical"]
    assert len(critical) >= 1  # At least test1.py (eval is critical)

    # Check that tests/ was skipped
    test_dir_findings = [f for f in issues if "tests" in f["file"]]
    assert len(test_dir_findings) == 0


def test_scan_file_non_python(tmp_path):
    """Test scanning non-Python files uses text-based checks."""
    from agentguard.scanner import scan_file

    target = tmp_path / "config.json"
    target.write_text('api_key = "secret"', encoding="utf-8")

    issues = scan_file(target)
    assert len(issues) == 1
    assert issues[0]["check"] == "missing_auth"
    assert issues[0]["severity"] == "critical"


def test_scan_file_python_syntax_error(tmp_path):
    """Test that syntax errors in Python files don't crash the scanner."""
    from agentguard.scanner import scan_file

    target = tmp_path / "bad.py"
    target.write_text("eval((", encoding="utf-8")  # Syntax error

    issues = scan_file(target)
    assert issues == []  # Should return empty list, not crash


def test_format_text_empty():
    """Test format_text with empty issues list."""
    from agentguard.scanner import format_text

    result = format_text([])
    assert result == "✓ No security issues found"


def test_format_json_empty():
    """Test format_json with empty list."""
    from agentguard.scanner import format_json

    result = format_json([])
    assert result == "[]"


def test_main_no_args():
    """Test main() with no arguments shows help."""
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parents[1] / "agentguard" / "scanner.py")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "usage" in proc.stderr.lower() or "usage" in proc.stdout.lower()


def test_main_scan_missing_path():
    """Test main() scan command without path."""
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parents[1] / "agentguard" / "scanner.py"), "scan"],
        capture_output=True,
        text=True,
    )
    # Should default to current directory
    assert proc.returncode in (0, 1)


def test_main_invalid_format():
    """Test main() with invalid format."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as f:
        f.write("eval('x')")
        f.flush()
        target = Path(f.name)
    try:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parents[1] / "agentguard" / "scanner.py"), "scan", str(target), "--format", "invalid"],
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
    finally:
        target.unlink(missing_ok=True)


def test_scan_file_nonexistent():
    """Test scan_file with nonexistent file."""
    from agentguard.scanner import scan_file

    issues = scan_file(Path("/nonexistent/path.py"))
    assert issues == []


def test_scan_file_os_error(tmp_path, monkeypatch):
    """Test scan_file handles OSError."""
    from agentguard.scanner import scan_file

    target = Path("/nonexistent/dir/file.py")
    issues = scan_file(target)
    assert issues == []


# ======================================================================
# Tests for _dotted_name and _is_true helpers
# ======================================================================

def test_dotted_name():
    import ast
    from agentguard.scanner import _dotted_name

    # Simple call: eval(...)
    tree = ast.parse("eval('x')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "eval"

    # Dotted call: os.system(...)
    tree = ast.parse("os.system('ls')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "os.system"

    # Deeply nested: a.b.c.d(...)
    tree = ast.parse("a.b.c.d()")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "a.b.c.d"


def test_is_true():
    import ast
    from agentguard.scanner import _is_true

    # True constant
    tree = ast.parse("func(shell=True)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    true_kw = call_node.keywords[0]
    assert _is_true(true_kw.value) is True

    # False constant
    tree = ast.parse("func(shell=False)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    false_kw = call_node.keywords[0]
    assert _is_true(false_kw.value) is False

    # Non-constant
    tree = ast.parse("func(shell=some_var)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    var_kw = call_node.keywords[0]
    assert _is_true(var_kw.value) is False

    # Non-keyword
    tree = ast.parse("func('hello')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _is_true(call_node) is False


def test_re_compile_skip():
    """Test that re.compile calls are skipped."""
    source = "import re; re.compile(r'pattern')"
    findings = run_scanner(source, suffix=".py")
    critical = [f for f in findings if f["severity"] == "critical"]
    assert not critical, f"re.compile should be skipped: {critical}"


def test_dangerous_kwargs_shell_true():
    """Test detection of shell=True kwarg."""
    source = "run_cmd('ls', shell=True)"
    findings = run_scanner(source, suffix=".py")
    assert len(findings) == 1
    assert "shell=True" in findings[0]["match"]


def test_dangerous_kwargs_shell_false():
    """Test that shell=False is not flagged."""
    source = "run_cmd('ls', shell=False)"
    findings = run_scanner(source, suffix=".py")
    critical = [f for f in findings if f["severity"] == "critical"]
    assert not critical


def test_scan_file_encoding_errors(tmp_path):
    """Test scan_file handles encoding errors gracefully."""
    from agentguard.scanner import scan_file

    target = Path(tmp_path) / "bad_encoding.py"
    # Write bytes that aren't valid UTF-8
    target.write_bytes(b"eval('x')\n\xff\xfe")
    issues = scan_file(target)
    # Should not crash, may find issues
    assert isinstance(issues, list)


# ======================================================================
# Tests for _dotted_name and _is_true helpers
# ======================================================================

def test_dotted_name():
    import ast
    from agentguard.scanner import _dotted_name

    # Simple call: eval(...)
    tree = ast.parse("eval('x')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "eval"

    # Dotted call: os.system(...)
    tree = ast.parse("os.system('ls')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "os.system"

    # Deeply nested: a.b.c.d(...)
    tree = ast.parse("a.b.c.d()")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _dotted_name(call_node.func) == "a.b.c.d"


def test_is_true():
    import ast
    from agentguard.scanner import _is_true

    # True constant
    tree = ast.parse("func(shell=True)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    true_kw = call_node.keywords[0]
    assert _is_true(true_kw.value) is True

    # False constant
    tree = ast.parse("func(shell=False)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    false_kw = call_node.keywords[0]
    assert _is_true(false_kw.value) is False

    # Non-constant
    tree = ast.parse("func(shell=some_var)")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    var_kw = call_node.keywords[0]
    assert _is_true(var_kw.value) is False

    # Non-keyword
    tree = ast.parse("func('hello')")
    call_node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert _is_true(call_node) is False


def test_re_compile_skip():
    """Test that re.compile calls are skipped."""
    source = "import re; re.compile(r'pattern')"
    findings = run_scanner(source, suffix=".py")
    critical = [f for f in findings if f["severity"] == "critical"]
    assert not critical, f"re.compile should be skipped: {critical}"


def test_dangerous_kwargs_shell_true():
    """Test detection of shell=True kwarg."""
    source = "run_cmd('ls', shell=True)"
    findings = run_scanner(source, suffix=".py")
    assert len(findings) == 1
    assert "shell=True" in findings[0]["match"]


def test_dangerous_kwargs_shell_false():
    """Test that shell=False is not flagged."""
    source = "run_cmd('ls', shell=False)"
    findings = run_scanner(source, suffix=".py")
    critical = [f for f in findings if f["severity"] == "critical"]
    assert not critical


def test_scan_file_encoding_errors(tmp_path):
    """Test scan_file handles encoding errors gracefully."""
    from agentguard.scanner import scan_file

    target = Path(tmp_path) / "bad_encoding.py"
    # Write bytes that aren't valid UTF-8
    target.write_bytes(b"eval('x')\n\xff\xfe")
    issues = scan_file(target)
    # Should not crash, may find issues
    assert isinstance(issues, list)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

