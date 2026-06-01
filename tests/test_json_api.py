"""Tests for the acumatica-lint --json CLI flag and lint() library API.

Covers:
  1. lint() returns [] for a minimal clean project.xml.
  2. lint() returns Finding objects with severity="error" for a broken project.xml.
  3. lint() returns Finding objects with severity="warning" for warning-only issues.
  4. --json CLI emits valid, parseable JSON; exit 0 on clean, exit 1 on errors.
  5. Backward-compat: _v.errors / _v.warnings module-level proxies still work
     as per the gi-lint consumer contract.
  6. lint() is concurrency-safe: two threads run simultaneously without cross-
     contaminating their findings buffers.
"""

import json
import subprocess
import sys
import threading
import textwrap
from pathlib import Path

import pytest

import acumatica_lint.validate as _v
from acumatica_lint import Finding, lint


# ---------------------------------------------------------------------------
# XML fixture helpers
# ---------------------------------------------------------------------------

_CLEAN_XML = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8"?>
    <Customization level="0" product-version="24.208">
    </Customization>
""")

_BROKEN_XML_COMMENT = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8"?>
    <!-- This comment crashes Acumatica import -->
    <Customization level="0" product-version="24.208">
    </Customization>
""")

_WRONG_ROOT_XML = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8"?>
    <NotCustomization level="0">
    </NotCustomization>
""")

_WARNING_ONLY_XML = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8"?>
    <Customization>
    </Customization>
""")
# Missing level + product-version → two warnings, no errors


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# 1. lint() — clean project returns no errors (may have advisory warnings)
# ---------------------------------------------------------------------------

def test_lint_clean_returns_no_errors(tmp_path):
    p = _write(tmp_path, "project.xml", _CLEAN_XML)
    findings = lint(str(p), no_semantic=True)
    # A minimal project.xml may produce advisory warnings (e.g. "No <Graph>
    # elements found") but must not produce any hard errors.
    error_findings = [f for f in findings if f.severity == "error"]
    assert error_findings == [], f"Expected no errors, got: {error_findings}"


# ---------------------------------------------------------------------------
# 2. lint() — broken project returns error Finding objects
# ---------------------------------------------------------------------------

def test_lint_error_on_xml_comment(tmp_path):
    p = _write(tmp_path, "project.xml", _BROKEN_XML_COMMENT)
    findings = lint(str(p), no_semantic=True)
    assert len(findings) >= 1
    severities = {f.severity for f in findings}
    assert "error" in severities, f"Expected at least one error finding, got: {findings}"
    assert all(isinstance(f, Finding) for f in findings)
    assert all(isinstance(f.message, str) and f.message for f in findings)


def test_lint_error_on_wrong_root(tmp_path):
    p = _write(tmp_path, "project.xml", _WRONG_ROOT_XML)
    findings = lint(str(p), no_semantic=True)
    errors = [f for f in findings if f.severity == "error"]
    assert len(errors) >= 1
    # The error message should mention the root element
    assert any("NotCustomization" in f.message or "Root element" in f.message for f in errors)


# ---------------------------------------------------------------------------
# 3. lint() — warning-only project returns warning Findings, no errors
# ---------------------------------------------------------------------------

def test_lint_warnings_on_missing_attrs(tmp_path):
    p = _write(tmp_path, "project.xml", _WARNING_ONLY_XML)
    findings = lint(str(p), no_semantic=True)
    warn_findings = [f for f in findings if f.severity == "warning"]
    err_findings = [f for f in findings if f.severity == "error"]
    assert len(warn_findings) >= 1, f"Expected warnings, got: {findings}"
    assert len(err_findings) == 0, f"Unexpected errors: {err_findings}"


# ---------------------------------------------------------------------------
# 4. lint() suppresses print output
# ---------------------------------------------------------------------------

def test_lint_suppresses_print(tmp_path, capsys):
    p = _write(tmp_path, "project.xml", _BROKEN_XML_COMMENT)
    lint(str(p), no_semantic=True)
    captured = capsys.readouterr()
    assert captured.out == "", f"lint() should produce no stdout; got: {captured.out!r}"
    assert captured.err == "", f"lint() should produce no stderr; got: {captured.err!r}"


# ---------------------------------------------------------------------------
# 5. --json CLI: clean project emits valid JSON array and exits 0
# ---------------------------------------------------------------------------

def test_cli_json_clean(tmp_path):
    p = _write(tmp_path, "project.xml", _CLEAN_XML)
    result = subprocess.run(
        [sys.executable, "-m", "acumatica_lint", "--json", "--no-semantic", str(p)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"Expected exit 0, got {result.returncode}\nstderr: {result.stderr}"
    # stdout must be valid JSON — a list (may contain advisory warnings)
    data = json.loads(result.stdout)
    assert isinstance(data, list), f"Expected JSON array, got: {type(data)}"
    # No hard errors
    error_items = [x for x in data if x["severity"] == "error"]
    assert error_items == [], f"Expected no error items in JSON, got: {error_items}"
    assert result.stderr == "", f"Unexpected stderr: {result.stderr}"


# ---------------------------------------------------------------------------
# 6. --json CLI: broken project emits JSON array with error objects, exits 1
# ---------------------------------------------------------------------------

def test_cli_json_errors(tmp_path):
    p = _write(tmp_path, "project.xml", _BROKEN_XML_COMMENT)
    result = subprocess.run(
        [sys.executable, "-m", "acumatica_lint", "--json", "--no-semantic", str(p)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1, f"Expected exit 1, got {result.returncode}\nstdout: {result.stdout}"
    # stdout must be valid JSON
    data = json.loads(result.stdout)
    assert isinstance(data, list) and len(data) >= 1
    for item in data:
        assert "severity" in item
        assert "message" in item
        assert "category" in item  # may be None
    error_items = [x for x in data if x["severity"] == "error"]
    assert len(error_items) >= 1
    # No colored output leaked into stdout
    assert "\033[" not in result.stdout, "ANSI escape codes must not appear in --json output"


# ---------------------------------------------------------------------------
# 7. --json CLI: warning-only project exits 0 with non-empty array
# ---------------------------------------------------------------------------

def test_cli_json_warnings_exit_0(tmp_path):
    p = _write(tmp_path, "project.xml", _WARNING_ONLY_XML)
    result = subprocess.run(
        [sys.executable, "-m", "acumatica_lint", "--json", "--no-semantic", str(p)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"Expected exit 0 for warnings-only, got {result.returncode}"
    data = json.loads(result.stdout)
    warn_items = [x for x in data if x["severity"] == "warning"]
    assert len(warn_items) >= 1


# ---------------------------------------------------------------------------
# 8. Backward-compat: gi-lint consumer contract (_v.errors / _v.warnings)
# ---------------------------------------------------------------------------

def test_backward_compat_errors_warnings_proxy(tmp_path):
    """Verify the gi-lint consumer contract:
        _v.errors.clear(); <run validators>; list(_v.errors)
    still works unchanged after the thread-local refactor.
    """
    p = _write(tmp_path, "project.xml", _BROKEN_XML_COMMENT)

    # Simulate what gi-lint does
    _v.errors.clear()
    _v.warnings.clear()

    # Call validate() directly (not lint()) — this is what gi-lint uses
    # (it actually calls individual validators; validate() is close enough
    # for this contract test)
    _v.validate(str(p), no_semantic=True)

    err_list = list(_v.errors)
    warn_list = list(_v.warnings)

    assert isinstance(err_list, list)
    assert len(err_list) >= 1, f"Expected errors to be populated; got {err_list}"
    assert all(isinstance(m, str) for m in err_list)
    assert all(isinstance(m, str) for m in warn_list)

    # clear() must reset to empty
    _v.errors.clear()
    _v.warnings.clear()
    assert list(_v.errors) == []
    assert list(_v.warnings) == []


# ---------------------------------------------------------------------------
# 9. Concurrency safety: two threads get independent findings buffers
# ---------------------------------------------------------------------------

def test_lint_concurrency_independent_buffers(tmp_path):
    """Two simultaneous lint() calls must not cross-contaminate their results."""
    clean = _write(tmp_path, "clean.xml", _CLEAN_XML)
    broken = _write(tmp_path, "broken.xml", _BROKEN_XML_COMMENT)

    results: dict = {}
    errors_raised: list = []

    def run_clean():
        try:
            results["clean"] = lint(str(clean), no_semantic=True)
        except Exception as e:
            errors_raised.append(e)

    def run_broken():
        try:
            results["broken"] = lint(str(broken), no_semantic=True)
        except Exception as e:
            errors_raised.append(e)

    t1 = threading.Thread(target=run_clean)
    t2 = threading.Thread(target=run_broken)
    t1.start()
    t2.start()
    t1.join(timeout=30)
    t2.join(timeout=30)

    assert not errors_raised, f"Threads raised: {errors_raised}"
    assert "clean" in results and "broken" in results

    # Clean run must have no errors
    clean_errors = [f for f in results["clean"] if f.severity == "error"]
    assert clean_errors == [], f"Clean run got errors: {clean_errors}"

    # Broken run must have errors
    broken_errors = [f for f in results["broken"] if f.severity == "error"]
    assert len(broken_errors) >= 1, f"Broken run got no errors: {results['broken']}"


# ---------------------------------------------------------------------------
# 10. P1 regression: --json without --no-semantic must still emit clean JSON
#     (semantic_checks.py direct print() calls must not corrupt stdout)
# ---------------------------------------------------------------------------

def test_cli_json_semantic_enabled_stdout_clean(tmp_path):
    """--json on a file with no semantic findings must produce valid JSON even
    when --no-semantic is NOT passed (i.e., semantic checks run, which have
    their own print() calls in semantic_checks.py)."""
    p = _write(tmp_path, "project.xml", _CLEAN_XML)
    result = subprocess.run(
        # Intentionally omit --no-semantic so run_semantic_checks() fires
        [sys.executable, "-m", "acumatica_lint", "--json", str(p)],
        capture_output=True,
        text=True,
    )
    # stdout must be valid JSON regardless of semantic-check banner output
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        pytest.fail(
            f"--json stdout was not valid JSON (semantic prints leaked): {exc}\n"
            f"stdout was: {result.stdout!r}"
        )
    assert isinstance(data, list), f"Expected JSON array, got {type(data)}"
    # No ANSI codes
    assert "\033[" not in result.stdout, "ANSI codes must not appear in --json output"


# ---------------------------------------------------------------------------
# 11. P2 regression: destructive SQL warnings surface in lint() output
# ---------------------------------------------------------------------------

_DESTRUCTIVE_SQL_XML = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8"?>
    <Customization level="0" product-version="24.208">
      <Sql Name="DangerousMigration">
        <CDATA><![CDATA[
            DROP TABLE IF EXISTS dbo.MyLegacyTable;
        ]]></CDATA>
      </Sql>
    </Customization>
""")


def test_lint_includes_destructive_sql_warnings(tmp_path):
    """lint() must include destructive-SQL warnings (DROP/TRUNCATE/DELETE FROM)
    that the legacy CLI emits via the post-validate detect_destructive_sql() pass.
    Previously these were missing from lint() output (P2 codex finding)."""
    p = _write(tmp_path, "project.xml", _DESTRUCTIVE_SQL_XML)
    findings = lint(str(p), no_semantic=True)
    warn_msgs = [f.message for f in findings if f.severity == "warning"]
    # At least one warning must mention the destructive operation
    destructive_keywords = {"DROP", "TRUNCATE", "DELETE", "destructive", "Destructive"}
    matched = [
        m for m in warn_msgs
        if any(kw.lower() in m.lower() for kw in destructive_keywords)
    ]
    assert matched, (
        f"Expected a destructive-SQL warning in lint() output.\n"
        f"All warnings: {warn_msgs}"
    )
