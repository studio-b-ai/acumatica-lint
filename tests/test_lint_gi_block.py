"""Tests for the lint_gi_block() public API and GILintParseError.

Covers:
  1.  Broken GI block → findings returned (non-empty).
  2.  Clean GI block → [] (no findings).
  3.  Malformed XML → raises GILintParseError.
  4.  Curated-set assertion — lint_gi_block() does NOT emit "product-version"
      or "Graph" findings (proves it runs only the 6 GI checks, NOT the full
      validate() suite).
  5.  Concurrency — two threads run simultaneously without cross-contaminating
      findings buffers.
  6.  defusedxml smoke — a billion-laughs entity payload is rejected / does
      not expand.
  7.  suppress_print — lint_gi_block() produces no stdout / stderr.
  8.  The 6 GI validators specifically fire when their bad patterns are present.
"""

import threading
import textwrap
import pytest

from acumatica_lint import lint_gi_block, GILintParseError, Finding


# ---------------------------------------------------------------------------
# XML fixtures
# ---------------------------------------------------------------------------

# A minimal but CLEAN GI block — all 6 validators should pass.
_CLEAN_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign
        Name="MyInquiry"
        ExposeViaOData="0"
        PrimaryScreenIDNew="SB401100"
        ShowDeletedRecords="False"
        ShowArchivedRecords="False"
        NotesAndFilesTable=""
        MLDetectionEnabled="False"
        SkipEmptyGroups="False"
      />
    </GenericInquiryScreen>
""")

# A GI block with an orphan ParentID (all-zeros NULL GUID) — triggers
# validate_sitemap_no_orphans (error).
_ORPHAN_PARENT_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign Name="BrokenGI" ExposeViaOData="0"
        PrimaryScreenIDNew="SB401200"
        ShowDeletedRecords="False" ShowArchivedRecords="False"
        NotesAndFilesTable="" MLDetectionEnabled="False" SkipEmptyGroups="False"
      />
      <SiteMap>
        <row NodeID="aaaa1111-0000-0000-0000-aaaaaaaaaaaa"
             ScreenID="SB401200"
             ParentID="00000000-0000-0000-0000-000000000000"
             Title="BrokenGI" />
      </SiteMap>
    </GenericInquiryScreen>
""")

# A GI block with a legacy (missing modern) attribute set — triggers
# validate_gi_modern_format (error).
_LEGACY_FORMAT_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign Name="LegacyGI" ExposeViaOData="0" />
    </GenericInquiryScreen>
""")

# A GI block with GIWhere Condition="EQ" — triggers
# validate_giwhere_condition_vocabulary (error).
_BAD_GIWHERE_CONDITION_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign Name="ConditionGI" ExposeViaOData="0"
        PrimaryScreenIDNew="SB401300"
        ShowDeletedRecords="False" ShowArchivedRecords="False"
        NotesAndFilesTable="" MLDetectionEnabled="False" SkipEmptyGroups="False"
      />
      <GIWhere LineNbr="1" Condition="EQ" DataField="Status" Value="A" />
    </GenericInquiryScreen>
""")

# A GI block with GIWhere Operator= typo — triggers
# validate_giwhere_operator_attribute_typo (error).
_BAD_GIWHERE_OPERATOR_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign Name="OperatorGI" ExposeViaOData="0"
        PrimaryScreenIDNew="SB401400"
        ShowDeletedRecords="False" ShowArchivedRecords="False"
        NotesAndFilesTable="" MLDetectionEnabled="False" SkipEmptyGroups="False"
      />
      <GIWhere LineNbr="1" Operator="A" Condition="E " DataField="Status" Value="A" />
    </GenericInquiryScreen>
""")

# A GI block with ExposeViaOData="1" but missing RolesInGraph — triggers
# validate_gi_grant_required_in_xml (error).
_MISSING_ROLES_GI = textwrap.dedent("""\
    <GenericInquiryScreen>
      <GIDesign Name="ODataGI" ExposeViaOData="1"
        PrimaryScreenIDNew="SB401500"
        ShowDeletedRecords="False" ShowArchivedRecords="False"
        NotesAndFilesTable="" MLDetectionEnabled="False" SkipEmptyGroups="False"
      />
      <SiteMap>
        <row NodeID="bbbb2222-0000-0000-0000-bbbbbbbbbbbb"
             ScreenID="SB401500"
             ParentID="cccc3333-0000-0000-0000-cccccccccccc"
             Title="ODataGI" />
      </SiteMap>
    </GenericInquiryScreen>
""")

# Malformed XML (unclosed tag).
_MALFORMED_XML = "<GenericInquiryScreen><GIDesign Name='X'"

# XML-bomb / billion-laughs payload.
_BILLION_LAUGHS = textwrap.dedent("""\
    <!DOCTYPE lol [
      <!ENTITY lol "lol">
      <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
    ]>
    <GenericInquiryScreen>
      <GIDesign Name="&lol3;" />
    </GenericInquiryScreen>
""")


# ---------------------------------------------------------------------------
# 1.  Broken GI block → findings returned (non-empty)
# ---------------------------------------------------------------------------

def test_broken_gi_returns_findings():
    """An orphan ParentID in a GI block must produce at least one error."""
    findings = lint_gi_block(_ORPHAN_PARENT_GI)
    assert isinstance(findings, list)
    assert len(findings) >= 1, f"Expected findings, got empty list"
    assert all(isinstance(f, Finding) for f in findings)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, f"Expected at least one error finding; got: {findings}"


def test_legacy_format_gi_returns_error():
    """A GI block missing modern 24.208 attributes must produce error findings."""
    findings = lint_gi_block(_LEGACY_FORMAT_GI)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, f"Expected error for legacy format; got: {findings}"
    assert any("modern" in f.message.lower() or "24.208" in f.message for f in errors)


def test_bad_giwhere_condition_returns_error():
    """GIWhere Condition=\"EQ\" must produce an error finding."""
    findings = lint_gi_block(_BAD_GIWHERE_CONDITION_GI)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, f"Expected error for bad Condition value; got: {findings}"
    assert any("Condition" in f.message or "EQ" in f.message for f in errors)


def test_bad_giwhere_operator_typo_returns_error():
    """GIWhere Operator= typo must produce an error finding."""
    findings = lint_gi_block(_BAD_GIWHERE_OPERATOR_GI)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, f"Expected error for Operator= typo; got: {findings}"
    assert any("Operator" in f.message or "Operation" in f.message for f in errors)


def test_missing_roles_odata_returns_error():
    """OData-exposed GI without RolesInGraph must produce an error finding."""
    findings = lint_gi_block(_MISSING_ROLES_GI)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, f"Expected error for missing inline RolesInGraph; got: {findings}"
    assert any("RolesInGraph" in f.message or "OData" in f.message for f in errors)


# ---------------------------------------------------------------------------
# 2.  Clean GI block → [] (no findings)
# ---------------------------------------------------------------------------

def test_clean_gi_returns_empty_list():
    """A well-formed minimal GI block must produce no findings."""
    findings = lint_gi_block(_CLEAN_GI)
    assert findings == [], f"Expected no findings for clean GI; got: {findings}"


# ---------------------------------------------------------------------------
# 3.  Malformed XML → raises GILintParseError
# ---------------------------------------------------------------------------

def test_malformed_xml_raises_parse_error():
    """Malformed XML must raise GILintParseError, not return findings."""
    with pytest.raises(GILintParseError):
        lint_gi_block(_MALFORMED_XML)


def test_parse_error_is_value_error_subclass():
    """GILintParseError must be a subclass of ValueError."""
    assert issubclass(GILintParseError, ValueError)


def test_parse_error_message_is_populated():
    """GILintParseError must carry a non-empty message string."""
    with pytest.raises(GILintParseError) as exc_info:
        lint_gi_block(_MALFORMED_XML)
    assert str(exc_info.value), "GILintParseError message should be non-empty"


# ---------------------------------------------------------------------------
# 4.  Curated-set assertion — only 6 GI validators, NOT full validate()
# ---------------------------------------------------------------------------

def test_no_product_version_finding():
    """lint_gi_block() must NOT emit a 'product-version' finding.

    Running the full validate() suite on a bare GI snippet would produce a
    warning about missing product-version on the <Customization> wrapper.
    lint_gi_block() runs only the 6 GI validators — that finding must not appear.
    """
    findings = lint_gi_block(_CLEAN_GI)
    msgs = [f.message for f in findings]
    product_version_msgs = [m for m in msgs if "product-version" in m.lower()]
    assert not product_version_msgs, (
        f"lint_gi_block() must not emit product-version findings; got: {product_version_msgs}"
    )


def test_no_graph_elements_finding():
    """lint_gi_block() must NOT emit a 'Graph' elements finding.

    Running the full validate() on a bare GI snippet would produce a warning
    like 'No <Graph> elements found'. lint_gi_block() must not emit that.
    """
    findings = lint_gi_block(_CLEAN_GI)
    msgs = [f.message for f in findings]
    graph_msgs = [m for m in msgs if "no <graph>" in m.lower() or "graph elements" in m.lower()]
    assert not graph_msgs, (
        f"lint_gi_block() must not emit Graph-elements findings; got: {graph_msgs}"
    )


def test_no_root_element_finding():
    """lint_gi_block() must NOT complain that the root isn't <Customization>.

    The wrapper provides a <Customization> root; the validator should not see it
    as an error or issue any finding about the root element.
    """
    findings = lint_gi_block(_CLEAN_GI)
    msgs = [f.message for f in findings]
    root_msgs = [m for m in msgs if "root element" in m.lower() or "<customization>" in m.lower()]
    assert not root_msgs, (
        f"lint_gi_block() must not emit root-element findings; got: {root_msgs}"
    )


# ---------------------------------------------------------------------------
# 5.  Concurrency — two threads get independent findings buffers
# ---------------------------------------------------------------------------

def test_lint_gi_block_concurrency_independent_buffers():
    """Two simultaneous lint_gi_block() calls must not cross-contaminate results."""
    results: dict = {}
    errors_raised: list = []

    def run_clean():
        try:
            results["clean"] = lint_gi_block(_CLEAN_GI)
        except Exception as e:
            errors_raised.append(e)

    def run_broken():
        try:
            results["broken"] = lint_gi_block(_ORPHAN_PARENT_GI)
        except Exception as e:
            errors_raised.append(e)

    t1 = threading.Thread(target=run_clean)
    t2 = threading.Thread(target=run_broken)
    t1.start()
    t2.start()
    t1.join(timeout=30)
    t2.join(timeout=30)

    assert not errors_raised, f"Threads raised exceptions: {errors_raised}"
    assert "clean" in results and "broken" in results

    # Clean run must have no findings.
    assert results["clean"] == [], f"Clean run got unexpected findings: {results['clean']}"

    # Broken run must have findings.
    assert len(results["broken"]) >= 1, (
        f"Broken run should have findings; got empty list"
    )


# ---------------------------------------------------------------------------
# 6.  defusedxml smoke — billion-laughs payload is rejected, not expanded
# ---------------------------------------------------------------------------

def test_billion_laughs_rejected():
    """An XML-bomb billion-laughs payload must not expand — raises GILintParseError."""
    with pytest.raises(GILintParseError):
        lint_gi_block(_BILLION_LAUGHS)


# ---------------------------------------------------------------------------
# 7.  suppress_print — lint_gi_block() produces no stdout / stderr
# ---------------------------------------------------------------------------

def test_lint_gi_block_suppresses_print(capsys):
    """lint_gi_block() must not write anything to stdout or stderr."""
    lint_gi_block(_ORPHAN_PARENT_GI)
    captured = capsys.readouterr()
    assert captured.out == "", f"lint_gi_block() should produce no stdout; got: {captured.out!r}"
    assert captured.err == "", f"lint_gi_block() should produce no stderr; got: {captured.err!r}"


def test_lint_gi_block_suppresses_print_clean(capsys):
    """lint_gi_block() on a clean GI must produce no stdout or stderr."""
    lint_gi_block(_CLEAN_GI)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


# ---------------------------------------------------------------------------
# Codex P2 regressions — fixes for findings from 2026-06-01 review
# ---------------------------------------------------------------------------

def test_xml_declaration_stripped_before_wrapping():
    """A GI block with a leading <?xml?> declaration must NOT raise GILintParseError.

    Placing <?xml …?> inside <Customization> causes a parse error ('not at
    start of entity'). lint_gi_block() must strip the declaration before
    wrapping (codex P2-1, 2026-06-01).
    """
    gi_with_decl = '<?xml version="1.0" encoding="UTF-8"?>\n' + _CLEAN_GI
    # Must NOT raise — should return normally
    findings = lint_gi_block(gi_with_decl)
    assert isinstance(findings, list)


def test_xml_declaration_stripped_findings_match():
    """Stripping the XML declaration must not change the findings vs. no-decl."""
    without_decl = lint_gi_block(_CLEAN_GI)
    with_decl = lint_gi_block('<?xml version="1.0" encoding="UTF-8"?>\n' + _CLEAN_GI)
    # Findings (if any) should be the same
    assert without_decl == with_decl


def test_exported_row_layout_modern_format_check():
    """An exported GI block in data-set/GIDesign/row format with missing modern attrs
    must produce an error (codex P2-2, 2026-06-01).

    Real Acumatica exports use <data-set><GIDesign><row Name="..." .../></GIDesign></data-set>.
    validate_gi_modern_format must check the row's attributes too, not just the
    GIDesign container element (which has no attrs in the exported format).
    """
    exported_legacy = textwrap.dedent("""\
        <GenericInquiryScreen>
          <data-set>
            <GIDesign>
              <row Name="ExportedLegacy" ExposeViaOData="0" />
            </GIDesign>
          </data-set>
        </GenericInquiryScreen>
    """)
    findings = lint_gi_block(exported_legacy)
    errors = [f for f in findings if f.severity == "error"]
    assert errors, (
        f"Expected modern-format error for exported data-set/GIDesign/row layout; got: {findings}"
    )
    assert any("24.208" in f.message or "modern" in f.message.lower() for f in errors), (
        f"Error should mention 24.208 modern attrs; got: {[f.message[:80] for f in errors]}"
    )


def test_exported_row_layout_clean_passes():
    """An exported GI block in data-set/GIDesign/row format with modern attrs must pass."""
    exported_clean = textwrap.dedent("""\
        <GenericInquiryScreen>
          <data-set>
            <GIDesign>
              <row Name="ExportedClean" ExposeViaOData="0"
                   PrimaryScreenIDNew="SB401700"
                   ShowDeletedRecords="False" ShowArchivedRecords="False"
                   NotesAndFilesTable="" MLDetectionEnabled="False"
                   SkipEmptyGroups="False"
              />
            </GIDesign>
          </data-set>
        </GenericInquiryScreen>
    """)
    findings = lint_gi_block(exported_clean)
    modern_errors = [
        f for f in findings
        if f.severity == "error" and ("24.208" in f.message or "modern" in f.message.lower())
    ]
    assert not modern_errors, (
        f"Clean exported-layout GI should not trigger modern-format errors; got: {modern_errors}"
    )
