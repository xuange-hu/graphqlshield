"""graphqlshield tests: token guard, fragment graph, dual-format consistency."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from graphqlshield import audit_text, passes, render_json, render_text  # noqa: E402


def test_clean_query():
    report = audit_text("query Q { viewer { id name } }")
    assert not report.findings
    assert report.field_count >= 3


def test_depth_limit():
    query = "query Q { a { b { c { d { e { f { g { h { i } } } } } } } } }"
    report = audit_text(query, max_depth=3)
    assert "GS001" in {f.rule for f in report.findings}
    assert report.max_depth > 3


def test_field_count_limit():
    fields = " ".join(f"f{i}" for i in range(12))
    report = audit_text(f"query Q {{ {fields} }}", max_fields=5)
    assert "GS002" in {f.rule for f in report.findings}


def test_introspection():
    report = audit_text("query Q { __schema { types { name } } }")
    assert "GS003" in {f.rule for f in report.findings}


def test_cyclic_fragment():
    query = "fragment A on T { ...B } fragment B on T { ...A } query Q { ...A }"
    report = audit_text(query)
    assert "GS004" in {f.rule for f in report.findings}


def test_alias_amplification():
    query = "query Q { a: field b: field c: field d: field e: field f: field }"
    report = audit_text(query, alias_limit=3)
    assert "GS005" in {f.rule for f in report.findings}


def test_undefined_fragment():
    report = audit_text("query Q { ...Missing }")
    assert "GS006" in {f.rule for f in report.findings}


def test_evidence_has_line_and_column():
    report = audit_text("query Q {\n  __schema { types { name } }\n}")
    finding = next(f for f in report.findings if f.rule == "GS003")
    assert finding.line == 2 and ":" in finding.evidence


def test_text_json_and_gate():
    report = audit_text("query Q { __schema { types { name } } }")
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "medium")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("graphqlshield.__main__")
    assert cli.main(['--query', str(tmp_path / "missing-input")]) == 2
