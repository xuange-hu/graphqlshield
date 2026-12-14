"""graphqlshield - GraphQL query depth/cost guard.

Zero dependency. Tokenizes a GraphQL document without a parser library,
computes depth, field count, alias amplification and fragment cycles, and
flags introspection abuse. Every finding carries line:column and the raw line.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
TOKEN_RE = re.compile(
    r"\.\.\.|[{}():]|\$?[A-Za-z_][A-Za-z0-9_]*|\d+|\"[^\"]*\"",
    re.M,
)
KEYWORDS = {"query", "mutation", "subscription", "fragment", "on", "true", "false", "null"}


@dataclass(frozen=True)
class Token:
    value: str
    line: int
    col: int
    raw: str


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("GS001", "excessive query depth", "high", "deep nesting can exhaust resolver resources"),
    Rule("GS002", "excessive field count", "high", "too many selected fields per request"),
    Rule("GS003", "introspection requested", "medium", "schema introspection should be disabled in production"),
    Rule("GS004", "cyclic fragment", "critical", "fragment cycle can create unbounded expansion"),
    Rule("GS005", "alias amplification", "high", "many aliases of one field can bypass field-count limits"),
    Rule("GS006", "undefined fragment spread", "medium", "spread references a fragment that is not defined"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "title": self.title, "severity": self.severity, "why": self.why,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tokens: int = 0
    max_depth: int = 0
    field_count: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "counts": self.counts(),
            "tokens": self.tokens,
            "max_depth": self.max_depth,
            "field_count": self.field_count,
            "notes": self.notes,
            "errors": self.errors,
        }


def tokenize(text: str) -> list[Token]:
    out: list[Token] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        for m in TOKEN_RE.finditer(line):
            out.append(Token(m.group(0), lineno, m.start() + 1, line.strip()[:200]))
    return out


def _evidence(token: Token) -> str:
    return f"{token.line}:{token.col} {token.raw}"


def audit_text(text: str, source: str = "<query>", max_depth: int = 8,
               max_fields: int = 50, alias_limit: int = 5) -> Report:
    report = Report()
    tokens = tokenize(text)
    report.tokens = len(tokens)

    def add(rule_id: str, token: Token, extra: str = "") -> None:
        rule = RULE_BY_ID[rule_id]
        ev = _evidence(token) + ((" " + extra) if extra else "")
        report.findings.append(Finding(source, token.line, rule.id, rule.title,
                                       rule.severity, rule.why, ev))

    depth = 0
    for tok in tokens:
        if tok.value == "{":
            depth += 1
            report.max_depth = max(report.max_depth, depth)
            if depth > max_depth:
                add("GS001", tok, f"depth={depth} limit={max_depth}")
        elif tok.value == "}":
            depth = max(0, depth - 1)

    fields = [t for t in tokens
              if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t.value)
              and t.value not in KEYWORDS and not t.value.startswith("__")]
    report.field_count = len(fields)
    if len(fields) > max_fields:
        add("GS002", fields[0], f"fields={len(fields)} limit={max_fields}")

    for tok in tokens:
        if tok.value in {"__schema", "__type"}:
            add("GS003", tok)

    alias_fields: dict[str, list[Token]] = {}
    for idx, tok in enumerate(tokens[:-2]):
        if tokens[idx + 1].value == ":" and re.fullmatch(r"[A-Za-z_]\w*", tok.value):
            target = tokens[idx + 2]
            alias_fields.setdefault(target.value, []).append(tok)
    for field_name, aliases in alias_fields.items():
        if len(aliases) > alias_limit:
            add("GS005", aliases[0], f"field={field_name} aliases={len(aliases)} limit={alias_limit}")

    fragments: dict[str, list[str]] = {}
    spreads: list[Token] = []
    for idx, tok in enumerate(tokens):
        if tok.value == "fragment" and idx + 1 < len(tokens):
            name = tokens[idx + 1].value
            end = idx
            level = 0
            for j in range(idx, len(tokens)):
                if tokens[j].value == "{":
                    level += 1
                elif tokens[j].value == "}":
                    level -= 1
                    if level == 0:
                        end = j
                        break
            body = tokens[idx:end + 1]
            children = [body[k + 1].value for k, t in enumerate(body[:-1])
                        if t.value == "..." and k + 1 < len(body)]
            fragments[name] = children
        elif tok.value == "...":
            if idx + 1 < len(tokens) and re.fullmatch(r"[A-Za-z_]\w*", tokens[idx + 1].value):
                spreads.append(tokens[idx + 1])

    for tok in spreads:
        if tok.value not in fragments:
            add("GS006", tok, f"fragment={tok.value}")

    visiting: set[str] = set()
    visited: set[str] = set()
    cycles: set[str] = set()

    def walk(name: str) -> None:
        if name in visiting:
            cycles.add(name)
            return
        if name in visited:
            return
        visiting.add(name)
        for child in fragments.get(name, []):
            walk(child)
        visiting.discard(name)
        visited.add(name)

    for name in fragments:
        walk(name)
    if cycles:
        tok = next((t for t in tokens if t.value in cycles), tokens[0] if tokens else Token("", 1, 1, ""))
        add("GS004", tok, f"cycle_through={','.join(sorted(cycles))}")

    if not report.findings:
        report.notes.append("query stayed within all configured limits; absence of findings is not proof of safety")
    report.notes.append("token-level guard is intentionally cheap; run it before opening a resolver")
    return report


def audit_file(path: str, max_depth: int = 8, max_fields: int = 50,
               alias_limit: int = 5) -> Report:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(f"{path}: {exc}")
        return report
    return audit_text(text, path, max_depth, max_fields, alias_limit)


def render_text(report: Report) -> str:
    lines = [
        "graphqlshield report",
        f"  tokens      : {report.tokens}",
        f"  max depth   : {report.max_depth}",
        f"  fields      : {report.field_count}",
        f"  findings    : {len(report.findings)}",
    ]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    for e in report.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    order = {s: i for i, s in enumerate(SEVERITIES)}
    limit = order.get(fail_on, len(SEVERITIES))
    return all(order[f.severity] > limit for f in report.findings)
