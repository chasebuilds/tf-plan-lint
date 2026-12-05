"""Text, JSON, SARIF 2.1.0 and Markdown renderers. None of them ever sees raw attribute values."""

from __future__ import annotations

import json

from . import __version__
from .audit import Report
from .model import RULES, Rule, sev_rank
from .summary import change_line

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def _wrap(text: str, indent: int, width: int = 100) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width - indent:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(cur)
    return [" " * indent + line for line in lines]


# ---------------------------------------------------------------- text


def summary_text(summary: dict, source: str = "") -> str:
    out = [f"Plan {source}".rstrip(), f"Changes: {change_line(summary)}"]
    if summary["imports"] or summary["moved"]:
        out.append(f"Imports: {summary['imports']}, moved: {summary['moved']}")
    if summary["destructive"]:
        out.append("")
        out.append("Destructive changes (review these first):")
        for d in summary["destructive"]:
            tag = "STATEFUL " if d["stateful"] else ""
            why = f"  forced by {', '.join(d['replace_paths'])}" if d["replace_paths"] else ""
            reason = f"  [{d['action_reason']}]" if d["action_reason"] else ""
            out.append(f"  {d['action'].upper():8} {tag}{d['address']}  ({', '.join(d['actions'])}){why}{reason}")
    if summary["modules"]:
        out.append("")
        out.append("Blast radius by module:")
        width = max(len(m["module"]) for m in summary["modules"])
        for m in summary["modules"]:
            out.append(f"  {m['module']:<{width}}  {m['changes']:>3} changes  {m['destructive']:>3} destructive"
                       f"  {m['unchanged']:>3} unchanged")
    if summary["drift"]:
        out.append("")
        out.append(f"Drift (changed outside Terraform): {len(summary['drift'])}")
        for d in summary["drift"]:
            out.append(f"  {d['action']:8} {d['address']}")
    if summary["outputs"]:
        out.append("")
        out.append("Output changes: " + ", ".join(f"{v} {k}" for k, v in sorted(summary["outputs"].items())))
    return "\n".join(out) + "\n"


def to_text(report: Report) -> str:
    p = report.plan
    head = f"tf-plan-lint {__version__}  plan: {p.source}"
    if p.terraform_version or p.format_version:
        head += f"  (terraform {p.terraform_version or '?'}, format {p.format_version or '?'})"
    out = [head]
    out.extend(f"warning: {w}" for w in report.warnings)
    out.append(summary_text(report.summary).split("\n", 1)[1].rstrip("\n"))
    out.append("")
    counts = ", ".join(f"{n} {s}" for s, n in report.counts().items() if n) or "none"
    out.append(f"Findings: {counts}")
    for f in report.findings:
        out.append(f"  {f.severity.upper():8} {f.rule_id}  {f.address}  [{f.action}]")
        out.extend(_wrap(f"{f.title}: {f.message}.", 11))
        out.extend(_wrap(f"fix: {f.fix}", 11))
    if report.unknowns:
        out.append("")
        out.append(f"Unknown at plan time (not findings, check after apply): {len(report.unknowns)}")
        for u in report.unknowns:
            out.append(f"  {u.rule_id}  {u.address}  {u.attribute}: {u.reason}")
    extras = []
    if report.suppressed:
        extras.append(f"suppressed {len(report.suppressed)}")
    if report.baselined:
        extras.append(f"in baseline {len(report.baselined)}")
    if report.below_min:
        extras.append(f"hidden below {report.min_severity} {report.below_min}")
    if extras:
        out.append("")
        out.append("Not shown: " + ", ".join(extras))
        for f, reason in report.suppressed:
            out.append(f"  suppressed {f.rule_id} {f.address}: {reason}")
    out.append("")
    if report.failing:
        out.append(f"Result: FAIL ({len(report.failing)} finding(s) at or above {report.fail_on})")
    else:
        out.append(f"Result: PASS (nothing at or above {report.fail_on})")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- JSON


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


# ---------------------------------------------------------------- SARIF


def _rule_descriptor(r: Rule) -> dict:
    return {
        "id": r.id,
        "name": r.name,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.explanation},
        "help": {"text": f"{r.explanation} Fix: {r.fix}", "markdown": f"{r.explanation}\n\n**Fix:** {r.fix}"},
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {
            "tags": ["terraform", "aws", r.category],
            "security-severity": SECURITY_SEVERITY[r.severity],
            "severity": r.severity,
        },
    }


def to_sarif(report: Report) -> str:
    rules = sorted(RULES.values(), key=lambda r: r.id)
    index = {r.id: i for i, r in enumerate(rules)}
    uri = "stdin" if report.plan.source == "stdin" else report.plan.source.replace("\\", "/")

    def result(f, *, suppressed_reason=None, state=None) -> dict:
        res = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.address}: {f.message}."},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": uri}},
                "logicalLocations": [{"fullyQualifiedName": f.address, "kind": "resource"}],
            }],
            "partialFingerprints": {"tfPlanLintFinding/v1": f.fingerprint},
            "properties": {"severity": f.severity, "action": f.action, "module": f.module},
        }
        if suppressed_reason is not None:
            res["suppressions"] = [{"kind": "external", "justification": suppressed_reason}]
        if state:
            res["baselineState"] = state
        return res

    new_state = "new" if report.baseline_used else None
    results = [result(f, state=new_state) for f in report.findings]
    results += [result(f, state="unchanged") for f in report.baselined]
    results += [result(f, suppressed_reason=reason) for f, reason in report.suppressed]
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "tf-plan-lint",
                "version": __version__,
                "semanticVersion": __version__,
                "rules": [_rule_descriptor(r) for r in rules],
            }},
            "results": results,
            "properties": {"unknownAtPlanTime": len(report.unknowns), "failOn": report.fail_on},
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---------------------------------------------------------------- Markdown


def _md(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _code(text: object) -> str:
    return "`" + str(text).replace("`", "'") + "`"


def summary_markdown(summary: dict) -> str:
    out = [f"**Plan:** {change_line(summary)}."]
    if summary["destructive"]:
        out += ["", "### Destructive changes", "", "| Action | Resource | Stateful | Why |", "|---|---|---|---|"]
        for d in summary["destructive"]:
            why = ", ".join(d["replace_paths"]) or d["action_reason"] or ""
            out.append(f"| {d['action']} ({', '.join(d['actions'])}) | {_code(d['address'])} | "
                       f"{'yes' if d['stateful'] else 'no'} | {_md(why)} |")
    if summary["modules"]:
        out += ["", "### Blast radius by module", "", "| Module | Changes | Destructive | Unchanged |",
                "|---|---:|---:|---:|"]
        for m in summary["modules"]:
            out.append(f"| {_code(m['module'])} | {m['changes']} | {m['destructive']} | {m['unchanged']} |")
    if summary["drift"]:
        out += ["", f"**Drift:** {len(summary['drift'])} resource(s) changed outside Terraform."]
    return "\n".join(out) + "\n"


def to_markdown(report: Report) -> str:
    icon = "FAIL" if report.failing else "PASS"
    out = [f"## tf-plan-lint: {icon}", ""]
    if report.failing:
        out.append(f"{len(report.failing)} finding(s) at or above **{report.fail_on}**.")
    else:
        out.append(f"No findings at or above **{report.fail_on}**.")
    out += ["", summary_markdown(report.summary).rstrip()]
    out += ["", "### Findings", ""]
    if report.findings:
        out += ["| Severity | Rule | Resource | Problem | Fix |", "|---|---|---|---|---|"]
        for f in sorted(report.findings, key=lambda f: (-sev_rank(f.severity), f.rule_id, f.address)):
            out.append(f"| {f.severity} | {f.rule_id} | {_code(f.address)} | {_md(f.title)}: {_md(f.message)} | "
                       f"{_md(f.fix)} |")
    else:
        out.append("None.")
    if report.unknowns:
        out += ["", f"<details><summary>Unknown at plan time ({len(report.unknowns)}), check after apply"
                    "</summary>", ""]
        out += [f"- {u.rule_id} {_code(u.address)} `{_md(u.attribute)}`: {_md(u.reason)}" for u in report.unknowns]
        out += ["", "</details>"]
    if report.suppressed:
        out += ["", f"<details><summary>Suppressed ({len(report.suppressed)})</summary>", ""]
        out += [f"- {f.rule_id} {_code(f.address)}: {_md(reason)}" for f, reason in report.suppressed]
        out += ["", "</details>"]
    if report.baselined:
        out += ["", f"{len(report.baselined)} finding(s) already in the baseline are not shown."]
    for w in report.warnings:
        out += ["", f"> Warning: {_md(w)}"]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- rules catalog


def rules_text(rules: list[Rule]) -> str:
    out = []
    for r in rules:
        out.append(f"{r.id}  {r.severity:<8} {r.name}")
        out.extend(_wrap(r.title + ".", 4))
        out.extend(_wrap(r.explanation, 4))
        out.extend(_wrap("fix: " + r.fix, 4))
        out.append("")
    return "\n".join(out)


def rules_markdown(rules: list[Rule]) -> str:
    out = ["| ID | Severity | Name | Checks | Fix |", "|---|---|---|---|---|"]
    out += [f"| {r.id} | {r.severity} | {r.name} | {_md(r.title)} | {_md(r.fix)} |" for r in rules]
    return "\n".join(out) + "\n"
