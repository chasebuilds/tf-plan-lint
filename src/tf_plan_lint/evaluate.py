"""Score the rules against the seeded corpus: precision and recall per rule on (rule id, address)."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from .audit import audit
from .model import RULES
from .plan import parse_plan

KINDS = ("planted", "hard_negative", "safe", "unknown", "known_limit")
Pair = tuple[str, str]


@dataclass
class Case:
    id: str
    file: str
    kind: str
    description: str
    expected: set[Pair]
    expected_unknown: set[Pair] | None
    tool_expected: set[Pair] | None


def corpus_root(path: str | Path | None = None) -> Any:
    return Path(path) if path else resources.files("tf_plan_lint") / "corpus"


def _pairs(items: Any, where: str) -> set[Pair]:
    if not isinstance(items, list):
        raise ValueError(f"{where} must be a list of [rule_id, address] pairs")
    out = set()
    for item in items:
        if not (isinstance(item, list) and len(item) == 2 and all(isinstance(x, str) for x in item)):
            raise ValueError(f"{where}: bad pair {item!r}")
        out.add((item[0], item[1]))
    return out


def load_cases(root: Any = None) -> list[Case]:
    root = corpus_root(root) if root is None or isinstance(root, (str, Path)) else root
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    cases = []
    for c in manifest["cases"]:
        if c["kind"] not in KINDS:
            raise ValueError(f"case {c['id']}: unknown kind {c['kind']}")
        cases.append(Case(
            id=c["id"], file=c["file"], kind=c["kind"], description=c["description"],
            expected=_pairs(c.get("expected", []), f"{c['id']}.expected"),
            expected_unknown=_pairs(c["expected_unknown"], f"{c['id']}.expected_unknown")
            if "expected_unknown" in c else None,
            tool_expected=_pairs(c["tool_expected"], f"{c['id']}.tool_expected") if "tool_expected" in c else None,
        ))
    return cases


def run_case(root: Any, case: Case) -> tuple[set[Pair], set[Pair]]:
    data = json.loads((root / case.file).read_text(encoding="utf-8"))
    report = audit(parse_plan(data, case.file))
    return {(f.rule_id, f.address) for f in report.findings}, {(u.rule_id, u.address) for u in report.unknowns}


def _ratio(num: int, den: int) -> float | None:
    return None if den == 0 else round(num / den, 4)


def _score(tp: int, fp: int, fn: int) -> dict:
    return {"tp": tp, "fp": fp, "fn": fn, "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn)}


def evaluate(path: str | Path | None = None) -> dict:
    root = corpus_root(path)
    cases = load_cases(root)
    per_rule: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    all_rule: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    misses, extras, unknown_mismatch, limits = [], [], [], []
    kinds: dict[str, int] = defaultdict(int)
    for case in cases:
        kinds[case.kind] += 1
        found, unknown = run_case(root, case)
        targets = [all_rule] if case.kind == "known_limit" else [per_rule, all_rule]
        for rid, _ in found & case.expected:
            for t in targets:
                t[rid][0] += 1
        for rid, addr in found - case.expected:
            for t in targets:
                t[rid][1] += 1
            if case.kind != "known_limit":
                extras.append({"case": case.id, "rule_id": rid, "address": addr})
        for rid, addr in case.expected - found:
            for t in targets:
                t[rid][2] += 1
            if case.kind != "known_limit":
                misses.append({"case": case.id, "rule_id": rid, "address": addr})
        if case.kind == "known_limit":
            limits.append({
                "case": case.id,
                "description": case.description,
                "missed": sorted(case.expected - found),
                "false_positives": sorted(found - case.expected),
                "as_documented": case.tool_expected is None or case.tool_expected == found,
            })
        elif case.expected_unknown is not None and case.expected_unknown != unknown:
            unknown_mismatch.append({"case": case.id, "missing": sorted(case.expected_unknown - unknown),
                                     "unexpected": sorted(unknown - case.expected_unknown)})

    def table(src: dict[str, list[int]]) -> list[dict]:
        return [{"rule_id": rid, **_score(*src[rid])} for rid in sorted(RULES)]

    def total(src: dict[str, list[int]]) -> dict:
        return _score(*(sum(v[i] for v in src.values()) for i in range(3)))

    return {
        "cases": dict(kinds),
        "overall": total(per_rule),
        "overall_with_known_limits": total(all_rule),
        "per_rule": table(per_rule),
        "misses": misses,
        "false_positives": extras,
        "unknown_mismatches": unknown_mismatch,
        "known_limits": limits,
        "clean": not misses and not extras and not unknown_mismatch and all(k["as_documented"] for k in limits),
    }


def _fmt(v: float | None) -> str:
    return "n/a" if v is None else f"{v:.2f}"


def eval_text(res: dict) -> str:
    o, w = res["overall"], res["overall_with_known_limits"]
    lines = [
        "Corpus: " + ", ".join(f"{n} {k}" for k, n in sorted(res["cases"].items())),
        f"Core corpus:      precision {_fmt(o['precision'])}  recall {_fmt(o['recall'])}  "
        f"(tp {o['tp']}, fp {o['fp']}, fn {o['fn']})",
        f"With known limits: precision {_fmt(w['precision'])}  recall {_fmt(w['recall'])}  "
        f"(tp {w['tp']}, fp {w['fp']}, fn {w['fn']})",
        "",
        "Rule     TP  FP  FN  precision  recall",
    ]
    for r in res["per_rule"]:
        lines.append(f"{r['rule_id']}  {r['tp']:>3} {r['fp']:>3} {r['fn']:>3}  {_fmt(r['precision']):>9}  "
                     f"{_fmt(r['recall']):>6}")
    for label, key in (("Misses", "misses"), ("False positives", "false_positives")):
        if res[key]:
            lines.append(f"\n{label}:")
            lines += [f"  {m['case']}: {m['rule_id']} {m['address']}" for m in res[key]]
    if res["unknown_mismatches"]:
        lines.append("\nUnknown-value mismatches:")
        lines += [f"  {m['case']}: missing {m['missing']} unexpected {m['unexpected']}" for m in res["unknown_mismatches"]]
    lines.append("\nKnown limits (documented, excluded from the core score):")
    for k in res["known_limits"]:
        miss = "; ".join(f"misses {r} {a}" for r, a in k["missed"])
        fp = "; ".join(f"false positive {r} {a}" for r, a in k["false_positives"])
        state = "as documented" if k["as_documented"] else "CHANGED, update the manifest"
        lines.append(f"  {k['case']}: {k['description']}")
        lines.append(f"    {miss or fp or 'no deviation'} ({state})")
    lines.append(f"\nResult: {'clean' if res['clean'] else 'MISMATCH'}")
    return "\n".join(lines) + "\n"


def eval_markdown(res: dict) -> str:
    o, w = res["overall"], res["overall_with_known_limits"]
    out = [
        "| Scope | Precision | Recall | TP | FP | FN |", "|---|---:|---:|---:|---:|---:|",
        f"| Core corpus | {_fmt(o['precision'])} | {_fmt(o['recall'])} | {o['tp']} | {o['fp']} | {o['fn']} |",
        f"| Core + known limits | {_fmt(w['precision'])} | {_fmt(w['recall'])} | {w['tp']} | {w['fp']} | {w['fn']} |",
        "", "| Rule | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|",
    ]
    out += [f"| {r['rule_id']} | {r['tp']} | {r['fp']} | {r['fn']} | {_fmt(r['precision'])} | {_fmt(r['recall'])} |"
            for r in res["per_rule"]]
    out += ["", "| Known-limit case | What happens |", "|---|---|"]
    for k in res["known_limits"]:
        what = "; ".join([f"misses {r}" for r, _ in k["missed"]] + [f"false positive {r}" for r, _ in k["false_positives"]])
        out.append(f"| {k['case']} | {k['description']} ({what or 'no deviation'}) |")
    return "\n".join(out) + "\n"
