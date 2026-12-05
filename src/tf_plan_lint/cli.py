"""Command line: check, summary, rules, eval, demo. Exit 0 clean, 1 findings at or above threshold, 2 usage error."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path

from . import __version__
from .audit import audit
from .config import DEFAULT_CONFIG, Config, ConfigError, baseline_document, load_baseline, load_config
from .evaluate import corpus_root, eval_markdown, eval_text, evaluate
from .html_report import to_html
from .model import RULES, SEVERITIES
from .plan import PlanError, load_plan, parse_plan
from .render import (
    rules_markdown,
    rules_text,
    summary_markdown,
    summary_text,
    to_json,
    to_markdown,
    to_sarif,
    to_text,
)
from .summary import summarize

RENDERERS = {"text": to_text, "json": to_json, "sarif": to_sarif, "markdown": to_markdown, "html": to_html}


class UsageError(Exception):
    pass


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tf-plan-lint",
        description="Offline security and change-risk auditor for Terraform plan JSON "
                    "(terraform show -json plan.out). Never runs terraform or calls a cloud API.",
    )
    p.add_argument("--version", action="version", version=f"tf-plan-lint {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    c = sub.add_parser("check", help="audit a plan and exit 1 when findings reach the threshold")
    c.add_argument("plan", help="plan JSON file, or - for stdin")
    c.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    c.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    c.add_argument("-c", "--config", help=f"TOML config (default: ./{DEFAULT_CONFIG} when present)")
    c.add_argument("--no-config", action="store_true", help="ignore ./" + DEFAULT_CONFIG)
    c.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 at or above this severity (default high)")
    c.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    c.add_argument("--baseline", help="baseline JSON; findings already in it are not reported")
    c.add_argument("--write-baseline", metavar="FILE", help="write current findings as a baseline and exit 0")
    c.add_argument("--changed-only", action="store_true", default=None,
                   help="skip unchanged (no-op) resources for posture rules")
    c.add_argument("--rule", action="append", metavar="ID", help="run only this rule (repeatable)")

    s = sub.add_parser("summary", help="show counts by action, destructive changes and blast radius")
    s.add_argument("plan")
    s.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")

    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("ids", nargs="*", metavar="ID")
    r.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")

    e = sub.add_parser("eval", help="score the rules against the seeded corpus")
    e.add_argument("--corpus", help="corpus directory with manifest.json (default: bundled corpus)")
    e.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")

    d = sub.add_parser("demo", help="audit the bundled demo plan; with --out, write every report format")
    d.add_argument("--out", help="directory for demo-plan.json and report.{txt,json,sarif,md,html}")
    d.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    return p


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load_cfg(args: argparse.Namespace) -> Config:
    if args.config:
        return load_config(args.config)
    if not args.no_config and Path(DEFAULT_CONFIG).is_file():
        return load_config(DEFAULT_CONFIG)
    return Config()


def cmd_check(args: argparse.Namespace) -> int:
    for rid in args.rule or []:
        if rid not in RULES:
            raise UsageError(f"unknown rule id {rid} (see tf-plan-lint rules)")
    plan = load_plan(args.plan)
    cfg = _load_cfg(args)
    baseline = load_baseline(args.baseline) if args.baseline else None
    report = audit(plan, cfg, baseline=baseline, rule_ids=args.rule, fail_on=args.fail_on,
                   min_severity=args.min_severity, changed_only=args.changed_only)
    if args.write_baseline:
        doc = baseline_document(report.all_findings)
        Path(args.write_baseline).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote baseline with {len(doc['findings'])} finding(s) to {args.write_baseline}", file=sys.stderr)
        return 0
    for w in report.warnings:
        print(f"warning: {w}", file=sys.stderr)
    _emit(RENDERERS[args.format](report), args.output)
    return report.exit_code


def cmd_summary(args: argparse.Namespace) -> int:
    plan = load_plan(args.plan)
    s = summarize(plan)
    if args.format == "json":
        _emit(json.dumps(s, indent=2) + "\n", None)
    elif args.format == "markdown":
        _emit(summary_markdown(s), None)
    else:
        _emit(summary_text(s, plan.source), None)
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    unknown = [i for i in args.ids if i not in RULES]
    if unknown:
        raise UsageError(f"unknown rule id(s): {', '.join(unknown)}")
    rules = [RULES[i] for i in args.ids] if args.ids else [RULES[k] for k in sorted(RULES)]
    if args.format == "json":
        _emit(json.dumps([r.to_dict() for r in rules], indent=2) + "\n", None)
    elif args.format == "markdown":
        _emit(rules_markdown(rules), None)
    else:
        _emit(rules_text(rules), None)
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    if args.corpus and not (Path(args.corpus) / "manifest.json").is_file():
        raise UsageError(f"{args.corpus} has no manifest.json")
    res = evaluate(args.corpus)
    if args.format == "json":
        _emit(json.dumps(res, indent=2) + "\n", None)
    elif args.format == "markdown":
        _emit(eval_markdown(res), None)
    else:
        _emit(eval_text(res), None)
    return 0 if res["clean"] else 1


def cmd_demo(args: argparse.Namespace) -> int:
    text = (corpus_root() / "demo_plan.json").read_text(encoding="utf-8")
    plan = parse_plan(json.loads(text), "demo-plan.json")
    report = audit(plan)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "demo-plan.json").write_text(text, encoding="utf-8", newline="\n")
        exts = {"text": "txt", "json": "json", "sarif": "sarif", "markdown": "md", "html": "html"}
        for fmt, render in RENDERERS.items():
            (out / f"report.{exts[fmt]}").write_text(render(report), encoding="utf-8", newline="\n")
        print(f"wrote demo-plan.json and 5 reports to {out}", file=sys.stderr)
    sys.stdout.write(RENDERERS[args.format](report))
    return 0


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    handler = {"check": cmd_check, "summary": cmd_summary, "rules": cmd_rules, "eval": cmd_eval,
               "demo": cmd_demo}[args.command]
    try:
        return handler(args)
    except (PlanError, ConfigError, UsageError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
