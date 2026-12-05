"""Glue: run rules, apply suppressions, baseline and thresholds, and build a Report."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import __version__
from .checks import run_rules
from .config import Config
from .model import RULES, SEVERITIES, Finding, UnknownResult, sev_rank
from .plan import Plan
from .summary import summarize


@dataclass
class Report:
    plan: Plan
    summary: dict
    findings: list[Finding]
    unknowns: list[UnknownResult]
    suppressed: list[tuple[Finding, str]]
    baselined: list[Finding]
    below_min: int
    fail_on: str
    min_severity: str
    baseline_used: bool
    warnings: list[str] = field(default_factory=list)
    all_findings: list[Finding] = field(default_factory=list)

    @property
    def failing(self) -> list[Finding]:
        return [f for f in self.findings if sev_rank(f.severity) >= sev_rank(self.fail_on)]

    @property
    def exit_code(self) -> int:
        return 1 if self.failing else 0

    @property
    def status(self) -> str:
        return "fail" if self.failing else "pass"

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c[s] for s in reversed(SEVERITIES)}

    def to_dict(self) -> dict:
        p = self.plan
        return {
            "tool": {"name": "tf-plan-lint", "version": __version__},
            "plan": {
                "source": p.source,
                "format_version": p.format_version,
                "terraform_version": p.terraform_version,
                "applyable": p.applyable,
                "complete": p.complete,
                "errored": p.errored,
            },
            "result": {
                "status": self.status,
                "exit_code": self.exit_code,
                "fail_on": self.fail_on,
                "min_severity": self.min_severity,
                "failing": len(self.failing),
                "baseline_used": self.baseline_used,
            },
            "counts": self.counts(),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "unknowns": [u.to_dict() for u in self.unknowns],
            "suppressed": [{**f.to_dict(), "reason": reason} for f, reason in self.suppressed],
            "baselined": [f.to_dict() for f in self.baselined],
            "hidden_below_min_severity": self.below_min,
            "warnings": self.warnings,
        }


def audit(
    plan: Plan,
    config: Config | None = None,
    *,
    baseline: set[str] | None = None,
    rule_ids: Iterable[str] | None = None,
    fail_on: str | None = None,
    min_severity: str | None = None,
    changed_only: bool | None = None,
    today: dt.date | None = None,
) -> Report:
    cfg = config or Config()
    fail_on = fail_on or cfg.fail_on
    min_sev = min_severity or cfg.min_severity
    changed = cfg.changed_only if changed_only is None else changed_only
    ids = list(rule_ids) if rule_ids else None
    for rid in ids or []:
        if rid not in RULES:
            raise ValueError(f"unknown rule id {rid}")
    today = today or dt.date.today()
    warnings = list(plan.warnings)
    findings, unknowns = run_rules(plan, ids, changed_only=changed)
    kept: list[Finding] = []
    suppressed: list[tuple[Finding, str]] = []
    for s in cfg.suppressions:
        if s.expired(today):
            warnings.append(f"suppression {s.rule} {s.address} expired on {s.expires}; not applied")
    active = [s for s in cfg.suppressions if not s.expired(today)]
    for f in findings:
        match = next((s for s in active if s.matches(f)), None)
        if match:
            suppressed.append((f, match.reason))
        else:
            kept.append(f)
    unsuppressed = list(kept)
    baselined = [f for f in kept if baseline and f.fingerprint in baseline]
    kept = [f for f in kept if not (baseline and f.fingerprint in baseline)]
    shown = [f for f in kept if sev_rank(f.severity) >= sev_rank(min_sev)]
    return Report(
        plan=plan,
        summary=summarize(plan),
        findings=shown,
        unknowns=unknowns,
        suppressed=suppressed,
        baselined=baselined,
        below_min=len(kept) - len(shown),
        fail_on=fail_on,
        min_severity=min_sev,
        baseline_used=baseline is not None,
        warnings=warnings,
        all_findings=unsuppressed,
    )
