"""Rule registry, severities, and the result types every renderer consumes."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import asdict, dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def check_severity(value: str) -> str:
    if value not in SEVERITIES:
        raise ValueError(f"unknown severity {value!r}; use one of {', '.join(SEVERITIES)}")
    return value


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    title: str
    explanation: str
    fix: str
    category: str
    resource_types: tuple[str, ...]
    check: Callable

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity,
            "title": self.title,
            "explanation": self.explanation,
            "fix": self.fix,
            "category": self.category,
            "resource_types": list(self.resource_types),
        }


RULES: dict[str, Rule] = {}


def rule(
    rule_id: str,
    name: str,
    severity: str,
    title: str,
    *,
    explanation: str,
    fix: str,
    category: str = "security",
    types: tuple[str, ...] = (),
) -> Callable[[Callable], Callable]:
    check_severity(severity)

    def deco(fn: Callable) -> Callable:
        if rule_id in RULES:
            raise ValueError(f"duplicate rule id {rule_id}")
        RULES[rule_id] = Rule(rule_id, name, severity, title, explanation, fix, category, types, fn)
        return fn

    return deco


@dataclass(frozen=True)
class Hit:
    """A rule check's raw positive result."""

    address: str
    message: str
    action: str
    module: str


@dataclass(frozen=True)
class Gap:
    """A rule check could not decide because a value is unknown or sensitive."""

    address: str
    attribute: str
    reason: str
    module: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    address: str
    module: str
    action: str
    message: str
    fix: str
    category: str

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.rule_id}|{self.address}".encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {**asdict(self), "fingerprint": self.fingerprint}


@dataclass(frozen=True)
class UnknownResult:
    rule_id: str
    title: str
    address: str
    module: str
    attribute: str
    reason: str

    def to_dict(self) -> dict:
        return asdict(self)
