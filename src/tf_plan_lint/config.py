"""Config file (TOML): severity thresholds and suppressions with required reasons. Baseline files (JSON)."""

from __future__ import annotations

import datetime as dt
import fnmatch
import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .model import SEVERITIES, Finding

DEFAULT_CONFIG = ".tf-plan-lint.toml"


class ConfigError(ValueError):
    """A config or baseline file is unreadable or invalid."""


@dataclass(frozen=True)
class Suppression:
    rule: str
    address: str
    reason: str
    expires: dt.date | None = None

    def matches(self, finding: Finding) -> bool:
        return fnmatch.fnmatchcase(finding.rule_id, self.rule) and fnmatch.fnmatchcase(finding.address, self.address)

    def expired(self, today: dt.date) -> bool:
        return self.expires is not None and self.expires < today


@dataclass
class Config:
    fail_on: str = "high"
    min_severity: str = "info"
    changed_only: bool = False
    suppressions: list[Suppression] = field(default_factory=list)
    source: str | None = None


def _severity(value: object, key: str, where: str) -> str:
    if value not in SEVERITIES:
        raise ConfigError(f"{where}: {key} must be one of {', '.join(SEVERITIES)}")
    return str(value)


def parse_config(data: dict, where: str = "config") -> Config:
    allowed = {"fail_on", "min_severity", "changed_only", "suppress"}
    extra = sorted(set(data) - allowed)
    if extra:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(extra)}")
    cfg = Config(source=where)
    if "fail_on" in data:
        cfg.fail_on = _severity(data["fail_on"], "fail_on", where)
    if "min_severity" in data:
        cfg.min_severity = _severity(data["min_severity"], "min_severity", where)
    if "changed_only" in data:
        if not isinstance(data["changed_only"], bool):
            raise ConfigError(f"{where}: changed_only must be true or false")
        cfg.changed_only = data["changed_only"]
    entries = data.get("suppress", [])
    if not isinstance(entries, list):
        raise ConfigError(f"{where}: suppress must be an array of tables ([[suppress]])")
    for i, entry in enumerate(entries, 1):
        label = f"{where}: suppress #{i}"
        if not isinstance(entry, dict):
            raise ConfigError(f"{label} must be a table")
        unknown = sorted(set(entry) - {"rule", "address", "reason", "expires"})
        if unknown:
            raise ConfigError(f"{label}: unknown key(s) {', '.join(unknown)}")
        rule_pat = entry.get("rule")
        if not isinstance(rule_pat, str) or not rule_pat.strip():
            raise ConfigError(f"{label} needs a rule id (or a glob such as TPL0*)")
        reason = entry.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < 3:
            raise ConfigError(f"{label} ({rule_pat}) needs a reason explaining why it is accepted")
        address = entry.get("address", "*")
        if not isinstance(address, str) or not address:
            raise ConfigError(f"{label}: address must be a non-empty string or glob")
        expires = entry.get("expires")
        if isinstance(expires, str):
            try:
                expires = dt.date.fromisoformat(expires)
            except ValueError as exc:
                raise ConfigError(f"{label}: expires must be a date like 2027-01-31") from exc
        elif isinstance(expires, dt.datetime):
            expires = expires.date()
        elif expires is not None and not isinstance(expires, dt.date):
            raise ConfigError(f"{label}: expires must be a date like 2027-01-31")
        cfg.suppressions.append(Suppression(rule_pat.strip(), address, reason.strip(), expires))
    return cfg


def load_config(path: str | Path) -> Config:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from exc
    return parse_config(data, str(path))


def load_baseline(path: str | Path) -> set[str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ConfigError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"baseline {path} is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ConfigError(f"baseline {path} needs a 'findings' list (write one with --write-baseline)")
    prints = set()
    for item in data["findings"]:
        if not isinstance(item, dict) or not isinstance(item.get("fingerprint"), str):
            raise ConfigError(f"baseline {path}: every finding needs a fingerprint")
        prints.add(item["fingerprint"])
    return prints


def baseline_document(findings: list[Finding]) -> dict:
    return {
        "version": 1,
        "tool": "tf-plan-lint",
        "findings": [
            {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "address": f.address}
            for f in sorted(findings, key=lambda f: (f.rule_id, f.address))
        ],
    }
