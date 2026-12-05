"""Parse Terraform plan JSON (the output of `terraform show -json plan.out`).

Sensitive values are replaced by the SENSITIVE marker while parsing, so raw
secrets never reach a rule, a finding, or a renderer. Values that Terraform will
only know after apply are replaced by the UNKNOWN marker.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PlanError(ValueError):
    """The input is not a usable Terraform plan JSON document."""


class Opaque:
    """A value the auditor must not (sensitive) or cannot (unknown) inspect."""

    __slots__ = ("label",)

    def __init__(self, label: str) -> None:
        self.label = label

    def __repr__(self) -> str:
        return self.label

    __str__ = __repr__


UNKNOWN = Opaque("(known after apply)")
SENSITIVE = Opaque("(sensitive value)")


def is_opaque(value: Any) -> bool:
    return isinstance(value, Opaque)


def overlay(value: Any, unknown: Any = None, sensitive: Any = None) -> Any:
    """Merge a value with its after_unknown and *_sensitive mirrors.

    Sensitive wins over unknown, and both replace the raw value entirely.
    """
    if sensitive is True:
        return SENSITIVE
    if unknown is True:
        return UNKNOWN
    u_dict, s_dict = isinstance(unknown, dict), isinstance(sensitive, dict)
    if isinstance(value, dict) or ((u_dict and unknown) or (s_dict and sensitive)):
        v = value if isinstance(value, dict) else {}
        u = unknown if u_dict else {}
        s = sensitive if s_dict else {}
        keys = list(v) + [k for k in u if k not in v] + [k for k in s if k not in v and k not in u]
        return {k: overlay(v.get(k), u.get(k), s.get(k)) for k in keys}
    u_list, s_list = isinstance(unknown, list), isinstance(sensitive, list)
    if isinstance(value, list) or ((u_list and unknown) or (s_list and sensitive)):
        v = value if isinstance(value, list) else []
        u = unknown if u_list else []
        s = sensitive if s_list else []
        n = max(len(v), len(u), len(s))
        return [
            overlay(v[i] if i < len(v) else None, u[i] if i < len(u) else None, s[i] if i < len(s) else None)
            for i in range(n)
        ]
    return value


_ACTIONS = {
    ("no-op",): "no-op",
    ("create",): "create",
    ("read",): "read",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "replace",
    ("create", "delete"): "replace",
}
ACTION_ORDER = ("delete", "replace", "create", "update", "read", "no-op", "other")


def normalize_actions(actions: Any) -> str:
    """Map a raw `actions` array to one word; unrecognised combinations become "other"."""
    return _ACTIONS.get(tuple(actions or ()), "other")


_INDEX = re.compile(r"\[[^\]]*\]")


def strip_index(address: str) -> str:
    """`module.a[0].aws_x.y["k"]` -> `module.a.aws_x.y` (configuration addresses have no keys)."""
    return _INDEX.sub("", address or "")


@dataclass
class ResourceChange:
    address: str
    mode: str
    type: str
    name: str
    module_address: str
    provider_name: str
    actions: tuple[str, ...]
    action: str
    before: Any
    after: Any
    index: Any = None
    deposed: str | None = None
    action_reason: str | None = None
    replace_paths: list = field(default_factory=list)
    previous_address: str | None = None
    importing: bool = False

    @property
    def module(self) -> str:
        return self.module_address or "(root)"

    @property
    def destructive(self) -> bool:
        return "delete" in self.actions

    @property
    def display_address(self) -> str:
        return f"{self.address} (deposed {self.deposed})" if self.deposed else self.address

    @property
    def config_key(self) -> str:
        rel = f"{self.type}.{self.name}" if self.mode == "managed" else f"data.{self.type}.{self.name}"
        mod = strip_index(self.module_address)
        return f"{mod}.{rel}" if mod else rel


@dataclass
class OutputChange:
    name: str
    actions: tuple[str, ...]
    action: str
    after: Any
    sensitive: bool


@dataclass
class PriorResource:
    address: str
    mode: str
    type: str
    values: Any


@dataclass
class ConfigIndex:
    """Flattened `configuration` block: references per attribute, outputs, modules."""

    resources: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    modules: dict[str, str] = field(default_factory=dict)
    providers: list[str] = field(default_factory=list)
    present: bool = False

    def resource_exprs(self, rc: ResourceChange) -> dict[str, list[str]] | None:
        return self.resources.get(rc.config_key)


@dataclass
class Plan:
    source: str
    format_version: str | None
    terraform_version: str | None
    resource_changes: list[ResourceChange]
    resource_drift: list[ResourceChange]
    output_changes: dict[str, OutputChange]
    prior_resources: list[PriorResource]
    config: ConfigIndex
    applyable: bool | None
    complete: bool | None
    errored: bool | None
    variable_names: list[str]
    warnings: list[str] = field(default_factory=list)

    @property
    def managed_changes(self) -> list[ResourceChange]:
        return [rc for rc in self.resource_changes if rc.mode == "managed"]


def _split_address(address: str) -> tuple[str, str, str, str]:
    """Best-effort split into (module_address, mode, type, name) when fields are missing."""
    parts = re.findall(r'(?:[^.\["]+|\["[^"]*"\]|\[[^\]]*\])+', address)
    mod: list[str] = []
    i = 0
    while i + 1 < len(parts) and parts[i] == "module":
        mod.append(f"module.{parts[i + 1]}")
        i += 2
    rest = parts[i:]
    mode = "managed"
    if rest and rest[0] == "data":
        mode, rest = "data", rest[1:]
    rtype = rest[0] if rest else ""
    name = strip_index(rest[1]) if len(rest) > 1 else ""
    return ".".join(mod), mode, rtype, name


def _parse_change(raw: Any, where: str) -> ResourceChange:
    if not isinstance(raw, dict) or not isinstance(raw.get("address"), str):
        raise PlanError(f"{where}: each entry needs an 'address' string")
    change = raw.get("change")
    if not isinstance(change, dict):
        raise PlanError(f"{where}: {raw['address']} has no 'change' object")
    actions = change.get("actions")
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise PlanError(f"{where}: {raw['address']} has no valid 'actions' list")
    mod, mode, rtype, name = _split_address(raw["address"])
    return ResourceChange(
        address=raw["address"],
        mode=raw.get("mode") or mode,
        type=raw.get("type") or rtype,
        name=raw.get("name") or name,
        module_address=raw.get("module_address") or mod,
        provider_name=raw.get("provider_name") or "",
        actions=tuple(actions),
        action=normalize_actions(actions),
        before=overlay(change.get("before"), None, change.get("before_sensitive")),
        after=overlay(change.get("after"), change.get("after_unknown"), change.get("after_sensitive")),
        index=raw.get("index"),
        deposed=raw.get("deposed"),
        action_reason=raw.get("action_reason"),
        replace_paths=list(change.get("replace_paths") or []),
        previous_address=raw.get("previous_address"),
        importing="importing" in change,
    )


def _references(expr: Any) -> list[str]:
    if isinstance(expr, dict):
        if "references" in expr and isinstance(expr["references"], list):
            return [r for r in expr["references"] if isinstance(r, str)]
        if "constant_value" in expr:
            return []
        out: list[str] = []
        for v in expr.values():
            out.extend(_references(v))
        return out
    if isinstance(expr, list):
        out = []
        for v in expr:
            out.extend(_references(v))
        return out
    return []


def _walk_module(mod: Any, prefix: str, idx: ConfigIndex) -> None:
    if not isinstance(mod, dict):
        return
    for res in mod.get("resources") or []:
        if not isinstance(res, dict) or not isinstance(res.get("address"), str):
            continue
        key = f"{prefix}.{res['address']}" if prefix else res["address"]
        exprs = res.get("expressions") if isinstance(res.get("expressions"), dict) else {}
        idx.resources[key] = {attr: _references(e) for attr, e in exprs.items()}
    for name, call in (mod.get("module_calls") or {}).items():
        if not isinstance(call, dict):
            continue
        path = f"{prefix}.module.{name}" if prefix else f"module.{name}"
        idx.modules[path] = str(call.get("source") or call.get("resolved_source") or "")
        _walk_module(call.get("module"), path, idx)


def _parse_config(raw: Any) -> ConfigIndex:
    idx = ConfigIndex()
    if not isinstance(raw, dict):
        return idx
    idx.present = True
    providers = raw.get("provider_config") or {}
    if isinstance(providers, dict):
        idx.providers = sorted(
            str(p.get("full_name") or p.get("name") or k) + (f" ({p['alias']})" if p.get("alias") else "")
            for k, p in providers.items()
            if isinstance(p, dict)
        )
    root = raw.get("root_module") or {}
    _walk_module(root, "", idx)
    for name, out in (root.get("outputs") or {}).items() if isinstance(root, dict) else []:
        if isinstance(out, dict):
            expr = out.get("expression") or {}
            idx.outputs[name] = {
                "sensitive": out.get("sensitive") is True,
                "refs": _references(expr),
                "constant": isinstance(expr, dict) and "constant_value" in expr,
            }
    return idx


def _walk_prior(mod: Any, out: list[PriorResource]) -> None:
    if not isinstance(mod, dict):
        return
    for res in mod.get("resources") or []:
        if isinstance(res, dict) and isinstance(res.get("address"), str):
            out.append(
                PriorResource(
                    address=res["address"],
                    mode=res.get("mode", "managed"),
                    type=res.get("type", ""),
                    values=overlay(res.get("values"), None, res.get("sensitive_values")),
                )
            )
    for child in mod.get("child_modules") or []:
        _walk_prior(child, out)


def parse_plan(data: Any, source: str = "<memory>") -> Plan:
    if not isinstance(data, dict):
        raise PlanError("plan JSON must be an object at the top level")
    plan_keys = {"resource_changes", "planned_values", "output_changes", "resource_drift"}
    if "values" in data and not plan_keys & data.keys():
        raise PlanError(
            "this looks like state JSON (`terraform show -json` without a plan file); "
            "run `terraform show -json plan.out` on a saved plan"
        )
    if not plan_keys & data.keys() and "format_version" not in data:
        raise PlanError("not a Terraform plan JSON document (no resource_changes or planned_values)")
    warnings: list[str] = []
    fv = data.get("format_version")
    if fv is not None and not str(fv).startswith("1."):
        warnings.append(f"format_version {fv} is not 1.x; results may be incomplete")
    if data.get("errored") is True:
        warnings.append("plan reports errored=true; it is partial and may miss changes")
    rcs_raw = [] if data.get("resource_changes") is None else data["resource_changes"]
    drift_raw = [] if data.get("resource_drift") is None else data["resource_drift"]
    if not isinstance(rcs_raw, list) or not isinstance(drift_raw, list):
        raise PlanError("resource_changes and resource_drift must be lists")
    outputs: dict[str, OutputChange] = {}
    for name, oc in (data.get("output_changes") or {}).items():
        if not isinstance(oc, dict):
            continue
        ch = oc.get("change", oc) if isinstance(oc.get("change", oc), dict) else {}
        acts = tuple(ch.get("actions") or ())
        sens = ch.get("after_sensitive") is True or ch.get("before_sensitive") is True
        outputs[name] = OutputChange(
            name=name,
            actions=acts,
            action=normalize_actions(acts),
            after=overlay(ch.get("after"), ch.get("after_unknown"), ch.get("after_sensitive")),
            sensitive=sens,
        )
    prior: list[PriorResource] = []
    ps = data.get("prior_state")
    if isinstance(ps, dict):
        _walk_prior((ps.get("values") or {}).get("root_module"), prior)
    variables = data.get("variables") if isinstance(data.get("variables"), dict) else {}
    return Plan(
        source=source,
        format_version=None if fv is None else str(fv),
        terraform_version=data.get("terraform_version"),
        resource_changes=[_parse_change(r, "resource_changes") for r in rcs_raw],
        resource_drift=[_parse_change(r, "resource_drift") for r in drift_raw],
        output_changes=outputs,
        prior_resources=prior,
        config=_parse_config(data.get("configuration")),
        applyable=data.get("applyable"),
        complete=data.get("complete"),
        errored=data.get("errored"),
        variable_names=sorted(variables),
        warnings=warnings,
    )


def load_plan(path: str | Path) -> Plan:
    """Load a plan from a file path, or from stdin when path is "-"."""
    try:
        if str(path) == "-":
            text, source = sys.stdin.read(), "stdin"
        else:
            text, source = Path(path).read_text(encoding="utf-8-sig"), str(path)
    except OSError as exc:
        raise PlanError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise PlanError(f"{source} is not valid JSON: {exc}") from exc
    return parse_plan(data, source)
