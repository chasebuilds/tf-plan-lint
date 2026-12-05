"""Change summary: counts by action, blast radius by module, destructive changes first."""

from __future__ import annotations

from collections import Counter, defaultdict

from .checks import STATEFUL_TYPES
from .plan import ACTION_ORDER, Plan


def summarize(plan: Plan) -> dict:
    managed = plan.managed_changes
    counts = Counter(rc.action for rc in managed)
    data_reads = sum(1 for rc in plan.resource_changes if rc.mode == "data" and rc.action == "read")
    destructive = [
        {
            "address": rc.display_address,
            "type": rc.type,
            "module": rc.module,
            "action": rc.action,
            "actions": list(rc.actions),
            "stateful": rc.type in STATEFUL_TYPES,
            "action_reason": rc.action_reason,
            "replace_paths": [".".join(str(p) for p in path) for path in rc.replace_paths if isinstance(path, list)],
        }
        for rc in managed
        if rc.destructive
    ]
    destructive.sort(key=lambda d: (not d["stateful"], d["action"] != "delete", d["address"]))
    modules: dict[str, Counter] = defaultdict(Counter)
    for rc in managed:
        modules[rc.module][rc.action] += 1
    blast = []
    for mod, c in modules.items():
        changes = sum(v for k, v in c.items() if k not in ("no-op", "read"))
        blast.append({
            "module": mod,
            "changes": changes,
            "destructive": c["delete"] + c["replace"],
            "unchanged": c["no-op"],
            "by_action": {a: c[a] for a in ACTION_ORDER if c[a]},
        })
    blast.sort(key=lambda b: (-b["destructive"], -b["changes"], b["module"]))
    return {
        "by_action": {a: counts[a] for a in ACTION_ORDER if counts[a]},
        "total_changes": sum(v for k, v in counts.items() if k not in ("no-op", "read")),
        "resources": len(managed),
        "data_reads": data_reads,
        "imports": sum(1 for rc in managed if rc.importing),
        "moved": sum(1 for rc in managed if rc.previous_address),
        "destructive": destructive,
        "modules": blast,
        "drift": [
            {"address": rc.display_address, "type": rc.type, "action": rc.action}
            for rc in plan.resource_drift
            if rc.mode == "managed"
        ],
        "outputs": dict(Counter(oc.action for oc in plan.output_changes.values() if oc.action != "no-op")),
        "module_sources": dict(sorted(plan.config.modules.items())),
        "providers": plan.config.providers,
    }


def change_line(summary: dict) -> str:
    by = summary["by_action"]
    words = {"create": "to create", "update": "to update", "replace": "to replace", "delete": "to delete",
             "read": "to read", "no-op": "unchanged", "other": "other"}
    parts = [f"{by[a]} {words[a]}" for a in ("create", "update", "replace", "delete", "other", "no-op") if by.get(a)]
    return ", ".join(parts) if parts else "no resource changes"
