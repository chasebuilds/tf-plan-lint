"""Small helpers for IAM-style JSON policy documents found in plan attributes."""

from __future__ import annotations

import fnmatch
import json
from typing import Any

from .plan import is_opaque


class PolicyError(ValueError):
    """The policy attribute is present but is not a readable policy document."""


def statements(raw: Any) -> Any:
    """Return a list of statement dicts, or the opaque marker itself when unknown/sensitive."""
    if is_opaque(raw):
        return raw
    if raw is None or raw == "":
        return []
    doc = raw
    if isinstance(raw, str):
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise PolicyError("policy is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise PolicyError("policy is not a JSON object")
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        raise PolicyError("policy Statement is neither an object nor a list")
    return [s for s in stmts if isinstance(s, dict)]


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_allow(stmt: dict) -> bool:
    return stmt.get("Effect") == "Allow"


def actions(stmt: dict) -> list[str]:
    return [a for a in as_list(stmt.get("Action")) if isinstance(a, str)]


def resources(stmt: dict) -> list[str]:
    return [r for r in as_list(stmt.get("Resource")) if isinstance(r, str)]


def public_principal(stmt: dict) -> bool:
    principal = stmt.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(p == "*" for key in ("AWS", "*") for p in as_list(principal.get(key)))
    return False


def has_condition(stmt: dict) -> bool:
    return bool(stmt.get("Condition"))


def matches(pattern: str, action: str) -> bool:
    """IAM action patterns are case-insensitive globs."""
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())
