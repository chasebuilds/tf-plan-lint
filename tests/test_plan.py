import json

import pytest
from conftest import BUILDER as bc

from tf_plan_lint.plan import (
    SENSITIVE,
    UNKNOWN,
    PlanError,
    load_plan,
    normalize_actions,
    overlay,
    parse_plan,
    strip_index,
)


@pytest.mark.parametrize("actions,expected", [
    (["no-op"], "no-op"), (["create"], "create"), (["read"], "read"), (["update"], "update"),
    (["delete"], "delete"), (["delete", "create"], "replace"), (["create", "delete"], "replace"),
    (["forget"], "other"), ([], "other"),
])
def test_normalize_actions(actions, expected):
    assert normalize_actions(actions) == expected


def test_overlay_marks_unknown_leaves():
    merged = overlay({"a": 1, "b": None, "c": [{"x": 1}]}, {"b": True, "c": [{"y": True}]}, None)
    assert merged == {"a": 1, "b": UNKNOWN, "c": [{"x": 1, "y": UNKNOWN}]}


def test_overlay_sensitive_wins_over_unknown():
    assert overlay("secret", True, True) is SENSITIVE
    assert overlay({"p": "x"}, {"p": True}, {"p": True}) == {"p": SENSITIVE}


def test_overlay_whole_value_unknown_and_empty_mirrors():
    assert overlay(None, True, None) is UNKNOWN
    assert overlay(None, {}, {}) is None
    assert overlay([1, 2], [], []) == [1, 2]


def test_overlay_list_longer_in_mirror():
    assert overlay([], [True], None) == [UNKNOWN]


@pytest.mark.parametrize("addr,expected", [
    ('module.a[0].aws_s3_bucket.b["x"]', "module.a.aws_s3_bucket.b"),
    ("aws_s3_bucket.b", "aws_s3_bucket.b"),
])
def test_strip_index(addr, expected):
    assert strip_index(addr) == expected


def test_parse_resource_fields():
    doc = bc.plan(bc.rc('module.net.aws_security_group.web["a"]', {"name": "web"}, actions=("delete", "create"),
                        before={"name": "old"}, replace_paths=[["name"]], action_reason="replace_because_tainted"))
    plan = parse_plan(doc)
    rc = plan.resource_changes[0]
    assert (rc.type, rc.name, rc.module_address, rc.index) == ("aws_security_group", "web", "module.net", "a")
    assert rc.action == "replace" and rc.destructive
    assert rc.replace_paths == [["name"]] and rc.action_reason == "replace_because_tainted"
    assert rc.config_key == "module.net.aws_security_group.web"


def test_parse_masks_sensitive_values_everywhere(demo_doc):
    plan = parse_plan(demo_doc)
    db = next(r for r in plan.resource_changes if r.type == "aws_db_instance")
    assert db.after["password"] is SENSITIVE and db.before["password"] is SENSITIVE
    assert plan.output_changes["db_password"].after is SENSITIVE
    assert plan.output_changes["db_password"].sensitive
    assert "placeholder-not-a-secret" not in repr(plan)


def test_variables_values_are_not_kept():
    doc = bc.plan(variables={"db_password": {"value": "placeholder-not-a-secret"}})
    plan = parse_plan(doc)
    assert plan.variable_names == ["db_password"]
    assert "placeholder-not-a-secret" not in repr(plan)


def test_configuration_index_and_modules(demo_doc):
    plan = parse_plan(demo_doc)
    assert "module.storage" in plan.config.modules
    pab_refs = plan.config.resources["module.storage.aws_s3_bucket_logging.uploads"]["bucket"]
    assert "aws_s3_bucket.uploads.id" in pab_refs
    assert plan.config.outputs["db_password"]["sensitive"] is True
    assert any("hashicorp/aws" in p for p in plan.config.providers)


def test_prior_state_and_drift_parsed(demo_doc):
    plan = parse_plan(demo_doc)
    assert any(p.type == "aws_db_instance" for p in plan.prior_resources)
    assert [d.address for d in plan.resource_drift] == ["module.network.aws_security_group.alb"]


def test_deposed_display_address():
    doc = bc.plan(bc.rc("aws_db_instance.x", None, actions=("delete",), before={"identifier": "x"},
                        deposed="00000001"))
    rc = parse_plan(doc).resource_changes[0]
    assert rc.display_address == "aws_db_instance.x (deposed 00000001)"


@pytest.mark.parametrize("data,msg", [
    ([], "object"),
    ({"format_version": "1.0", "values": {"root_module": {}}}, "state JSON"),
    ({"hello": 1}, "not a Terraform plan"),
    ({"format_version": "1.0", "resource_changes": [{"nope": 1}]}, "address"),
    ({"format_version": "1.0", "resource_changes": [{"address": "a.b"}]}, "change"),
    ({"format_version": "1.0", "resource_changes": [{"address": "a.b", "change": {"actions": "create"}}]},
     "actions"),
    ({"format_version": "1.0", "resource_changes": {}}, "lists"),
])
def test_parse_rejects_bad_input(data, msg):
    with pytest.raises(PlanError, match=msg):
        parse_plan(data)


def test_warnings_for_version_and_errored():
    plan = parse_plan({"format_version": "2.0", "errored": True, "resource_changes": []})
    assert any("format_version" in w for w in plan.warnings)
    assert any("errored" in w for w in plan.warnings)


def test_load_plan_errors(tmp_path):
    with pytest.raises(PlanError, match="cannot read"):
        load_plan(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(PlanError, match="not valid JSON"):
        load_plan(bad)


def test_load_plan_accepts_bom(tmp_path):
    p = tmp_path / "bom.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps(bc.plan()).encode())
    assert load_plan(p).format_version == "1.0"
