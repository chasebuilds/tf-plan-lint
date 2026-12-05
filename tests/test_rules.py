import copy
import json

import pytest
from conftest import BUILDER as bc
from conftest import CORPUS, gaps, pairs, run

from tf_plan_lint.model import RULES, SEVERITIES

PRESENCE_RULES = {"TPL003", "TPL005", "TPL006", "TPL060", "TPL061", "TPL070", "TPL080"}


def test_registry_shape():
    assert 20 <= len(RULES) <= 25
    for r in RULES.values():
        assert r.severity in SEVERITIES
        assert r.title and len(r.explanation) > 40 and len(r.fix) > 10
        assert r.id.startswith("TPL") and r.name == r.name.lower()
    assert len({r.name for r in RULES.values()}) == len(RULES)


def _all_unknown(doc):
    doc = copy.deepcopy(doc)
    for e in doc["resource_changes"]:
        after = e["change"]["after"]
        if isinstance(after, dict):
            e["change"]["after_unknown"] = {k: True for k in after}
            e["change"]["after"] = {k: None for k in after}
    return doc


@pytest.mark.parametrize("name", sorted(p.name for p in CORPUS.glob("p*.json")))
def test_unknown_values_never_become_findings(name):
    """Blank out every known value: only rules about missing resources or plan actions may still fire."""
    doc = json.loads((CORPUS / name).read_text(encoding="utf-8"))
    report = run(_all_unknown(doc))
    assert {f.rule_id for f in report.findings} <= PRESENCE_RULES


def test_sensitive_value_reported_with_reason():
    report = run(bc.plan(bc.db("aws_db_instance.x", sensitive={"storage_encrypted": True})))
    u = next(u for u in report.unknowns if u.rule_id == "TPL021")
    assert "sensitive" in u.reason and not report.findings


def test_icmp_and_egress_ignored():
    doc = bc.plan(bc.sg("aws_security_group.x", [bc.ing(-1, -1, "icmp")], [bc.ing(22)]))
    assert not run(doc).findings


def test_all_ports_rule_does_not_double_report_as_sensitive_port():
    report = run(bc.plan(bc.sg("aws_security_group.x", [bc.ing(0, 0, "-1")])))
    assert pairs(report) == {("TPL011", "aws_security_group.x")}


def test_sensitive_port_message_lists_ports():
    report = run(bc.plan(bc.sg("aws_security_group.x", [bc.ing(3300, 3400)])))
    assert "3306 (MySQL)" in report.findings[0].message and "3389 (RDP)" in report.findings[0].message


def test_world_open_with_unknown_ports_is_unknown():
    doc = bc.plan(bc.sg("aws_security_group.x", [bc.ing(None, None)], unknown={"ingress": [{"from_port": True,
                                                                                           "to_port": True}]}))
    report = run(doc)
    assert not report.findings
    assert ("TPL010", "aws_security_group.x") in gaps(report)


def test_finding_replaces_unknown_for_same_rule_and_resource():
    doc = bc.plan(bc.sg("aws_security_group.x", [bc.ing(22), bc.ing(5432, cidrs=())],
                        unknown={"ingress": [{}, {"cidr_blocks": True}]}))
    report = run(doc)
    assert pairs(report) == {("TPL010", "aws_security_group.x")}
    assert not report.unknowns


def test_changed_only_skips_noop_posture():
    doc = bc.plan(bc.sg("aws_security_group.x", [bc.ing(22)], actions=("no-op",), before={"name": "x"}))
    assert run(doc).findings
    assert not run(doc, changed_only=True).findings


def test_rule_filter():
    doc = json.loads((CORPUS / "demo_plan.json").read_text(encoding="utf-8"))
    report = run(doc, rule_ids=["TPL030"])
    assert {f.rule_id for f in report.findings} == {"TPL030"}
    with pytest.raises(ValueError):
        run(doc, rule_ids=["TPL999"])


def test_deletion_protection_switch_reports_once():
    doc = bc.plan(bc.db("aws_db_instance.p", actions=("update",), before=bc.db_after("p"), deletion_protection=False))
    assert pairs(run(doc)) == {("TPL062", "aws_db_instance.p")}


def test_kms_unknown_spec_is_unknown():
    doc = bc.plan(bc.rc("aws_kms_key.k", {"enable_key_rotation": False, "customer_master_key_spec": None},
                        unknown={"customer_master_key_spec": True}))
    report = run(doc)
    assert not report.findings and ("TPL040", "aws_kms_key.k") in gaps(report)


def test_invalid_policy_json_is_unknown_not_finding():
    report = run(bc.plan(bc.iam("aws_iam_policy.bad", "{not json")))
    assert not report.findings
    assert {u.reason for u in report.unknowns} == {"policy is not valid JSON"}


def test_policy_statement_as_object_and_case_insensitive_action():
    pol = json.dumps({"Statement": {"Effect": "Allow", "Action": "IAM:passrole", "Resource": "*"}})
    assert pairs(run(bc.plan(bc.iam("aws_iam_policy.p", pol)))) == {("TPL031", "aws_iam_policy.p")}


def test_account_pab_with_unknown_flags_makes_bucket_unknown():
    doc = bc.plan(bc.rc("aws_s3_account_public_access_block.a", {"block_public_acls": None},
                        unknown={"block_public_acls": True}),
                  bc.bucket_set("b", pab=False))
    report = run(doc)
    assert ("TPL003", "aws_s3_bucket.b") in gaps(report)
    assert ("TPL003", "aws_s3_bucket.b") not in pairs(report)


def test_companion_in_other_module_does_not_count():
    other = bc.bucket_set("b", mod="module.other")
    doc = bc.plan(bc.bucket_set("b", pab=False), [e for e in other if "public_access_block" in e["address"]])
    assert ("TPL003", "aws_s3_bucket.b") in pairs(run(doc))


def test_gateway_load_balancer_skipped():
    doc = bc.plan(bc.rc("aws_lb.gw", {"name": "gw", "load_balancer_type": "gateway", "access_logs": []}))
    assert not run(doc).findings


def test_cloudtrail_logging_default_true():
    doc = bc.plan(bc.trail("aws_cloudtrail.t", logging=None))
    assert not run(doc).findings


def test_deleted_output_not_flagged():
    doc = bc.plan(outputs=[bc.out("old_password", None, action="delete")])
    assert not run(doc).findings


def test_stateful_replace_message_keeps_action_order():
    doc = json.loads((CORPUS / "p61_stateful_replace.json").read_text(encoding="utf-8"))
    msgs = {f.address: f.message for f in run(doc).findings}
    assert "[create, delete]" in msgs["aws_ebs_volume.cache"]
    assert "[delete, create]" in msgs["aws_db_instance.main"]
    assert "forced by identifier" in msgs["aws_db_instance.main"]


def test_deposed_delete_flagged():
    doc = bc.plan(bc.delete("aws_db_instance.x", {"identifier": "x"}, deposed="00000001"))
    f = run(doc).findings[0]
    assert f.rule_id == "TPL060" and "deposed" in f.message and "(deposed 00000001)" in f.address


def test_findings_sorted_by_severity():
    doc = json.loads((CORPUS / "demo_plan.json").read_text(encoding="utf-8"))
    sev = [SEVERITIES.index(f.severity) for f in run(doc).findings]
    assert sev == sorted(sev, reverse=True)
