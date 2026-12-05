"""Build the synthetic eval corpus and the demo plan as Terraform plan JSON files.

Every value here is invented: account 123456789012, fake bucket names, placeholder
passwords. Run from the repo root:  python scripts/build_corpus.py
Tests import this module and fail if the committed JSON drifts from it.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

ACCOUNT = "123456789012"
AWS = "registry.terraform.io/hashicorp/aws"
OUT = Path(__file__).resolve().parents[1] / "src" / "tf_plan_lint" / "corpus"
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


# ---------------------------------------------------------------- factory


def _split(address: str) -> tuple[str, str, str, object]:
    m = re.match(r'^((?:module\.[\w-]+(?:\[[^\]]*\])?\.)*)([\w-]+)\.([\w-]+)(?:\[(.+)\])?$', address)
    if not m:
        raise ValueError(address)
    mod, rtype, name, idx = m.groups()
    index: object = None
    if idx is not None:
        index = int(idx) if idx.isdigit() else idx.strip('"')
    return mod.rstrip("."), rtype, name, index


def rc(address, after=None, *, actions=("create",), before=None, unknown=None, sensitive=None,
       before_sensitive=None, refs=None, computed=(), replace_paths=None, action_reason=None,
       deposed=None):
    """One resource_changes entry. `computed` lists unknown attributes the config does not set."""
    mod, rtype, name, index = _split(address)
    change = {
        "actions": list(actions),
        "before": before,
        "after": after,
        "after_unknown": unknown or {},
        "before_sensitive": before_sensitive or ({} if before is not None else False),
        "after_sensitive": sensitive or ({} if after is not None else False),
    }
    if replace_paths:
        change["replace_paths"] = replace_paths
    entry = {"address": address}
    if mod:
        entry["module_address"] = mod
    entry.update({"mode": "managed", "type": rtype, "name": name})
    if index is not None:
        entry["index"] = index
    entry["provider_name"] = AWS if rtype.startswith("aws_") else "registry.terraform.io/hashicorp/random"
    if deposed:
        entry["deposed"] = deposed
    entry["change"] = change
    if action_reason:
        entry["action_reason"] = action_reason
    if after is not None:
        refs = dict(refs or {})
        attrs = {k for k, v in after.items() if v is not None} | set(unknown or {})
        attrs = (attrs | set(refs)) - set(computed) - {"id", "arn"}
        sens = sensitive or {}
        exprs = {}
        for attr in sorted(attrs):
            if attr in refs:
                exprs[attr] = {"references": refs[attr]}
            elif sens.get(attr) is True or attr in (unknown or {}):
                exprs[attr] = {"references": [f"var.{attr}"]}
            else:
                exprs[attr] = {"constant_value": after[attr]}
        entry["_config"] = exprs
    return entry


def out(name, value, *, sensitive=False, refs=None, action="create"):
    return {"name": name, "value": value, "sensitive": sensitive, "refs": refs, "action": action}


def plan(*entries, outputs=(), drift=(), config=True, variables=None):
    entries = [copy.deepcopy(e) for group in entries for e in (group if isinstance(group, list) else [group])]
    root: dict = {"resources": [], "module_calls": {}}
    prior_root: dict = {"resources": [], "child_modules": []}
    seen = set()
    for e in entries:
        exprs = e.pop("_config", None)
        before = e["change"]["before"]
        if before is not None:
            prior_root["resources"].append({
                "address": e["address"], "mode": "managed", "type": e["type"], "name": e["name"],
                "provider_name": e["provider_name"], "schema_version": 0, "values": before,
                "sensitive_values": e["change"]["before_sensitive"] or {},
            })
        if exprs is None:
            continue
        mod = e.get("module_address", "")
        key = (re.sub(r"\[[^\]]*\]", "", mod), e["type"], e["name"])
        if key in seen:
            continue
        seen.add(key)
        target = root
        for part in [p for p in re.sub(r"\[[^\]]*\]", "", mod).split(".") if p and p != "module"]:
            call = target["module_calls"].setdefault(part, {
                "source": f"./modules/{part}",
                "module": {"resources": [], "module_calls": {}},
            })
            target = call["module"]
        target["resources"].append({
            "address": f"{e['type']}.{e['name']}", "mode": "managed", "type": e["type"], "name": e["name"],
            "provider_config_key": "aws" if e["type"].startswith("aws_") else "random",
            "expressions": exprs, "schema_version": 0,
        })
    output_changes, cfg_outputs = {}, {}
    for o in outputs:
        output_changes[o["name"]] = {"change": {
            "actions": [o["action"]], "before": None, "after": o["value"], "after_unknown": False,
            "before_sensitive": False, "after_sensitive": o["sensitive"],
        }}
        expr = {"references": o["refs"]} if o["refs"] else {"constant_value": "(literal)"}
        cfg_outputs[o["name"]] = {"expression": expr, **({"sensitive": True} if o["sensitive"] else {})}
    if cfg_outputs:
        root["outputs"] = cfg_outputs
    doc = {
        "format_version": "1.0",
        "terraform_version": "1.9.8",
        "variables": variables or {"region": {"value": "us-east-1"}},
        "planned_values": {"root_module": {}},
        "resource_drift": list(drift),
        "resource_changes": entries,
        "output_changes": output_changes,
        "prior_state": {"format_version": "1.0", "terraform_version": "1.9.8",
                        "values": {"root_module": prior_root}},
        "applyable": True,
        "complete": True,
        "errored": False,
    }
    if not drift:
        del doc["resource_drift"]
    if config:
        doc["configuration"] = {
            "provider_config": {"aws": {"name": "aws", "full_name": AWS,
                                        "expressions": {"region": {"references": ["var.region"]}}}},
            "root_module": root,
        }
    return doc


def pjson(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)}, separators=(",", ":"))


BUCKET_COMPUTED = ("acl", "grant", "logging", "server_side_encryption_configuration", "policy", "versioning")


def bucket(address, **attrs):
    _, _, name, _ = _split(address)
    after = {"bucket": f"acme-{name}-{ACCOUNT}", "force_destroy": False, "tags": {"team": "platform"}}
    unknown = {"id": True, "arn": True, **{a: True for a in BUCKET_COMPUTED}}
    for k, v in attrs.items():
        after[k] = v
        unknown.pop(k, None)
    return rc(address, after, unknown=unknown, computed=tuple(a for a in BUCKET_COMPUTED if a in unknown))


def bucket_set(name, mod="", link="refs", pab=True, sse=True, logging=True, pab_flags=None, **attrs):
    prefix = f"{mod}." if mod else ""
    b = bucket(f"{prefix}aws_s3_bucket.{name}", **attrs)
    bname = b["change"]["after"]["bucket"]

    def comp(rtype, extra):
        after = {"bucket": None if link == "refs" else bname, **extra}
        unknown = {"id": True, "bucket": True} if link == "refs" else {"id": True}
        refs = {"bucket": [f"aws_s3_bucket.{name}.id", f"aws_s3_bucket.{name}"]} if link == "refs" else \
            {"bucket": ["var.bucket_name"]}
        return rc(f"{prefix}{rtype}.{name}", after, unknown=unknown, refs=refs)

    group = [b]
    if pab:
        flags = {f: True for f in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                                   "restrict_public_buckets")}
        flags.update(pab_flags or {})
        group.append(comp("aws_s3_bucket_public_access_block", flags))
    if sse:
        group.append(comp("aws_s3_bucket_server_side_encryption_configuration", {"rule": [{
            "apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": None}],
            "bucket_key_enabled": True}], "expected_bucket_owner": None}))
    if logging:
        group.append(comp("aws_s3_bucket_logging", {"target_bucket": f"acme-access-logs-{ACCOUNT}",
                                                    "target_prefix": f"{name}/"}))
    return group


def ing(lo, hi=None, proto="tcp", cidrs=("0.0.0.0/0",), v6=(), prefix_lists=(), groups=()):
    return {"from_port": lo, "to_port": lo if hi is None else hi, "protocol": proto,
            "cidr_blocks": list(cidrs), "ipv6_cidr_blocks": list(v6), "prefix_list_ids": list(prefix_lists),
            "security_groups": list(groups), "self": False, "description": ""}


def sg(address, ingress=(), egress=(), actions=("create",), before=None, unknown=None):
    _, _, name, _ = _split(address)
    after = {"name": name, "description": f"{name} security group", "vpc_id": "vpc-0a1b2c3d4e5f60718",
             "ingress": list(ingress), "egress": list(egress), "revoke_rules_on_delete": False}
    return rc(address, after, actions=actions, before=before, unknown={"id": True, "arn": True, **(unknown or {})})


def sg_rule(address, kind, lo, hi, proto, cidrs=(), v6=()):
    after = {"type": kind, "from_port": lo, "to_port": hi, "protocol": proto, "cidr_blocks": list(cidrs),
             "ipv6_cidr_blocks": list(v6), "security_group_id": None, "description": None}
    return rc(address, after, unknown={"id": True, "security_group_id": True},
              refs={"security_group_id": ["aws_security_group.app.id"]})


def vpc_rule(address, proto, lo=None, hi=None, v4=None, v6=None):
    after = {"ip_protocol": proto, "from_port": lo, "to_port": hi, "cidr_ipv4": v4, "cidr_ipv6": v6,
             "security_group_id": None}
    return rc(address, after, unknown={"id": True, "arn": True, "security_group_id": True},
              refs={"security_group_id": ["aws_security_group.app.id"]})


def db_after(name, **over):
    after = {"identifier": name, "engine": "postgres", "engine_version": "16.3", "instance_class": "db.t4g.micro",
             "allocated_storage": 20, "storage_encrypted": True, "publicly_accessible": False,
             "deletion_protection": True, "username": "app_admin", "password": "placeholder-not-a-secret",
             "backup_retention_period": 7, "skip_final_snapshot": False}
    after.update(over)
    return after


def db(address, *, actions=("create",), before=None, unknown=None, sensitive=None, **over):
    _, _, name, _ = _split(address)
    sens = {"password": True, **(sensitive or {})}
    return rc(address, db_after(name.replace("_", "-"), **over), actions=actions, before=before,
              unknown={"id": True, "arn": True, "endpoint": True, **(unknown or {})}, sensitive=sens,
              before_sensitive={"password": True} if before else None)


def cluster(address, **over):
    _, _, name, _ = _split(address)
    after = {"cluster_identifier": name.replace("_", "-"), "engine": "aurora-postgresql",
             "storage_encrypted": True, "deletion_protection": True, "master_username": "app_admin",
             "master_password": "placeholder-not-a-secret", "backup_retention_period": 7}
    after.update(over)
    return rc(address, after, unknown={"id": True, "arn": True, "endpoint": True},
              sensitive={"master_password": True})


def iam(address, policy, attr="policy", **extra):
    _, rtype, name, _ = _split(address)
    after = {"name": name, attr: policy, **extra}
    if rtype == "aws_iam_role_policy":
        after["role"] = "app-role"
    if rtype == "aws_iam_user_policy":
        after["user"] = "ops-user"
    return rc(address, after, unknown={"id": True, "arn": True})


def kms(address, rotation, spec="SYMMETRIC_DEFAULT", usage="ENCRYPT_DECRYPT"):
    return rc(address, {"description": "test key", "enable_key_rotation": rotation, "customer_master_key_spec": spec,
                        "key_usage": usage, "deletion_window_in_days": 30, "is_enabled": True},
              unknown={"id": True, "arn": True, "key_id": True, "policy": True}, computed=("policy",))


def trail(address, logging=True, multi=True, validation=True):
    _, _, name, _ = _split(address)
    return rc(address, {"name": name, "s3_bucket_name": f"acme-trail-{ACCOUNT}", "enable_logging": logging,
                        "is_multi_region_trail": multi, "enable_log_file_validation": validation,
                        "include_global_service_events": True}, unknown={"id": True, "arn": True})


def lb(address, logs, dp=True, actions=("create",), before=None):
    _, _, name, _ = _split(address)
    return rc(address, {"name": name, "internal": False, "load_balancer_type": "application",
                        "access_logs": logs, "enable_deletion_protection": dp, "drop_invalid_header_fields": True},
              actions=actions, before=before, unknown={"id": True, "arn": True, "dns_name": True})


def logs_on(prefix):
    return [{"bucket": f"acme-lb-logs-{ACCOUNT}", "enabled": True, "prefix": prefix}]


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def drift_entry(address, before, after, action="update"):
    e = rc(address, after, actions=(action,), before=before)
    e.pop("_config", None)
    return e


def delete(address, before, before_sensitive=None, **kw):
    return rc(address, None, actions=("delete",), before=before, before_sensitive=before_sensitive, **kw)


# ---------------------------------------------------------------- cases

CASES: list[dict] = []


def case(cid, kind, description, doc, expected=(), expected_unknown=None, tool_expected=None):
    entry = {"id": cid, "file": f"{cid}.json", "kind": kind, "description": description,
             "expected": [list(p) for p in expected]}
    if expected_unknown is not None:
        entry["expected_unknown"] = [list(p) for p in expected_unknown]
    if tool_expected is not None:
        entry["tool_expected"] = [list(p) for p in tool_expected]
    CASES.append({"meta": entry, "doc": doc})


def build_cases() -> None:
    CASES.clear()
    acp = [{"grant": [{"grantee": [{"type": "Group", "uri": ALL_USERS, "id": None, "email_address": None}],
                       "permission": "READ"}], "owner": [{"id": "0" * 64, "display_name": None}]}]
    case("p01_s3_public_acl", "planted", "Public canned ACLs inline and via aws_s3_bucket_acl, plus an AllUsers grant",
         plan(bucket_set("assets", acl="public-read"),
              bucket_set("uploads"),
              rc("aws_s3_bucket_acl.uploads", {"bucket": None, "acl": "public-read-write"},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.uploads.id"]}),
              bucket_set("media"),
              rc("aws_s3_bucket_acl.media", {"bucket": None, "acl": None, "access_control_policy": acp},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.media.id"]})),
         [("TPL001", "aws_s3_bucket.assets"), ("TPL001", "aws_s3_bucket_acl.uploads"),
          ("TPL001", "aws_s3_bucket_acl.media")])
    case("p02_pab_off", "planted", "Bucket and account public access blocks with flags turned off",
         plan(bucket_set("reports", pab_flags={"block_public_policy": False, "restrict_public_buckets": False}),
              rc("aws_s3_account_public_access_block.this",
                 {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": False,
                  "restrict_public_buckets": True}, unknown={"id": True})),
         [("TPL002", "aws_s3_bucket_public_access_block.reports"),
          ("TPL002", "aws_s3_account_public_access_block.this")])
    case("p03_missing_pab", "planted", "Buckets with no public access block, linked by reference and by name",
         plan(bucket_set("exports", pab=False), bucket_set("lake", mod="module.data", link="name", pab=False)),
         [("TPL003", "aws_s3_bucket.exports"), ("TPL003", "module.data.aws_s3_bucket.lake")])
    case("p04_public_policy", "planted", 'Bucket policies allowing Principal "*" and AWS "*" without conditions',
         plan(bucket_set("site"),
              rc("aws_s3_bucket_policy.site", {"bucket": None, "policy": pjson(
                  {"Sid": "PublicRead", "Principal": "*", **allow("s3:GetObject", "arn:aws:s3:::acme-site/*")})},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.site.id"]}),
              bucket_set("share"),
              rc("aws_s3_bucket_policy.share", {"bucket": None, "policy": pjson(
                  {"Principal": {"AWS": "*"}, **allow(["s3:GetObject", "s3:ListBucket"],
                                                     ["arn:aws:s3:::acme-share", "arn:aws:s3:::acme-share/*"])})},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.share.id"]})),
         [("TPL004", "aws_s3_bucket_policy.site"), ("TPL004", "aws_s3_bucket_policy.share")])
    case("p05_no_sse", "planted", "Bucket with no server-side encryption configuration",
         plan(bucket_set("backups", sse=False)), [("TPL005", "aws_s3_bucket.backups")])
    case("p06_no_logging", "planted", "Bucket with no access logging",
         plan(bucket_set("events", logging=False)), [("TPL006", "aws_s3_bucket.events")])
    case("p10_sg_sensitive", "planted", "SSH, RDP, PostgreSQL and a port range open to the internet in all three SG styles",
         plan(sg("aws_security_group.bastion", [ing(22)]),
              sg_rule("aws_security_group_rule.rdp", "ingress", 3389, 3389, "tcp", v6=["::/0"]),
              vpc_rule("aws_vpc_security_group_ingress_rule.pg", "tcp", 5432, 5432, v4="0.0.0.0/0"),
              sg("aws_security_group.app_range", [ing(3000, 4000)])),
         [("TPL010", "aws_security_group.bastion"), ("TPL010", "aws_security_group_rule.rdp"),
          ("TPL010", "aws_vpc_security_group_ingress_rule.pg"), ("TPL010", "aws_security_group.app_range")])
    case("p11_sg_all_open", "planted", "All protocols or the full port range open to the internet",
         plan(sg("aws_security_group.wide", [ing(0, 0, "-1")]),
              sg_rule("aws_security_group_rule.all_tcp", "ingress", 0, 65535, "tcp", v6=["::/0"]),
              vpc_rule("aws_vpc_security_group_ingress_rule.any", "-1", v4="0.0.0.0/0")),
         [("TPL011", "aws_security_group.wide"), ("TPL011", "aws_security_group_rule.all_tcp"),
          ("TPL011", "aws_vpc_security_group_ingress_rule.any")])
    case("p20_ebs", "planted", "Unencrypted EBS volume and instance block devices",
         plan(rc("aws_ebs_volume.data", {"availability_zone": "us-east-1a", "size": 100, "type": "gp3",
                                         "encrypted": False}, unknown={"id": True, "arn": True, "kms_key_id": True},
                 computed=("kms_key_id",)),
              rc("aws_instance.app", {"ami": "ami-0123456789abcdef0", "instance_type": "t3.micro",
                                      "root_block_device": [{"encrypted": False, "volume_size": 30, "volume_type": "gp3"}],
                                      "ebs_block_device": []}, unknown={"id": True, "arn": True}),
              rc("aws_instance.worker", {"ami": "ami-0123456789abcdef0", "instance_type": "t3.micro",
                                         "root_block_device": [{"encrypted": True, "volume_size": 30}],
                                         "ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": False,
                                                               "volume_size": 50}]},
                 unknown={"id": True, "arn": True})),
         [("TPL020", "aws_ebs_volume.data"), ("TPL020", "aws_instance.app"), ("TPL020", "aws_instance.worker")])
    case("p21_rds_unencrypted", "planted", "RDS instance and Aurora cluster without storage encryption",
         plan(db("aws_db_instance.orders", storage_encrypted=False),
              cluster("aws_rds_cluster.analytics", storage_encrypted=False)),
         [("TPL021", "aws_db_instance.orders"), ("TPL021", "aws_rds_cluster.analytics")])
    case("p22_rds_public", "planted", "Publicly accessible RDS instance and cluster instance",
         plan(db("aws_db_instance.legacy", publicly_accessible=True),
              rc("aws_rds_cluster_instance.reader", {"identifier": "reader", "cluster_identifier": "analytics",
                                                     "instance_class": "db.r6g.large", "engine": "aurora-postgresql",
                                                     "publicly_accessible": True}, unknown={"id": True, "arn": True})),
         [("TPL022", "aws_db_instance.legacy"), ("TPL022", "aws_rds_cluster_instance.reader")])
    case("p23_no_deletion_protection", "planted", "Database and cluster created without deletion protection",
         plan(db("aws_db_instance.staging", deletion_protection=False),
              cluster("aws_rds_cluster.reporting", deletion_protection=False)),
         [("TPL023", "aws_db_instance.staging"), ("TPL023", "aws_rds_cluster.reporting")])
    case("p30_iam_admin", "planted", 'Policies granting Action "*" on Resource "*"',
         plan(iam("aws_iam_policy.admin", pjson(allow("*"))),
              iam("aws_iam_role_policy.ci", pjson(allow(["s3:*", "*"], ["*"])))),
         [("TPL030", "aws_iam_policy.admin"), ("TPL030", "aws_iam_role_policy.ci")])
    case("p31_passrole", "planted", "iam:PassRole and iam:* on any resource",
         plan(iam("aws_iam_policy.deployer", pjson(allow(["iam:PassRole", "ecs:RunTask"]))),
              iam("aws_iam_user_policy.ops", pjson(allow("iam:*")))),
         [("TPL031", "aws_iam_policy.deployer"), ("TPL031", "aws_iam_user_policy.ops")])
    case("p33_trust_any", "planted", "Role trust policies open to any principal",
         plan(iam("aws_iam_role.open", pjson({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}),
                  attr="assume_role_policy"),
              iam("aws_iam_role.star", pjson({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}),
                  attr="assume_role_policy")),
         [("TPL033", "aws_iam_role.open"), ("TPL033", "aws_iam_role.star")])
    case("p40_kms_rotation", "planted", "Symmetric KMS keys with rotation off",
         plan(kms("aws_kms_key.app", False), kms("aws_kms_key.logs", False)),
         [("TPL040", "aws_kms_key.app"), ("TPL040", "aws_kms_key.logs")])
    case("p50_cloudtrail_off", "planted", "Trail with enable_logging = false",
         plan(trail("aws_cloudtrail.main", logging=False)), [("TPL050", "aws_cloudtrail.main")])
    case("p51_cloudtrail_weak", "planted", "Single-region trail and trail without log validation",
         plan(trail("aws_cloudtrail.regional", multi=False), trail("aws_cloudtrail.unsigned", validation=False)),
         [("TPL051", "aws_cloudtrail.regional"), ("TPL051", "aws_cloudtrail.unsigned")])
    case("p52_lb_logs", "planted", "Load balancers without access logs",
         plan(lb("aws_lb.web", []), lb("aws_alb.api", [{"bucket": f"acme-lb-logs-{ACCOUNT}", "enabled": False,
                                                       "prefix": "api"}])),
         [("TPL052", "aws_lb.web"), ("TPL052", "aws_alb.api")])
    case("p60_stateful_delete", "planted", "Deletes of a database, bucket, KMS key and cache in a module",
         plan(delete("aws_db_instance.old", db_after("old", deletion_protection=False), {"password": True}),
              delete("aws_s3_bucket.archive", {"bucket": f"acme-archive-{ACCOUNT}", "force_destroy": False}),
              delete("aws_kms_key.retired", {"description": "retired", "enable_key_rotation": True}),
              delete("module.cache.aws_elasticache_replication_group.sessions",
                     {"replication_group_id": "sessions", "node_type": "cache.t4g.small"})),
         [("TPL060", "aws_db_instance.old"), ("TPL060", "aws_s3_bucket.archive"), ("TPL060", "aws_kms_key.retired"),
          ("TPL060", "module.cache.aws_elasticache_replication_group.sessions")])
    case("p61_stateful_replace", "planted", "Replacements of a database, volume and table in both action orders",
         plan(db("aws_db_instance.main", actions=("delete", "create"), before=db_after("main-v1"),
                 identifier="main-v2"),
              rc("aws_ebs_volume.cache", {"availability_zone": "us-east-1b", "size": 50, "encrypted": True},
                 actions=("create", "delete"), before={"availability_zone": "us-east-1a", "size": 50, "encrypted": True},
                 unknown={"id": True, "arn": True}, replace_paths=[["availability_zone"]]),
              rc("aws_dynamodb_table.sessions", {"name": "sessions", "hash_key": "session_id",
                                                 "billing_mode": "PAY_PER_REQUEST", "deletion_protection_enabled": False},
                 actions=("delete", "create"),
                 before={"name": "sessions", "hash_key": "id", "billing_mode": "PAY_PER_REQUEST",
                         "deletion_protection_enabled": False},
                 unknown={"id": True, "arn": True}, replace_paths=[["hash_key"]])),
         [("TPL061", "aws_db_instance.main"), ("TPL061", "aws_ebs_volume.cache"),
          ("TPL061", "aws_dynamodb_table.sessions")])
    # fix the db replace_paths after construction (db() has no replace_paths parameter)
    CASES[-1]["doc"]["resource_changes"][0]["change"]["replace_paths"] = [["identifier"]]
    case("p62_dp_disabled", "planted", "Updates that switch deletion protection from true to false",
         plan(db("aws_db_instance.primary", actions=("update",), before=db_after("primary"), deletion_protection=False),
              lb("aws_lb.internal", logs_on("internal"), dp=False, actions=("update",),
                 before={"name": "internal", "enable_deletion_protection": True, "access_logs": logs_on("internal")})),
         [("TPL062", "aws_db_instance.primary"), ("TPL062", "aws_lb.internal")])
    case("p70_output_secret", "planted", "Outputs that look like credentials but are not marked sensitive",
         plan(rc("random_string.token", {"length": 32, "special": False}, unknown={"id": True, "result": True}),
              outputs=[out("admin_token", "not-a-real-token-value", refs=["random_string.token.result",
                                                                           "random_string.token"]),
                       out("db_connection_string", "postgres://app_admin@db.example.internal:5432/app"),
                       out("bucket_arn", "arn:aws:s3:::acme-site", refs=["aws_s3_bucket.site.arn",
                                                                         "aws_s3_bucket.site"])]),
         [("TPL070", "output.admin_token"), ("TPL070", "output.db_connection_string")])
    web_sg = sg("aws_security_group.web", [ing(443)], actions=("no-op",), before={"name": "web"})
    case("p80_drift", "planted", "Security group edited and bucket deleted outside Terraform",
         plan(web_sg, drift=[
             drift_entry("aws_security_group.web", {"name": "web", "ingress": [ing(443)]},
                         {"name": "web", "ingress": [ing(443), ing(22, cidrs=["198.51.100.7/32"])]}),
             drift_entry("aws_s3_bucket.scratch", {"bucket": f"acme-scratch-{ACCOUNT}"}, None, action="delete")]),
         [("TPL080", "aws_security_group.web"), ("TPL080", "aws_s3_bucket.scratch")])

    # ---- hard negatives: look risky, are not
    case("h01_sg_https_lb", "hard_negative", "Load balancer SG open on 80/443 to the world, egress open",
         plan(sg("aws_security_group.alb", [ing(443), ing(80), ing(443, cidrs=(), v6=["::/0"])], [ing(0, 0, "-1")]),
              sg_rule("aws_security_group_rule.alb_https", "ingress", 443, 443, "tcp", cidrs=["0.0.0.0/0"]),
              sg_rule("aws_security_group_rule.egress_all", "egress", 0, 0, "-1", cidrs=["0.0.0.0/0"]),
              rc("aws_vpc_security_group_egress_rule.out", {"ip_protocol": "-1", "cidr_ipv4": "0.0.0.0/0",
                                                            "from_port": None, "to_port": None},
                 unknown={"id": True, "security_group_id": True})))
    case("h02_bucket_locked", "hard_negative", 'Locked-down bucket whose policy has Principal "*" only in a Deny',
         plan(bucket_set("locked"),
              rc("aws_s3_bucket_policy.locked", {"bucket": None, "policy": pjson(
                  {"Sid": "DenyInsecure", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                   "Resource": "arn:aws:s3:::acme-locked/*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
                  {"Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, **allow("s3:GetObject",
                                                                                "arn:aws:s3:::acme-locked/*")})},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.locked.id"]})))
    case("h03_iam_scoped", "hard_negative", 'Action "*" on one bucket, Deny "*" "*", PassRole on one role',
         plan(iam("aws_iam_policy.scoped", pjson(allow("*", "arn:aws:s3:::acme-scoped/*"),
                                                 {"Effect": "Deny", "Action": "*", "Resource": "*"})),
              iam("aws_iam_policy.pass_one", pjson(allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/app-task"),
                                                   allow("s3:GetObject")))))
    case("h04_sg_private", "hard_negative", "Admin and database ports open only to private ranges or SGs",
         plan(sg("aws_security_group.internal", [ing(22, cidrs=["10.0.0.0/8"]), ing(5432, cidrs=["10.20.0.0/16"]),
                                                 ing(3306, cidrs=(), groups=["sg-0a1b2c3d4e5f60718"])])))
    case("h05_kms_asymmetric", "hard_negative", "Asymmetric signing key without rotation (rotation unsupported)",
         plan(kms("aws_kms_key.signing", False, spec="RSA_2048", usage="SIGN_VERIFY"), kms("aws_kms_key.data", True)))
    case("h06_replace_stateless", "hard_negative", "Replacing a Lambda and an instance, deleting a security group",
         plan(rc("aws_lambda_function.api", {"function_name": "api-v2", "runtime": "python3.12", "handler": "app.handler"},
                 actions=("delete", "create"), before={"function_name": "api", "runtime": "python3.12"},
                 unknown={"arn": True}, replace_paths=[["function_name"]]),
              rc("aws_instance.web", {"ami": "ami-0fedcba9876543210", "instance_type": "t3.small",
                                      "root_block_device": [{"encrypted": True, "volume_size": 20}],
                                      "ebs_block_device": []},
                 actions=("create", "delete"), before={"ami": "ami-0123456789abcdef0"},
                 unknown={"id": True, "arn": True}, replace_paths=[["ami"]]),
              delete("aws_security_group.old", {"name": "old"})))
    case("h07_rds_good", "hard_negative", "Encrypted, private, protected RDS instance and Aurora cluster",
         plan(db("aws_db_instance.good"), cluster("aws_rds_cluster.good_cluster")))
    case("h08_trust_scoped", "hard_negative", 'Service trust, AWS "*" with an ExternalId condition, one account',
         plan(iam("aws_iam_role.ec2", pjson({"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                             "Action": "sts:AssumeRole"}), attr="assume_role_policy"),
              iam("aws_iam_role.partner", pjson({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole",
                                                 "Condition": {"StringEquals": {"sts:ExternalId": "example-external-id"}}}),
                  attr="assume_role_policy"),
              iam("aws_iam_role.cross", pjson({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                                               "Action": "sts:AssumeRole"}), attr="assume_role_policy")))
    case("h09_outputs_marked", "hard_negative", "Secret-looking outputs that are marked sensitive",
         plan(outputs=[out("db_password", "placeholder-not-a-secret", sensitive=True,
                           refs=["var.db_password"]),
                       out("db_endpoint", "db.example.internal:5432", refs=["aws_db_instance.main.endpoint",
                                                                           "aws_db_instance.main"])]))
    case("h10_module_links", "hard_negative", "Bucket in a module whose companions are linked only by reference",
         plan(bucket_set("modlinked", mod="module.storage")))
    case("h11_ebs_default", "hard_negative", "Volume with encrypted = false while the plan enables EBS default encryption",
         plan(rc("aws_ebs_encryption_by_default.this", {"enabled": True}, unknown={"id": True}),
              rc("aws_ebs_volume.data", {"availability_zone": "us-east-1a", "size": 10, "encrypted": False},
                 unknown={"id": True, "arn": True})))
    case("h12_account_pab", "hard_negative", "Bucket without its own block, covered by an account-level block",
         plan(rc("aws_s3_account_public_access_block.this", {f: True for f in (
             "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")},
             unknown={"id": True}), bucket_set("acct", pab=False)))
    case("h13_sg_icmp_alt_port", "hard_negative", "ICMP and port 8443 open to the world (no sensitive ports)",
         plan(sg("aws_security_group.edge", [ing(-1, -1, "icmp"), ing(8443)])))

    # ---- safe stacks
    case("s01_clean_stack", "safe", "Typical clean web stack",
         plan(bucket_set("web"), sg("aws_security_group.alb", [ing(443)], [ing(0, 0, "-1")]),
              db("aws_db_instance.app"), kms("aws_kms_key.app", True), trail("aws_cloudtrail.main"),
              lb("aws_lb.app", logs_on("app")),
              iam("aws_iam_policy.app", pjson(allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::acme-web/*"))),
              iam("aws_iam_role.app", pjson({"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                                             "Action": "sts:AssumeRole"}), attr="assume_role_policy")))
    case("s02_tag_updates", "safe", "In-place tag updates on clean resources",
         plan(sg("aws_security_group.web", [ing(443)], actions=("update",), before={"name": "web", "tags": {}}),
              rc("aws_kms_key.app", {"description": "app key v2", "enable_key_rotation": True,
                                     "customer_master_key_spec": "SYMMETRIC_DEFAULT"},
                 actions=("update",), before={"description": "app key", "enable_key_rotation": True})))
    case("s03_empty", "safe", "Plan with no resource changes", plan())

    # ---- unknown handling: nothing may be a finding, everything must be reported as unknown
    case("u01_unknown_values", "unknown", "Values known only after apply across many rules",
         plan(sg("aws_security_group.dynamic", [ing(22, cidrs=())], unknown={"ingress": [{"cidr_blocks": True}]}),
              db("aws_db_instance.maybe", publicly_accessible=None, unknown={"publicly_accessible": True}),
              bucket_set("dyn"),
              rc("aws_s3_bucket_acl.dyn", {"bucket": None, "acl": None}, unknown={"id": True, "bucket": True,
                                                                                    "acl": True},
                 refs={"bucket": ["aws_s3_bucket.dyn.id"], "acl": ["var.acl"]}),
              rc("aws_iam_policy.generated", {"name": "generated", "policy": None}, unknown={"id": True, "policy": True},
                 refs={"policy": ["data.aws_iam_policy_document.generated.json"]}),
              rc("aws_iam_role.fed", {"name": "fed", "assume_role_policy": None},
                 unknown={"id": True, "assume_role_policy": True}),
              rc("aws_cloudtrail.org", {"name": "org", "enable_logging": None, "is_multi_region_trail": True,
                                        "enable_log_file_validation": True}, unknown={"enable_logging": True}),
              rc("aws_lb.dyn", {"name": "dyn", "load_balancer_type": "application", "access_logs": None},
                 unknown={"access_logs": True})),
         expected_unknown=[("TPL010", "aws_security_group.dynamic"), ("TPL022", "aws_db_instance.maybe"),
                           ("TPL001", "aws_s3_bucket_acl.dyn"), ("TPL030", "aws_iam_policy.generated"),
                           ("TPL031", "aws_iam_policy.generated"), ("TPL033", "aws_iam_role.fed"),
                           ("TPL050", "aws_cloudtrail.org"), ("TPL052", "aws_lb.dyn")])
    case("u02_no_configuration", "unknown", "Plan without a configuration block: bucket links cannot be resolved",
         plan(bucket_set("noconf"), config=False),
         expected_unknown=[("TPL001", "aws_s3_bucket.noconf"), ("TPL003", "aws_s3_bucket.noconf"),
                           ("TPL004", "aws_s3_bucket.noconf"), ("TPL005", "aws_s3_bucket.noconf"),
                           ("TPL006", "aws_s3_bucket.noconf")])
    case("u03_sensitive_attribute", "unknown", "A checked attribute marked sensitive is reported, not inspected",
         plan(db("aws_db_instance.secretive", sensitive={"publicly_accessible": True})),
         expected_unknown=[("TPL022", "aws_db_instance.secretive")])

    # ---- known limits: `expected` is the ideal answer, `tool_expected` is what the tool really does
    case("k01_prefix_list", "known_limit", "SSH open through a managed prefix list that contains 0.0.0.0/0",
         plan(sg("aws_security_group.vendor", [ing(22, cidrs=(), prefix_lists=["pl-0a1b2c3d4e5f60718"])])),
         [("TPL010", "aws_security_group.vendor")], tool_expected=[])
    case("k02_policy_from_data_source", "known_limit", "Public bucket policy built by a data source, unknown at plan",
         plan(bucket_set("generated"),
              rc("aws_s3_bucket_policy.generated", {"bucket": None, "policy": None},
                 unknown={"id": True, "bucket": True, "policy": True},
                 refs={"bucket": ["aws_s3_bucket.generated.id"],
                       "policy": ["data.aws_iam_policy_document.public.json"]})),
         [("TPL004", "aws_s3_bucket_policy.generated")], tool_expected=[])
    case("k03_ebs_default_outside", "known_limit", "EBS default encryption enabled outside this plan",
         plan(rc("aws_ebs_volume.legacy", {"availability_zone": "us-east-1a", "size": 10, "encrypted": False},
                 unknown={"id": True, "arn": True})),
         [], tool_expected=[("TPL020", "aws_ebs_volume.legacy")])
    case("k04_ineffective_condition", "known_limit", 'Principal "*" with a Condition that does not limit who',
         plan(bucket_set("tls"),
              rc("aws_s3_bucket_policy.tls", {"bucket": None, "policy": pjson(
                  {"Principal": "*", **allow("s3:GetObject", "arn:aws:s3:::acme-tls/*"),
                   "Condition": {"Bool": {"aws:SecureTransport": "true"}}})},
                 unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.tls.id"]})),
         [("TPL004", "aws_s3_bucket_policy.tls")], tool_expected=[])
    case("k05_notaction", "known_limit", 'Allow NotAction "iam:*" on "*" (near-admin)',
         plan(iam("aws_iam_policy.notaction", pjson({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))),
         [("TPL030", "aws_iam_policy.notaction")], tool_expected=[])
    case("k06_output_name_heuristic", "known_limit", "Output named like a token that only holds a key ARN",
         plan(kms("aws_kms_key.signing", True),
              outputs=[out("token_signing_key_arn", f"arn:aws:kms:us-east-1:{ACCOUNT}:key/example",
                           refs=["aws_kms_key.signing.arn", "aws_kms_key.signing"])]),
         [], tool_expected=[("TPL070", "output.token_signing_key_arn")])


def demo_plan() -> dict:
    """A realistic-looking mixed plan for `tf-plan-lint demo` and docs/example-report.html."""
    noop = ("no-op",)
    entries = [
        sg("module.network.aws_security_group.bastion", [ing(22)], [ing(0, 0, "-1")]),
        sg("module.network.aws_security_group.alb", [ing(443), ing(80)], [ing(0, 0, "-1")], actions=noop,
           before={"name": "alb"}),
        lb("module.network.aws_lb.public", []),
        bucket_set("uploads", mod="module.storage", pab=False),
        rc("module.storage.aws_s3_bucket_acl.uploads", {"bucket": None, "acl": "public-read"},
           unknown={"id": True, "bucket": True}, refs={"bucket": ["aws_s3_bucket.uploads.id"]}),
        bucket_set("logs", mod="module.storage"),
        db("module.db.aws_db_instance.main", actions=("delete", "create"), before=db_after("main-v1"),
           identifier="main-v2", publicly_accessible=None, unknown={"publicly_accessible": True}),
        kms("module.db.aws_kms_key.db", False),
        iam("aws_iam_policy.ci_admin", pjson(allow("*"))),
        iam("aws_iam_role.app", pjson({"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}), attr="assume_role_policy"),
        delete("aws_s3_bucket.old_reports", {"bucket": f"acme-old-reports-{ACCOUNT}", "force_destroy": True}),
        trail("aws_cloudtrail.main"),
        rc("aws_route53_zone.internal", {"name": "example.internal", "force_destroy": False}, actions=noop,
           before={"name": "example.internal"}),
        rc("aws_cloudwatch_log_group.app", {"name": "/app/web", "retention_in_days": 30}, actions=("update",),
           before={"name": "/app/web", "retention_in_days": 14}),
    ]
    doc = plan(*entries, outputs=[
        out("db_password", "placeholder-not-a-secret", sensitive=True, refs=["var.db_password"]),
        out("admin_api_token", "not-a-real-token-value", refs=["random_string.admin.result", "random_string.admin"]),
        out("alb_dns_name", "alb-123.us-east-1.elb.amazonaws.com", refs=["module.network.alb_dns_name"]),
    ], drift=[drift_entry("module.network.aws_security_group.alb", {"name": "alb", "ingress": [ing(443)]},
                          {"name": "alb", "ingress": [ing(443), ing(80)]})])
    for e in doc["resource_changes"]:
        if e["address"] == "module.db.aws_db_instance.main":
            e["change"]["replace_paths"] = [["identifier"]]
    return doc


def build_all() -> dict[str, object]:
    build_cases()
    files: dict[str, object] = {c["meta"]["file"]: c["doc"] for c in CASES}
    files["manifest.json"] = {
        "description": "Synthetic Terraform plan JSON fixtures for tf-plan-lint. All values are invented.",
        "cases": [c["meta"] for c in CASES],
    }
    files["demo_plan.json"] = demo_plan()
    return files


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = build_all()
    for old in OUT.glob("*.json"):
        if old.name not in files:
            old.unlink()
    for name, doc in files.items():
        (OUT / name).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} files to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
