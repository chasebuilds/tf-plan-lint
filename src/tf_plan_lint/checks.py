"""AWS rules. Each check yields Hit (a finding) or Gap (undecidable at plan time).

Unknown or sensitive values never produce a finding: they produce a Gap, which
is reported in its own "unknown at plan time" list.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from . import policy as pol
from .model import RULES, Finding, Gap, Hit, UnknownResult, rule, sev_rank
from .plan import SENSITIVE, UNKNOWN, Plan, ResourceChange, is_opaque, strip_index

WORLD = {"0.0.0.0/0", "::/0"}
SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 1521: "Oracle", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
SG_TYPES = ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule")
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
PAB_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
STATEFUL_TYPES = frozenset({
    "aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_kms_key", "aws_ebs_volume",
    "aws_dynamodb_table", "aws_efs_file_system", "aws_elasticache_cluster",
    "aws_elasticache_replication_group", "aws_redshift_cluster", "aws_docdb_cluster",
    "aws_neptune_cluster", "aws_secretsmanager_secret", "aws_opensearch_domain",
    "aws_elasticsearch_domain", "aws_backup_vault", "aws_kinesis_stream", "aws_sqs_queue",
    "aws_route53_zone", "aws_cloudwatch_log_group", "aws_ecr_repository",
})
DELETION_ATTRS = {
    "aws_db_instance": "deletion_protection",
    "aws_rds_cluster": "deletion_protection",
    "aws_lb": "enable_deletion_protection",
    "aws_alb": "enable_deletion_protection",
    "aws_dynamodb_table": "deletion_protection_enabled",
}
SECRET_WORDS = ("password", "passwd", "secret", "token", "private_key", "api_key", "access_key",
                "credential", "connection_string", "conn_str")


def why(value: Any) -> str:
    if value is SENSITIVE:
        return "value is marked sensitive, so it was not inspected"
    return "value is known only after apply"


def flag(value: Any, default: bool = False) -> bool | None:
    """Tri-state boolean: None when opaque, default when null."""
    if is_opaque(value):
        return None
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def blocks(value: Any) -> Any:
    """A nested block list; opaque passes through, null becomes empty."""
    if is_opaque(value):
        return value
    if isinstance(value, dict):
        return [value]
    return [b for b in value or [] if isinstance(b, dict) or is_opaque(b)]


class Context:
    def __init__(self, plan: Plan, changed_only: bool = False) -> None:
        self.plan = plan
        self.live = [
            rc for rc in plan.resource_changes
            if rc.mode == "managed" and isinstance(rc.after, dict) and rc.deposed is None
        ]
        self.targets = [rc for rc in self.live if not changed_only or rc.action != "no-op"]

    def of_type(self, *types: str) -> list[ResourceChange]:
        return [rc for rc in self.targets if rc.type in types]

    def any_of_type(self, *types: str) -> list[ResourceChange]:
        return [rc for rc in self.live if rc.type in types]

    @staticmethod
    def hit(rc: ResourceChange, message: str, address: str | None = None) -> Hit:
        return Hit(address or rc.display_address, message, rc.action, rc.module)

    @staticmethod
    def gap(rc: ResourceChange, attribute: str, reason: Any) -> Gap:
        return Gap(rc.display_address, attribute, reason if isinstance(reason, str) else why(reason), rc.module)

    def config_sets(self, rc: ResourceChange, attr: str) -> bool | None:
        exprs = self.plan.config.resource_exprs(rc)
        return None if exprs is None else attr in exprs

    def opaque_but_unset(self, rc: ResourceChange, attr: str) -> bool:
        """An opaque computed attribute that the configuration never sets is treated as absent."""
        return is_opaque(rc.after.get(attr)) and self.config_sets(rc, attr) is False

    def link_state(self, bucket: ResourceChange, comp: ResourceChange) -> bool | None:
        refs = (self.plan.config.resource_exprs(comp) or {}).get("bucket") or []
        bucket_refs = [strip_index(r) for r in refs if r.startswith("aws_s3_bucket.")]
        if bucket_refs:
            if strip_index(comp.module_address) != strip_index(bucket.module_address):
                return False
            rel = f"aws_s3_bucket.{bucket.name}"
            return any(r == rel or r.startswith(rel + ".") for r in bucket_refs)
        cb, bn = comp.after.get("bucket"), bucket.after.get("bucket")
        if isinstance(cb, str) and isinstance(bn, str):
            return cb == bn
        return None

    def companion(self, bucket: ResourceChange, comp_type: str) -> str:
        states = [self.link_state(bucket, c) for c in self.any_of_type(comp_type)]
        if any(s is True for s in states):
            return "yes"
        if any(s is None for s in states):
            return "unknown"
        return "no"

    def account_pab(self) -> bool | None:
        """True when an account-level block has all four flags on, None when that is unclear."""
        result: bool | None = False
        for rc in self.any_of_type("aws_s3_account_public_access_block"):
            flags = [flag(rc.after.get(f)) for f in PAB_FLAGS]
            if all(f is True for f in flags):
                return True
            if any(f is None for f in flags):
                result = None
        return result

    def ebs_default_on(self) -> bool:
        return any(flag(rc.after.get("enabled"), True) is True
                   for rc in self.any_of_type("aws_ebs_encryption_by_default"))


# ---------------------------------------------------------------- S3


def _public_grants(grants: Any) -> bool | None:
    grants = blocks(grants)
    if is_opaque(grants):
        return None
    unclear = False
    for g in grants:
        if is_opaque(g):
            unclear = True
            continue
        grantees = blocks(g.get("grantee")) if "grantee" in g else [g]
        if is_opaque(grantees):
            unclear = True
            continue
        for ge in grantees:
            uri = ge.get("uri") if isinstance(ge, dict) else ge
            if is_opaque(uri):
                unclear = True
            elif isinstance(uri, str) and uri.rstrip("/").endswith(("/AllUsers", "/AuthenticatedUsers")):
                return True
    return None if unclear else False


def _acl_grants(rc: ResourceChange) -> Any:
    if rc.type == "aws_s3_bucket":
        return rc.after.get("grant")
    policies = blocks(rc.after.get("access_control_policy"))
    if is_opaque(policies):
        return policies
    out: list = []
    for acp in policies:
        grants = UNKNOWN if is_opaque(acp) else blocks(acp.get("grant"))
        if is_opaque(grants):
            return grants
        out.extend(grants)
    return out


@rule("TPL001","s3-public-acl", "high", "S3 bucket ACL grants public access",
      explanation="A canned ACL of public-read, public-read-write or authenticated-read, or a grant to the "
                  "AllUsers or AuthenticatedUsers group, lets anyone (or any AWS account) read or write "
                  "objects.",
      fix="Remove the public ACL or grant, set object ownership to BucketOwnerEnforced, and serve public "
          "content through CloudFront with origin access control.",
      types=("aws_s3_bucket", "aws_s3_bucket_acl"))
def s3_public_acl(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = rc.after.get("acl")
        if is_opaque(acl):
            if not ctx.opaque_but_unset(rc, "acl"):
                yield ctx.gap(rc, "acl", acl)
            continue
        if acl in PUBLIC_ACLS:
            yield ctx.hit(rc, f'canned ACL "{acl}" makes the bucket public')
            continue
        if rc.type == "aws_s3_bucket" and ctx.opaque_but_unset(rc, "grant"):
            continue
        state = _public_grants(_acl_grants(rc))
        if state is True:
            yield ctx.hit(rc, "an ACL grant gives the AllUsers or AuthenticatedUsers group access")
        elif state is None:
            yield ctx.gap(rc, "grant", UNKNOWN)


@rule("TPL002", "s3-public-access-block-off", "high", "S3 public access block has protections turned off",
      explanation="Each of the four public access block settings closes one path to public exposure. "
                  "A block with any flag off leaves that path open for this bucket or the whole account.",
      fix="Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets "
          "to true unless the bucket is deliberately public.",
      types=("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"))
def s3_pab_off(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"):
        values = {f: flag(rc.after.get(f)) for f in PAB_FLAGS}
        off = [f for f, v in values.items() if v is False]
        if off:
            yield ctx.hit(rc, "turned off: " + ", ".join(off))
        elif any(v is None for v in values.values()):
            yield ctx.gap(rc, ", ".join(f for f, v in values.items() if v is None), UNKNOWN)


@rule("TPL003", "s3-missing-public-access-block", "medium", "S3 bucket has no public access block",
      explanation="Without a bucket-level or account-level public access block, a later ACL or bucket "
                  "policy change can make the bucket public with no guard rail.",
      fix="Add an aws_s3_bucket_public_access_block for the bucket with all four flags true, or enforce "
          "aws_s3_account_public_access_block for the account.",
      types=("aws_s3_bucket",))
def s3_missing_pab(ctx: Context) -> Iterator[Hit | Gap]:
    account = ctx.account_pab()
    if account is True:
        return
    for rc in ctx.of_type("aws_s3_bucket"):
        state = ctx.companion(rc, "aws_s3_bucket_public_access_block")
        if state == "no" and account is False:
            yield ctx.hit(rc, "no aws_s3_bucket_public_access_block targets this bucket")
        elif state != "yes":
            yield ctx.gap(rc, "public access block",
                          "whether a public access block covers this bucket is known only after apply")


@rule("TPL004", "s3-public-bucket-policy", "high", "S3 bucket policy allows any principal",
      explanation='An Allow statement with Principal "*" and no Condition grants the listed actions to '
                  "anyone on the internet.",
      fix="Name specific principals, or add a Condition (for example aws:SourceVpce or aws:PrincipalOrgID) "
          "that limits who can use the statement.",
      types=("aws_s3_bucket_policy", "aws_s3_bucket"))
def s3_public_policy(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_s3_bucket_policy", "aws_s3_bucket"):
        raw = rc.after.get("policy")
        if rc.type == "aws_s3_bucket" and (raw is None or ctx.opaque_but_unset(rc, "policy")):
            continue
        try:
            stmts = pol.statements(raw)
        except pol.PolicyError as exc:
            yield ctx.gap(rc, "policy", str(exc))
            continue
        if is_opaque(stmts):
            yield ctx.gap(rc, "policy", stmts)
            continue
        public = [s for s in stmts if pol.is_allow(s) and pol.public_principal(s) and not pol.has_condition(s)]
        if public:
            acts = sorted({a for s in public for a in pol.actions(s)}) or ["(no Action)"]
            yield ctx.hit(rc, "Allow for any principal without a Condition on " + ", ".join(acts[:5]))


def _bucket_feature(ctx: Context, rc: ResourceChange, inline: str, comp_type: str) -> str:
    value = rc.after.get(inline)
    if not is_opaque(value) and blocks(value):
        return "yes"
    state = ctx.companion(rc, comp_type)
    if state == "no" and is_opaque(value) and not ctx.opaque_but_unset(rc, inline):
        return "unknown"
    return state


@rule("TPL005", "s3-no-explicit-encryption", "low", "S3 bucket has no explicit default encryption",
      explanation="The plan sets no server-side encryption configuration for the bucket. Newer AWS "
                  "buckets get SSE-S3 by default, so this is low severity, but an explicit, ideally "
                  "KMS-backed, configuration documents intent and survives account changes.",
      fix="Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm aws:kms and a "
          "customer managed key.",
      types=("aws_s3_bucket",))
def s3_no_sse(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_s3_bucket"):
        state = _bucket_feature(ctx, rc, "server_side_encryption_configuration",
                                "aws_s3_bucket_server_side_encryption_configuration")
        if state == "no":
            yield ctx.hit(rc, "no server-side encryption configuration in the plan")
        elif state == "unknown":
            yield ctx.gap(rc, "server_side_encryption_configuration", UNKNOWN)


@rule("TPL006", "s3-access-logging-off", "low", "S3 bucket has no access logging",
      explanation="Without server access logs there is no record of who read or changed objects, which "
                  "slows down any investigation.",
      fix="Add aws_s3_bucket_logging pointing at a dedicated log bucket.",
      category="logging", types=("aws_s3_bucket",))
def s3_no_logging(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_s3_bucket"):
        state = _bucket_feature(ctx, rc, "logging", "aws_s3_bucket_logging")
        if state == "no":
            yield ctx.hit(rc, "no access logging configuration in the plan")
        elif state == "unknown":
            yield ctx.gap(rc, "logging", UNKNOWN)


# ---------------------------------------------------------------- security groups


def _cidrs(*values: Any) -> list:
    out: list = []
    for v in values:
        if v is None:
            continue
        if is_opaque(v) or isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            out.extend(v)
    return out


def _perm(proto: Any, lo: Any, hi: Any, cidrs: list) -> dict:
    if any(isinstance(c, str) and c in WORLD for c in cidrs):
        world: bool | None = True
    elif any(is_opaque(c) for c in cidrs):
        world = None
    else:
        world = False
    if is_opaque(proto) or proto is None:
        return {"world": world, "kind": "unknown"}
    p = str(proto).lower()
    if p in ("-1", "all"):
        return {"world": world, "kind": "all"}
    if p not in ("tcp", "udp", "6", "17"):
        return {"world": world, "kind": "none"}
    if not isinstance(lo, int) or not isinstance(hi, int):
        return {"world": world, "kind": "unknown"}
    if lo <= 0 and hi >= 65535:
        return {"world": world, "kind": "all"}
    return {"world": world, "kind": "range", "lo": lo, "hi": hi}


def _ingress(rc: ResourceChange) -> Iterator[Any]:
    a = rc.after
    if rc.type == "aws_security_group":
        ingress = blocks(a.get("ingress"))
        if is_opaque(ingress):
            yield UNKNOWN
            return
        for b in ingress:
            if is_opaque(b):
                yield UNKNOWN
                continue
            yield _perm(b.get("protocol"), b.get("from_port"), b.get("to_port"),
                        _cidrs(b.get("cidr_blocks"), b.get("ipv6_cidr_blocks")))
    elif rc.type == "aws_security_group_rule":
        kind = a.get("type")
        if is_opaque(kind):
            yield UNKNOWN
        elif kind == "ingress":
            yield _perm(a.get("protocol"), a.get("from_port"), a.get("to_port"),
                        _cidrs(a.get("cidr_blocks"), a.get("ipv6_cidr_blocks")))
    else:
        yield _perm(a.get("ip_protocol"), a.get("from_port"), a.get("to_port"),
                    _cidrs(a.get("cidr_ipv4"), a.get("cidr_ipv6")))


@rule("TPL010", "sg-sensitive-port-open-to-world", "critical",
      "Security group opens an admin or database port to the internet",
      explanation="Ingress from 0.0.0.0/0 or ::/0 to ports such as SSH 22, RDP 3389 or database ports "
                  "invites brute force and exploitation of the service behind them.",
      fix="Restrict the source to known CIDRs or a security group, or use SSM Session Manager or a VPN "
          "instead of opening admin ports.",
      category="network", types=SG_TYPES)
def sg_sensitive_port(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type(*SG_TYPES):
        exposed: set[int] = set()
        unclear = False
        for p in _ingress(rc):
            if p is UNKNOWN:
                unclear = True
                continue
            if p["kind"] in ("none", "all") or p["world"] is False:
                continue
            if p["kind"] == "unknown":
                unclear = True
                continue
            ports = {port for port in SENSITIVE_PORTS if p["lo"] <= port <= p["hi"]}
            if ports and p["world"] is True:
                exposed |= ports
            elif ports:
                unclear = True
        if exposed:
            names = ", ".join(f"{port} ({SENSITIVE_PORTS[port]})" for port in sorted(exposed))
            yield ctx.hit(rc, f"ingress from the internet to {names}")
        elif unclear:
            yield ctx.gap(rc, "ingress", "source CIDR, protocol or ports are known only after apply")


@rule("TPL011", "sg-all-ports-open-to-world", "critical", "Security group allows all traffic from the internet",
      explanation="An ingress rule with protocol -1 or the full 0-65535 port range from 0.0.0.0/0 or ::/0 "
                  "exposes every listening service on attached resources.",
      fix="Replace it with rules for the specific ports the workload serves, from the narrowest source "
          "that works.",
      category="network", types=SG_TYPES)
def sg_all_open(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type(*SG_TYPES):
        found, unclear = False, False
        for p in _ingress(rc):
            if p is UNKNOWN:
                unclear = True
            elif p["kind"] == "all" and p["world"] is True:
                found = True
            elif (p["kind"] == "all" and p["world"] is None) or (p["kind"] == "unknown" and p["world"]):
                unclear = True
        if found:
            yield ctx.hit(rc, "ingress from the internet on all ports and protocols")
        elif unclear:
            yield ctx.gap(rc, "ingress", "source CIDR, protocol or ports are known only after apply")


# ---------------------------------------------------------------- storage encryption


@rule("TPL020", "ebs-unencrypted", "medium", "EBS volume is not encrypted",
      explanation="Unencrypted volumes and snapshots expose data to anyone who can copy or share the "
                  "snapshot, and fail most compliance baselines.",
      fix="Set encrypted = true (with a KMS key) or enable aws_ebs_encryption_by_default for the region.",
      category="encryption", types=("aws_ebs_volume", "aws_instance"))
def ebs_unencrypted(ctx: Context) -> Iterator[Hit | Gap]:
    if ctx.ebs_default_on():
        return
    for rc in ctx.of_type("aws_ebs_volume"):
        enc = flag(rc.after.get("encrypted"))
        if enc is False:
            yield ctx.hit(rc, "encrypted is false")
        elif enc is None:
            yield ctx.gap(rc, "encrypted", "not decided at plan time; depends on account default encryption")
    for rc in ctx.of_type("aws_instance"):
        bad, unclear = [], False
        for attr in ("root_block_device", "ebs_block_device"):
            devs = blocks(rc.after.get(attr))
            if is_opaque(devs):
                unclear = unclear or not ctx.opaque_but_unset(rc, attr)
                continue
            for d in devs:
                enc = None if is_opaque(d) else flag(d.get("encrypted"))
                if enc is False:
                    bad.append(attr)
                elif enc is None:
                    unclear = True
        if bad:
            yield ctx.hit(rc, "unencrypted " + ", ".join(sorted(set(bad))))
        elif unclear:
            yield ctx.gap(rc, "root_block_device.encrypted", UNKNOWN)


@rule("TPL021", "rds-unencrypted", "high", "RDS storage is not encrypted",
      explanation="Database storage, automated backups and snapshots stay unencrypted, and encryption "
                  "cannot be turned on later without a snapshot-and-restore migration.",
      fix="Set storage_encrypted = true (with kms_key_id for a customer managed key) when creating the "
          "database.",
      category="encryption", types=("aws_db_instance", "aws_rds_cluster"))
def rds_unencrypted(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_db_instance", "aws_rds_cluster"):
        enc = flag(rc.after.get("storage_encrypted"))
        if enc is False:
            yield ctx.hit(rc, "storage_encrypted is false or unset")
        elif enc is None:
            yield ctx.gap(rc, "storage_encrypted", rc.after.get("storage_encrypted"))


@rule("TPL022", "rds-publicly-accessible", "critical", "RDS instance is publicly accessible",
      explanation="publicly_accessible = true gives the instance a public DNS name and address, so only "
                  "the security group stands between the database and the internet.",
      fix="Set publicly_accessible = false and reach the database through private subnets, a bastion or "
          "a VPN.",
      category="network", types=("aws_db_instance", "aws_rds_cluster_instance"))
def rds_public(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_db_instance", "aws_rds_cluster_instance"):
        value = flag(rc.after.get("publicly_accessible"))
        if value is True:
            yield ctx.hit(rc, "publicly_accessible is true")
        elif value is None:
            yield ctx.gap(rc, "publicly_accessible", rc.after.get("publicly_accessible"))


@rule("TPL023", "rds-no-deletion-protection", "medium", "Database has no deletion protection",
      explanation="Without deletion protection a single mistaken apply or console click can delete the "
                  "database.",
      fix="Set deletion_protection = true on production databases.",
      category="change-risk", types=("aws_db_instance", "aws_rds_cluster"))
def rds_no_deletion_protection(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_db_instance", "aws_rds_cluster"):
        before = rc.before.get("deletion_protection") if isinstance(rc.before, dict) else None
        if before is True:
            continue  # TPL062 reports protection being switched off
        value = flag(rc.after.get("deletion_protection"))
        if value is False:
            yield ctx.hit(rc, "deletion_protection is false or unset")
        elif value is None:
            yield ctx.gap(rc, "deletion_protection", rc.after.get("deletion_protection"))


# ---------------------------------------------------------------- IAM


def _policy_targets(ctx: Context, types: Iterable[str], attr: str) -> Iterator[tuple[ResourceChange, Any]]:
    for rc in ctx.of_type(*types):
        try:
            yield rc, pol.statements(rc.after.get(attr))
        except pol.PolicyError as exc:
            yield rc, str(exc)


@rule("TPL030", "iam-full-admin-wildcard", "critical", 'IAM policy allows Action "*" on Resource "*"',
      explanation="A statement that allows every action on every resource is full administrator access. "
                  "Anyone who can use the identity can do anything in the account.",
      fix="Grant only the actions and resources the workload needs; use AWS managed job-function "
          "policies as a starting point.",
      category="iam", types=POLICY_TYPES)
def iam_admin(ctx: Context) -> Iterator[Hit | Gap]:
    for rc, stmts in _policy_targets(ctx, POLICY_TYPES, "policy"):
        if isinstance(stmts, str) or is_opaque(stmts):
            yield ctx.gap(rc, "policy", stmts)
            continue
        if any(pol.is_allow(s) and "*" in pol.actions(s) and "*" in pol.resources(s) for s in stmts):
            yield ctx.hit(rc, 'Allow statement with Action "*" and Resource "*"')


@rule("TPL031", "iam-passrole-wildcard", "high", "IAM policy allows iam:PassRole on any role",
      explanation="iam:PassRole on Resource \"*\" lets the identity hand any role, including admin roles, "
                  "to a service it controls, which is a common privilege escalation path.",
      fix="Limit iam:PassRole to the specific role ARNs the workload must pass, and add an "
          "iam:PassedToService condition.",
      category="iam", types=POLICY_TYPES)
def iam_passrole(ctx: Context) -> Iterator[Hit | Gap]:
    for rc, stmts in _policy_targets(ctx, POLICY_TYPES, "policy"):
        if isinstance(stmts, str) or is_opaque(stmts):
            yield ctx.gap(rc, "policy", stmts)
            continue
        for s in stmts:
            acts = pol.actions(s)
            if not pol.is_allow(s) or "*" in acts or "*" not in pol.resources(s):
                continue
            hits = [a for a in acts if pol.matches(a, "iam:PassRole")]
            if hits:
                yield ctx.hit(rc, f'{", ".join(sorted(hits))} allowed on Resource "*"')
                break


@rule("TPL033", "iam-trust-any-principal", "critical", "IAM role can be assumed by any AWS principal",
      explanation='A trust policy that allows Principal "*" (or AWS "*") with no Condition lets any AWS '
                  "account assume the role.",
      fix="Trust specific account or role ARNs, or add conditions such as sts:ExternalId or "
          "aws:PrincipalOrgID.",
      category="iam", types=("aws_iam_role",))
def iam_trust_any(ctx: Context) -> Iterator[Hit | Gap]:
    for rc, stmts in _policy_targets(ctx, ("aws_iam_role",), "assume_role_policy"):
        if isinstance(stmts, str) or is_opaque(stmts):
            yield ctx.gap(rc, "assume_role_policy", stmts)
            continue
        if any(pol.is_allow(s) and pol.public_principal(s) and not pol.has_condition(s) for s in stmts):
            yield ctx.hit(rc, "trust policy allows any principal without a Condition")


# ---------------------------------------------------------------- KMS, logging


@rule("TPL040", "kms-rotation-off", "medium", "KMS key rotation is off",
      explanation="Symmetric customer managed keys should rotate their key material so that a leaked "
                  "data key has a bounded lifetime. Asymmetric and HMAC keys do not support rotation and "
                  "are skipped.",
      fix="Set enable_key_rotation = true.",
      category="encryption", types=("aws_kms_key",))
def kms_rotation(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_kms_key"):
        spec = rc.after.get("customer_master_key_spec")
        if isinstance(spec, str) and spec != "SYMMETRIC_DEFAULT":
            continue
        rotation = flag(rc.after.get("enable_key_rotation"))
        if rotation is False and not is_opaque(spec):
            yield ctx.hit(rc, "enable_key_rotation is false or unset")
        elif rotation is not True:
            yield ctx.gap(rc, "enable_key_rotation", UNKNOWN)


@rule("TPL050", "cloudtrail-logging-off", "high", "CloudTrail trail is not logging",
      explanation="enable_logging = false creates or keeps the trail but stops recording API activity, "
                  "which removes the main audit record for the account.",
      fix="Set enable_logging = true (the default).",
      category="logging", types=("aws_cloudtrail",))
def cloudtrail_off(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_cloudtrail"):
        value = flag(rc.after.get("enable_logging"), default=True)
        if value is False:
            yield ctx.hit(rc, "enable_logging is false")
        elif value is None:
            yield ctx.gap(rc, "enable_logging", rc.after.get("enable_logging"))


@rule("TPL051", "cloudtrail-weak-coverage", "medium", "CloudTrail trail misses regions or log validation",
      explanation="A single-region trail misses activity in other regions, and without log file "
                  "validation nobody can prove the logs were not altered.",
      fix="Set is_multi_region_trail = true and enable_log_file_validation = true.",
      category="logging", types=("aws_cloudtrail",))
def cloudtrail_weak(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_cloudtrail"):
        checks = {"is_multi_region_trail": "not multi-region",
                  "enable_log_file_validation": "log file validation off"}
        values = {attr: flag(rc.after.get(attr)) for attr in checks}
        bad = [checks[a] for a, v in values.items() if v is False]
        if bad:
            yield ctx.hit(rc, "; ".join(bad))
        elif any(v is None for v in values.values()):
            yield ctx.gap(rc, ", ".join(a for a, v in values.items() if v is None), UNKNOWN)


@rule("TPL052", "lb-access-logs-off", "low", "Load balancer access logs are off",
      explanation="Without access logs there is no request-level record for incident response or abuse "
                  "investigations.",
      fix="Add an access_logs block with enabled = true and an S3 bucket that allows ELB log delivery.",
      category="logging", types=("aws_lb", "aws_alb"))
def lb_logs(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type("aws_lb", "aws_alb"):
        if rc.after.get("load_balancer_type") == "gateway":
            continue
        logs = blocks(rc.after.get("access_logs"))
        if is_opaque(logs):
            yield ctx.gap(rc, "access_logs", logs)
            continue
        states = [None if is_opaque(b) else flag(b.get("enabled")) for b in logs]
        if any(s is True for s in states):
            continue
        if any(s is None for s in states):
            yield ctx.gap(rc, "access_logs.enabled", UNKNOWN)
        else:
            yield ctx.hit(rc, "no access_logs block with enabled = true")


# ---------------------------------------------------------------- change risk


def _reason(rc: ResourceChange) -> str:
    bits = []
    if rc.replace_paths:
        paths = [".".join(str(p) for p in path) for path in rc.replace_paths if isinstance(path, list)]
        bits.append("forced by " + ", ".join(paths))
    if rc.action_reason:
        bits.append(rc.action_reason)
    return f" ({'; '.join(bits)})" if bits else ""


@rule("TPL060", "stateful-resource-destroyed", "critical", "Plan destroys a stateful resource",
      explanation="Deleting a database, bucket, KMS key, volume or similar resource destroys data that "
                  "Terraform cannot recreate. A deleted KMS key also makes everything encrypted with it "
                  "unreadable once the waiting period ends.",
      fix="Confirm the deletion is intended and backed up; otherwise remove it from the change, use a "
          "moved block for renames, or set lifecycle prevent_destroy.",
      category="change-risk")
def stateful_delete(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.plan.managed_changes:
        if rc.action == "delete" and rc.type in STATEFUL_TYPES:
            note = " (deposed object)" if rc.deposed else ""
            yield ctx.hit(rc, f"{rc.type} will be destroyed{note}{_reason(rc)}")


@rule("TPL061", "stateful-resource-replaced", "critical", "Plan replaces a stateful resource",
      explanation="Replacement destroys the existing object and creates a new, empty one. For stateful "
                  "resources that loses the data, even when the new object is created first.",
      fix="Find the attribute that forces replacement (replace_paths) and change it in place, migrate "
          "the data first, or use lifecycle ignore_changes if the change is cosmetic.",
      category="change-risk")
def stateful_replace(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.plan.managed_changes:
        if rc.action == "replace" and rc.type in STATEFUL_TYPES:
            order = ", ".join(rc.actions)
            yield ctx.hit(rc, f"{rc.type} will be replaced, actions [{order}]{_reason(rc)}")


@rule("TPL062", "deletion-protection-disabled", "high", "Plan turns deletion protection off",
      explanation="Switching deletion protection from true to false is often the step before a destroy, "
                  "and removes the guard against accidental deletion.",
      fix="Keep deletion protection on; if a delete is planned, turn it off in a separate, reviewed "
          "change.",
      category="change-risk", types=tuple(DELETION_ATTRS))
def deletion_protection_disabled(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.of_type(*DELETION_ATTRS):
        attr = DELETION_ATTRS[rc.type]
        if not isinstance(rc.before, dict) or rc.before.get(attr) is not True:
            continue
        after = flag(rc.after.get(attr))
        if after is False:
            yield ctx.hit(rc, f"{attr} changes from true to false")
        elif after is None:
            yield ctx.gap(rc, attr, rc.after.get(attr))


# ---------------------------------------------------------------- outputs, drift


def _secretish(text: str) -> bool:
    low = text.lower()
    return any(word in low for word in SECRET_WORDS)


@rule("TPL070", "output-secret-not-sensitive", "medium", "Output looks secret but is not marked sensitive",
      explanation="Outputs print in plan and apply logs and are readable by anyone with state access. An "
                  "output whose name or source attribute looks like a credential should be marked "
                  "sensitive. This is a name heuristic, not proof the value is secret.",
      fix="Add sensitive = true to the output block, or stop exporting the value.",
      category="secrets")
def output_secret(ctx: Context) -> Iterator[Hit | Gap]:
    outputs = ctx.plan.config.outputs
    names = sorted(set(outputs) | set(ctx.plan.output_changes))
    for name in names:
        cfg = outputs.get(name, {})
        change = ctx.plan.output_changes.get(name)
        if cfg.get("sensitive") or (change and change.sensitive):
            continue
        if change and change.action == "delete":
            continue
        attrs = [r.split(".")[-1] for r in cfg.get("refs", []) if r.count(".") >= 2]
        if _secretish(name) or any(_secretish(a) for a in attrs):
            action = change.action if change else "no-op"
            yield Hit(f"output.{name}", "output looks like a credential and is not marked sensitive", action,
                      "(root)")


@rule("TPL080", "drift-detected", "low", "Resource changed outside Terraform",
      explanation="resource_drift lists objects whose real state no longer matches the last Terraform "
                  "state. Manual changes to security-relevant resources deserve a look before apply "
                  "overwrites or keeps them.",
      fix="Find out who changed the resource and why, then either codify the change or let the apply "
          "revert it.",
      category="change-risk")
def drift(ctx: Context) -> Iterator[Hit | Gap]:
    for rc in ctx.plan.resource_drift:
        if rc.mode != "managed":
            continue
        verb = "deleted" if rc.action == "delete" else "changed"
        yield Hit(rc.display_address, f"{rc.type} was {verb} outside Terraform", rc.action, rc.module)


# ---------------------------------------------------------------- engine


def run_rules(plan: Plan, rule_ids: Iterable[str] | None = None,
              changed_only: bool = False) -> tuple[list[Finding], list[UnknownResult]]:
    ctx = Context(plan, changed_only=changed_only)
    selected = [RULES[r] for r in rule_ids] if rule_ids else list(RULES.values())
    findings: dict[tuple[str, str], Finding] = {}
    unknowns: dict[tuple[str, str], UnknownResult] = {}
    for r in selected:
        for res in r.check(ctx):
            key = (r.id, res.address)
            if isinstance(res, Hit):
                findings.setdefault(key, Finding(r.id, r.severity, r.title, res.address, res.module,
                                                 res.action, res.message, r.fix, r.category))
            else:
                unknowns.setdefault(key, UnknownResult(r.id, r.title, res.address, res.module,
                                                       res.attribute, res.reason))
    for key in findings:
        unknowns.pop(key, None)
    order = sorted(findings.values(), key=lambda f: (-sev_rank(f.severity), f.rule_id, f.address))
    return order, sorted(unknowns.values(), key=lambda u: (u.rule_id, u.address))
