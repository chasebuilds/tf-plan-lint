# tf-plan-lint

Offline security and change-risk auditor for Terraform plan JSON, the output of
`terraform show -json plan.out`. It reads one JSON file. It never runs Terraform and
never calls a cloud API.

> Portfolio project by chasebuilds. It is not affiliated with, endorsed by, or related
> to HashiCorp, tfsec, Checkov or Trivy. It has only been tested against synthetic plan
> files, never against real `terraform` output (see [Evaluation and limits](#evaluation-and-limits)).

![Overview, light theme](docs/report-overview-light.png)

## What it does

- **Parses the plan format**: `resource_changes` (create, update, delete, read, no-op,
  and replace as `["delete","create"]` or `["create","delete"]`), `before` / `after` /
  `after_unknown`, `before_sensitive` / `after_sensitive`, `replace_paths`,
  `action_reason`, deposed objects, `prior_state`, `configuration` (module calls,
  provider configs, attribute references), `output_changes` and `resource_drift`.
- **Masks sensitive values while parsing.** Any value marked sensitive is replaced by a
  marker before a rule sees it, and variable values are not kept at all, so no output
  format can print them. A test plants a canary in a resource, a policy, an output, prior
  state, drift and a variable and checks every format.
- **Never guesses about unknown values.** A value Terraform only learns at apply time is
  never a finding. It goes in a separate "unknown at plan time" list with the attribute
  and the reason.
- **24 AWS rules** (below), each with an id, severity, explanation and fix.
- **Change summary**: counts by action, destructive changes first (stateful types
  flagged), blast radius by module, drift and output changes.
- **Suppressions** in a TOML config, each with a required reason and optional expiry date;
  **severity thresholds**; a **baseline** file so only new findings are reported.
- **Output**: text, JSON, SARIF 2.1.0, Markdown (for PR comments) and a self-contained
  HTML report with light and dark themes.

## Install

Python 3.11 or newer, standard library only at run time. The name `tf-plan-lint` was
free on PyPI when checked (2026-12-05), but this project is not published there.

```
pip install -e .            # from a clone
pip install -e ".[dev]"     # plus pytest and ruff
```

## Use

```
terraform plan -out plan.out
terraform show -json plan.out > plan.json

tf-plan-lint check plan.json                       # text report, exit 1 on high or critical
tf-plan-lint check plan.json -f markdown -o pr.md  # PR comment
tf-plan-lint check plan.json -f sarif -o tpl.sarif # code scanning upload
tf-plan-lint check plan.json -f html -o report.html
tf-plan-lint check plan.json --fail-on critical --min-severity medium
tf-plan-lint check plan.json --write-baseline .tf-plan-lint-baseline.json
tf-plan-lint check plan.json --baseline .tf-plan-lint-baseline.json
terraform show -json plan.out | tf-plan-lint check -

tf-plan-lint summary plan.json     # counts, destructive changes, blast radius
tf-plan-lint rules                 # rule catalog (also -f json / markdown)
tf-plan-lint eval                  # score the rules on the bundled corpus
tf-plan-lint demo --out demo/      # bundled demo plan in every format
```

Exit codes: `0` nothing at or above the threshold, `1` findings at or above the
threshold (default `high`), `2` usage error (bad arguments, unreadable or invalid plan,
state JSON passed instead of plan JSON, invalid config or baseline). `eval` exits 1 if
the corpus results drift from the manifest.

`--changed-only` skips posture rules on unchanged (`no-op`) resources, which helps when
an existing estate has known debt and you only want to review what the plan touches.

### Config (`.tf-plan-lint.toml`, picked up from the current directory)

```toml
fail_on = "high"          # info | low | medium | high | critical
min_severity = "low"      # hide findings below this
changed_only = false

[[suppress]]
rule = "TPL052"                       # rule id or glob, e.g. "TPL05*"
address = "module.edge.aws_lb.*"      # resource address glob, default "*"
reason = "Edge LB logs ship through Kinesis Firehose (ticket OPS-123)"   # required
expires = 2027-03-31                  # optional; expired entries stop applying and warn
```

A suppression without a reason is a usage error. Suppressed findings still appear in
JSON, SARIF (as `suppressions` with the justification) and the HTML report.

## Rules

| ID | Severity | Checks |
|---|---|---|
| TPL001 | high | S3 bucket ACL grants public access (canned ACL or AllUsers / AuthenticatedUsers grant) |
| TPL002 | high | S3 bucket or account public access block has a flag turned off |
| TPL003 | medium | S3 bucket has no bucket-level or account-level public access block |
| TPL004 | high | S3 bucket policy allows `Principal "*"` with no Condition |
| TPL005 | low | S3 bucket has no explicit default encryption configuration |
| TPL006 | low | S3 bucket has no access logging |
| TPL010 | critical | Security group opens an admin or database port (22, 3389, 3306, 5432, ...) to 0.0.0.0/0 or ::/0 |
| TPL011 | critical | Security group allows all protocols or all ports from the internet |
| TPL020 | medium | EBS volume or instance block device not encrypted |
| TPL021 | high | RDS instance or cluster storage not encrypted |
| TPL022 | critical | RDS instance publicly accessible |
| TPL023 | medium | Database without deletion protection |
| TPL030 | critical | IAM policy allows `Action "*"` on `Resource "*"` |
| TPL031 | high | IAM policy allows `iam:PassRole` (or `iam:*`) on `Resource "*"` |
| TPL033 | critical | IAM role trust policy allows any principal with no Condition |
| TPL040 | medium | Symmetric KMS key rotation off |
| TPL050 | high | CloudTrail trail not logging |
| TPL051 | medium | CloudTrail trail not multi-region or without log file validation |
| TPL052 | low | Load balancer access logs off |
| TPL060 | critical | Plan destroys a stateful resource (database, bucket, KMS key, volume, table, ...) |
| TPL061 | critical | Plan replaces a stateful resource (shows action order and `replace_paths`) |
| TPL062 | high | Plan turns deletion protection from true to false |
| TPL070 | medium | Output whose name or source attribute looks like a credential is not marked sensitive |
| TPL080 | low | Resource changed outside Terraform (`resource_drift`) |

`tf-plan-lint rules` prints each rule's explanation and fix.

### How unknown and unset values are handled

- A checked attribute that is unknown at plan time, or marked sensitive, produces an
  "unknown" entry, never a finding.
- Some AWS attributes are computed (for example a bucket's inline `acl`, `logging` or
  `server_side_encryption_configuration` in newer providers). When the plan's
  `configuration` block shows the attribute is not set in code, an unknown computed value
  is treated as "not set" instead of "unknown", which avoids flooding the unknown list.
- Companion resources (public access block, encryption and logging configs) are linked
  to their bucket through `configuration` references first, then through known bucket
  names. If neither works, the bucket is reported as unknown for that rule.

## HTML report

`-f html` writes one self-contained file: no external fonts, scripts or images. Light
and dark themes follow the system setting and have a toggle (also `?theme=dark` in the
URL); motion is off under `prefers-reduced-motion`. Views: overview, findings (filter by
severity), changes (destructive first, blast radius) and unknown / suppressed.
Example: [docs/example-report.html](docs/example-report.html).

| Dark overview | Findings | Changes (dark) |
|---|---|---|
| ![Dark](docs/report-overview-dark.png) | ![Findings](docs/report-findings-light.png) | ![Changes](docs/report-changes-dark.png) |

## Evaluation and limits

`tf-plan-lint eval` runs the rules over the seeded corpus in
`src/tf_plan_lint/corpus/` (49 synthetic plan files built by
`scripts/build_corpus.py`) and scores precision and recall per rule, matching on rule id
plus resource address:

- 24 **planted** cases, at least one per rule, in several shapes (inline vs. separate
  resources, all three security group rule styles, modules, both replace orders);
- 13 **hard negatives** that look risky but are not, for example a load balancer security
  group open on 443 to the world, a locked-down bucket whose policy uses `Principal "*"`
  only in a Deny, `Action "*"` on a single bucket, an asymmetric KMS key without rotation,
  a trust policy with `AWS "*"` and an ExternalId condition;
- 3 **safe** stacks and 3 **unknown-value** cases (which must produce no findings and an
  exact list of unknowns);
- 6 **known-limit** cases, scored separately.

| Scope | Precision | Recall | TP | FP | FN |
|---|---:|---:|---:|---:|---:|
| Core corpus (43 cases) | 1.00 | 1.00 | 53 | 0 | 0 |
| Core + known limits (49 cases) | 0.96 | 0.93 | 53 | 2 | 4 |

Every rule scores 1.00 / 1.00 on the core corpus. Known limits, where the tool is wrong
on purpose and the tests pin that behavior:

| Case | What happens |
|---|---|
| k01 | SSH opened through a managed prefix list that contains 0.0.0.0/0: missed (prefix list contents are not in the plan) |
| k02 | Public bucket policy built by a data source: reported as unknown, not as a finding |
| k03 | EBS default encryption enabled outside this plan: false positive on `encrypted = false` |
| k04 | `Principal "*"` with a Condition that does not limit who (aws:SecureTransport): missed, any Condition is trusted |
| k05 | `Allow NotAction "iam:*"` on `"*"`: missed, NotAction is not evaluated |
| k06 | Output named `token_signing_key_arn` holding only an ARN: false positive from the name heuristic |

Read these numbers with care:

- **One author wrote the rules and the corpus.** Perfect core scores show the rules do
  what that author intended on cases that author imagined. They are not an estimate of
  accuracy on real infrastructure.
- **Never run against real Terraform output.** The fixtures follow the JSON format
  documentation, but real plans from different Terraform and AWS provider versions may
  shape attributes differently (for example which attributes are computed, or how nested
  blocks appear).
- Only the AWS provider is covered, and only the resource types listed per rule. Policies
  are checked statement by statement; there is no full IAM evaluation (no NotAction,
  NotResource, permission boundaries or SCPs).
- Account-level settings made outside the plan (EBS default encryption, S3 account public
  access block, prefix list contents) are invisible.
- TPL070 is a name heuristic. TPL005 is low severity because new S3 buckets get SSE-S3
  encryption by default.

## Development

```
python -m venv .venv && .venv/Scripts/activate      # or source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest -q
python scripts/build_corpus.py    # regenerate fixtures after editing the builder
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## References

- Terraform JSON output format (plan representation, change representation, configuration
  representation): https://developer.hashicorp.com/terraform/internals/json-format

## Related projects

- [iam-policy-lab](https://github.com/chasebuilds/iam-policy-lab): offline AWS IAM policy evaluator and auditor
- [k8s-posture](https://github.com/chasebuilds/k8s-posture): offline Kubernetes manifest security auditor
- [dockerfile-lint](https://github.com/chasebuilds/dockerfile-lint): offline Dockerfile and .dockerignore security linter
- [s3-policy-lint](https://github.com/chasebuilds/s3-policy-lint): offline S3 bucket exposure auditor

## License

MIT, see [LICENSE](LICENSE).
