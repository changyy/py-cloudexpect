# cloudexpect

[![PyPI](https://img.shields.io/pypi/v/cloudexpect.svg)](https://pypi.org/project/cloudexpect/)
[![PyPI Downloads](https://static.pepy.tech/badge/cloudexpect)](https://pepy.tech/projects/cloudexpect)
[![Python](https://img.shields.io/pypi/pyversions/cloudexpect.svg)](https://pypi.org/project/cloudexpect/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

**Write down the cloud design you and your AI agent agreed on, and let cloudexpect supervise the cloud
against it: `PASS` / `TODO` / `FAIL`.** It checks the real cloud read-only, lints IAM policies offline, and can
build simple networks from the same file (plan, then apply).

```bash
uvx cloudexpect lint policies/*.json
```

It tells **"not built yet" (`TODO`)** apart from **"built, but different" (`FAIL`)**. When you build
step by step, by hand, with Terraform, or with an AI agent, those need different actions: show the plan
and build it, or stop and look. Checking and planning only read (Describe / List / Get), so they are safe to
hand to an agent, a CI job or a schedule. Building is separate: `apply` runs only a plan that was shown,
with a build identity and a person's yes.

> **Status: AWS only.** This release implements AWS. The expectation file already names the provider
> (`[target] provider = "aws"`, the default), so other clouds can be added without changing its shape.
> GCP, Linode, DigitalOcean and Cloudflare are planned. The architecture has room for them, and
> [PROVIDERS.md](./PROVIDERS.md) is the guide for contributing one. Any provider not implemented yet is
> rejected with exit code 2.

---

## Features

| # | Feature | How |
|---|---------|-----|
| 1 | Lint IAM / SCP policy documents, offline | No AWS account, no dependencies; rules CE001–CE107 below |
| 2 | "This policy set **may** / **may not** do X" | Per-action expectations in `expect.toml`, including *must allow* (CE201 / CE202) |
| 3 | The network as designed, read-only | Per region: VPC by tags + CIDR, subnets, internet gateway, security group ingress **exactly** as expected (per group if you name it; sources may be other groups). Between regions: peering, routes both ways, private hosted zone; or **isolated**: no peering, no route to the other side |
| 4 | `TODO` vs `FAIL` vs `ERROR` | Exit `3` not built yet, `1` differs, `2` could not check (not signed in, no permission); `0` as expected |
| 5 | Machine-readable | `--json` with the tool version; `--junit FILE` for CI |
| 6 | Nothing hard-coded | Regions, CIDRs, tags, account and permissions all come from your expectation file |
| 7 | Refuses the wrong account | `[target] account` stops the check if the credentials point elsewhere |
| 8 | Made for agents | `cloudexpect schema` (JSON Schema of `expect.toml`), `cloudexpect init` (start from an example), refusals that name the missing action and the layer that refused |
| 9 | Builds and tears down too | Networks and machines (with Elastic IPs): `plan` (read-only, priced, refuses CIDRs that overlap) → `apply` (only the plan shown, asks y/N) → `destroy` (only what it built, by tag) |
| 10 | Catches policies that drifted | `perms`: the policy deployed for an identity against your files, and may / may not on the deployed copy |
| 11 | Finds leftovers | `leftovers`: what carries the agreement's tags but isn't described by it |
| 12 | The agreement travels with the results | `[agreement]` (summary, who agreed, when, why) heads every report and the `--json` output |
| 13 | Machines as agreed | `vms`: count, instance type, image (a machine from an older image is `FAIL`), IMDSv2, spread over AZs, EC2 status checks |
| 14 | From outside, per machine | `http`: status, content (the version being rolled out), certificate days left, time; each machine of a `[vms]` group, or `--target` |
| 15 | Load balancers for zero downtime | `lb`: listeners exactly as agreed, healthy targets in enough AZs, every machine a target, and how many can be taken out for an update |
| 16 | Service health on a schedule | `health`: 5xx share, p95 and traffic over the last window, from load balancer metrics and access logs; once for Jenkins / cron, or `--interval 30m` |
| 17 | What it costs while it runs | `cost`: USD/month of everything carrying the agreement's tags (or, without a file, the whole signed-in account, by tag) (machines, volumes, public IPv4, databases, NAT, load balancers) from list prices, against your cap; budget spent, forecast and room left. Free calls only; `--actual` adds what was really spent this month (Cost Explorer, paid, only when asked) |
| 18 | One command for agents and cron | `check`: every read-only section the file has (network, vms, lb, http, cost), one report, one exit code |
| 19 | What is there, in git | `snapshot`: network, machines, addresses, NAT gateways and databases carrying the agreement's tags, as a sorted TOML / JSON file keyed by name; `--diff` names what was added, removed or changed since |

---

## Install

Run it without installing (needs [uv](https://docs.astral.sh/uv/)):

```bash
uvx cloudexpect lint policies/*.json                                     # lint only
uvx --from 'cloudexpect[aws]' cloudexpect network -c expect.toml         # AWS checks need boto3
```

Or install it as a command:

```bash
uv tool install 'cloudexpect[aws]'      # or: pip install 'cloudexpect[aws]'
cloudexpect --version
```

`cloudexpect` alone has no dependencies (lint). The `[aws]` extra adds boto3 for the AWS checks, which
use your usual AWS credentials (`--profile`, `AWS_PROFILE`, SSO and so on). Use a **read-only** identity for
`network` and `plan`, and a separate build identity only for `apply` / `destroy`.

### Sign in to AWS (profiles)

cloudexpect uses the same profiles as the AWS CLI. `cloudexpect -h` lists the ones on your machine.

**With IAM Identity Center (SSO), recommended.** Needs the AWS CLI v2. Ask your AWS admin for the start
URL, its region, the account and a read-only permission set (e.g. AWS's `ReadOnlyAccess`).

```bash
aws configure sso
#   SSO session name (Recommended): my-org
#   SSO start URL [None]: https://my-org.awsapps.com/start
#   SSO region [None]: us-east-1
#   SSO registration scopes [sso:account:access]:        (Enter)
#   -> a browser opens: sign in and allow
#   -> pick the account and the role (permission set) from the lists
#   Default client Region [None]: ap-northeast-1
#   CLI default output format [None]: json
#   Profile name [ReadOnlyAccess-111111111111]: demo-readonly

aws sts get-caller-identity --profile demo-readonly     # which account and role this profile is
cloudexpect cost --profile demo-readonly                # use it (or: cloudexpect --profile demo-readonly cost)
```

It writes `~/.aws/config` like this; you can also write it by hand, e.g. a second profile for building
that shares the same sign-in:

```ini
[sso-session my-org]
sso_start_url = https://my-org.awsapps.com/start
sso_region = us-east-1
sso_registration_scopes = sso:account:access

# check, plan, cost: read-only
[profile demo-readonly]
sso_session = my-org
sso_account_id = 111111111111
sso_role_name = ReadOnlyAccess
region = ap-northeast-1

# apply / destroy only
[profile demo-build]
sso_session = my-org
sso_account_id = 111111111111
sso_role_name = NetworkBuilder
region = ap-northeast-1
```

The sign-in lasts hours (set by the admin). When it runs out, cloudexpect says so (exit 2):

```bash
aws sso login --profile demo-readonly        # or --use-device-code on a machine without a browser
export AWS_PROFILE=demo-readonly             # optional: then --profile can be left out in this shell
```

**In CI** there's usually no profile: give the job a role (EC2 instance profile, ECS task role, GitHub
Actions OIDC, Jenkins credentials) and leave out `--profile`; cloudexpect takes the environment's
credentials.

**Access keys** (`aws configure --profile NAME`, saved in `~/.aws/credentials`) work too, but they don't
expire: use them only where nothing else works, and only for a read-only user.

---

## Usage

### 1. Lint policies (offline)

```bash
cloudexpect lint policies/*.json [--known-key KEY] [--ignore RULE[:GLOB]] [--json]
```

| Rule | Finding | |
|------|---------|---|
| CE101 | Condition key does not exist, e.g. `ec2:DryRun`: a dry run is authorized exactly like the real call, so "allow only the dry run" cannot be written | FAIL |
| CE102 | Several keys in one `Null` block of a Deny: they are ANDed, so it denies only when **all** are missing. Write one statement per required tag | FAIL |
| CE103 | Malformed action | FAIL |
| CE104 | A Deny by `aws:RequestedRegion` that also blocks global services (IAM, STS, Route 53, billing). Exempt them with `NotAction` | WARN |
| CE105 | Allow `*` on `*` without a condition | WARN |
| CE106 / CE107 / CE001 | Duplicate Sid, Effect neither Allow nor Deny, not a policy document | WARN / FAIL |

Condition keys are checked against a bundled list for `aws`, `ec2`, `iam`, `sts`, `ssm`, `s3` and `route53`.
If AWS adds a key before this list does, pass `--known-key` or list it under `[lint] known_condition_keys`.
For the authoritative grammar check, also run IAM Access Analyzer `ValidatePolicy`.

### 2. Expect what a policy set may and may not do

```toml
[permissions.readonly]
files = ["policies/readonly.json"]       # relative to the expectation file
allow = ["ec2:DescribeVpcAttribute", "ec2:DescribeVolumes"]
deny  = ["ec2:CreateVpc", "ec2:RunInstances"]
```

```bash
cloudexpect lint -c expect.toml
```

```
== permissions.readonly
[FAIL] may ec2:DescribeVpcAttribute: no Allow statement covers it
[PASS] may not ec2:CreateVpc: no Allow statement covers it
```

A classic: a read-only set that lists `Describe` actions one by one works until Terraform plans against
an existing VPC, which needs `ec2:DescribeVpcAttribute`. `ec2:Describe*` doesn't break that way.

Expectations are evaluated per action. Resources and conditions are not evaluated: an Allow with a
condition counts as allowed, and a Deny with a condition is not counted as a deny.

### 3. Check the network (AWS, read-only)

```bash
cloudexpect network -c expect.toml [--profile my-readonly] [--json]
```

```
== site a (ap-southeast-5)
[PASS] VPC vpc-0123… (10.100.0.0/16)
[PASS] 2 subnets
[PASS] internet gateway igw-0456…
[FAIL] security group admits more than expected
       tcp port 22 from 0.0.0.0/0

== peering a <-> b
[PASS] peering pcx-0789… active
[PASS] routes 10.101.0.0/16 through pcx-0789…

Result: differs from what is expected (5 PASS, 1 FAIL)
```

Routes are checked in every route table in use, including the main table when a subnet falls back to it.

**Security groups by name.** A source can be another security group of the same VPC (`"@sg:NAME"`), and
`sg = "NAME"` pins a rule to one group, so each group is checked exactly. NAME is the group name or its
`Name` tag. A typical web + database pair:

```toml
ingress = [ { proto = "tcp", port = 443,  from = "203.0.113.0/24",            sg = "web" },
            { proto = "tcp", port = 3306, from = ["203.0.113.0/24", "@sg:web"], sg = "db" } ]
```

These are checked only: `plan`, `apply` and `export terraform` refuse them (they build one group per site
from CIDRs), so build such groups with your IaC.

**Isolated sites.** For sites that must never reach each other (e.g. two copies of an environment kept
apart), say so instead of leaving it implicit:

```toml
[[network.isolated]]
between = ["a", "b"]
```

```
== isolated a / b
[FAIL] a and b are not isolated
       a: route 10.0.0.0/8 via tgw-0abc… in rtb-0123… reaches b (10.101.0.0/16)
```

Any peering between the two VPCs (active or pending) is FAIL, and so is any route in either VPC toward the
other's CIDR, through anything: peering, transit gateway, an appliance. A default route to the internet
gateway or a NAT gateway doesn't count. A pair can't be both peered and isolated.

### 4. Plan, apply and destroy (networks and machines)

Supervising comes first; cloudexpect can also build what was agreed, and take it away again:

```bash
cloudexpect plan -c expect.toml --profile my-readonly --out plan.json   # read-only: what would make it match
cloudexpect apply plan.json --profile my-build                          # asks y/N, builds, then checks (exit 0 = done)
cloudexpect destroy -c expect.toml --profile my-build                   # asks y/N, deletes only what it built
```

- **Builds per site:** VPC, subnets (`/24`s carved from the site CIDR, spread over availability zones),
  internet gateway, a route table with the default route, a security group with exactly the agreed
  ingress (extra rules are revoked).
- **Machines** (`[vms.NAME]` with `build = true`, see below): `count` machines named `<Project>-<group>-<n>`,
  round-robin over the site's subnets, with the site's security group, IMDSv2 as agreed and an encrypted gp3
  root volume; an Elastic IP each with `public = "elastic"`.
- **Between sites:** VPC peering (created and accepted, active before routes are added), a route to the
  other site in each route table, and a private hosted zone attached to both VPCs. `destroy` removes the
  zone and the peering first.
- **Apply runs only the plan that was shown.** It refuses if the expectation file or the cloud changed
  since. Plan again, look, apply.
- **Ownership by tags, no state file.** Everything carries your `[target] tags` plus `ManagedBy=cloudexpect`.
  Only such resources are changed or deleted. Something of the agreement that exists but isn't
  cloudexpect's (e.g. built with Terraform) is a conflict: reported, never touched.
- **A person says yes.** Without a terminal it does nothing unless `--yes` is given. An agent passes
  `--yes` only after the user agreed to that plan.
- A run stopped halfway is resumed by planning and applying again; `destroy` removes what was built so far.
- **Cost:** `plan` shows an estimate from AWS list prices. Most network resources have no hourly charge;
  a private zone is about USD 0.50/month; machines are priced from the Pricing API (type, root volume, a
  public IPv4 each). Usage-based charges (data transfer, DNS queries) are named, not guessed. With
  `[target] max_monthly_usd`, a plan above the cap is refused, so there is nothing to apply; so is a machine
  type without a list price.
- **CIDRs:** sites of one agreement may not overlap (unless declared in `[[network.isolated]]`), and `plan`
  refuses a new site whose range overlaps a VPC already in its region, naming it: such networks can never be
  peered or routed to each other. Once built, an overlap that appears later is a WARN.

**Machines.** Add `build = true` to a `[vms.*]` group; `type` and `image` are then required:

```toml
[vms.web]
site    = "a"
count   = 2
type    = "t4g.small"
image   = { ssm = "/aws/service/debian/release/12/latest/arm64" }   # resolved when planning
build   = true
public  = "elastic"        # "none" (default) | "auto" (AWS's, changes on stop) | "elastic" (one each)
profile = "web-role"       # optional: an existing instance profile; cloudexpect never creates IAM
disk_gb = 20               # optional: root volume size (default: the image's)
# key   = "my-key"         # optional: an existing key pair (default none: reach them through SSM)
```

- `plan` launches what is missing, terminates machines beyond `count` (the highest numbers), starts stopped
  ones, and releases Elastic IPs of machines that are gone. A machine that differs from the agreement (type,
  image) is a WARN, not replaced: replacing a machine is your decision (destroy it, then apply).
- A machine carrying the group's tags that cloudexpect didn't launch is a conflict, never touched.
- After apply, `vms` runs too: status checks take a few minutes, so right after a launch it's TODO.
- `destroy` terminates the machines first (and waits), releases the addresses, then removes the network.
- `export terraform` refuses groups with `build = true`; software stays with your deployment flow.

### 5. Hand it over to Terraform

```bash
cloudexpect export terraform -c expect.toml --out terraform/
cd terraform && terraform init && terraform plan
```

This writes the same network `apply` would build as Terraform (AWS provider): one provider per region,
the subnets spread over availability zones, and the security group rules, peering, routes and private zone
from the agreement. It's for when a design outgrows what cloudexpect builds. It's one-way: what Terraform
builds is tagged `ManagedBy=terraform`, so cloudexpect's apply and destroy never touch it, and
`cloudexpect network` still checks it. Checked with `terraform fmt -check` and `validate`; a read-only
`terraform plan` lists the same resources as `cloudexpect plan`.

### 6. The expectation file

Start from an example, or give an agent the schema first:

```bash
cloudexpect init --out expect.toml                  # --list for the examples
cloudexpect init --out expect.toml --agent all      # + the rules for an AI agent (see below)
cloudexpect schema > expect.schema.json
```

`--agent claude` writes a Claude Code skill (`.claude/skills/cloudexpect/SKILL.md`). `--agent agents-md`
adds a section to `AGENTS.md`, which other agents read; an existing file is kept, and the section goes
between markers. `--agent all` does both. The rules:
- learn the format from `cloudexpect schema`;
- agree on the design with the user before writing it, and keep `[agreement]` true;
- check with a read-only identity only;
- report TODO / FAIL / ERROR as they are;
- never fix drift silently;
- to build: plan, show it, wait for the user's yes to that plan, then apply;
- never pass `--yes` without the user's agreement in the conversation.

An existing `expect.toml` or skill is kept unless `--force`.


```toml
[agreement]                              # optional: the conclusion this file records
summary   = "Two regions joined by peering; nothing open to the internet"
agreed_by = ["Pat", "an AI agent"]
date      = 2026-12-08
reason    = "Rehearse the network before production"

[target]
provider = "aws"                         # default; only "aws" is implemented so far
account  = "111111111111"                # refuse to check any other account
tags     = { Project = "demo", Env = "lab" }
regions  = ["ap-southeast-5", "ap-northeast-3"]   # optional: sites only in these regions
expires  = 2026-12-31                    # optional: ExpiresAt on what apply builds; warnings after it
max_monthly_usd = 5                      # optional: plan refuses when its estimate is above this

[network.sites.a]
region  = "ap-southeast-5"
cidr    = "10.100.0.0/16"
subnets = 2
ingress = [ { proto = "icmp", from = "@sites" },          # @sites = the CIDRs of all sites
            { proto = "tcp", port = 22, from = "@sites" } ]

[network.sites.b]
region  = "ap-northeast-3"
cidr    = "10.101.0.0/16"
subnets = 2
ingress = [ { proto = "icmp", from = "@sites" }, { proto = "tcp", port = 22, from = "@sites" } ]

[network.peering]
between      = ["a", "b"]
private_zone = "lab.internal"

[lint]
known_condition_keys = []                # keys AWS added after this release
ignore = ["CE105:policies/full-access.json"]   # a rule, or rule:glob relative to this file
```

A file named by several permission sets is linted once. To check an SCP the way AWS applies it, list it
together with a file holding AWS's default `FullAWSAccess` SCP (allow `*`), and ignore CE105 for that file.

A complete example: [`examples/`](./examples).

### 7. Is the deployed policy the one in your files? (read-only)

```bash
cloudexpect perms -c expect.toml --as readonly=my-readonly --as build=my-build
```

For each `[permissions.NAME]`, as the identity of the given profile (an assumed role, e.g. an IAM Identity
Center permission set):
- **Drift:** the role's deployed inline policy against the `files`, statement by statement (by Sid).
  Missing, extra and changed statements are reported, with the actions added or removed. This catches a
  policy pasted into a console that is older than its file.
- **Live may / may not:** `allow` and `deny` evaluated against the **deployed** statements (inline and
  attached managed policies), where `lint -c` evaluates the files.

It needs, on the identity's own role: `iam:ListRolePolicies`, `iam:GetRolePolicy` and
`iam:ListAttachedRolePolicies` (plus `iam:GetPolicy` and `iam:GetPolicyVersion` if managed policies are
attached). Without them it says which action was refused.

### 8. Leftovers (read-only)

```bash
cloudexpect leftovers -c expect.toml --profile my-readonly
```

Anything carrying the agreement's tags that the agreement doesn't describe, per region:
- **A network resource outside the agreed VPCs** (a stray VPC, security group, subnet, peering) is a
  `FAIL`. It shouldn't be there.
- **Anything else tagged** (instances, volumes, addresses, NAT gateways ...) is a `WARN`: not described,
  and it may cost money.

It needs `tag:GetResources` (the Resource Groups Tagging API), which only sees resources that carry tags.

### 8b. Machines (read-only)

cloudexpect doesn't launch machines; it checks the ones your launch template, image pipeline or IaC
started:

```toml
[vms.web]
site = "a"                              # a site of [network.sites]: machines inside its VPC
count = 2                               # running machines expected
type = "t4g.small"
image = { name = "web-*", owner = "self" }   # the newest match; or { id = "ami-..." }, { ssm = "/path" }
min_azs = 2                             # zero-downtime updates need two AZs at least
min_healthy = 1                         # default: count
# imdsv2 = true (default)  select = { Role = "web" } (default: Role = <group name>)
```

```bash
cloudexpect vms -c expect.toml --profile my-readonly
```

| Result | When |
| --- | --- |
| `TODO` | no machines yet; a machine still starting; no image matches the name yet |
| `FAIL` | running count differs (stopped ones are named); another type; **another image**: after a new image, the machines a rolling update hasn't replaced yet; IMDSv1 allowed; fewer AZs than `min_azs`; fewer healthy than `min_healthy` |
| `WARN` | two or more machines, all in one AZ, without `min_azs` |

With `image = { name = ... }`, publishing a newer image makes the running machines `FAIL` until they're
replaced. That's the point for golden images; pin `id` if you don't want it. `leftovers` doesn't list the
machines `[vms.*]` describes.

Needs `ec2:DescribeInstances`, `ec2:DescribeInstanceStatus`, and `ec2:DescribeImages` (`name`) or
`ssm:GetParameter` (`ssm`).

#### On each machine (`vms --probe`, opt-in)

```toml
[vms.web.probe]
packages = { nginx = "1.24*", my-app = "2.3.1" }    # deb (or rpm) version; * matches anything
services = ["nginx", "php8.4-fpm"]                  # must be active
git = [ { path = "/srv/app", branch = "main", commit = "abc1234" } ]   # and no local edits (clean = true)
```

```bash
cloudexpect vms -c expect.toml --probe --profile my-ssm-profile
```

- **How it reads:** through SSM Run Command (`AWS-RunShellScript`). The commands are fixed in
  cloudexpect: `dpkg-query -W` (or `rpm -q`), `systemctl is-active`, `git rev-parse` /
  `git status --porcelain`. The file only names packages, services and paths, which are refused unless
  they're plain names (no `;`, `$()`, spaces in names, `..`) and quoted as well.
- **Results, per machine:**
  - another package version (a machine the deploy missed), a service that isn't active, or a checkout on
    another branch / commit or with local edits → `FAIL`;
  - a machine SSM can't reach → `ERROR`.
- **Opt-in:** `ssm:SendCommand` can run any command, so `--probe` is off by default and its identity is
  your choice.

### 8b2. Load balancers (`lb`, read-only)

```toml
[lb.web]
site = "a"
name = "web-alb"              # its name in AWS
scheme = "internet-facing"
listeners = [443]             # exactly these ports
vms = "web"                   # every running machine of [vms.web] must be a target
min_healthy = 1               # default: the group's count
min_azs = 2
```

```bash
cloudexpect lb -c expect.toml --profile my-readonly
```

- **PASS** says how many targets can be taken out at a time: `2 healthy target(s) in 2 AZ(s), need 1;
  1 can be taken out at a time for an update`. Zero means an update interrupts the service.
- **FAIL:**
  - a listener on another port;
  - fewer healthy targets than `min_healthy`;
  - healthy targets in fewer AZs than `min_azs`;
  - a running machine of the group that isn't a target (forgotten after an update);
  - another scheme or type, or the load balancer in another VPC.
- **TODO:** not created yet, still provisioning, or targets still in `initial`.
- **WARN:** targets outside the group.
- **Needs:**
  - `elasticloadbalancing:DescribeLoadBalancers`, `DescribeListeners`, `DescribeTargetGroups`,
    `DescribeTargetHealth`;
  - `ec2:DescribeInstances`.

### 8c. From outside (`http`)

```toml
[[http]]
name = "home"
url = "https://www.example.com/health"
status = 200                            # or a list, e.g. [301, 302]: redirects are not followed
contains = "version 1.2.3"              # the version being rolled out
not_contains = ["Fatal error"]
cert_days = 14                          # FAIL when the certificate expires sooner
max_ms = 2000
vms = "web"                             # optional: ask each running machine of [vms.web] directly
# timeout = 10, headers = { ... }, ca = "internal-ca.pem" (relative to this file)
```

```bash
cloudexpect http -c expect.toml                             # as the users see it
cloudexpect http -c expect.toml --target 10.0.1.12          # one machine, same Host and TLS name
cloudexpect http -c expect.toml --only home --profile ro    # `vms = ...` needs a read-only profile
```

- **What fails:** unreachable, a wrong status, missing or forbidden text, an untrusted certificate or one
  expiring within `cert_days`, or slower than `max_ms`. All are `FAIL`, because that's what a user from
  here gets. Run it from where the users (or your deployment) are; per machine needs a path to the
  private IPs (e.g. a CI agent inside the VPC).
- **Rolling update gate:**
  1. take one machine out (load balancer);
  2. update it;
  3. `cloudexpect http --target <it>` must exit 0;
  4. put it back;
  5. repeat for the next machine.

  Afterwards `cloudexpect http` with `vms = ...` shows every machine at once.
- **What it sends:** one GET per URL and address, standard library only.

#### Reaching the load balancer and the machines behind it

```bash
# 1. The load balancer: AWS gives it a DNS name, not a fixed IP (its IPs change).
aws elbv2 describe-load-balancers --names web-alb --query 'LoadBalancers[0].[DNSName,Scheme]' --output text

#    Before the domain points at it: ask the load balancer, as www.example.com (same Host and TLS name).
cloudexpect http -c expect.toml --target web-alb-123.ap-northeast-3.elb.amazonaws.com

# 2. The machines behind it: their IDs and health, then their private IPs.
aws elbv2 describe-target-health --target-group-arn "$TG" \
  --query 'TargetHealthDescriptions[].[Target.Id,Target.Port,TargetHealth.State]' --output table
aws ec2 describe-instances --instance-ids i-0abc i-0def \
  --query 'Reservations[].Instances[].[InstanceId,PrivateIpAddress,Placement.AvailabilityZone]' --output table

#    From inside the VPC (a CI agent there): every machine of [vms.web] at once, or one.
cloudexpect http -c expect.toml --profile my-readonly        # with vms = "web" in [[http]]
cloudexpect http -c expect.toml --target 10.0.1.12

#    From a laptop: private IPs aren't reachable, so forward a port through SSM (no public IP, no SSH)
aws ssm start-session --target i-0abc --document-name AWS-StartPortForwardingSession \
  --parameters 'portNumber=80,localPortNumber=8081'
#    and, in another terminal, ask that machine as www.example.com:
cloudexpect http -c expect.toml --target 127.0.0.1:8081
```

An internal load balancer (`scheme = "internal"`) is only reachable from inside the VPC too, either from
a runner there or through a port forward to a machine that can reach it.

### 8d. Service health (`health`), every 30 minutes

```toml
[health.web]
window = "30m"                                   # look back this long
lb = "web"                                       # CloudWatch metrics of [lb.web] (application load balancer)
access_log = { vms = "web", path = "/var/log/nginx/access.log" }   # and/or each machine's log, via SSM
max_5xx_percent = 1                              # FAIL above it
max_p95_ms = 1500                                # FAIL above it (lb only)
min_requests = 1                                 # fewer: WARN (no traffic?)
```

```bash
cloudexpect health -c expect.toml --profile my-readonly            # once: for Jenkins / cron
cloudexpect health -c expect.toml --interval 30m                   # by hand: again every 30 minutes, Ctrl-C stops
cloudexpect health -c expect.toml --interval 5m --times 6 --json   # one JSON line per run
```

- **From the load balancer** (CloudWatch): requests, 5xx from the targets and from the load balancer
  itself, and the 95th percentile response time.
- **From each machine's access log** (combined format: nginx, Apache): requests and 5xx in the window,
  counted on the machine by a fixed read-only script (python3), through SSM. One bad machine is named on
  its own.
- **Every report starts with `Checked: <time>`** (and `checked_at` in `--json`, `timestamp` in
  `--junit`), so a log of runs reads as a timeline.

**On a schedule: Jenkins or cron, not `--interval`.** They survive a logout or a reboot, keep each run's
log, and alert.

```groovy
// Jenkins: every 30 minutes; the build history is the health history
pipeline {
  agent any
  triggers { cron('H/30 * * * *') }
  stages {
    stage('Health') {
      steps {
        script {
          def rc = sh(returnStatus: true,
                      script: 'cloudexpect health -c expect.toml --profile ops-readonly --junit health.xml')
          junit allowEmptyResults: true, testResults: 'health.xml'   // per check and machine
          if (rc == 1 || rc == 3) { currentBuild.result = 'UNSTABLE' }  // FAIL / TODO
          if (rc == 2) { error('health could not be checked') }         // ERROR: sign-in, permission
        }
      }
    }
  }
}
```

```cron
# crontab: one JSON line per run, appended; grep / jq read it as a timeline
*/30 * * * * cd /srv/ops && cloudexpect health -c expect.toml --profile ops-readonly --json >> /var/log/cloudexpect-health.jsonl 2>&1
```

Needs `cloudwatch:GetMetricData` and `elasticloadbalancing:DescribeLoadBalancers` (lb), and
`ssm:SendCommand` + `ssm:GetCommandInvocation` (access_log).

### 8e. What it costs (`cost`), and everything at once (`check`)

```bash
cloudexpect cost  -c expect.toml --profile my-readonly
cloudexpect check -c expect.toml --profile my-readonly --junit cloudexpect.xml
```

```toml
[target]
max_monthly_usd = 120          # cost FAILs when what runs costs more (plan already refuses above it)

[cost]
budget       = "*"             # optional: AWS Budgets, "*" = every cost budget, or one name
warn_percent = 80              # WARN from this share of a budget
# load_balancers = true        # count them too (needs elasticloadbalancing read; on with [lb.*])
```

```
== region ap-northeast-3
[PASS] 1 × t4g.small running: USD 15.91/month
[PASS] 20 GiB gp3 volumes: USD 1.92/month
[PASS] database demo-db: db.t4g.micro mysql: USD 18.25/month
[PASS] 2 public IPv4 address(es): USD 7.30/month

== agreement
[PASS] USD 46.14/month while running (AWS list prices (on demand) from the Pricing API; ...), cap USD 120

== budgets
[WARN] monthly: USD 83.10 of 100.00 spent (83 %), room USD 16.90; forecast USD 97.40
```

- Counted: everything carrying the agreement's tags in its regions, plus the volumes of its machines.
  Stopped machines cost only their volumes. Each public IPv4 address counts, attached or not (a public
  database has one too).
- Not counted: data transfer, requests, load balancer capacity units, snapshots. They depend on traffic;
  the report says so instead of guessing. A type without a list price is a WARN, and the total is then a
  lower bound.
- Calls: Pricing (`pricing:GetProducts`) and Budgets (`budgets:ViewBudget`) are free, so `cost` is safe on a
  schedule. Cost Explorer charges per request: only `--actual` calls it (below).
- Budgets are read in the checked account. In an organization the budget often lives in the management
  account instead; then leave out `[cost] budget` and check it there.

Without a file, `cost` counts the signed-in account: every enabled region, everything in it, and every
cost budget of the account. It only reports (exit 0) unless you give it a cap.

```bash
cloudexpect cost --profile my-readonly                          # the whole account
cloudexpect cost --profile my-readonly --by Project             # subtotals per Project value
cloudexpect cost --profile my-readonly --tag Project=demo --region ap-northeast-1 --region us-west-2
cloudexpect cost --profile my-readonly --max-monthly-usd 300    # FAIL above it
```

A region that isn't enabled in the account holds nothing: it's named once and the total stays complete.
A region the identity may not read (an SCP, the policy) is a WARN, and the total says it's incomplete.

**What was really spent** (`--actual`, with or without `-c`): this month so far, by service, and the
forecast for the month, from Cost Explorer. It includes what list prices leave out (traffic, DNS, tax) and
what isn't tagged. Each request costs USD 0.01 (2–3 per run, the report counts them), so it runs only when
you ask, never on a schedule. Needs `ce:GetCostAndUsage` and `ce:GetCostForecast`.

```
$ cloudexpect cost --profile my-readonly --actual --by Project
== actual
[PASS] account 111111111111, Mar 1–10 (UTC): USD 15.50 spent
       Amazon EC2: 10.00; Amazon RDS: 5.50
[PASS] Project=demo: USD 12.00
[PASS] (no Project): USD 3.50
[PASS] forecast for March 2026: USD 65.50
[PASS] Cost Explorer: 3 request(s), USD 0.01 each
```

- With `-c` / `--tag`, only what carries the tags. Cost Explorer sees a tag only after it's activated as a
  cost allocation tag (Billing, in the management account of an organization), and only from then on;
  nothing tagged is a WARN saying so.
- Only the signed-in account, even from an organization's management account.
- A forecast above the cap (`max_monthly_usd` / `--max-monthly-usd`) is a WARN. A new account has no
  forecast yet: WARN.

```
== identity
[PASS] account 111111111111 as arn:aws:sts::111111111111:assumed-role/readonly/me: everything in 17 region(s)

== regions
[WARN] 15 region(s) not read: cannot list machines: ec2:DescribeInstances refused (an SCP denies it)

== total
[PASS] Project=demo: USD 88.38/month
[PASS] (no Project): USD 3.65/month
[PASS] USD 92.03/month while running (...); incomplete: 15 region(s) not read (...)
```

- The report starts with the account and identity, so you can see what was counted.
- Which account: `--profile NAME`, or `AWS_PROFILE`, or the environment's credentials (a CI role). With none
  of these it doesn't guess: the ERROR lists the profiles in `~/.aws/config`, or, when there are none, says
  how to make one (`aws configure sso`, preferably with a read-only role).
- A region the identity may not read (an SCP that limits regions, a region not enabled) is a WARN and left
  out; the total then says it's incomplete. A region you name with `--region` must be readable, or it's an
  ERROR. If the account may not even list its regions, every region AWS has is tried: name them to be fast.
- A public database's address is counted once, with the database (AWS also lists it as an address).
- `--by TAG` works with `-c` too. `--tag`, `--region`, `--max-monthly-usd` and `--load-balancers` are only
  for the no-file mode; with `-c` the file says what to count.

`check` runs `network`, `vms`, `lb`, `http` and `cost` (when there's a cap or `[cost] budget`), whichever
the file has, and exits with the worst result. It never runs anything that changes the cloud, nor `--probe`
or `health` (they run commands on the machines).

### 8f. What is there, as a file for git (`snapshot`)

```bash
cloudexpect snapshot -c expect.toml --profile my-readonly --out state/cloud.toml    # write it
git add state/cloud.toml && git commit -m "cloud as of today"
cloudexpect snapshot -c expect.toml --profile my-readonly --diff state/cloud.toml   # what changed since (exit 1)
cloudexpect snapshot -c expect.toml --profile my-readonly --diff state/cloud.toml --out state/cloud.toml  # and update
cloudexpect snapshot --tag Project=demo --region ap-northeast-1 --out cloud.json     # without a file
```

```toml
[regions.ap-northeast-1.security_groups.web]
egress = ["all to 0.0.0.0/0"]
group_name = "demo-web"
id = "sg-0123456789abcdef0"
ingress = ["tcp 443 from 203.0.113.10/32"]
vpc = "demo"
tags = { Env = "lab", Name = "web", Project = "demo" }

[regions.ap-northeast-1.machines.demo-web-1]
disks = ["/dev/sda1: 20 GiB gp3 encrypted"]
image = "ami-0123456789abcdef0"
type = "t4g.small"
...
```

```
== region ap-northeast-1
[FAIL] changed: machines.demo-web-1.type
       t4g.small -> t4g.medium
[FAIL] changed: security_groups.web.ingress
       + tcp 22 from 0.0.0.0/0
```

- What's in it: VPCs, subnets, internet gateways, route tables, security groups (one line per rule; a rule
  from another group reads `@sg:NAME`), peerings, machines (type, image, subnet, IMDSv2, role, disks),
  public addresses, NAT gateways, databases. Everything carrying the agreement's tags in its regions.
- Keyed by the `Name` tag (a group without one: its group name; two with the same name: their ids), and
  references use those keys, so a rebuild of the same design differs only in the `id` lines.
- Left out: what changes by itself (launch times, a machine's public IP without an Elastic IP), AWS's own
  `aws:` tags, and AWS's defaults (default VPCs, `default` security groups) unless `--include-defaults`.
- If anything can't be read, nothing is written or compared (exit 2): a partial snapshot would show false
  changes.
- `snapshot` describes what *is*; `expect.toml` says what *should be*. Use `check` for the second, and the
  snapshot to see what moved between two days, or before and after an agent's change.

### 9. In CI (Jenkins, GitLab, GitHub)

Every command that reports results takes `--junit FILE`: one test case per result. FAIL is a failure,
ERROR an error, TODO skipped, and WARN passes with its text. CI shows it as test results, with trends.

```groovy
pipeline {
  agent { docker { image 'python:3.12-slim' } }
  stages {
    stage('Install') { steps { sh 'pip install "cloudexpect[aws]==<version>"' } }      // pin it
    stage('Check') {
      steps {
        withAWS(role: 'cloudexpect-readonly', roleAccount: '111111111111') {           // read-only role
          script {
            def rc = sh(returnStatus: true, script: 'cloudexpect network -c expect.toml --junit check.xml')
            junit 'check.xml'
            if (rc == 1) error('differs from the agreement')
            if (rc == 2) error('could not check (sign-in, permission)')
            if (rc == 3) unstable('not built yet')
          }
        }
      }
    }
    stage('Plan')    { steps { withAWS(role: 'cloudexpect-readonly', roleAccount: '111111111111') {
                         sh 'cloudexpect plan -c expect.toml --out plan.json || test $? -eq 3' } } }
    stage('Approve') { steps { input message: 'Apply this plan?', submitter: 'infra-admins' } }  // the person's yes
    stage('Apply')   { steps { withAWS(role: 'cloudexpect-build', roleAccount: '111111111111') {
                         sh 'cloudexpect apply plan.json --yes' } } }   // refuses if anything changed since the plan
  }
}
```

CI can't sign in through a browser: use a role (an instance role, or the AWS Steps / Credentials plugins).
Use a read-only role for checks, and a build role only in the Apply stage. A scheduled job
(`cron('H */6 * * *')`) running `network`, `leftovers` and `perms` supervises drift between deployments.

### 10. In scripts and agents

```bash
cloudexpect network -c expect.toml; case $? in
  0) echo "as designed" ;;
  3) terraform plan ;;                   # not built yet: show what would be created
  *) exit 1 ;;                           # differs, or could not check
esac
```

| Exit | Meaning |
|------|---------|
| `0` | everything as expected |
| `3` | something is not there yet (`TODO`) |
| `1` | something differs from what is expected (`FAIL`) |
| `2` | could not check (`ERROR`: not signed in, no permission, bad expectation file) |

A refusal says what was refused and by which layer, and identical ones are merged:

```
[ERROR] cannot list hosted zones by VPC: route53:ListHostedZonesByVPC refused (the identity's policy doesn't allow it) (×2)
        Add the action to the identity's policy. If your policy file already has it, the deployed copy is older than the file: deploy / paste it again.
```

`WARN` never changes the exit code.

---

## Roadmap

**Providers.** AWS is implemented. GCP, Linode, DigitalOcean and Cloudflare have room in the design and
are open for contributions. [PROVIDERS.md](./PROVIDERS.md) has the capability table per provider and the
guide for adding one.

**Done (AWS):**
- **Policies:** lint (IAM / SCP documents), may / may not offline, and the deployed policy against the
  files (`perms`).
- **Network and machines:** check (security groups by name, isolated sites), `plan` with a cost estimate,
  `apply` / `destroy` of networks and machines with Elastic IPs (guard rails: pinned account, allowed
  regions, `ExpiresAt`, monthly cost cap, no overlapping CIDRs), `leftovers`, and `export terraform`.
- **Deployment gates:**
  - `vms` (image, AZ spread, health) with `--probe` (packages, services, git on each machine);
  - `lb` (listeners, healthy targets, how many can go out for an update);
  - `http` (status, content, certificate, per machine);
  - `health` (5xx share, p95, traffic, from load balancer metrics and access logs; on a schedule).
- **Running costs:** `cost` (run-rate from list prices against the cap, AWS Budgets room), free calls only.
- **State in git:** `snapshot` (what is there, as sorted TOML / JSON keyed by name) and `snapshot --diff`.
- **For CI and agents:** `check` (everything at once), `--junit`, `--json`, timestamped reports, `schema`,
  `init --agent`, and refusals that name the action and the layer.

**Not yet:**

| | |
|------|-----|
| `plan` marks steps that may interrupt traffic, and checks ahead that the policies allow the machines | ⬜ |
| Separating the AWS adapter from the shared rules (the start for a second provider; see PROVIDERS.md) | ⬜ |
| An MCP server: schema / check / plan, with apply behind a confirmation | ⬜ |
| `snapshot --draft-expect`: a starting expectation file from what is there (to recover or adopt) | ⬜ |
| Build databases (destroy deletes the data only with `--delete-data`), NAT gateways, load balancers | ⬜ |
| Guard rails for agents: apply only a plan a person approved (signed), a Claude Code hook | ⬜ |
| Recovery readiness: backups and images recent enough to get back | ⬜ |
| Databases (read-only), public DNS delegation, certificate issuer | ⬜ |
| Partitions `aws-cn`, `aws-us-gov` | ⬜ |

cloudexpect doesn't deploy software. Your deployment flow does, and cloudexpect checks each step against
the agreement. What stays shared across providers: the shape of the expectation file,
`PASS / TODO / FAIL / ERROR`, exit codes, `--json` and `--junit`.

---

What changed in each release: [CHANGELOG.md](./CHANGELOG.md).

## Develop

```bash
uv run --group dev pytest -q --cov          # unit, component and CLI tests; no account, no cost
uv run --group dev python dev/mutate.py     # each safety rule broken on purpose must fail a test
```

How the tests are built, and what a new feature needs: [TESTING.md](./TESTING.md).

## License

[MIT](./LICENSE)
