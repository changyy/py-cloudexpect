# Changelog

## 1.20261212.1005445

- `plan` / `apply` / `destroy` build machines too: a `[vms.*]` group with `build = true` (`type` and `image`
  required) gets `count` machines named `<Project>-<group>-<n>`, round-robin over the site's subnets, with the
  site's security group, IMDSv2 as agreed and an encrypted gp3 root volume. Options: `public = "none" | "auto"
  | "elastic"` (one Elastic IP each), `profile` (an existing instance profile; IAM is never created),
  `disk_gb`, `key`. Missing machines are launched, extra ones terminated, stopped ones started; a machine that
  differs is a WARN, not replaced; one that isn't cloudexpect's is a conflict. `destroy` terminates the
  machines (and waits), releases the addresses, then removes the network. After apply, `vms` checks them.
- `plan` prices machines from the Pricing API (type, root volume, public IPv4). With a cap, a type without a
  list price is refused.
- CIDRs: sites of one agreement may not overlap unless they're `[[network.isolated]]`; `plan` refuses a new site
  whose range overlaps a VPC already in its region and names that VPC (a WARN once the site is built).
- `export terraform` refuses `[vms.*]` groups with `build = true` instead of leaving them out.

## 1.20261211.1224250

- `cloudexpect cost --actual` (with or without `-c`): what was really spent this month so far, by service
  (and `--by TAG`), and the forecast for the month, from Cost Explorer; a forecast above the cap is a WARN.
  Cost Explorer charges USD 0.01 per request, so it's called only with `--actual`, and the report counts the
  requests. Only the signed-in account; a tag not activated for billing is a WARN saying so.
- `cost` without `-c`: regions that aren't enabled in the account are named once, not as a WARN, and no longer
  make the total incomplete.
- `--profile` may also come before the command: `cloudexpect --profile NAME cost` (handy when only the
  command changes from run to run). Two different profiles, or a profile for a command that doesn't use AWS, are refused.

## 1.20261211.1215526

- `cloudexpect snapshot -c expect.toml --out state.toml`: what is in the cloud (network, machines, public
  addresses, NAT gateways, databases carrying the agreement's tags) as a sorted TOML or JSON file for git,
  keyed by `Name` tag; volatile values and AWS's defaults left out (`--include-defaults` to keep them).
  `--diff state.toml` names what was added, removed or changed (exit 1). Nothing is written when anything
  couldn't be read. Without `-c`: `--tag KEY=VALUE --region R`.
- `cloudexpect cost -c expect.toml`: what the agreement costs while it runs, read-only.
  - Everything carrying the agreement's tags in its regions: machines (stopped ones cost only their
    volumes), volumes, public IPv4 addresses (attached or not, a public database's too), databases and their
    storage, NAT gateways, and load balancers with `[cost] load_balancers = true` or `[lb.*]`.
  - List prices from the Pricing API (730 hours a month); FAIL above `[target] max_monthly_usd`. A type
    without a list price is a WARN and the total a lower bound. Traffic-based charges are named, not guessed.
  - `[cost] budget = "*"` (or a name): AWS Budgets spent, forecast and the room left; WARN from
    `warn_percent` (80) or a forecast over the limit, FAIL when the limit is reached.
  - Free calls only (Pricing, Budgets); Cost Explorer is never called.
- `cloudexpect cost` without `-c`: the signed-in account, every enabled region (or `--region`), everything
  or only `--tag KEY=VALUE`, subtotals with `--by TAG`, every cost budget of the account. Only reports,
  unless `--max-monthly-usd` is given. Regions the identity may not read are a WARN and the total says
  it's incomplete. A public database's address is counted once.
- `uvx --from <a checkout>` rebuilds when a source file changes (uv `cache-keys`), not only on `pyproject.toml`.
- No `--profile`, no `AWS_PROFILE` and no default credentials: the ERROR lists the profiles configured on
  the machine and says to pick one.
- `cloudexpect -h` starts with the version.
- `cloudexpect` with no command, `-h`, and `-h` of every AWS command end with the AWS profiles configured on
  the machine, where they're read from, `AWS_PROFILE`, and how to sign in (or make one).
- README: "Sign in to AWS (profiles)": `aws configure sso` step by step, the config it writes (a read-only and a
  build profile), CI without a profile. The help shows the same steps.
- AWS calls give up on an unreachable endpoint after seconds (connect timeout 5 s, 3 attempts), not minutes.
- `cloudexpect check -c expect.toml`: every read-only check the file has a section for (network, vms, lb,
  http, cost), one report, one exit code (the worst), `--json` / `--junit` as usual.
- `network`: security groups by name.
  - An ingress source can be another security group of the same VPC: `from = "@sg:web"` (group name or
    `Name` tag, also a group without the agreement's tags).
  - `sg = "db"` pins a rule to one group, so each group is checked exactly; a rule on the wrong group is
    FAIL.
  - A rule from a group shows the group's name in the report.
  - Checked only: `plan`, `apply` and `export terraform` refuse these rules (ERROR / exit 2) instead of
    building something else.
- `network`: `[[network.isolated]] between = ["a", "b"]` for sites that must never reach each other: FAIL
  on any peering between them (active or pending) or any route in either VPC toward the other's CIDR; a
  default route to the internet or NAT gateway doesn't count. A pair can't be both peered and isolated.
- A misspelled `--profile` or missing credentials is now an ERROR (exit 2) with a hint, not a Python
  traceback (exit 1).

## 1.20261209.1104632

- `cloudexpect health -c expect.toml`: service health over the last `window`.
  - `[health.NAME]` reads CloudWatch metrics of an application load balancer (`lb`: requests, 5xx from the
    targets and from the load balancer, p95) and/or each machine's access log through SSM (`access_log`,
    combined format).
  - Checks `max_5xx_percent`, `max_p95_ms` and `min_requests`.
  - Runs once for Jenkins / cron (examples in the README); `--interval 30m [--times N]` repeats it in a
    terminal (`--json`: one line per run).
- Every report carries its time: `Checked:` at the top, `checked_at` in `--json`, `timestamp` in `--junit`.
- PROVIDERS.md, the design for providers other than AWS, as a guide for contributors:
  - layers (adapter → neutral facts → shared rules);
  - capabilities per provider (AWS implemented; GCP, Linode, DigitalOcean and Cloudflare planned);
  - several providers in one agreement;
  - what a provider needs (facts, errors as results, read-only, credentials from the environment, tests).

  A planned provider in `[target] provider` is refused with a pointer to it.
- `cloudexpect vms --probe`: on each running machine, read-only through SSM, `[vms.NAME.probe]` checks
  `packages` (deb or rpm version, `*` allowed), `services` (active) and `git` checkouts (branch, commit, no
  local edits).
  - The commands are fixed in cloudexpect; names and paths from the file must be plain and are quoted.
  - A machine the deploy missed, a stopped service or a hand-edited checkout is FAIL; a machine SSM can't
    reach is ERROR.

## 1.20261209.1085059

- `cloudexpect lb -c expect.toml`: load balancers as agreed, read-only. `[lb.NAME]` gives the site, `name`,
  `type`, `scheme`, exact `listeners`, `vms` (every running machine a target), `target_group`,
  `min_healthy` and `min_azs`. The PASS message says how many targets can be taken out at a time for an
  update.
- `cloudexpect http -c expect.toml [--target ADDR[:PORT]] [--only NAME]`: from outside, per `[[http]]`, it checks
  `status`, `contains` / `not_contains`, `cert_days`, `max_ms` (and `headers`, `ca`, `timeout`).
  - Redirects are not followed.
  - `vms = "web"` asks each running machine of the group at its private IP; `--target ADDR[:PORT]` asks one
    address (a load balancer's DNS name, or `127.0.0.1:8081` through an SSM port forward). Both keep the
    URL's Host and TLS name: the gate of a rolling update.
- Not signed in now says the exact command: `aws sso login --profile <the profile used>`.
- `apply` without a usable plan file is an ERROR (exit 2), not a traceback.

## 1.20261209.1013132

The published build (tag on `3efeb5a`) also contains:
- `cloudexpect vms -c expect.toml`: machines as agreed, read-only. `[vms.NAME]` gives the site, `count`,
  `type`, `image` (`id`, the newest AMI matching a `name`, or an `ssm` parameter), `min_azs`,
  `min_healthy`, `imdsv2` and `select` tags. A machine from another image is FAIL (what a rolling update
  hasn't replaced yet); fewer AZs than `min_azs` is FAIL; machines still starting are TODO.
- `leftovers` no longer lists the machines `[vms.*]` describes.

Everything below was in the release commit itself:


- Guard rails in `[target]`:
  - `regions = [...]`: a site outside these regions is refused when the file is loaded (exit 2).
  - `expires = YYYY-MM-DD`: apply tags everything it builds `ExpiresAt`; after the date, check and plan
    warn (extend it, or destroy).
  - `max_monthly_usd = N`: a plan whose estimate is above N is refused (exit 1, no plan saved).
- `cloudexpect export terraform -c expect.toml [--out DIR]`: the same network as Terraform (AWS provider),
  a one-way hand-over (tagged `ManagedBy=terraform`, so apply / destroy leave it alone, and check still
  checks it). Passes `terraform fmt -check` and `validate`; a read-only `terraform plan` lists the same
  resources as `cloudexpect plan`.
- `--junit FILE` on lint, network, perms, leftovers, plan, apply and destroy: JUnit XML for CI (FAIL →
  failure, ERROR → error, TODO → skipped, WARN → passed with output; the agreement as a property). The
  README has a Jenkins example: read-only role for checks, `input` approval before apply.
- `plan` shows the estimated monthly cost of the agreement from AWS list prices: the fixed part, and
  usage-based charges (data transfer, DNS queries) named, not guessed.
- `cloudexpect leftovers -c expect.toml`: what carries the agreement's tags but isn't described by it (the
  Resource Groups Tagging API, per region). A network resource outside the agreed VPCs is a FAIL; other
  tagged resources (instances, volumes, ...) are WARN. Read-only; needs `tag:GetResources`.
- `cloudexpect perms -c expect.toml --as NAME=PROFILE ...`: for each identity, the role's deployed inline
  policy against `[permissions.NAME] files`. Statements missing, extra or changed are reported by Sid,
  with the actions added or removed. `allow` / `deny` are evaluated against the deployed statements;
  attached managed policies are listed and evaluated. It catches a console copy older than its file.
  Read-only; needs iam:ListRolePolicies / GetRolePolicy / ListAttachedRolePolicies on its own role.

## 1.20261209.1005747

AWS only. For people and AI agents who agree on a cloud design, write it down as `expect.toml`, and want
the cloud supervised against it.

### Supervise (read-only)

- `cloudexpect lint`: offline lint of IAM / SCP policy documents.
  - Condition keys that don't exist (CE101). `ec2:DryRun` is one: a dry run is authorized exactly like
    the real call.
  - Several keys in one `Null` block of a Deny, which deny only when **all** are missing (CE102).
  - A region limit that also blocks global services (CE104).
  - Allow `*` on `*` (CE105).
  - Malformed actions, duplicate Sids, bad Effects (CE103, CE106, CE107).
- `cloudexpect lint -c expect.toml`: "may / may not" expectations per action (CE201 / CE202).
- `cloudexpect network -c expect.toml` (read-only): VPC by tags and CIDR, subnets, internet gateway,
  security group ingress exactly as expected, peering, routes both ways, private hosted zone.
- Skip a lint rule with `--ignore CE105` or `[lint] ignore = ["CE105:<glob>"]`, e.g. for a file holding
  AWS's default `FullAWSAccess` SCP, so an SCP's denies can be checked against what AWS allows by default.
  A file named by several permission sets is linted once, and is shown without `../`.
- Results `PASS / WARN / TODO / FAIL / ERROR`; exit codes `0` as expected, `3` not there yet,
  `1` differs, `2` could not check; `--json` with the version.

### For agents, and for an agreed design

- `cloudexpect schema`: the JSON Schema of `expect.toml`, so an agent writes a valid file in one go.
- `cloudexpect init [--example NAME] [--out FILE] [--list]`: start from an example (`two-region-peering`).
- `cloudexpect init --agent claude|agents-md|all`: also write the rules for an AI agent, as a Claude Code
  skill (`.claude/skills/cloudexpect/SKILL.md`) and/or a marked section in `AGENTS.md`, from one template.
  The rules:
  - schema first; agree before writing;
  - check read-only; report as is; no silent fixes;
  - building is plan → the user's yes to that plan → apply;
  - no `--yes` without the user's agreement. Existing files are kept unless `--force`; an existing `expect.toml` is
  kept when `--agent` is given.
- `[agreement]` in `expect.toml` (summary, agreed_by, date, reason, ref): the conclusion the file records.
  It heads every report and the `--json` output. Unknown keys are refused.
- Refusals say what and where: the action (`route53:ListHostedZonesByVPC`) and the layer that refused
  (an SCP, the identity's own Deny, a permissions boundary, a resource or session policy, or nothing
  allowing it). When nothing allows it, the hint mentions a deployed policy copy older than its file.
- Identical results are merged and counted (`(×2)`).
- `TODO` names the next step.
- `lint -c` on a file without `[permissions.*]` says there is nothing to lint (exit 0), not an error.
- `--json` carries `"format": 1`.
- **Unknown keys in `expect.toml` are refused** (exit 2), with the nearest known key:
  `unknown key 'network.sites.a.subnet' (did you mean 'subnets'?)`. Before this, a typo meant a check that
  silently never ran, so a report could say PASS for something it never checked. The schema
  (`cloudexpect schema`) is the one definition of which keys exist.

### Build simple networks

- **`cloudexpect plan` / `apply` / `destroy`** (network only, per site: VPC, subnets, internet gateway,
  route table with the default route, security group with exactly the agreed ingress).
  - plan is read-only;
  - apply runs only the plan that was shown, and refuses if the file or the cloud changed since;
  - ownership by tags (`ManagedBy=cloudexpect`), with no state file; a resource of the agreement that
    isn't cloudexpect's is a conflict, never touched;
  - y/N, or `--yes`;
  - check after apply;
  - a stopped run resumes with a new plan.

  Between sites:
  - VPC peering (created and accepted, active before routes are added);
  - routes both ways;
  - a private hosted zone attached to both VPCs.

  destroy removes the zone and the peering before the VPCs.
