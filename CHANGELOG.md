# Changelog

Versions are `1.YYYYmmdd.1HHmmss`: the release date and time.

## 1.20261208.1211123

First release. AWS only.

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
