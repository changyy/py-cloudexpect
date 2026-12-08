# Testing cloudexpect

```bash
uv run --group dev pytest -q --cov          # L1–L3; fails under 90 % coverage
uv run --group dev python dev/mutate.py     # L4; every mutation must be caught
```

## Layers

| Layer | What | Where |
| --- | --- | --- |
| L1 unit | Pure functions: config and schema, lint rules, cost, the Terraform render, results (`--json`, `--junit`) | `tests/test_*.py` |
| L2 component | Whole commands against a stateful fake cloud: check, plan / apply / destroy, leftovers, perms | `tests/test_*.py`, `tests/fakes/` |
| L3 CLI contract | Exit codes (`0` / `3` / `1` / `2`), `--json` format, `--junit`, refusals, through `cli.main` | `tests/test_*.py` |
| L4 mutation | Each rule that matters, broken on purpose: some test must fail | `dev/mutations.toml`, `dev/mutate.py` |
| L5 live | Against a real account: build, check, drift, fix, destroy | outside this repo (maintainer's lab) |
| L6 agent | Fresh AI agents use cloudexpect from the skill alone; their designs and their stopping for a yes are judged | outside this repo |

## Rules

- **No AWS in L1–L4.** AWS access goes through an injected client factory (`clients(service, region)`),
  so tests pass small fakes. Never patch boto3.
- **The fake cloud mirrors AWS where it matters, and says so** (`tests/fakes/cloud.py`):
  - a new VPC brings an untagged main route table and default security group;
  - a VPC can't be deleted while subnets, gateways, route tables, groups or peerings remain;
  - peering is accepted in the other region;
  - routes through a peering need it active;
  - tags filter like AWS filters.

  When a real run shows AWS behaving differently, fix the fake first, then the code.
- **Every lint rule has a fixture reproducing the real mistake**, and a good fixture without findings
  (`tests/fixtures/`).
- **Every safety rule has a mutation** in `dev/mutations.toml`, saying in one line why it matters. A new
  check, guard rail or refusal gets one. A mutation that survives means the tests no longer guard that rule.
- **Assert the level, not only the text:** a FAIL that turned into a WARN must break a test.
- **Neutral data only:** accounts `111111111111` / `222222222222`, documentation IP ranges, `example.com`.
- Tests that need an outside binary are marked (`needs_terraform`) and skipped when it isn't installed.

## Adding a feature

1. L1/L2 tests, including the failure paths: refused (ERROR names the action and the layer), not built
   (TODO), differs (FAIL).
2. Extend the fake only as far as the feature needs, mirroring AWS.
3. A mutation for each rule that matters.
4. `pytest --cov` (≥ 90 %) and `dev/mutate.py` pass.
