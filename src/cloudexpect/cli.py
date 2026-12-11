"""cloudexpect command line.

  cloudexpect lint POLICY.json ... [-c expect.toml] [--known-key KEY] [--json]
      Offline: lint policy documents; with -c also check [permissions.*] expectations.
  cloudexpect network -c expect.toml [--profile NAME] [--json]
      Read-only: is the network as agreed?
  cloudexpect vms -c expect.toml [--probe] [--profile NAME] [--json]
      Read-only: are the machines as agreed (count, type, image, IMDSv2, AZ spread, health)? With --probe,
      also on each machine through SSM: package versions, services, git checkouts.
  cloudexpect lb -c expect.toml [--profile NAME] [--json]
      Read-only: load balancers as agreed (listeners, healthy targets in enough AZs, every machine a target).
  cloudexpect health -c expect.toml [--only NAME] [--interval 30m [--times N]] [--profile NAME] [--json]
      Read-only: service health over the last window (5xx share, p95, traffic) from load balancer metrics
      and access logs. Runs once (for Jenkins / cron); --interval repeats it in a terminal.
  cloudexpect http -c expect.toml [--target ADDR[:PORT] ...] [--only NAME ...] [--profile NAME] [--json]
      From outside: status, content, certificate and time of each [[http]] URL; per machine with
      `vms = ...` or --target (the gate of a rolling update).
  cloudexpect cost -c expect.toml [--profile NAME] [--json]
      Read-only: USD/month of what carries the agreement's tags (list prices) against max_monthly_usd, and
      the room left in AWS Budgets ([cost] budget). Free calls only; Cost Explorer only with --actual.
  cloudexpect check -c expect.toml [--profile NAME] [--json] [--junit FILE]
      Read-only: every check the file has a section for (network, vms, lb, http, cost), one exit code.
  cloudexpect perms -c expect.toml --as NAME=PROFILE [--as ...] [--json]
      Read-only: the policy deployed for each identity vs your files (drift), and may / may not, live.
  cloudexpect leftovers -c expect.toml [--profile NAME] [--json]
      Read-only: resources carrying the agreement's tags that it doesn't describe (strays, things that cost).
  cloudexpect plan -c expect.toml [--profile NAME] [--out plan.json]
      Read-only: what would make the cloud match the agreement (network: VPC, subnets, IGW, routes, SG).
  cloudexpect apply plan.json [--profile NAME] [--yes]
      Build exactly that plan (asks y/N), then check. Refuses if the agreement or the cloud changed.
  cloudexpect destroy -c expect.toml [--profile NAME] [--yes]
      Delete only what cloudexpect built for this agreement (tag ManagedBy=cloudexpect).
  cloudexpect export terraform -c expect.toml [--out DIR]
      The same network as Terraform (AWS provider): a one-way hand-over when it outgrows apply.
  cloudexpect schema
      JSON Schema of expect.toml (give it to an agent before it writes one).
  cloudexpect init [--example NAME] [--out expect.toml] [--list] [--agent claude|agents-md|all]
      Start from an example; with --agent, also the rules for an AI agent.

Exit codes: 0 as expected, 3 not there yet, 1 differs, 2 could not check.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from pathlib import Path

from ._version import __version__
from .config import ConfigError, load
from .policy.lint import check_expectations, lint_statements, load_statements
from .result import Report, Status


def _display(path: Path) -> str:
    """A short, stable name for a file: relative to the current directory when possible, no `..` hops."""
    p = path.resolve()
    try:
        return str(p.relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(p)


def _ignored(result, ignores: list[tuple[str, str | None]], bases: list[Path]) -> bool:
    for rule, glob in ignores:
        if result.check != rule:
            continue
        if glob is None:
            return True
        target = Path(result.where).resolve()
        for base in bases:
            if fnmatch.fnmatch(os.path.relpath(target, base.resolve()), os.path.normpath(glob)):
                return True
    return False


def cmd_lint(args) -> Report:
    rep = Report()
    cfg = load(args.config) if args.config else None
    known = list(args.known_key or []) + (cfg.lint_known_keys if cfg else [])
    raw_ignores = list(args.ignore or []) + (cfg.lint_ignore if cfg else [])
    ignores = [(i.split(":", 1)[0], i.split(":", 1)[1] if ":" in i else None) for i in raw_ignores]
    bases = [Path.cwd()] + ([cfg.path.parent] if cfg and cfg.path else [])

    files: list[Path] = []
    for f in [Path(f) for f in args.files] + [f for p in (cfg.permissions if cfg else []) for f in p.files]:
        if f.resolve() not in [x.resolve() for x in files]:   # each file once, however often it is named
            files.append(f)
    if not files:
        if cfg:
            rep.add(Status.PASS, "lint", "nothing to lint: the expectation file has no [permissions.*]",
                    "Add [permissions.<name>] (files, allow, deny) to check policies offline.")
        else:
            rep.add(Status.ERROR, "usage", "no policy files given (pass files, or -c with [permissions.*])")
        return rep
    for f in files:
        name = _display(f)
        stmts, errors = load_statements(f, name)
        found = [r for r in errors + lint_statements(stmts, known) if not _ignored(r, ignores, bases)]
        rep.extend(found)
        if stmts and not found:
            rep.add(Status.PASS, "lint", f"{len(stmts)} statements, no findings", where=name)
    for p in (cfg.permissions if cfg else []):
        stmts = [s for f in p.files for s in load_statements(f, _display(f))[0]]
        rep.extend(check_expectations(p.name, stmts, p.allow, p.deny))
    return rep


def cmd_network(args) -> Report:
    from .aws import boto3_factory
    from .checks import network

    cfg = load(args.config)
    rep = network.run(cfg, boto3_factory(args.profile))
    rep.agreement = cfg.agreement
    return rep


def _confirm(question: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        return False
    print(f"{question} [y/N] ", end="", flush=True)
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def cmd_plan(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .build import network as build

    cfg = load(args.config)
    clients = clients or boto3_factory(args.profile)
    rep, steps = build.plan(cfg, clients)
    if args.out and rep.exit_code in (0, 3):
        Path(args.out).write_text(json.dumps({
            "format": 1, "tool": "cloudexpect", "version": __version__,
            "config": str(Path(args.config).resolve()), "config_sha256": _sha256(Path(args.config)),
            "account": cfg.account, "steps": build.steps_to_json(steps)}, indent=2) + "\n")
        rep.add(Status.PASS, "plan.saved", f"plan saved to {args.out} ({len(steps)} step(s)); apply it with: "
                f"cloudexpect apply {args.out} --profile <build profile>", where="plan")
    return rep


def cmd_apply(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .build import network as build
    from .checks import network

    rep = Report()
    try:
        saved = json.loads(Path(args.plan).read_text())
        cfg_path = Path(saved["config"])
        saved["config_sha256"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        rep.add(Status.ERROR, "apply.plan", f"no usable plan in {args.plan}: {type(e).__name__}",
                "Make one first: cloudexpect plan -c expect.toml --out plan.json (a plan that failed saves nothing).")
        return rep
    if not cfg_path.exists() or _sha256(cfg_path) != saved["config_sha256"]:
        rep.add(Status.ERROR, "apply.stale", f"{cfg_path} changed since the plan was made (or is gone): not applying",
                "Plan again, look at it, then apply the new plan.")
        return rep
    cfg = load(cfg_path)
    clients = clients or boto3_factory(args.profile)
    now, steps = build.plan(cfg, clients)
    if now.exit_code not in (0, 3):
        now.add(Status.ERROR, "apply.refused", "the plan can't be applied as it stands (see above): nothing was changed")
        return now
    shown = [build.Step(**d).key for d in saved["steps"]]
    if [s.key for s in steps] != shown:
        rep.add(Status.ERROR, "apply.changed", "the cloud changed since the plan was made: not applying",
                "Plan again, look at it, then apply the new plan.\n"
                + "now:    " + "; ".join(s.describe() for s in steps) + "\nshown:  "
                + "; ".join(build.Step(**d).describe() for d in saved["steps"]))
        return rep
    if steps:
        print(f"Plan {args.plan}: {len(steps)} step(s) in account {cfg.account or '(not pinned)'}:")
        for s in steps:
            print(f"  {s.describe()}  [{s.site}]")
        if not _confirm("Apply these steps?", args.yes):
            rep.add(Status.TODO, "apply.declined", "not applied: it needs a person's yes",
                    "Run it in a terminal and answer y, or pass --yes only after the user agreed to this plan.")
            return rep
        try:
            build.apply_steps(cfg, steps, clients, print)
        except Exception as e:  # noqa: BLE001
            build._report_error(rep, e, "apply", "finish the plan")
            rep.add(Status.ERROR, "apply.partial", "stopped halfway; what was created is tagged and kept",
                    "Plan again: it shows what is left. Or `cloudexpect destroy` to remove what was built.")
            return rep
    after = network.run(cfg, clients)
    after.agreement = cfg.agreement
    if any(g.build for g in cfg.vms.values()):     # the machines it launched, checked like any others
        from .checks import vms
        after.extend(vms.run(cfg, clients).results)
    return after


def cmd_destroy(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .build import network as build
    from .checks import network

    cfg = load(args.config)
    clients = clients or boto3_factory(args.profile)
    rep = Report(agreement=cfg.agreement)
    if not cfg.tags:
        rep.add(Status.ERROR, "plan.tags", "[target] tags are required for destroy")
        return rep
    if not build._account_ok(rep, cfg, clients):
        return rep
    steps = build.destroy_steps(cfg, clients)
    if not steps:
        rep.add(Status.PASS, "destroy.none", "nothing managed by cloudexpect is left for this agreement")
        return rep
    print(f"Destroy: {len(steps)} step(s), only resources tagged ManagedBy=cloudexpect and {cfg.tags}:")
    for s in steps:
        print(f"  {s.describe()}  [{s.site}]")
    if not _confirm("Delete these?", args.yes):
        rep.add(Status.TODO, "destroy.declined", "not destroyed: it needs a person's yes",
                "Run it in a terminal and answer y, or pass --yes only after the user agreed.")
        return rep
    try:
        build.run_destroy(cfg, steps, clients, print)
    except Exception as e:  # noqa: BLE001
        build._report_error(rep, e, "destroy", "finish deleting")
        return rep
    left = build.destroy_steps(cfg, clients)
    if left:
        rep.add(Status.FAIL, "destroy.left", f"{len(left)} item(s) still there", "; ".join(s.describe() for s in left))
    else:
        rep.add(Status.PASS, "destroy.done", "everything this agreement had built is gone")
    return rep


def cmd_leftovers(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import leftovers

    cfg = load(args.config)
    return leftovers.run(cfg, clients or boto3_factory(args.profile))


def cmd_vms(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import vms

    cfg = load(args.config)
    return vms.run(cfg, clients or boto3_factory(args.profile), getattr(args, "probe", False))


def cmd_lb(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import lb

    cfg = load(args.config)
    return lb.run(cfg, clients or boto3_factory(args.profile))


def cmd_health(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import health

    cfg = load(args.config)
    return health.run(cfg, clients or boto3_factory(args.profile), args.only)


def _key_values(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        key, eq, value = item.partition("=")
        if not eq or not key:
            raise ConfigError(f"--tag {item!r}: expected KEY=VALUE")
        out[key] = value
    return out


def cmd_cost(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import cost

    by = getattr(args, "by", None) or ""
    actual = bool(getattr(args, "actual", False))
    if args.config:
        extra = [f for f, v in (("--tag", getattr(args, "tag", None)), ("--region", getattr(args, "region", None)),
                                ("--max-monthly-usd", getattr(args, "max_monthly_usd", None)),
                                ("--load-balancers", getattr(args, "load_balancers", False))) if v]
        if extra:
            raise ConfigError(f"{', '.join(extra)}: not with -c; the file's [target] and [cost] say what to count")
        cfg = load(args.config)
        return cost.run(cfg, clients or boto3_factory(args.profile), by=by, actual=actual)
    return cost.run_account(clients or boto3_factory(args.profile), tags=_key_values(getattr(args, "tag", None)),
                            regions=getattr(args, "region", None) or [], by=by,
                            cap=getattr(args, "max_monthly_usd", None),
                            load_balancers=bool(getattr(args, "load_balancers", False)), actual=actual)


def cmd_snapshot(args, clients=None) -> Report:
    from .aws import boto3_factory
    from .checks import snapshot

    def fmt(path: str | None) -> str:
        if args.format:
            return args.format
        return "json" if path and path.endswith(".json") else "toml"

    if not args.out and not args.diff:
        raise ConfigError("say where: --out FILE (write the snapshot) and/or --diff FILE (compare with one)")
    if args.config:
        if args.tag or args.region:
            raise ConfigError("--tag, --region: not with -c; the file's [target] says what to read")
        cfg = load(args.config)
        if not cfg.tags:
            raise ConfigError("[target] tags are required: a snapshot holds what carries them")
        sc = snapshot.Scope(tags=dict(cfg.tags), regions=sorted(set(cfg.regions) | set(cfg.allowed_regions)),
                            account=cfg.account, include_defaults=args.include_defaults)
        agreement = cfg.agreement
    else:
        if not args.region:
            raise ConfigError("without -c: name the regions with --region (and usually --tag KEY=VALUE)")
        sc = snapshot.Scope(tags=_key_values(args.tag), regions=list(args.region),
                            include_defaults=args.include_defaults)
        agreement = {}
    old = None
    if args.diff:
        try:
            old = snapshot.loads(Path(args.diff).read_text(), fmt(args.diff))
        except FileNotFoundError:
            raise ConfigError(f"--diff {args.diff}: no such file (take one first: --out {args.diff})") from None
        except ValueError as e:                     # JSON / TOML errors are ValueErrors
            raise ConfigError(f"--diff {args.diff}: not a snapshot: {e}") from None
    snap, rep = snapshot.take(sc, clients or boto3_factory(args.profile))
    rep.agreement = agreement
    if snap is None:
        rep.add(Status.ERROR, "snapshot.incomplete", "nothing written or compared: a partial snapshot would show "
                "false changes", "Fix the errors above and take it again.")
        return rep
    if old is not None:
        changes = snapshot.diff(old, snap, args.diff)
        rep.extend(changes.results)
    if args.out:
        Path(args.out).write_text(snapshot.dumps(snap, fmt(args.out)))
        rep.add(Status.PASS, "snapshot.written", f"{args.out}: {snapshot.summary(snap)}")
    return rep


def check_sections(cfg) -> list[str]:
    """The read-only checks an expectation file asks for, in the order `check` runs them."""
    return [name for name, wanted in (("network", bool(cfg.sites)), ("vms", bool(cfg.vms)), ("lb", bool(cfg.lbs)),
                                      ("http", bool(cfg.http)),
                                      ("cost", bool(cfg.cost.budget) or cfg.max_monthly_usd is not None)) if wanted]


def cmd_check(args, clients=None) -> Report:
    from .checks import cost, http, lb, network, vms

    cfg = load(args.config)
    rep = Report(agreement=cfg.agreement)
    sections = check_sections(cfg)
    if not sections:
        rep.add(Status.ERROR, "config", "nothing to check: the file has no [network], [vms], [lb], [[http]] or cost cap",
                "See: cloudexpect schema")
        return rep
    needs_aws = any(n != "http" for n in sections) or any(c.vms for c in cfg.http)
    if clients is None and needs_aws:
        from .aws import boto3_factory
        clients = boto3_factory(args.profile)
    rep.add(Status.PASS, "check.sections", "checked: " + ", ".join(sections), where="check")
    runs = {"network": lambda: network.run(cfg, clients), "vms": lambda: vms.run(cfg, clients, False),
            "lb": lambda: lb.run(cfg, clients), "http": lambda: http.run(cfg, clients, None, None),
            "cost": lambda: cost.run(cfg, clients)}
    for name in sections:
        rep.extend(runs[name]().results)
    return rep


def cmd_http(args, clients=None) -> Report:
    from .checks import http

    cfg = load(args.config)
    if clients is None and not args.target and any(c.vms for c in cfg.http):
        from .aws import boto3_factory
        clients = boto3_factory(args.profile)
    return http.run(cfg, clients, args.target, args.only)


def cmd_perms(args, factory=None) -> Report:
    from .aws import boto3_factory
    from .checks import perms

    cfg = load(args.config)
    mapping = {}
    for item in args.as_ or []:
        name, sep, profile = item.partition("=")
        if not sep or not name or not profile:
            rep = Report()
            rep.add(Status.ERROR, "usage", f"--as expects NAME=PROFILE, got {item!r}")
            return rep
        mapping[name] = profile
    return perms.run(cfg, mapping, factory or boto3_factory)


def cmd_export(args) -> int:
    from .export import terraform

    cfg = load(args.config)
    out = Path(args.out)
    target = out / "main.tf"
    if target.exists() and not args.force:
        print(f"cloudexpect export: {target} exists (use --force to overwrite)", file=sys.stderr)
        return 2
    text = terraform.render(cfg)     # refuses what it can't export before anything is written
    out.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    print(f"wrote {target}. Terraform owns what it builds (tag ManagedBy=terraform); cloudexpect apply/destroy\n"
          f"won't touch it, and `cloudexpect network -c {args.config}` still checks it.\n"
          f"  cd {out} && terraform init && terraform plan")
    return 0


EXAMPLES = Path(__file__).parent / "examples"


def cmd_schema(args) -> int:
    from .schema import SCHEMA

    print(json.dumps(SCHEMA, indent=2))
    return 0


AGENTS = Path(__file__).parent / "agents"
MARK_START, MARK_END = "<!-- cloudexpect:start -->", "<!-- cloudexpect:end -->"
SKILL_HEAD = """---
name: cloudexpect
description: Supervise the cloud against {expect}, the cloud design agreed with the user, using cloudexpect. Write or update the agreement, check the cloud read-only, report PASS / TODO / FAIL / ERROR, and build simple networks with plan and apply only after the user's yes. Use when the user talks about the cloud network design, checking, verifying or building it, drift, or {expect}.
---

"""


def _rules(expect: str) -> str:
    return (AGENTS / "rules.md").read_text().replace("{expect}", expect)


def _write_agent(kind: str, root: Path, expect: str, force: bool) -> str:
    return _write_agent_file(kind, root, expect, force).replace(str(root) + os.sep, "")


def _write_agent_file(kind: str, root: Path, expect: str, force: bool) -> str:
    if kind == "claude":
        f = root / ".claude" / "skills" / "cloudexpect" / "SKILL.md"
        if f.exists() and not force:
            return f"kept {f} (exists; --force to overwrite)"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(SKILL_HEAD.replace("{expect}", expect) + _rules(expect))
        return f"wrote {f}"
    f = root / "AGENTS.md"
    section = f"{MARK_START}\n{_rules(expect)}{MARK_END}\n"
    old = f.read_text() if f.exists() else ""
    if MARK_START in old:
        if not force:
            return f"kept the cloudexpect section of {f} (--force to replace it)"
        head, rest = old.split(MARK_START, 1)
        tail = rest.split(MARK_END, 1)[1] if MARK_END in rest else ""
        f.write_text(head + section + tail.lstrip("\n"))
        return f"replaced the cloudexpect section of {f}"
    f.write_text(old + ("\n" if old and not old.endswith("\n\n") else "") + section)
    return f"{'added a cloudexpect section to' if old else 'wrote'} {f}"


def cmd_init(args) -> int:
    names = sorted(p.stem for p in EXAMPLES.glob("*.toml"))
    if args.list:
        print("\n".join(names))
        return 0
    if args.example not in names:
        print(f"cloudexpect init: unknown example {args.example!r}; one of: {', '.join(names)}", file=sys.stderr)
        return 2
    out = Path(args.out)
    if out.exists() and not args.force:
        if not args.agent:
            print(f"cloudexpect init: {out} exists (use --force to overwrite)", file=sys.stderr)
            return 2
        print(f"kept {out} (exists)")
    else:
        out.write_text((EXAMPLES / f"{args.example}.toml").read_text())
        print(f"wrote {out} (example {args.example}). Edit account, regions, CIDRs, tags and [agreement].")
    kinds = {"claude": ["claude"], "agents-md": ["agents-md"], "all": ["claude", "agents-md"]}.get(args.agent or "", [])
    for kind in kinds:
        print(_write_agent(kind, out.resolve().parent, out.name, args.force))
    print(f"Then: cloudexpect network -c {out} --profile <read-only profile>")
    return 0


SLEEP = None   # tests replace it


def _repeat(args) -> int:
    """`--interval`: run, print, wait, again. Each run is a complete report with its time; the exit code is the
    last run's. For schedules that must survive a logout or a reboot, use Jenkins or cron instead."""
    import time
    from .config import duration
    try:
        every = duration(args.interval, "--interval")
    except ConfigError as e:
        print(f"cloudexpect: {e}", file=sys.stderr)
        return 2
    if every < 1:
        print("cloudexpect: --interval must be at least 1s", file=sys.stderr)
        return 2
    sleep = SLEEP or time.sleep
    code, n = 0, 0
    try:
        while True:
            n += 1
            code = _emit(args, _once(args), compact=True)
            if args.times and n >= args.times:
                return code
            if not args.json:
                print(f"(next run in {args.interval}; Ctrl-C stops)\n", flush=True)
            sleep(every)
    except KeyboardInterrupt:
        return code


def _now() -> str:
    import datetime
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _sign_in_hints(rep: Report, profile: str | None) -> None:
    """Not signed in: say the exact command, with the profile that was used."""
    for r in rep.results:
        if r.check != "aws.sign-in":
            continue
        p = r.where.split(" as ", 1)[1] if " as " in r.where else profile    # perms: "permissions.X as PROFILE"
        if not p and "Unable to locate credentials" in r.message:
            names = _profiles()
            where = os.environ.get("AWS_CONFIG_FILE") or "~/.aws/config"
            if names:
                r.hint = ("No --profile, no AWS_PROFILE and no default credentials: say which account to use.\n"
                          f"{len(names)} profile(s) in {where}: {', '.join(names)}\n"
                          "Run again with --profile NAME (or export AWS_PROFILE=NAME); sign in first if needed: "
                          "aws sso login --profile NAME")
            else:
                r.hint = (f"No AWS profile on this machine ({where} has none) and no credentials in the environment.\n"
                          "Make one: aws configure sso (IAM Identity Center; it asks for the start URL, account "
                          "and role, and names the profile), then: aws sso login --profile NAME and run again "
                          "with --profile NAME.\nPrefer a read-only role for cloudexpect.")
            continue
        login = f"aws sso login --profile {p}" if p else "aws sso login --profile <profile>"
        r.hint = (f"Run: {login}\n(add --use-device-code where no browser opens), then run this again. "
                  "If you don't use IAM Identity Center, refresh the credentials of that profile instead.")


def _profiles() -> list[str]:
    """The AWS profiles configured on this machine (names only), for a hint."""
    from .aws import profile_names
    return profile_names()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cloudexpect", description=f"cloudexpect {__version__}: checks a cloud "
                                 "against what was agreed (expect.toml): PASS / TODO / FAIL. Read-only unless "
                                 "you apply.")
    ap.add_argument("--version", action="version", version=f"cloudexpect {__version__}")
    ap.add_argument("--profile", dest="top_profile", metavar="NAME",
                    help="AWS profile; may also come after the command (cloudexpect cost --profile NAME)")
    sub = ap.add_subparsers(dest="cmd")

    lp = sub.add_parser("lint", help="offline lint of IAM / SCP policy documents")
    lp.add_argument("files", nargs="*")
    lp.add_argument("-c", "--config", help="expectation file with [permissions.*]")
    lp.add_argument("--known-key", action="append", help="treat this condition key as existing")
    lp.add_argument("--ignore", action="append", help="skip a rule: CE105, or CE105:<file glob>")
    lp.add_argument("--json", action="store_true")
    lp.set_defaults(fn=cmd_lint)

    np = sub.add_parser("network", help="read-only: is the network as expected?")
    np.add_argument("-c", "--config", required=True)
    np.add_argument("--profile", help="AWS profile (default: the usual AWS environment)")
    np.add_argument("--json", action="store_true")
    np.set_defaults(fn=cmd_network)

    lp2 = sub.add_parser("leftovers", help="read-only: what carries the agreement's tags but isn't described by it")
    lp2.add_argument("-c", "--config", required=True)
    lp2.add_argument("--profile", help="a read-only profile (needs tag:GetResources)")
    lp2.add_argument("--json", action="store_true")
    lp2.set_defaults(fn=cmd_leftovers)

    vp = sub.add_parser("vms", help="read-only: are the machines as agreed (count, type, image, spread, health)?")
    vp.add_argument("-c", "--config", required=True)
    vp.add_argument("--profile", help="a read-only profile is enough")
    vp.add_argument("--probe", action="store_true",
                    help="also look on each running machine through SSM, read-only: [vms.*.probe] packages, services, "
                         "git (needs ssm:SendCommand, so a profile allowed to run it)")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(fn=cmd_vms)

    bp = sub.add_parser("lb", help="read-only: load balancers as agreed (listeners, healthy targets, AZs)")
    bp.add_argument("-c", "--config", required=True)
    bp.add_argument("--profile", help="a read-only profile is enough")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(fn=cmd_lb)

    hl = sub.add_parser("health", help="read-only: service health over the last window (5xx, p95, traffic)")
    hl.add_argument("-c", "--config", required=True)
    hl.add_argument("--only", action="append", metavar="NAME", help="only [health.NAME] (repeatable)")
    hl.add_argument("--interval", metavar="DURATION",
                    help="repeat every DURATION (30m, 1h, 90s) until Ctrl-C; for schedules, prefer Jenkins or cron")
    hl.add_argument("--times", type=int, help="with --interval: stop after this many runs")
    hl.add_argument("--profile", help="read-only for metrics; access logs need ssm:SendCommand")
    hl.add_argument("--json", action="store_true", help="with --interval: one JSON line per run")
    hl.set_defaults(fn=cmd_health)

    hp = sub.add_parser("http", help="from outside: status, content, certificate, time of each [[http]] URL")
    hp.add_argument("-c", "--config", required=True)
    hp.add_argument("--target", action="append", metavar="ADDR[:PORT]",
                    help="ask this address instead (IP, host, a load balancer's DNS name, or 127.0.0.1:8081 through "
                         "an SSM port forward), keeping the URL's Host and TLS name (repeatable)")
    hp.add_argument("--only", action="append", metavar="NAME", help="only the [[http]] with this name (repeatable)")
    hp.add_argument("--profile", help="read-only; only needed to find the machines of `vms = ...`")
    hp.add_argument("--json", action="store_true")
    hp.set_defaults(fn=cmd_http)

    cp = sub.add_parser("cost", help="read-only: USD/month of what runs (the agreement's, or the whole account), "
                                      "and budget room")
    cp.add_argument("-c", "--config", help="count what carries the file's tags; without it: the signed-in account")
    cp.add_argument("--tag", action="append", metavar="KEY=VALUE", help="without -c: only what carries this tag")
    cp.add_argument("--region", action="append", help="without -c: only this region (default: every enabled one)")
    cp.add_argument("--by", metavar="TAG", help="subtotals by this tag's value (e.g. Project)")
    cp.add_argument("--max-monthly-usd", type=float, help="without -c: FAIL above this USD/month")
    cp.add_argument("--load-balancers", action="store_true", help="without -c: count load balancers too")
    cp.add_argument("--actual", action="store_true", help="also what was really spent this month and the forecast, "
                    "from Cost Explorer (USD 0.01 per request; needs ce:GetCostAndUsage, ce:GetCostForecast)")
    cp.add_argument("--profile", help="AWS profile (default: the usual AWS environment)")
    cp.add_argument("--json", action="store_true")
    cp.set_defaults(fn=cmd_cost)

    sn = sub.add_parser("snapshot", help="read-only: what is in the cloud now, as a file for git; or what "
                                         "changed since one (--diff)")
    sn.add_argument("-c", "--config", help="read what carries the file's tags in its regions")
    sn.add_argument("--tag", action="append", metavar="KEY=VALUE", help="without -c: only what carries this tag")
    sn.add_argument("--region", action="append", help="without -c: the regions to read")
    sn.add_argument("--out", metavar="FILE", help="write the snapshot (.toml, or .json)")
    sn.add_argument("--diff", metavar="FILE", help="compare the cloud with this snapshot: exit 1 when it changed")
    sn.add_argument("--format", choices=["toml", "json"], help="default: from the file name, else toml")
    sn.add_argument("--include-defaults", action="store_true",
                    help="also AWS's defaults (default VPCs, default security groups)")
    sn.add_argument("--profile", help="AWS profile (default: the usual AWS environment)")
    sn.add_argument("--json", action="store_true")
    sn.set_defaults(fn=cmd_snapshot)

    ck = sub.add_parser("check", help="read-only: every check the file has a section for, one exit code")
    ck.add_argument("-c", "--config", required=True)
    ck.add_argument("--profile", help="AWS profile, read-only (default: the usual AWS environment)")
    ck.add_argument("--json", action="store_true")
    ck.set_defaults(fn=cmd_check)

    pm = sub.add_parser("perms", help="read-only: is the deployed policy the one in your files; may / may not, live")
    pm.add_argument("-c", "--config", required=True)
    pm.add_argument("--as", dest="as_", action="append", metavar="NAME=PROFILE",
                    help="check [permissions.NAME] as the identity of PROFILE (repeatable)")
    pm.add_argument("--json", action="store_true")
    pm.set_defaults(fn=cmd_perms)

    pp = sub.add_parser("plan", help="read-only: what would make the cloud match the agreement")
    pp.add_argument("-c", "--config", required=True)
    pp.add_argument("--profile", help="a read-only profile is enough")
    pp.add_argument("--out", help="save the plan, to apply exactly this plan later")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(fn=cmd_plan)

    app = sub.add_parser("apply", help="build what a saved plan lists (network only), then check")
    app.add_argument("plan", help="plan file from `cloudexpect plan --out`")
    app.add_argument("--profile", help="a profile allowed to build")
    app.add_argument("--yes", action="store_true", help="don't ask (only after the user agreed to this plan)")
    app.add_argument("--json", action="store_true")
    app.set_defaults(fn=cmd_apply)

    dp = sub.add_parser("destroy", help="delete what cloudexpect built for this agreement (tag ManagedBy=cloudexpect)")
    dp.add_argument("-c", "--config", required=True)
    dp.add_argument("--profile", help="a profile allowed to delete")
    dp.add_argument("--yes", action="store_true", help="don't ask (only after the user agreed)")
    dp.add_argument("--json", action="store_true")
    dp.set_defaults(fn=cmd_destroy)

    ep = sub.add_parser("export", help="write the agreement's network as Terraform (one-way hand-over)")
    ep.add_argument("format", choices=["terraform"])
    ep.add_argument("-c", "--config", required=True)
    ep.add_argument("--out", default="terraform", help="directory for main.tf (default: ./terraform)")
    ep.add_argument("--force", action="store_true")
    ep.set_defaults(fn=cmd_export, raw=True)

    sp = sub.add_parser("schema", help="print the JSON Schema of the expectation file (for agents and editors)")
    sp.set_defaults(fn=cmd_schema, raw=True)

    ip = sub.add_parser("init", help="write an example expectation file to start from")
    ip.add_argument("--example", default="two-region-peering")
    ip.add_argument("--out", default="expect.toml")
    ip.add_argument("--force", action="store_true")
    ip.add_argument("--list", action="store_true", help="list the examples")
    ip.add_argument("--agent", choices=["claude", "agents-md", "all"],
                    help="also write the rules for an AI agent: a Claude Code skill (.claude/skills/cloudexpect/"
                         "SKILL.md), a section in AGENTS.md, or both. An existing expect.toml is kept")
    ip.set_defaults(fn=cmd_init, raw=True)

    for sp_ in (lp, np, vp, bp, hl, hp, cp, sn, ck, pm, lp2, pp, app, dp):
        sp_.add_argument("--junit", metavar="FILE", help="also write the results as JUnit XML (for CI)")

    from .aws import profiles_help
    aws_help = profiles_help()
    for p_ in [ap] + [p_ for p_ in sub.choices.values() if "--profile" in p_._option_string_actions]:
        p_.formatter_class = argparse.RawDescriptionHelpFormatter
        p_.epilog = aws_help

    args = ap.parse_args(argv)
    if args.cmd is None:            # no command: the overview, with the profiles there are
        ap.print_help()
        return 2
    if args.top_profile:            # `cloudexpect --profile X cost` = `cloudexpect cost --profile X`
        if "--profile" not in sub.choices[args.cmd]._option_string_actions:
            ap.error(f"{args.cmd} doesn't use an AWS profile; leave out --profile")
        if args.profile not in (None, args.top_profile):
            ap.error(f"two different profiles: --profile {args.top_profile} and --profile {args.profile}")
        args.profile = args.top_profile
    if getattr(args, "raw", False):
        return args.fn(args)
    if getattr(args, "interval", None):
        return _repeat(args)
    return _emit(args, _once(args))


def _once(args) -> Report:
    try:
        rep = args.fn(args)
    except ConfigError as e:
        rep = Report()
        rep.add(Status.ERROR, "config", str(e))
    except Exception as e:      # noqa: BLE001 - only sign-in problems are turned into a report
        from .aws import classify, short
        if classify(e) != "sign-in":
            raise
        rep = Report()
        if type(e).__name__ == "ProfileNotFound":
            rep.add(Status.ERROR, "aws.profile", f"no such AWS profile: {short(e)}",
                    "List the profiles with: aws configure list-profiles. Or leave out --profile to use the "
                    "environment's credentials (AWS_PROFILE, AWS_ACCESS_KEY_ID, an instance role).")
        else:
            rep.add(Status.ERROR, "aws.sign-in", f"not signed in: {short(e)}")
    if not rep.checked_at:
        rep.checked_at = _now()
    return rep


def _emit(args, rep: Report, compact: bool = False) -> int:
    _sign_in_hints(rep, getattr(args, "profile", None) or os.environ.get("AWS_PROFILE"))
    if getattr(args, "junit", None):
        Path(args.junit).write_text(rep.to_junit(f"cloudexpect.{args.cmd}"))
    if args.json:
        print(rep.to_json(compact))
    else:
        rep.render()
    sys.stdout.flush()          # a run's report reaches the Jenkins console / the log at once
    return rep.exit_code


if __name__ == "__main__":
    sys.exit(main())
