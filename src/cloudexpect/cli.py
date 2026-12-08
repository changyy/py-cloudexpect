"""cloudexpect command line.

  cloudexpect lint POLICY.json ... [-c expect.toml] [--known-key KEY] [--json]
      Offline: lint policy documents; with -c also check [permissions.*] expectations.
  cloudexpect network -c expect.toml [--profile NAME] [--json]
      Read-only: is the network as agreed?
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


EXAMPLES = Path(__file__).parent / "examples"


def cmd_schema(args) -> int:
    from .schema import SCHEMA

    print(json.dumps(SCHEMA, indent=2))
    return 0


AGENTS = Path(__file__).parent / "agents"
MARK_START, MARK_END = "<!-- cloudexpect:start -->", "<!-- cloudexpect:end -->"
SKILL_HEAD = """---
name: cloudexpect
description: Supervise the cloud against {expect}, the cloud design agreed with the user, using cloudexpect. Write or update the agreement, check the cloud read-only, report PASS / TODO / FAIL / ERROR. Use when the user talks about the cloud network design, checking or verifying the cloud, drift, or {expect}.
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cloudexpect", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"cloudexpect {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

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

    args = ap.parse_args(argv)
    if getattr(args, "raw", False):
        return args.fn(args)
    try:
        rep = args.fn(args)
    except ConfigError as e:
        rep = Report()
        rep.add(Status.ERROR, "config", str(e))
    if args.json:
        print(rep.to_json())
    else:
        rep.render()
    return rep.exit_code


if __name__ == "__main__":
    sys.exit(main())
