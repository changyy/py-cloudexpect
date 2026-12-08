"""cloudexpect command line.

  cloudexpect lint POLICY.json ... [-c expect.toml] [--known-key KEY] [--json]
      Offline: lint policy documents; with -c also check [permissions.*] expectations.
  cloudexpect network -c expect.toml [--profile NAME] [--json]
      Read-only: is the network as expected?

Exit codes: 0 as expected, 3 not there yet, 1 differs, 2 could not check.
"""
from __future__ import annotations

import argparse
import fnmatch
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

    return network.run(load(args.config), boto3_factory(args.profile))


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

    args = ap.parse_args(argv)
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
