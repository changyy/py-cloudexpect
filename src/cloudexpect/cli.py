"""cloudexpect command line.

  cloudexpect lint POLICY.json ... [-c expect.toml] [--known-key KEY] [--json]
      Offline: lint policy documents; with -c also check [permissions.*] expectations.
  cloudexpect network -c expect.toml [--profile NAME] [--json]
      Read-only: is the network as expected?

Exit codes: 0 as expected, 3 not there yet, 1 differs, 2 could not check.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ._version import __version__
from .config import ConfigError, load
from .policy.lint import check_expectations, lint_statements, load_statements
from .result import Report, Status


def cmd_lint(args) -> Report:
    rep = Report()
    cfg = None
    if args.config:
        cfg = load(args.config)
    known = list(args.known_key or []) + (cfg.lint_known_keys if cfg else [])
    files = [Path(f) for f in args.files]
    if cfg:
        files += [f for p in cfg.permissions for f in p.files if f not in files]
    if not files:
        rep.add(Status.ERROR, "usage", "no policy files given (pass files, or -c with [permissions.*])")
        return rep
    for f in files:
        stmts, errors = load_statements(f)
        rep.extend(errors)
        found = lint_statements(stmts, known)
        rep.extend(found)
        if stmts and not errors and not found:
            rep.add(Status.PASS, "lint", f"{len(stmts)} statements, no findings", where=str(f))
    for p in (cfg.permissions if cfg else []):
        stmts = [s for f in p.files for s in load_statements(f)[0]]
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
