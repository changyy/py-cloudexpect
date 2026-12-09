"""`cloudexpect vms --probe`: on each running machine, through SSM, read-only.

The script is fixed here; the expectation file only names packages, services and git paths, which config.py
admits only as plain names and paths, and which are quoted as well. It only reads:
`dpkg-query -W` (or `rpm -q`), `systemctl is-active`, `git rev-parse` / `git status --porcelain`.

- a package at another version (a machine the deploy missed) or missing → FAIL;
- a service that isn't active → FAIL;
- a checkout on another branch or commit, with local edits (`clean`, the default), or missing → FAIL;
- a machine SSM can't reach (no agent, no instance profile), or a probe that fails → ERROR.

Needs ssm:SendCommand (document AWS-RunShellScript) on the machines and ssm:GetCommandInvocation. That
permission can run any command, so `--probe` is opt-in, and the identity is the owner's choice.
"""
from __future__ import annotations

import fnmatch
import shlex
import time

from ..config import Probe, VmGroup
from ..result import Report, Status
from .network import report_error

DOCUMENT = "AWS-RunShellScript"
SLEEP = time.sleep
WAIT_SECONDS = 120
DONE = {"Success", "Failed", "TimedOut", "Cancelled", "Cancelling", "Undeliverable", "Terminated", "InvalidPlatform",
        "AccessDenied", "DeliveryTimedOut", "ExecutionTimedOut"}

_HELPERS = r"""# cloudexpect probe: reads only
pkg() {
  if command -v dpkg-query >/dev/null 2>&1; then
    v=$(dpkg-query -W -f='${Status} ${Version}' "$1" 2>/dev/null)
    case "$v" in "install ok installed "*) printf 'PKG\t%s\t%s\n' "$1" "${v##* }" ;; *) printf 'PKG\t%s\t-\n' "$1" ;; esac
  elif command -v rpm >/dev/null 2>&1; then
    if rpm -q "$1" >/dev/null 2>&1; then printf 'PKG\t%s\t%s\n' "$1" "$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$1")"
    else printf 'PKG\t%s\t-\n' "$1"; fi
  else printf 'PKG\t%s\t?\n' "$1"; fi
}
svc() { printf 'SVC\t%s\t%s\n' "$1" "$(systemctl is-active "$1" 2>/dev/null || true)"; }
gitc() {
  command -v git >/dev/null 2>&1 || { printf 'GIT\t%s\t?\n' "$1"; return; }
  b=$(git -c safe.directory='*' -C "$1" rev-parse --abbrev-ref HEAD 2>/dev/null) || { printf 'GIT\t%s\t-\n' "$1"; return; }
  c=$(git -c safe.directory='*' -C "$1" rev-parse HEAD 2>/dev/null)
  d=$(git -c safe.directory='*' -C "$1" status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  printf 'GIT\t%s\t%s\t%s\t%s\n' "$1" "$b" "$c" "$d"
}
"""


def script(p: Probe) -> str:
    lines = [_HELPERS]
    lines += [f"pkg {shlex.quote(n)}" for n in p.packages]
    lines += [f"svc {shlex.quote(s)}" for s in p.services]
    lines += [f"gitc {shlex.quote(g.path)}" for g in p.git]
    return "\n".join(lines) + "\n"


def parse(out: str) -> dict:
    """{"pkg": {name: version | "-" | "?"}, "svc": {name: state}, "git": {path: (branch, commit, dirty) | "-" | "?"}}"""
    got = {"pkg": {}, "svc": {}, "git": {}}
    for line in out.splitlines():
        f = line.split("\t")
        if f[0] == "PKG" and len(f) == 3:
            got["pkg"][f[1]] = f[2]
        elif f[0] == "SVC" and len(f) == 3:
            got["svc"][f[1]] = f[2]
        elif f[0] == "GIT" and len(f) == 3:
            got["git"][f[1]] = f[2]
        elif f[0] == "GIT" and len(f) == 5:
            got["git"][f[1]] = (f[2], f[3], int(f[4]) if f[4].isdigit() else -1)
    return got


def _version_ok(want: str, have: str) -> bool:
    if ":" not in want and ":" in have.split("-")[0]:
        have = have.split(":", 1)[1]                   # dpkg epoch "1:1.24.0" when the agreement says "1.24*"
    return fnmatch.fnmatchcase(have, want)


def compare(p: Probe, got: dict) -> dict[str, list[str]]:
    """Problems per kind ("package", "service", "git"); an empty list means as agreed."""
    bad = {"package": [], "service": [], "git": []}
    for name, want in p.packages.items():
        have = got["pkg"].get(name)
        if have in (None, "?"):
            bad["package"].append(f"{name}: could not read (no dpkg-query or rpm?)")
        elif have == "-":
            bad["package"].append(f"{name}: not installed, agreed {want}")
        elif not _version_ok(want, have):
            bad["package"].append(f"{name} {have}, agreed {want}")
    for name in p.services:
        state = got["svc"].get(name) or "unknown"
        if state != "active":
            bad["service"].append(f"{name} is {state}")
    for g in p.git:
        have = got["git"].get(g.path)
        if have in (None, "?"):
            bad["git"].append(f"{g.path}: could not read (no git?)")
            continue
        if have == "-":
            bad["git"].append(f"{g.path}: not a git checkout")
            continue
        branch, commit, dirty = have
        if g.branch and branch != g.branch:
            bad["git"].append(f"{g.path} on {branch}, agreed {g.branch}")
        if g.commit and not commit.lower().startswith(g.commit):
            bad["git"].append(f"{g.path} at {commit[:12]}, agreed {g.commit}")
        if g.clean and dirty:
            bad["git"].append(f"{g.path} has {dirty if dirty > 0 else 'some'} local edit(s) (git status --porcelain)")
    return bad


def _summary(p: Probe, got: dict, kind: str) -> str:
    if kind == "package":
        return ", ".join(f"{n} {got['pkg'].get(n)}" for n in p.packages)
    if kind == "service":
        return ", ".join(f"{s} active" for s in p.services)
    return ", ".join(f"{g.path} {got['git'][g.path][0]}@{got['git'][g.path][1][:7]} clean" if g.clean else
                     f"{g.path} {got['git'][g.path][0]}@{got['git'][g.path][1][:7]}" for g in p.git)


def run_script(rep: Report, where: str, ssm, machines: list[tuple[str, str]], script_text: str, label: str,
               comment: str = "cloudexpect probe (read-only)") -> dict[str, str]:
    """Run a fixed script on the machines through SSM; {instance id: stdout} of those where it succeeded.
    What goes wrong becomes ERROR results (where: f"{label} on <machine>")."""
    ids = [i for i, _ in machines]
    names = dict(machines)
    try:
        sent = ssm.send_command(InstanceIds=ids, DocumentName=DOCUMENT, TimeoutSeconds=60, Comment=comment,
                                Parameters={"commands": [script_text]})
    except Exception as e:  # noqa: BLE001
        if (getattr(e, "response", None) or {}).get("Error", {}).get("Code", "") == "InvalidInstanceId":
            rep.add(Status.ERROR, "probe.ssm", "a machine isn't reachable through SSM",
                    "Its SSM agent must be online, with an instance profile that allows SSM "
                    "(e.g. AmazonSSMManagedInstanceCore). Check: aws ssm describe-instance-information", where)
            return {}
        report_error(rep, where, "run a read-only script through SSM", e)
        return {}
    cid = sent["Command"]["CommandId"]
    pending, outputs = set(ids), {}
    deadline = time.monotonic() + WAIT_SECONDS
    while pending:
        for iid in sorted(pending):
            try:
                inv = ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
            except Exception as e:  # noqa: BLE001
                if (getattr(e, "response", None) or {}).get("Error", {}).get("Code", "") == "InvocationDoesNotExist":
                    continue                           # not registered yet, right after send_command
                report_error(rep, where, "read the script's result", e)
                return {}
            if inv.get("Status") in DONE:
                outputs[iid] = inv
                pending.discard(iid)
        if pending:
            if time.monotonic() > deadline:
                for iid in sorted(pending):
                    rep.add(Status.ERROR, "probe.ssm", f"no result from {names[iid]} within {WAIT_SECONDS} s",
                            f"Command {cid}: aws ssm get-command-invocation", f"{label} on {names[iid]}")
                break
            SLEEP(2)
    done = {}
    for iid in ids:
        inv = outputs.get(iid)
        if inv is None:
            continue
        if inv.get("Status") != "Success":
            rep.add(Status.ERROR, "probe.ssm", f"the script didn't run: {inv.get('Status')}",
                    (inv.get("StandardErrorContent") or "")[:500], f"{label} on {names[iid]}")
            continue
        done[iid] = inv.get("StandardOutputContent", "")
    return done


def run_group(rep: Report, where: str, group: VmGroup, machines: list[tuple[str, str]], ssm) -> None:
    """machines: (instance id, label) of the running machines."""
    p = group.probe
    names = dict(machines)
    label = f"probe {group.name}"
    for iid, out in run_script(rep, where, ssm, machines, script(p), label).items():
        w = f"{label} on {names[iid]}"
        got = parse(out)
        for kind, problems in compare(p, got).items():
            if not {"package": p.packages, "service": p.services, "git": p.git}[kind]:
                continue
            if problems:
                rep.add(Status.FAIL, f"probe.{kind}", f"{len(problems)} {kind} difference(s)", "\n".join(problems), w)
            else:
                rep.add(Status.PASS, f"probe.{kind}", _summary(p, got, kind), where=w)
