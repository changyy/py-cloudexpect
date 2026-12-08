"""perms: is the policy deployed for an identity the one in your files, and does it allow / deny what the
agreement says? Read-only.

For each `--as NAME=PROFILE` ([permissions.NAME] in the expectation file):
1. the identity behind PROFILE (an assumed role, e.g. an IAM Identity Center permission set);
2. the policies deployed on that role: inline policies (compared with the files) and attached managed
   policies (listed, not compared);
3. **drift**: statements of the files missing from the deployed inline policy, extra ones, and changed
   ones (actions added / removed), matched by Sid. This catches a console copy older than its file;
4. the agreement's `allow` / `deny`, evaluated against the **deployed** statements.

Needs, on its own role: iam:ListRolePolicies, iam:GetRolePolicy, iam:ListAttachedRolePolicies (and
iam:GetPolicy + iam:GetPolicyVersion if managed policies are attached).
"""
from __future__ import annotations

import json
from urllib.parse import unquote

from ..config import Config, PermissionExpectation
from ..policy.lint import Statement, check_expectations, load_statements
from ..result import Report, Status
from .network import Stop, _call


def _doc(d) -> dict:
    if isinstance(d, str):                      # the IAM API returns URL-encoded JSON; boto3 usually decodes it
        d = json.loads(unquote(d))
    return d


def _as_list(v):
    return sorted(v) if isinstance(v, list) else ([v] if v is not None else None)


def canonical(stmt: dict) -> dict:
    c = {"Effect": stmt.get("Effect")}
    for k in ("Action", "NotAction", "Resource", "NotResource"):
        if k in stmt:
            c[k] = _as_list(stmt[k])
    if stmt.get("Condition"):
        c["Condition"] = json.loads(json.dumps(stmt["Condition"], sort_keys=True))
    return c


def _statements(doc: dict) -> list[dict]:
    st = doc.get("Statement", [])
    return st if isinstance(st, list) else [st]


def compare(file_stmts: list[dict], deployed_stmts: list[dict]) -> list[str]:
    """Differences, one line each; empty when the deployed policy says the same as the files."""
    def keyed(stmts):
        out, anon = {}, []
        for s in stmts:
            (out.__setitem__(s["Sid"], canonical(s)) if s.get("Sid") else anon.append(canonical(s)))
        return out, anon
    f, fa = keyed(file_stmts)
    d, da = keyed(deployed_stmts)
    diff = []
    for sid in sorted(set(f) - set(d)):
        diff.append(f"missing in the deployed policy: statement {sid}")
    for sid in sorted(set(d) - set(f)):
        diff.append(f"only in the deployed policy: statement {sid}")
    for sid in sorted(set(f) & set(d)):
        if f[sid] != d[sid]:
            fa_, da_ = set(f[sid].get("Action") or []), set(d[sid].get("Action") or [])
            parts = []
            if fa_ - da_:
                parts.append("deployed lacks " + ", ".join(sorted(fa_ - da_)))
            if da_ - fa_:
                parts.append("deployed also has " + ", ".join(sorted(da_ - fa_)))
            other = {k for k in set(f[sid]) | set(d[sid]) if k != "Action" and f[sid].get(k) != d[sid].get(k)}
            if other:
                parts.append("differs in " + ", ".join(sorted(other)))
            diff.append(f"statement {sid}: " + "; ".join(parts or ["differs"]))
    unmatched_f = [s for s in fa if s not in da]
    unmatched_d = [s for s in da if s not in fa]
    diff += [f"missing in the deployed policy: a statement without Sid ({s.get('Effect')} {s.get('Action') or s.get('NotAction')})" for s in unmatched_f]
    diff += [f"only in the deployed policy: a statement without Sid ({s.get('Effect')} {s.get('Action') or s.get('NotAction')})" for s in unmatched_d]
    return diff


def _role_of(arn: str) -> str | None:
    # arn:aws:sts::111111111111:assumed-role/ROLE/session
    if ":assumed-role/" in arn:
        return arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return None


def check_one(rep: Report, cfg: Config, perm: PermissionExpectation, profile: str, clients) -> None:
    where = f"permissions.{perm.name} as {profile}"
    region = cfg.regions[0] if cfg.regions else "us-east-1"
    ident = _call(rep, where, "read the caller identity", clients("sts", region).get_caller_identity)
    if ident is None:
        return
    if cfg.account and ident.get("Account") != cfg.account:
        rep.add(Status.ERROR, "aws.account", f"{profile} is in account {ident.get('Account')}, expected {cfg.account}",
                where=where)
        return
    role = _role_of(ident.get("Arn", ""))
    if not role:
        rep.add(Status.ERROR, "perms.identity", f"{ident.get('Arn')} is not an assumed role",
                "perms reads the policies of a role (e.g. an IAM Identity Center permission set)", where)
        return
    iam = clients("iam", region)
    names = _call(rep, where, f"list the inline policies of role {role}", iam.list_role_policies, RoleName=role)
    if names is None:
        return
    deployed_inline: list[dict] = []
    for n in names.get("PolicyNames", []):
        got = _call(rep, where, f"read inline policy {n}", iam.get_role_policy, RoleName=role, PolicyName=n)
        if got is None:
            return
        deployed_inline += _statements(_doc(got["PolicyDocument"]))
    attached = _call(rep, where, f"list the managed policies of role {role}", iam.list_attached_role_policies, RoleName=role)
    if attached is None:
        return
    deployed_managed: list[dict] = []
    for a in attached.get("AttachedPolicies", []):
        meta = _call(rep, where, f"read managed policy {a['PolicyName']}", iam.get_policy, PolicyArn=a["PolicyArn"])
        if meta is None:
            return
        ver = _call(rep, where, f"read managed policy {a['PolicyName']}", iam.get_policy_version,
                    PolicyArn=a["PolicyArn"], VersionId=meta["Policy"]["DefaultVersionId"])
        if ver is None:
            return
        deployed_managed += _statements(_doc(ver["PolicyVersion"]["Document"]))
        rep.add(Status.WARN, "perms.managed", f"managed policy {a['PolicyName']} is attached too (evaluated, not compared)",
                where=where)

    file_stmts = [s for f in perm.files for s in _statements(json.loads(f.read_text()))]
    diff = compare(file_stmts, deployed_inline)
    if diff:
        rep.add(Status.FAIL, "perms.drift", f"the deployed policy of {role} differs from "
                + ", ".join(f.name for f in perm.files),
                "\n".join(diff) + "\nDeploy the file again (e.g. paste it into the permission set's inline policy), "
                "or update the file if the deployed one is right.", where)
    else:
        rep.add(Status.PASS, "perms.same", f"deployed policy of {role} = {', '.join(f.name for f in perm.files)}",
                where=where)

    stmts = [Statement(f"deployed:{role}", i, s.get("Sid", ""), s.get("Effect", ""),
                       _as_list(s.get("Action")) if "Action" in s else None,
                       _as_list(s.get("NotAction")) if "NotAction" in s else None, s.get("Condition") or {})
             for i, s in enumerate(deployed_inline + deployed_managed)]
    for r in check_expectations(perm.name, stmts, perm.allow, perm.deny):
        r.where = where
        r.message = r.message + " (deployed)"
        rep.results.append(r)


def run(cfg: Config, mapping: dict[str, str], factory) -> Report:
    """mapping: permission set name -> profile. factory(profile) -> clients(service, region)."""
    rep = Report(agreement=cfg.agreement)
    known = {p.name: p for p in cfg.permissions}
    if not mapping:
        rep.add(Status.ERROR, "usage", "say which profile acts as which permission set: --as NAME=PROFILE",
                f"[permissions.*] in the file: {', '.join(known) or '(none)'}")
        return rep
    for name, profile in mapping.items():
        if name not in known:
            rep.add(Status.ERROR, "usage", f"no [permissions.{name}] in the expectation file",
                    f"known: {', '.join(known) or '(none)'}")
            continue
        try:
            check_one(rep, cfg, known[name], profile, factory(profile))
        except Stop:
            continue
    return rep


__all__ = ["run", "compare", "canonical", "load_statements"]
