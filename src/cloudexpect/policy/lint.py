"""Offline lint of IAM / SCP policy documents, and action-level expectations ("may / may not do X").

Rules (ids are stable, use them to search the docs):
  CE001 file is not a policy document (bad JSON, no Statement)                       FAIL
  CE101 condition key does not exist (covered services) / is unknown (others)        FAIL / WARN
  CE102 Deny with several keys in one `Null` block: denies only when ALL are missing   FAIL
  CE103 malformed action                                                             FAIL
  CE104 Deny by aws:RequestedRegion also blocks global services (IAM, STS, ...)      WARN
  CE105 Allow of every action on every resource without condition                    WARN
  CE106 duplicate Sid                                                                WARN
  CE107 Effect is neither Allow nor Deny                                             FAIL
  CE201 expected allowed, but no Allow statement covers the action                   FAIL
  CE202 expected denied, but an Allow covers it and no unconditional Deny            FAIL

Expectations are evaluated on actions only. Resources and conditions are not evaluated: an Allow with a
condition counts as "allowed" (noted in the message), a Deny with a condition is not counted as a deny.
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path

from ..result import Result, Status
from . import keys as K

ACTION_RE = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9*?]+$")
GLOBAL_PROBES = ["iam:GetRole", "sts:GetCallerIdentity", "organizations:DescribeOrganization",
                 "route53:ListHostedZones", "ce:GetCostAndUsage", "budgets:ViewBudget"]


@dataclass
class Statement:
    file: str
    index: int
    sid: str
    effect: str
    actions: list[str] | None      # Action
    not_actions: list[str] | None  # NotAction
    condition: dict

    @property
    def label(self) -> str:
        return f"{self.file} {self.sid or f'statement {self.index}'}"

    def matches(self, action: str) -> bool:
        a = action.lower()
        if self.actions is not None:
            return any(fnmatch.fnmatchcase(a, p.lower()) for p in self.actions)
        if self.not_actions is not None:
            return not any(fnmatch.fnmatchcase(a, p.lower()) for p in self.not_actions)
        return False


def _list(v):
    if v is None:
        return None
    return v if isinstance(v, list) else [v]


def load_statements(path: Path, name: str | None = None) -> tuple[list[Statement], list[Result]]:
    name = name or str(path)
    try:
        doc = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return [], [Result(Status.FAIL, "CE001", "file not found", where=name)]
    except json.JSONDecodeError as e:
        return [], [Result(Status.FAIL, "CE001", f"not valid JSON: {e}", where=name)]
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if stmts is None:
        return [], [Result(Status.FAIL, "CE001", "no 'Statement' (not a policy document)", where=name)]
    stmts = stmts if isinstance(stmts, list) else [stmts]
    out = []
    for i, s in enumerate(stmts):
        out.append(Statement(name, i, s.get("Sid", ""), s.get("Effect", ""), _list(s.get("Action")),
                             _list(s.get("NotAction")), s.get("Condition") or {}))
    return out, []


def _condition_keys(cond: dict):
    for op, block in cond.items():
        if isinstance(block, dict):
            for key, value in block.items():
                yield op, key, value


def _base_op(op: str) -> str:
    op = op.split(":", 1)[-1]              # ForAllValues:/ForAnyValue:
    return op[:-8] if op.endswith("IfExists") else op


def lint_statements(stmts: list[Statement], known_keys: list[str] | None = None) -> list[Result]:
    res: list[Result] = []
    seen_sids: dict[tuple[str, str], int] = {}
    for s in stmts:
        w = s.file
        if s.effect not in ("Allow", "Deny"):
            res.append(Result(Status.FAIL, "CE107", f"{s.label}: Effect is '{s.effect}'", where=w))
        if s.sid:
            k = (s.file, s.sid)
            if k in seen_sids:
                res.append(Result(Status.WARN, "CE106", f"{s.label}: duplicate Sid", where=w))
            seen_sids[k] = 1
        for a in (s.actions or []) + (s.not_actions or []):
            if a != "*" and not ACTION_RE.match(a):
                res.append(Result(Status.FAIL, "CE103", f"{s.label}: malformed action '{a}'",
                                  "Expected service:Action, e.g. ec2:DescribeVpcs or ec2:Describe*", where=w))
        for _op, key, _value in _condition_keys(s.condition):
            if not K.is_known(key, known_keys):
                svc = K.service_of(key)
                if svc in K.COVERED_SERVICES:
                    res.append(Result(Status.FAIL, "CE101", f"{s.label}: condition key '{key}' does not exist",
                                      "A dry run is authorized exactly like the real call; there is no key to tell them apart."
                                      if key.lower() == "ec2:dryrun" else
                                      "Check the service authorization reference; if AWS added it, list it under [lint] known_condition_keys",
                                      where=w))
                else:
                    res.append(Result(Status.WARN, "CE101", f"{s.label}: condition key '{key}' is not in the bundled list",
                                      "Verify with: aws accessanalyzer validate-policy", where=w))
        if s.effect == "Deny":
            for op, block in s.condition.items():
                if _base_op(op) == "Null" and isinstance(block, dict):
                    trues = [k for k, v in block.items() if str(v).lower() == "true"]
                    if len(trues) > 1:
                        res.append(Result(Status.FAIL, "CE102",
                                          f"{s.label}: denies only when ALL of {', '.join(trues)} are missing",
                                          "Keys in one condition block are ANDed. To require each one, write one Deny statement per key.",
                                          where=w))
            region_ops = [op for op, key, _ in _condition_keys(s.condition)
                          if key.lower() == "aws:requestedregion" and _base_op(op).startswith("StringNot")]
            if region_ops:
                blocked = [p for p in GLOBAL_PROBES if s.matches(p)]
                if blocked:
                    res.append(Result(Status.WARN, "CE104",
                                      f"{s.label}: region limit also blocks global services ({', '.join(blocked)})",
                                      "Global services are served from us-east-1. Use NotAction to exempt them (iam:*, sts:*, ...).",
                                      where=w))
        if (s.effect == "Allow" and s.actions and "*" in s.actions and not s.condition):
            res.append(Result(Status.WARN, "CE105", f"{s.label}: allows every action without condition", where=w))
    return res


def evaluate(stmts: list[Statement], action: str) -> tuple[bool, str]:
    """(allowed?, why) on the action level only."""
    hard_deny = [s for s in stmts if s.effect == "Deny" and not s.condition and s.matches(action)]
    if hard_deny:
        return False, f"denied by {hard_deny[0].label}"
    allows = [s for s in stmts if s.effect == "Allow" and s.matches(action)]
    if not allows:
        return False, "no Allow statement covers it"
    cond = "" if any(not s.condition for s in allows) else " (with conditions)"
    return True, f"allowed by {allows[0].label}{cond}"


def check_expectations(name: str, stmts: list[Statement], allow: list[str], deny: list[str]) -> list[Result]:
    res = []
    where = f"permissions.{name}"
    for a in allow:
        ok, why = evaluate(stmts, a)
        res.append(Result(Status.PASS if ok else Status.FAIL, "CE201" if not ok else "expect.allow",
                          f"may {a}: {why}", "" if ok else "Add it to an Allow statement (or widen a wildcard), then re-apply the policy",
                          where=where))
    for a in deny:
        ok, why = evaluate(stmts, a)
        res.append(Result(Status.FAIL if ok else Status.PASS, "CE202" if ok else "expect.deny",
                          f"may not {a}: {why}", "Remove it from the Allow, or add an explicit Deny" if ok else "",
                          where=where))
    return res
