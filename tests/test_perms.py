"""perms: the deployed policy of an identity against the files, and may / may not on the deployed copy."""
import json
from argparse import Namespace
from urllib.parse import quote

from cloudexpect.checks.perms import compare
from cloudexpect.cli import cmd_perms
from cloudexpect.result import Status

FILE = {"Version": "2012-10-17", "Statement": [
    {"Sid": "Look", "Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"},
    {"Sid": "NoBuild", "Effect": "Deny", "Action": ["ec2:CreateVpc", "ec2:RunInstances"], "Resource": "*"}]}
OLD = {"Version": "2012-10-17", "Statement": [
    {"Sid": "Look", "Effect": "Allow", "Action": ["ec2:DescribeVpcs", "ec2:DescribeSubnets"], "Resource": "*"},
    {"Sid": "NoBuild", "Effect": "Deny", "Action": ["ec2:CreateVpc", "ec2:RunInstances"], "Resource": "*"},
    {"Sid": "Leftover", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}


class Denied(Exception):
    def __init__(self, action):
        super().__init__(f"User: x is not authorized to perform: {action} on resource: role because no "
                         f"identity-based policy allows the {action} action")
        self.response = {"Error": {"Code": "AccessDenied"}}


class IAM:
    def __init__(self, inline, managed=None, denied=False):
        self.inline, self.managed, self.denied = inline, managed or {}, denied

    def list_role_policies(self, RoleName):
        if self.denied:
            raise Denied("iam:ListRolePolicies")
        return {"PolicyNames": list(self.inline)}

    def get_role_policy(self, RoleName, PolicyName):
        return {"PolicyDocument": quote(json.dumps(self.inline[PolicyName]))}     # URL-encoded, as the API sends it

    def list_attached_role_policies(self, RoleName):
        return {"AttachedPolicies": [{"PolicyName": n, "PolicyArn": f"arn:aws:iam::aws:policy/{n}"} for n in self.managed]}

    def get_policy(self, PolicyArn):
        return {"Policy": {"DefaultVersionId": "v3"}}

    def get_policy_version(self, PolicyArn, VersionId):
        return {"PolicyVersion": {"Document": self.managed[PolicyArn.rsplit("/", 1)[1]]}}


class STS:
    def __init__(self, arn):
        self.arn = arn

    def get_caller_identity(self):
        return {"Account": "111111111111", "Arn": self.arn}


def factory(iam, arn="arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_lab-ro_abc/me"):
    return lambda profile: (lambda service, region: {"sts": STS(arn), "iam": iam}[service])


def run(tmp_path, iam, arn=None, as_=("readonly=ro",)):
    (tmp_path / "ro.json").write_text(json.dumps(FILE))
    cfg = tmp_path / "expect.toml"
    cfg.write_text('[target]\naccount = "111111111111"\n[permissions.readonly]\nfiles = ["ro.json"]\n'
                   'allow = ["ec2:DescribeVpcAttribute"]\ndeny = ["ec2:CreateVpc"]\n')
    f = factory(iam) if arn is None else factory(iam, arn)
    return cmd_perms(Namespace(config=str(cfg), as_=list(as_), json=False), factory=f)


def test_deployed_equals_the_file(tmp_path):
    rep = run(tmp_path, IAM({"AwsSSOInlinePolicy": FILE}))
    assert rep.exit_code == 0
    assert any(r.check == "perms.same" for r in rep.results)
    assert all("(deployed)" in r.message for r in rep.results if r.check.startswith("expect"))


def test_an_outdated_console_copy_is_drift_and_fails_the_live_expectation(tmp_path):
    rep = run(tmp_path, IAM({"AwsSSOInlinePolicy": OLD}))
    assert rep.exit_code == 1
    drift = next(r for r in rep.results if r.check == "perms.drift")
    assert "statement Look: deployed lacks ec2:Describe*; deployed also has ec2:DescribeSubnets, ec2:DescribeVpcs" in drift.hint
    assert "only in the deployed policy: statement Leftover" in drift.hint
    assert any(r.check == "CE201" and "ec2:DescribeVpcAttribute" in r.message for r in rep.results)


def test_managed_policies_are_listed_and_evaluated(tmp_path):
    managed = {"ReadOnlyAccess": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
    rep = run(tmp_path, IAM({"AwsSSOInlinePolicy": FILE}, managed))
    assert any(r.check == "perms.managed" and r.status is Status.WARN for r in rep.results)
    assert rep.exit_code == 0          # inline equals the file; the explicit Deny still wins over the managed Allow *


def test_missing_iam_read_names_the_action(tmp_path):
    rep = run(tmp_path, IAM({}, denied=True))
    assert rep.exit_code == 2
    assert any("iam:ListRolePolicies refused" in r.message for r in rep.results)


def test_not_a_role_and_unknown_name(tmp_path):
    rep = run(tmp_path, IAM({}), arn="arn:aws:iam::111111111111:user/pat")
    assert rep.exit_code == 2 and any(r.check == "perms.identity" for r in rep.results)
    rep = run(tmp_path, IAM({}), as_=("nope=ro",))
    assert rep.exit_code == 2 and "no [permissions.nope]" in rep.results[0].message
    rep = run(tmp_path, IAM({}), as_=("badformat",))
    assert rep.exit_code == 2


def test_compare_without_sids():
    a = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
    assert compare(a, a) == []
    assert compare(a, []) and compare([], a)
