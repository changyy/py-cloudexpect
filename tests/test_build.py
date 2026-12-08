"""plan / apply / destroy against a stateful fake cloud: the whole loop, drift, conflicts, refusals."""
import json
from argparse import Namespace

import pytest

from cloudexpect.build import network as build
from cloudexpect.cli import cmd_apply, cmd_destroy, cmd_plan
from cloudexpect.result import Status
from fake_cloud import Cloud

AGREEMENT = '''
[agreement]
summary = "one lab site, ping and SSH from inside only"
[target]
account = "111111111111"
tags = { Project = "demo", Env = "lab" }
[network.sites.a]
region = "r-a"
cidr = "10.110.0.0/16"
subnets = 2
ingress = [ { proto = "icmp", from = "@sites" }, { proto = "tcp", port = 22, from = "@sites" } ]
'''


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT)
    return cfg, tmp_path / "plan.json", Cloud()


def plan(cfg, out, cloud):
    return cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)


def apply(out, cloud, yes=True):
    return cmd_apply(Namespace(plan=str(out), profile=None, yes=yes, json=False), clients=cloud)


def destroy(cfg, cloud, yes=True):
    return cmd_destroy(Namespace(config=str(cfg), profile=None, yes=yes, json=False), clients=cloud)


def steps(rep):
    return [r.message for r in rep.results if r.check == "plan.step"]


def test_the_whole_loop(lab):
    cfg, out, cloud = lab
    rep = plan(cfg, out, cloud)
    assert rep.exit_code == 3
    assert steps(rep) == [
        "+ create vpc (cidr=10.110.0.0/16, region=r-a)",
        "+ create subnet (cidr=10.110.1.0/24, az=r-aa)", "+ create subnet (cidr=10.110.2.0/24, az=r-ab)",
        "+ create internet_gateway", "+ create route_table", "+ create route (destination=0.0.0.0/0, via=internet_gateway)",
        "+ associate route_table (subnet=10.110.1.0/24)", "+ associate route_table (subnet=10.110.2.0/24)",
        "+ create security_group",
        "+ authorize ingress (proto=icmp, from=8, to=-1, cidr=10.110.0.0/16)",
        "+ authorize ingress (proto=tcp, from=22, to=22, cidr=10.110.0.0/16)"]
    assert json.loads(out.read_text())["config_sha256"]
    after = apply(out, cloud)
    assert after.exit_code == 0, [(r.status, r.message) for r in after.results]   # checked after building
    assert after.agreement["summary"].startswith("one lab site")
    again = plan(cfg, out, cloud)
    assert again.exit_code == 0 and any("nothing to do" in r.message for r in again.results)
    gone = destroy(cfg, cloud)
    assert gone.exit_code == 0 and cloud.count() == 0
    vpcs = cloud("ec2", "r-a").vpcs
    assert vpcs == {}                                   # main route table and default SG went with the VPC


def test_drift_is_planned_back_and_fixed(lab):
    cfg, out, cloud = lab
    plan(cfg, out, cloud), apply(out, cloud)
    region = cloud("ec2", "r-a")
    sg = next(g["GroupId"] for g in region.sgs.values() if g["GroupName"] != "default")
    region.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    rep = plan(cfg, out, cloud)
    assert steps(rep) == ["- revoke ingress (proto=tcp, from=22, to=22, cidr=0.0.0.0/0)"]
    assert apply(out, cloud).exit_code == 0


def test_a_resource_that_is_not_ours_is_a_conflict_and_never_touched(lab):
    cfg, out, cloud = lab
    region = cloud("ec2", "r-a")
    region.create_vpc(CidrBlock="10.110.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Project", "Value": "demo"}, {"Key": "Env", "Value": "lab"}]}])          # built by someone else
    rep = plan(cfg, out, cloud)
    assert rep.exit_code == 1 and any("isn't managed by cloudexpect" in r.message for r in rep.results)
    assert not out.exists()                             # no plan saved for a conflict
    assert destroy(cfg, cloud).exit_code == 0 and len(region.vpcs) == 1     # destroy leaves it alone


def test_apply_refuses_when_the_cloud_or_the_agreement_changed(lab):
    cfg, out, cloud = lab
    plan(cfg, out, cloud)
    cloud("ec2", "r-a").create_vpc(CidrBlock="10.110.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Project", "Value": "demo"}, {"Key": "Env", "Value": "lab"}, {"Key": "ManagedBy", "Value": "cloudexpect"}]}])
    rep = apply(out, cloud)
    assert rep.exit_code == 2 and rep.results[0].check == "apply.changed"
    plan(cfg, out, cloud)
    cfg.write_text(AGREEMENT.replace("subnets = 2", "subnets = 1"))
    rep = apply(out, cloud)
    assert rep.exit_code == 2 and rep.results[0].check == "apply.stale"


def test_apply_without_a_yes_builds_nothing(lab):
    cfg, out, cloud = lab
    plan(cfg, out, cloud)
    rep = apply(out, cloud, yes=False)                  # no terminal in tests, no --yes
    assert rep.exit_code == 3 and rep.results[0].check == "apply.declined" and cloud.count() == 0
    assert destroy(cfg, cloud, yes=False).exit_code == 0     # nothing to destroy: nothing asked


def test_a_run_stopped_halfway_is_resumed_by_a_new_plan(lab):
    cfg, out, cloud = lab
    plan(cfg, out, cloud)
    cloud.fail_after = 3
    rep = apply(out, cloud)
    assert rep.exit_code == 2 and any(r.check == "apply.partial" for r in rep.results)
    cloud.fail_after = None
    rest = plan(cfg, out, cloud)
    assert rest.exit_code == 3 and not any("create vpc" in m for m in steps(rest))
    assert apply(out, cloud).exit_code == 0


def test_destroy_asks_and_deletes_in_order(lab):
    cfg, out, cloud = lab
    plan(cfg, out, cloud), apply(out, cloud)
    assert destroy(cfg, cloud, yes=False).exit_code == 3 and cloud.count() > 0
    assert destroy(cfg, cloud).exit_code == 0 and cloud.count() == 0


def test_wrong_account_no_tags_and_unsupported_parts(tmp_path):
    cfg = tmp_path / "e.toml"
    cfg.write_text(AGREEMENT)
    rep = cmd_plan(Namespace(config=str(cfg), profile=None, out=None, json=False), clients=Cloud(account="222222222222"))
    assert rep.exit_code == 2 and rep.results[0].check == "aws.account"
    cfg.write_text(AGREEMENT.replace('tags = { Project = "demo", Env = "lab" }', ""))
    rep = cmd_plan(Namespace(config=str(cfg), profile=None, out=None, json=False), clients=Cloud())
    assert rep.exit_code == 2 and rep.results[0].check == "plan.tags"
    cfg.write_text(AGREEMENT + '''
[network.sites.b]
region = "r-b"
cidr = "10.111.0.0/16"
[network.peering]
between = ["a", "b"]
''')
    rep = cmd_plan(Namespace(config=str(cfg), profile=None, out=None, json=False), clients=Cloud())
    assert any(r.status is Status.WARN and r.check == "plan.unsupported" for r in rep.results)
