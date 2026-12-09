"""`cloudexpect lb` against the fake cloud: a built site, machines launched and a load balancer set up by the
test (cloudexpect only reads them)."""
from argparse import Namespace

import pytest

from cloudexpect.build import network as build
from cloudexpect.cli import cmd_apply, cmd_lb, cmd_plan
from cloudexpect.config import ConfigError, parse
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import ApiError, Cloud

LB = '''
[vms.web]
site = "a"
count = 2

[lb.web]
site = "a"
name = "web-alb"
scheme = "internet-facing"
listeners = [443]
vms = "web"
min_healthy = 1
min_azs = 2
'''
TAGS = {"Project": "demo", "Env": "lab", "Role": "web"}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    """Site a built; machines m1 (AZ a) and m2 (AZ b); an ALB on 443 with both healthy."""
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + LB)
    cloud, out = Cloud(), tmp_path / "plan.json"
    cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)
    cmd_apply(Namespace(plan=str(out), profile=None, yes=True, json=False), clients=cloud)
    r = cloud.regions["r-a"]
    vpc = next(iter(r.vpcs))
    m1, m2 = r.launch(vpc, "a", "ami-1", tags=TAGS), r.launch(vpc, "b", "ami-1", tags=TAGS)
    elb = cloud("elbv2", "r-a")
    arn = elb.add("web-alb", vpc)
    elb.listen(arn, 443)
    tg = elb.group(arn, "web-tg", {m1: "healthy", m2: "healthy"})
    return cfg, cloud, elb, arn, tg, (m1, m2), vpc


def lb(cfg, cloud):
    return cmd_lb(Namespace(config=str(cfg), profile=None, json=False), clients=cloud)


def of(rep, check):
    return [r.status for r in rep.results if r.check == check]


def test_as_agreed_and_says_how_many_can_go_out(lab):
    cfg, cloud, *_ = lab
    rep = lb(cfg, cloud)
    assert rep.exit_code == 0, rep.results
    res = next(r for r in rep.results if r.check == "lb.healthy")
    assert "2 healthy target(s) in 2 AZ(s)" in res.message and "1 can be taken out" in res.message


def test_no_spare_target_says_an_update_interrupts(lab):
    cfg, cloud, *_ = lab
    cfg.write_text(cfg.read_text().replace("min_healthy = 1", "min_healthy = 2"))
    res = next(r for r in lb(cfg, cloud).results if r.check == "lb.healthy")
    assert res.status == Status.PASS and "an update interrupts the service" in res.message


def test_not_created_is_todo(lab):
    cfg, cloud, elb, *_ = lab
    elb.lbs.clear()
    rep = lb(cfg, cloud)
    assert rep.exit_code == 3 and of(rep, "lb.exists") == [Status.TODO]


def test_provisioning_is_todo(lab):
    cfg, cloud, elb, *_ = lab
    elb.lbs["web-alb"]["State"]["Code"] = "provisioning"
    assert lb(cfg, cloud).exit_code == 3


def test_another_listener_port_fails(lab):
    cfg, cloud, elb, arn, *_ = lab
    elb.listen(arn, 8080)
    res = next(r for r in lb(cfg, cloud).results if r.check == "lb.listeners")
    assert res.status == Status.FAIL and "not agreed: port 8080" in res.hint


def test_unhealthy_below_min_fails_and_initial_is_todo(lab):
    cfg, cloud, elb, arn, tg, (m1, m2), _ = lab
    elb.groups[tg]["_t"] = {m1: "unhealthy", m2: "unhealthy"}
    assert of(lb(cfg, cloud), "lb.healthy") == [Status.FAIL]
    elb.groups[tg]["_t"] = {m1: "initial", m2: "initial"}
    assert of(lb(cfg, cloud), "lb.healthy") == [Status.TODO]


def test_healthy_targets_in_one_az_fail_the_spread(lab):
    cfg, cloud, elb, arn, tg, (m1, m2), _ = lab
    elb.groups[tg]["_t"] = {m1: "healthy", m2: "draining"}
    rep = lb(cfg, cloud)
    assert of(rep, "lb.spread") == [Status.FAIL] and of(rep, "lb.healthy") == [Status.PASS]


def test_a_machine_left_out_after_an_update_fails(lab):
    cfg, cloud, elb, arn, tg, (m1, m2), _ = lab
    del elb.groups[tg]["_t"][m2]
    res = [r for r in lb(cfg, cloud).results if r.check == "lb.vms"]
    assert [r.status for r in res] == [Status.FAIL] and m2 in res[0].hint


def test_a_target_outside_the_group_warns(lab):
    cfg, cloud, elb, arn, tg, (m1, m2), _ = lab
    elb.groups[tg]["_t"]["i-stranger"] = "unused"
    assert Status.WARN in of(lb(cfg, cloud), "lb.vms")


def test_wrong_scheme_and_too_few_azs_fail(lab):
    cfg, cloud, elb, *_ = lab
    elb.lbs["web-alb"].update(Scheme="internal", AvailabilityZones=[{"ZoneName": "r-aa"}])
    rep = lb(cfg, cloud)
    assert of(rep, "lb.scheme") == [Status.FAIL] and of(rep, "lb.azs") == [Status.FAIL]


def test_in_another_vpc_fails(lab):
    cfg, cloud, elb, *_ = lab
    elb.lbs["web-alb"]["VpcId"] = "vpc-other"
    assert of(lb(cfg, cloud), "lb.vpc") == [Status.FAIL]


def test_named_target_group_missing_fails(lab):
    cfg, cloud, *_ = lab
    cfg.write_text(cfg.read_text() + 'target_group = "api-tg"\n')
    assert of(lb(cfg, cloud), "lb.targets") == [Status.FAIL]


def test_denied_describe_names_the_action(lab, monkeypatch):
    cfg, cloud, elb, *_ = lab

    def denied(**kw):
        raise ApiError("AccessDenied", "User: x is not authorized to perform: elasticloadbalancing:DescribeLoadBalancers "
                       "because no identity-based policy allows the elasticloadbalancing:DescribeLoadBalancers action")
    monkeypatch.setattr(elb, "describe_load_balancers", denied)
    rep = lb(cfg, cloud)
    assert rep.exit_code == 2 and "elasticloadbalancing:DescribeLoadBalancers" in rep.results[-1].message


def test_no_vpc_is_todo(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + LB)
    assert lb(cfg, Cloud()).exit_code == 3


def test_min_healthy_defaults_to_the_group_count():
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}}},
           "vms": {"web": {"site": "a", "count": 3}}, "lb": {"web": {"site": "a", "vms": "web"}, "solo": {"site": "a"}}}
    cfg = parse(raw)
    assert cfg.lbs["web"].min_healthy == 3 and cfg.lbs["solo"].min_healthy == 1 and cfg.lbs["web"].lb_name == "web"


@pytest.mark.parametrize("bad,says", [
    ({"site": "nope"}, "site"),
    ({"site": "a", "vms": "nope"}, "vms"),
    ({"site": "a", "scheme": "public"}, "scheme"),
    ({"site": "a", "listeners": [0]}, "listeners"),
    ({"site": "a", "min_azs": -1}, "min_azs"),
])
def test_bad_lb_is_refused(bad, says):
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}, "b": {"region": "r-a", "cidr": "10.1.0.0/16"}}},
           "lb": {"web": bad}}
    with pytest.raises(ConfigError, match=says):
        parse(raw)


def test_lb_and_vms_on_different_sites_is_refused():
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}, "b": {"region": "r-a", "cidr": "10.1.0.0/16"}}},
           "vms": {"web": {"site": "b", "count": 1}}, "lb": {"web": {"site": "a", "vms": "web"}}}
    with pytest.raises(ConfigError, match="differs"):
        parse(raw)


def test_no_lb_is_error(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT)
    assert lb(cfg, Cloud()).exit_code == 2
