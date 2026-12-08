"""`cloudexpect vms` against the stateful fake: the network is built by apply, the machines are launched by
the test (cloudexpect only reads them)."""
import json
from argparse import Namespace

import pytest

from cloudexpect.build import network as build
from cloudexpect.cli import cmd_apply, cmd_leftovers, cmd_plan, cmd_vms
from cloudexpect.config import ConfigError, parse
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import ApiError, Cloud

WEB = '''
[vms.web]
site = "a"
count = 2
type = "t4g.small"
image = { name = "web-*" }
min_azs = 2
'''
TAGS = {"Project": "demo", "Env": "lab", "Role": "web"}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    """A built site `a` with two images (web-1 older, web-2 newest) and no machines yet."""
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + WEB)
    cloud, out = Cloud(), tmp_path / "plan.json"
    cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)
    cmd_apply(Namespace(plan=str(out), profile=None, yes=True, json=False), clients=cloud)
    r = cloud.regions["r-a"]
    vpc = next(iter(r.vpcs))
    old, new = r.add_image("web-1", "2026-12-01T00:00:00Z"), r.add_image("web-2", "2026-12-08T00:00:00Z")
    return cfg, cloud, r, vpc, old, new


def vms(cfg, cloud):
    return cmd_vms(Namespace(config=str(cfg), profile=None, json=False), clients=cloud)


def of(rep, check):
    return [r.status for r in rep.results if r.check == check]


def test_two_machines_from_the_newest_image_in_two_azs_pass(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    r.launch(vpc, "b", new, tags=TAGS)
    rep = vms(cfg, cloud)
    assert rep.exit_code == 0, rep.results
    for check in ("vms.count", "vms.type", "vms.image", "vms.imdsv2", "vms.spread", "vms.healthy"):
        assert of(rep, check) == [Status.PASS], check


def test_nothing_launched_is_todo(lab):
    cfg, cloud, *_ = lab
    rep = vms(cfg, cloud)
    assert rep.exit_code == 3 and of(rep, "vms.count") == [Status.TODO]


def test_no_vpc_is_todo(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + WEB)
    rep = vms(cfg, Cloud())
    assert rep.exit_code == 3 and of(rep, "vms.vpc") == [Status.TODO]


def test_a_machine_from_the_older_image_fails_and_is_named(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    stale = r.launch(vpc, "b", old, tags=TAGS)
    rep = vms(cfg, cloud)
    res = next(x for x in rep.results if x.check == "vms.image")
    assert rep.exit_code == 1 and res.status == Status.FAIL
    assert stale in res.hint and "(web-1)" in res.hint and "web-2" in res.message


def test_a_lost_second_az_fails(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    r.launch(vpc, "a", new, tags=TAGS)
    rep = vms(cfg, cloud)
    assert of(rep, "vms.spread") == [Status.FAIL] and rep.exit_code == 1


def test_one_az_without_min_azs_warns(lab):
    cfg, cloud, r, vpc, old, new = lab
    cfg.write_text(cfg.read_text().replace("min_azs = 2\n", ""))
    r.launch(vpc, "a", new, tags=TAGS)
    r.launch(vpc, "a", new, tags=TAGS)
    rep = vms(cfg, cloud)
    assert of(rep, "vms.spread") == [Status.WARN] and rep.exit_code == 0


def test_wrong_count_type_and_imdsv1_fail(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, itype="t3.large", tags=TAGS, tokens="optional")
    rep = vms(cfg, cloud)
    assert of(rep, "vms.count") == [Status.FAIL]
    assert of(rep, "vms.type") == [Status.FAIL]
    assert of(rep, "vms.imdsv2") == [Status.FAIL]


def test_stopped_machines_dont_count_and_are_named(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    off = r.launch(vpc, "b", new, tags=TAGS, state="stopped")
    rep = vms(cfg, cloud)
    res = next(x for x in rep.results if x.check == "vms.count")
    assert res.status == Status.FAIL and f"{off} is stopped" in res.hint


def test_machines_of_other_roles_or_vpcs_are_not_counted(lab):
    cfg, cloud, r, vpc, old, new = lab
    for az in "ab":
        r.launch(vpc, az, new, tags=TAGS)
    r.launch(vpc, "a", old, tags={**TAGS, "Role": "db"})
    r.launch("vpc-elsewhere", "a", old, tags=TAGS)
    assert vms(cfg, cloud).exit_code == 0


def test_many_machines_follow_pages(lab):
    cfg, cloud, r, vpc, old, new = lab
    cfg.write_text(cfg.read_text().replace("count = 2", "count = 5"))
    for az in "abcab":
        r.launch(vpc, az, new, tags=TAGS)
    rep = vms(cfg, cloud)
    assert of(rep, "vms.count") == [Status.PASS], rep.results


@pytest.mark.parametrize("checks,state,status", [
    (("initializing", "ok"), "running", Status.TODO),
    (("ok", "ok"), "pending", Status.TODO),
    (("impaired", "ok"), "running", Status.FAIL),
])
def test_health(lab, checks, state, status):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    r.launch(vpc, "b", new, tags=TAGS, checks=checks, state=state)
    assert of(vms(cfg, cloud), "vms.healthy") == [status]


def test_min_healthy_allows_one_down(lab):
    cfg, cloud, r, vpc, old, new = lab
    cfg.write_text(cfg.read_text() + "min_healthy = 1\n")
    r.launch(vpc, "a", new, tags=TAGS)
    r.launch(vpc, "b", new, tags=TAGS, checks=("impaired", "ok"))
    res = next(x for x in vms(cfg, cloud).results if x.check == "vms.healthy")
    assert res.status == Status.PASS and "impaired" in res.hint


def test_image_by_ssm_and_by_id(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", old, tags=TAGS)
    r.launch(vpc, "b", old, tags=TAGS)
    cloud.parameters["/golden/web"] = old
    cfg.write_text(cfg.read_text().replace('{ name = "web-*" }', '{ ssm = "/golden/web" }'))
    assert of(vms(cfg, cloud), "vms.image") == [Status.PASS]
    cfg.write_text(cfg.read_text().replace('{ ssm = "/golden/web" }', f'"{new}"'))
    assert of(vms(cfg, cloud), "vms.image") == [Status.FAIL]


def test_unreadable_ssm_parameter_is_error(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    cfg.write_text(cfg.read_text().replace('{ name = "web-*" }', '{ ssm = "/missing" }'))
    rep = vms(cfg, cloud)
    assert of(rep, "aws.call") == [Status.ERROR] and rep.exit_code == 2


def test_no_matching_image_is_todo(lab):
    cfg, cloud, r, vpc, old, new = lab
    r.launch(vpc, "a", new, tags=TAGS)
    cfg.write_text(cfg.read_text().replace('"web-*"', '"api-*"'))
    assert of(vms(cfg, cloud), "vms.image") == [Status.TODO]


def test_denied_instances_read_names_the_action(lab, monkeypatch):
    cfg, cloud, r, *_ = lab

    def denied(**kw):
        raise ApiError("UnauthorizedOperation", "You are not authorized to perform this operation. User: x is not "
                       "authorized to perform: ec2:DescribeInstances because no identity-based policy allows the "
                       "ec2:DescribeInstances action")
    monkeypatch.setattr(r, "describe_instances", denied)
    rep = vms(cfg, cloud)
    res = next(x for x in rep.results if x.check == "aws.denied")
    assert rep.exit_code == 2 and "ec2:DescribeInstances" in res.message


def test_leftovers_doesnt_list_agreed_machines(lab):
    cfg, cloud, r, vpc, old, new = lab
    agreed = r.launch(vpc, "a", new, tags=TAGS)
    stray = r.launch(vpc, "b", new, tags={**TAGS, "Role": "debug"})
    rep = cmd_leftovers(Namespace(config=str(cfg), profile=None, json=False), clients=cloud)
    res = next(x for x in rep.results if x.check == "leftovers.other")
    assert stray in res.hint and agreed not in res.hint


def test_json_has_the_vms_results(lab, capsys):
    cfg, cloud, r, vpc, old, new = lab
    out = json.loads(vms(cfg, cloud).to_json())
    assert out["exit_code"] == 3 and any(x["check"] == "vms.count" for x in out["results"])


@pytest.mark.parametrize("bad,says", [
    ({"site": "nope", "count": 1}, "site"),
    ({"site": "a", "count": -1}, "count"),
    ({"site": "a", "count": 1, "image": {"id": "ami-1", "ssm": "/x"}}, "exactly one"),
    ({"site": "a", "count": 1, "image": 5}, "AMI id"),
    ({"site": "a", "count": 1, "min_healthy": 2}, "more than count"),
    ({"site": "a", "count": 1, "min_azs": "two"}, "min_azs"),
])
def test_bad_vms_are_refused(bad, says):
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}}}, "vms": {"web": bad}}
    with pytest.raises(ConfigError, match=says):
        parse(raw)


def test_select_defaults_to_the_role():
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}}},
           "vms": {"web": {"site": "a", "count": 1}, "db": {"site": "a", "count": 1, "select": {"Name": "db-1"}}}}
    cfg = parse(raw)
    assert cfg.vms["web"].select == {"Role": "web"} and cfg.vms["db"].select == {"Name": "db-1"}
    assert cfg.vms["web"].imdsv2 and cfg.vms["web"].min_azs == 1


def test_no_vms_is_error(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT)
    assert vms(cfg, Cloud()).exit_code == 2
