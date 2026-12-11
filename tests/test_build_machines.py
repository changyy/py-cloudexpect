"""plan / apply / destroy of machines (`[vms.*] build = true`) and Elastic IPs; CIDR overlaps refused."""
from argparse import Namespace

import pytest

from cloudexpect.build import network as build
from cloudexpect.cli import cmd_apply, cmd_destroy, cmd_plan
from cloudexpect.config import ConfigError, parse
from cloudexpect.export import terraform
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import Cloud

import tomllib

WEB = AGREEMENT + '''
[vms.web]
site = "a"
count = 2
type = "t4g.small"
image = { name = "web-*" }
build = true
public = "elastic"
profile = "web-role"
disk_gb = 20
'''


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(WEB)
    cloud = Cloud()
    cloud("ec2", "r-a").add_image("web-1", "2026-01-01")
    ami = cloud("ec2", "r-a").add_image("web-2", "2026-02-01")          # the newest: launched
    return cfg, tmp_path / "plan.json", cloud, ami


def plan(cfg, out, cloud):
    return cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)


def apply(out, cloud):
    return cmd_apply(Namespace(plan=str(out), profile=None, yes=True, json=False), clients=cloud)


def destroy(cfg, cloud):
    return cmd_destroy(Namespace(config=str(cfg), profile=None, yes=True, json=False), clients=cloud)


def steps(rep):
    return [r.message for r in rep.results if r.check == "plan.step"]


def bad(rep):
    return [(r.status.name, r.check, r.message) for r in rep.results if r.status is not Status.PASS]


def machines(cloud):
    return [i for i in cloud("ec2", "r-a").instances.values() if i["State"]["Name"] not in ("terminated", "shutting-down")]


def test_build_check_and_tear_down_machines(lab):
    cfg, out, cloud, ami = lab
    rep = plan(cfg, out, cloud)
    got = steps(rep)
    assert rep.exit_code == 3
    assert got[-4:] == [f"+ create machine (name=demo-web-1, type=t4g.small, image={ami}, subnet=10.110.1.0/24)",
                        f"+ create machine (name=demo-web-2, type=t4g.small, image={ami}, subnet=10.110.2.0/24)",
                        "+ create address (machine=demo-web-1)", "+ create address (machine=demo-web-2)"]
    cost = [r for r in rep.results if r.check == "plan.cost"][0]
    # 2 × (0.0168 × 730 + 20 × 0.08) + 2 × 0.005 × 730
    assert cost.message.startswith("estimated cost of the agreement: USD 35.03/month")
    assert "2 × t4g.small + 20 GiB gp3 (web) + 2 public IPv4: USD 35.03/month" in cost.hint

    after = apply(out, cloud)
    assert after.exit_code == 0, bad(after)
    assert any(r.check == "vms.count" and r.status is Status.PASS for r in after.results)   # checked after
    ms = machines(cloud)
    assert len(ms) == 2 and len({m["SubnetId"] for m in ms}) == 2                          # spread over subnets
    launch = ms[0]["_launch"]
    assert launch["disks"][0]["Ebs"] == {"Encrypted": True, "VolumeType": "gp3", "DeleteOnTermination": True,
                                         "VolumeSize": 20}
    assert launch["profile"] == {"Name": "web-role"} and launch["key"] is None
    assert launch["nic"]["AssociatePublicIpAddress"] is False
    assert launch["tagged"] == ["instance", "network-interface", "volume"]                  # volumes carry the tags too
    tags = {t["Key"]: t["Value"] for t in ms[0]["Tags"]}
    assert tags == {"Project": "demo", "Env": "lab", "Role": "web", "ManagedBy": "cloudexpect", "Name": "demo-web-1"}
    sg = ms[0]["_launch"]["nic"]["Groups"][0]
    assert cloud("ec2", "r-a").sgs[sg]["GroupName"] == "demo-a-sg"
    addrs = cloud("ec2", "r-a").addresses.values()
    assert sorted(a["InstanceId"] for a in addrs) == sorted(m["InstanceId"] for m in ms)

    again = plan(cfg, out, cloud)
    assert again.exit_code == 0 and any(r.check == "plan.vms" for r in again.results)

    gone = destroy(cfg, cloud)
    assert gone.exit_code == 0, bad(gone)
    assert cloud.count() == 0 and not cloud("ec2", "r-a").addresses


def test_fewer_machines_terminates_the_last_and_releases_its_address(lab):
    cfg, out, cloud, _ = lab
    plan(cfg, out, cloud), apply(out, cloud)
    cfg.write_text(WEB.replace("count = 2", "count = 1"))
    rep = plan(cfg, out, cloud)
    assert [m.split(" (")[0] for m in steps(rep)] == ["- delete machine", "- release address"]
    assert "name=demo-web-2" in steps(rep)[0]
    assert apply(out, cloud).exit_code == 0
    assert [m["Tags"][-1]["Value"] for m in machines(cloud)] == ["demo-web-1"]
    assert len(cloud("ec2", "r-a").addresses) == 1


def test_releasing_an_address_whose_machine_took_the_association_along():
    """Terminating a machine disassociates its address; the plan's association ID is then gone (AWS:
    InvalidAssociationID.NotFound). That counts as done; any other refusal stops the release."""
    from fakes.cloud import ApiError

    class Ec2:
        def __init__(self, code):
            self.code, self.released = code, []

        def disassociate_address(self, AssociationId):
            raise ApiError(self.code)

        def release_address(self, AllocationId):
            self.released.append(AllocationId)

    gone = Ec2("InvalidAssociationID.NotFound")
    build._release_address(gone, {"_alloc": "eipalloc-1", "_assoc": "eipassoc-1"})
    assert gone.released == ["eipalloc-1"]
    denied = Ec2("UnauthorizedOperation")
    with pytest.raises(ApiError):
        build._release_address(denied, {"_alloc": "eipalloc-1", "_assoc": "eipassoc-1"})
    assert denied.released == []


def test_a_stopped_machine_is_started(lab):
    cfg, out, cloud, _ = lab
    plan(cfg, out, cloud), apply(out, cloud)
    machines(cloud)[0]["State"]["Name"] = "stopped"
    rep = plan(cfg, out, cloud)
    assert steps(rep) == ["+ start machine (name=demo-web-1)"]
    assert apply(out, cloud).exit_code == 0


def test_a_machine_that_differs_is_reported_not_replaced(lab):
    cfg, out, cloud, _ = lab
    plan(cfg, out, cloud), apply(out, cloud)
    machines(cloud)[0]["InstanceType"] = "t3.large"
    rep = plan(cfg, out, cloud)
    drift = [r for r in rep.results if r.check == "plan.drift"]
    assert not steps(rep) and drift[0].status is Status.WARN and "agreed t4g.small" in drift[0].message


def test_someone_elses_machine_with_the_groups_tags_is_a_conflict(lab):
    cfg, out, cloud, ami = lab
    plan(cfg, out, cloud), apply(out, cloud)
    region = cloud("ec2", "r-a")
    vpc = next(iter(region.vpcs))
    foreign = region.launch(vpc, "a", ami, tags={"Project": "demo", "Env": "lab", "Role": "web"})
    rep = plan(cfg, out, cloud)
    assert rep.exit_code == 1 and any(foreign in r.message and "isn't managed" in r.message for r in rep.results)
    destroy(cfg, cloud)
    assert foreign in region.instances and region.instances[foreign]["State"]["Name"] == "running"   # never touched


def test_no_image_no_plan(tmp_path):
    cfg, out = tmp_path / "e.toml", tmp_path / "p.json"
    cfg.write_text(WEB)
    rep = plan(cfg, out, Cloud())
    assert rep.exit_code == 1 and any(r.check == "plan.image" for r in rep.results) and not out.exists()


def test_public_none_releases_the_addresses(lab):
    cfg, out, cloud, _ = lab
    plan(cfg, out, cloud), apply(out, cloud)
    cfg.write_text(WEB.replace('public = "elastic"', 'public = "none"'))
    rep = plan(cfg, out, cloud)
    assert [m.split(" (")[0] for m in steps(rep)] == ["- release address", "- release address"]
    assert apply(out, cloud).exit_code == 0 and not cloud("ec2", "r-a").addresses


def test_auto_public_address_and_a_site_without_ingress_still_gets_a_group(tmp_path):
    cfg, out, cloud = tmp_path / "e.toml", tmp_path / "p.json", Cloud()
    cloud("ec2", "r-a").add_image("web-1", "2026-01-01")
    cfg.write_text(WEB.replace('public = "elastic"', 'public = "auto"').replace(
        'ingress = [ { proto = "icmp", from = "@sites" }, { proto = "tcp", port = 22, from = "@sites" } ]', ""))
    assert "+ create security_group" in steps(plan(cfg, out, cloud))
    assert apply(out, cloud).exit_code == 0
    assert all(m["_launch"]["nic"]["AssociatePublicIpAddress"] for m in machines(cloud))


def test_cap_and_unpriced_types(lab):
    cfg, out, cloud, _ = lab
    cfg.write_text(WEB.replace('[target]', '[target]\nmax_monthly_usd = 10'))
    rep = plan(cfg, out, cloud)
    assert rep.exit_code == 1 and any(r.check == "plan.cost-cap" for r in rep.results) and not out.exists()
    cfg.write_text(WEB.replace('[target]', '[target]\nmax_monthly_usd = 100').replace("t4g.small", "x9.huge"))
    rep = plan(cfg, out, cloud)
    capped = [r for r in rep.results if r.check == "plan.cost-cap"]
    assert rep.exit_code == 1 and "no list price for x9.huge in r-a" in capped[0].message
    cfg.write_text(WEB.replace("t4g.small", "x9.huge"))                # no cap: a lower bound, said so
    rep = plan(cfg, out, cloud)
    assert rep.exit_code == 3 and "not priced" in [r for r in rep.results if r.check == "plan.cost"][0].hint


@pytest.mark.parametrize("change, match", [
    (('build = true\n', ''), "only apply to machines cloudexpect builds"),
    (('type = "t4g.small"\n', ''), "needs type"),
    (('public = "elastic"', 'public = "yes"'), "public must be"),
    (('disk_gb = 20', 'disk_gb = 0'), "disk_gb must be"),
    (('subnets = 2\n', ''), "needs subnets"),
    (('[vms.web]', '[vms.web]\nbuild = "yes"'), "build must be true or false"),
])
def test_config_refusals(change, match):
    text = WEB.replace(*change)
    if 'build = "yes"' in text:
        text = text.replace("build = true\n", "")
    with pytest.raises(ConfigError, match=match):
        parse(tomllib.loads(text))


def test_public_needs_an_internet_gateway():
    text = WEB.replace("subnets = 2", "subnets = 2\ninternet_gateway = false")
    with pytest.raises(ConfigError, match="needs an internet gateway"):
        parse(tomllib.loads(text))


def test_export_refuses_machines_it_would_leave_out():
    with pytest.raises(ConfigError, match="machines are built by `cloudexpect apply`"):
        terraform.render(parse(tomllib.loads(WEB)))


# ---------------------------------------------------------------- CIDR overlaps

TWO = AGREEMENT + '''
[network.sites.b]
region = "r-a"
cidr = "10.110.128.0/17"
subnets = 1
'''


def test_sites_that_overlap_are_refused_unless_isolated(tmp_path):
    cfg, out = tmp_path / "e.toml", tmp_path / "p.json"
    cfg.write_text(TWO)
    rep = plan(cfg, out, Cloud())
    assert rep.exit_code == 1 and rep.results[0].check == "plan.cidr" and not out.exists()
    assert "sites a (10.110.0.0/16) and b (10.110.128.0/17) overlap" in rep.results[0].message
    cfg.write_text(TWO + '\n[[network.isolated]]\nbetween = ["a", "b"]\n')
    assert not any(r.check == "plan.cidr" for r in plan(cfg, out, Cloud()).results)


def test_a_new_site_may_not_overlap_a_vpc_already_in_the_region(tmp_path):
    cfg, out, cloud = tmp_path / "e.toml", tmp_path / "p.json", Cloud()
    cfg.write_text(AGREEMENT)
    other = cloud("ec2", "r-a").create_vpc(CidrBlock="10.110.4.0/22", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "someone-else"}]}])["Vpc"]["VpcId"]
    rep = plan(cfg, out, cloud)
    got = [r for r in rep.results if r.check == "plan.cidr"]
    assert rep.exit_code == 1 and got[0].status is Status.FAIL and f"{other} (someone-else): 10.110.4.0/22" in got[0].hint
    assert not steps(rep) and not out.exists()


def test_once_built_an_overlap_is_a_warning(tmp_path):
    cfg, out, cloud = tmp_path / "e.toml", tmp_path / "p.json", Cloud()
    cfg.write_text(AGREEMENT)
    plan(cfg, out, cloud), apply(out, cloud)
    cloud("ec2", "r-a").create_vpc(CidrBlock="10.110.0.0/16")             # someone made one later
    rep = plan(cfg, out, cloud)
    assert [r.status for r in rep.results if r.check == "plan.cidr"] == [Status.WARN] and rep.exit_code == 0


def test_another_cidr_block_of_a_vpc_counts(tmp_path):
    cfg, out, cloud = tmp_path / "e.toml", tmp_path / "p.json", Cloud()
    cfg.write_text(AGREEMENT)
    vid = cloud("ec2", "r-a").create_vpc(CidrBlock="172.16.0.0/16")["Vpc"]["VpcId"]
    cloud("ec2", "r-a").vpcs[vid]["CidrBlockAssociationSet"] = [
        {"CidrBlock": "172.16.0.0/16", "CidrBlockState": {"State": "associated"}},
        {"CidrBlock": "10.110.200.0/24", "CidrBlockState": {"State": "associated"}},
        {"CidrBlock": "10.110.0.0/24", "CidrBlockState": {"State": "disassociated"}}]
    got = [r for r in plan(cfg, out, cloud).results if r.check == "plan.cidr"]
    assert got[0].hint.splitlines()[0] == f"{vid}: 10.110.200.0/24"


def test_destroy_reads_every_page_and_removes_only_its_own(lab):
    cfg, out, cloud, ami = lab
    cfg.write_text(WEB.replace("count = 2", "count = 3"))
    plan(cfg, out, cloud), apply(out, cloud)
    region = cloud("ec2", "r-a")
    vpc = next(iter(region.vpcs))
    foreign = region.launch(vpc, "a", ami, tags={"Project": "demo", "Env": "lab", "Role": "web"})
    destroy(cfg, cloud)                                  # 4 machines: two pages of describe_instances
    assert [i["InstanceId"] for i in machines(cloud)] == [foreign]


def test_someone_elses_address_with_the_groups_tags_is_left_alone(lab):
    cfg, out, cloud, _ = lab
    cfg.write_text(WEB.replace('public = "elastic"', 'public = "none"'))
    region = cloud("ec2", "r-a")
    region.allocate_address(Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [
        {"Key": "Project", "Value": "demo"}, {"Key": "Env", "Value": "lab"}, {"Key": "Role", "Value": "web"},
        {"Key": "Name", "Value": "demo-web-9"}]}])
    assert not any("release" in m for m in steps(plan(cfg, out, cloud)))
    destroy(cfg, cloud)
    assert len(region.addresses) == 1
