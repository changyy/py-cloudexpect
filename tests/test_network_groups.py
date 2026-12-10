"""Security group references, rules pinned to one group, and isolated sites (in-memory fakes)."""
import copy

import pytest

from cloudexpect.build import network as build
from cloudexpect.checks import network
from cloudexpect.config import ConfigError, parse
from cloudexpect.export.terraform import render
from cloudexpect.result import Status
from test_network import FakeR53, FakeSTS, statuses

OFFICE = "203.0.113.10/32"

# Two sites that must never reach each other; each has a web group and a db group that admits the web group.
CFG = {
    "target": {"account": "111111111111", "tags": {"Project": "demo", "Env": "lab"}},
    "network": {
        "sites": {
            name: {"region": f"r-{name}", "cidr": cidr, "ingress": [
                {"proto": "tcp", "port": 443, "from": OFFICE, "sg": "web"},
                {"proto": "tcp", "port": 3306, "from": [OFFICE, "@sg:web"], "sg": "db"},
            ]} for name, cidr in (("a", "10.100.0.0/16"), ("b", "10.101.0.0/16"))
        },
        "isolated": {"between": ["a", "b"]},
    },
}


def site(n):
    web, db = f"sg-web-{n}", f"sg-db-{n}"
    return {
        "vpcs": [{"VpcId": f"vpc-{n}"}],
        "subnets": [{"SubnetId": f"sn-{n}"}],
        "igws": [{"InternetGatewayId": f"igw-{n}"}],
        "sgs": [{"GroupId": web, "GroupName": "web"},
                {"GroupId": db, "GroupName": "demo-db", "Tags": [{"Key": "Name", "Value": "db"}]}],
        "other_sgs": [{"GroupId": f"sg-default-{n}", "GroupName": "default"}],   # untagged: AWS made it
        "rules": [
            {"GroupId": web, "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIpv4": OFFICE, "IsEgress": False},
            {"GroupId": db, "IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "CidrIpv4": OFFICE, "IsEgress": False},
            {"GroupId": db, "IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
             "ReferencedGroupInfo": {"GroupId": web}, "IsEgress": False},
            {"GroupId": web, "IpProtocol": "-1", "CidrIpv4": "0.0.0.0/0", "IsEgress": True},
        ],
        "tables": [{"RouteTableId": f"rtb-{n}", "Associations": [{"Main": True}],
                    "Routes": [{"DestinationCidrBlock": {"a": "10.100.0.0/16", "b": "10.101.0.0/16"}[n], "GatewayId": "local"},
                               {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": f"igw-{n}"}]}],
        "peerings": [],
    }


def world():
    return {"account": "111111111111", "r-a": site("a"), "r-b": site("b"), "zones": {}}


class FakeEC2:
    """Like test_network's fake, but security groups without the agreement's tags show up only when the
    query doesn't filter by tag (as in AWS)."""

    def __init__(self, w, region):
        self.r = w.get(region, {"vpcs": []})
        self.calls = w.setdefault("calls", [])

    def describe_vpcs(self, Filters):
        return {"Vpcs": self.r.get("vpcs", [])}

    def describe_subnets(self, Filters):
        return {"Subnets": self.r["subnets"]}

    def describe_internet_gateways(self, Filters):
        return {"InternetGateways": self.r["igws"]}

    def describe_security_groups(self, Filters):
        tagged = any(f["Name"].startswith("tag:") for f in Filters)
        return {"SecurityGroups": self.r["sgs"] + ([] if tagged else self.r.get("other_sgs", []))}

    def describe_security_group_rules(self, Filters):
        return {"SecurityGroupRules": self.r["rules"]}

    def describe_vpc_peering_connections(self, Filters):
        self.calls.append(Filters)
        return {"VpcPeeringConnections": self.r.get("peerings", [])}

    def describe_route_tables(self, Filters):
        return {"RouteTables": self.r["tables"]}


def run(w, cfg=None):
    def clients(service, region):
        return {"ec2": lambda: FakeEC2(w, region), "route53": lambda: FakeR53(w), "sts": lambda: FakeSTS(w)}[service]()
    return network.run(parse(copy.deepcopy(cfg or CFG)), clients)


def problems(rep):
    return [(r.check, r.message, r.hint) for r in rep.results if r.status is not Status.PASS]


# ---- security group references and pinned groups ----

def test_web_and_db_groups_exactly_as_agreed():
    rep = run(world())
    assert rep.exit_code == 0, problems(rep)
    assert statuses(rep, "network.sg") == [Status.PASS, Status.PASS]


def test_reference_from_another_group_is_extra():
    w = world()
    w["r-a"]["rules"][2]["ReferencedGroupInfo"]["GroupId"] = "sg-default-a"   # db now admits the default group
    rep = run(w)
    extra = [r for r in rep.results if r.check == "network.sg.extra"]
    missing = [r for r in rep.results if r.check == "network.sg.missing"]
    assert rep.exit_code == 1
    assert extra and "sg-default-a (default)" in extra[0].hint and "on sg-db-a (db, demo-db)" in extra[0].hint
    assert missing and "tcp port 3306 from @sg:web on db" in missing[0].hint


def test_rule_on_the_wrong_group_fails():
    w = world()
    w["r-b"]["rules"][0]["GroupId"] = "sg-db-b"            # 443 opened on the db group instead of web
    rep = run(w)
    assert statuses(rep, "network.sg.extra") == [Status.FAIL]
    assert statuses(rep, "network.sg.missing") == [Status.FAIL]


def test_name_tag_or_group_name_both_identify_a_group():
    cfg = copy.deepcopy(CFG)
    for s in cfg["network"]["sites"].values():
        s["ingress"][1]["sg"] = "demo-db"                  # GroupName instead of the Name tag
    assert run(world(), cfg).exit_code == 0


def test_source_group_without_the_tags_is_found_by_name():
    cfg = copy.deepcopy(CFG)
    cfg["network"]["sites"]["a"]["ingress"].append({"proto": "tcp", "port": 22, "from": "@sg:default", "sg": "web"})
    w = world()
    w["r-a"]["rules"].append({"GroupId": "sg-web-a", "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                              "ReferencedGroupInfo": {"GroupId": "sg-default-a"}, "IsEgress": False})
    rep = run(w, cfg)
    assert rep.exit_code == 0, problems(rep)


def test_without_references_in_the_agreement_a_reference_is_extra_and_named():
    cfg = {"target": CFG["target"], "network": {"sites": {"a": {
        "region": "r-a", "cidr": "10.100.0.0/16",
        "ingress": [{"proto": "tcp", "port": 443, "from": OFFICE}, {"proto": "tcp", "port": 3306, "from": OFFICE}]}}}}
    rep = run(world(), cfg)
    extra = [r for r in rep.results if r.check == "network.sg.extra"]
    assert rep.exit_code == 1 and "from sg-web-a (web)" in extra[0].hint


@pytest.mark.parametrize("rule", [{"from": "@sg:"}, {"from": OFFICE, "sg": ""}])
def test_empty_group_name_is_refused(rule):
    with pytest.raises(ConfigError):
        parse({"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16", "ingress": [rule]}}}})


def test_plan_refuses_rules_it_cannot_build():
    def clients(service, region):
        raise AssertionError("plan must refuse before reading the cloud")
    rep, steps = build.plan(parse(copy.deepcopy(CFG)), clients)
    assert steps == [] and rep.exit_code == 2
    err = [r for r in rep.results if r.check == "plan.check-only"][0]
    assert "network.sites.a.ingress[0]" in err.hint and "@sg:NAME" in err.hint


def test_export_refuses_rules_it_cannot_build():
    with pytest.raises(ConfigError, match="not exported"):
        render(parse(copy.deepcopy(CFG)))


# ---- isolated sites ----

def test_isolated_sites_pass():
    rep = run(world())
    assert statuses(rep, "network.isolated") == [Status.PASS]


def test_isolation_asks_for_pending_peerings_too():
    w = world()
    run(w)
    status = [f for call in w["calls"] for f in call if f["Name"] == "status-code"]
    assert status and all("pending-acceptance" in f["Values"] and "active" in f["Values"] for f in status)


def test_a_peering_breaks_isolation():
    w = world()
    w["r-b"]["peerings"] = [{"VpcPeeringConnectionId": "pcx-1", "Status": {"Code": "pending-acceptance"}}]
    rep = run(w)
    bad = [r for r in rep.results if r.check == "network.isolated"]
    assert rep.exit_code == 1 and bad[0].status is Status.FAIL and "pcx-1 (pending-acceptance)" in bad[0].hint


@pytest.mark.parametrize("route, isolated", [
    ({"DestinationCidrBlock": "10.101.0.0/16", "TransitGatewayId": "tgw-1"}, False),
    ({"DestinationCidrBlock": "10.101.5.0/24", "VpcPeeringConnectionId": "pcx-9"}, False),
    ({"DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-1"}, False),
    ({"DestinationCidrBlock": "0.0.0.0/0", "TransitGatewayId": "tgw-1"}, False),
    ({"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1"}, True),
    ({"DestinationCidrBlock": "10.120.0.0/16", "TransitGatewayId": "tgw-1"}, True),   # somewhere else
    ({"DestinationPrefixListId": "pl-1", "GatewayId": "vpce-1"}, True),
])
def test_routes_toward_the_other_site(route, isolated):
    w = world()
    w["r-a"]["tables"][0]["Routes"].append(route)
    rep = run(w)
    got = [r for r in rep.results if r.check == "network.isolated"][0]
    assert (got.status is Status.PASS) == isolated, got.hint
    if not isolated:
        assert got.hint.startswith("a: route") and "reaches b (10.101.0.0/16)" in got.hint


def test_isolation_of_a_missing_vpc_is_todo():
    w = world()
    w["r-b"]["vpcs"] = []
    assert statuses(run(w), "network.isolated") == [Status.TODO]


@pytest.mark.parametrize("net", [
    {"peering": {"between": ["a", "b"]}, "isolated": {"between": ["b", "a"]}},
    {"isolated": {"between": ["a", "a"]}},
    {"isolated": [{"between": ["a", "x"]}]},
])
def test_bad_isolation_is_refused(net):
    sites = {"a": {"region": "r", "cidr": "10.0.0.0/16"}, "b": {"region": "r", "cidr": "10.1.0.0/16"}}
    with pytest.raises(ConfigError):
        parse({"network": {"sites": sites, **net}})


def test_typo_under_isolated_is_refused():
    with pytest.raises(ConfigError, match="between"):
        parse({"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16"}}, "isolated": {"betwen": ["a", "b"]}}})
