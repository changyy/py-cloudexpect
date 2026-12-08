"""Network checks against a small in-memory fake of the EC2 / Route 53 / STS responses."""
import copy

import pytest

from cloudexpect.checks import network
from cloudexpect.config import parse
from cloudexpect.result import Status

CFG = {
    "target": {"account": "111111111111", "tags": {"Project": "demo", "Env": "lab"}},
    "network": {
        "sites": {
            "a": {"region": "r-a", "cidr": "10.100.0.0/16", "subnets": 2,
                  "ingress": [{"proto": "icmp", "from": "@sites"}, {"proto": "tcp", "port": 22, "from": "@sites"}]},
            "b": {"region": "r-b", "cidr": "10.101.0.0/16", "subnets": 2,
                  "ingress": [{"proto": "icmp", "from": "@sites"}, {"proto": "tcp", "port": 22, "from": "@sites"}]},
        },
        "peering": {"between": ["a", "b"], "private_zone": "lab.internal"},
    },
}


def rules(cidrs):
    out = []
    for c in cidrs:
        out += [{"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1, "CidrIpv4": c, "IsEgress": False},
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": c, "IsEgress": False}]
    return out + [{"IpProtocol": "-1", "CidrIpv4": "0.0.0.0/0", "IsEgress": True}]


def built_world():
    both = ["10.100.0.0/16", "10.101.0.0/16"]
    site = lambda vpc, sub, dest: {  # noqa: E731
        "vpcs": [{"VpcId": vpc}], "subnets": [{"SubnetId": f"{sub}-1"}, {"SubnetId": f"{sub}-2"}],
        "igws": [{"InternetGatewayId": f"igw-{vpc}"}], "sgs": [{"GroupId": f"sg-{vpc}"}], "rules": rules(both),
        "tables": [
            {"RouteTableId": f"rtb-main-{vpc}", "Associations": [{"Main": True}], "Routes": []},
            {"RouteTableId": f"rtb-pub-{vpc}", "Associations": [{"SubnetId": f"{sub}-1"}, {"SubnetId": f"{sub}-2"}],
             "Routes": [{"DestinationCidrBlock": dest, "VpcPeeringConnectionId": "pcx-1"}]}],
        "peerings": [],
    }
    w = {"account": "111111111111", "r-a": site("vpc-a", "sn-a", "10.101.0.0/16"),
         "r-b": site("vpc-b", "sn-b", "10.100.0.0/16"),
         "zones": {"vpc-a": ["lab.internal."], "vpc-b": ["lab.internal."]}}
    w["r-a"]["peerings"] = [{"VpcPeeringConnectionId": "pcx-1"}]
    return w


class Denied(Exception):
    def __init__(self):
        super().__init__(
            "An error occurred (AccessDenied) when calling the ListHostedZonesByVPC operation: User: "
            "arn:aws:sts::111111111111:assumed-role/ro/me is not authorized to perform: "
            "route53:ListHostedZonesByVPC because no identity-based policy allows the "
            "route53:ListHostedZonesByVPC action")
        self.response = {"Error": {"Code": "AccessDenied"}}


class TokenRetrievalError(Exception):
    pass


class FakeEC2:
    def __init__(self, w, region):
        self.r = w.get(region, {"vpcs": []})

    def describe_vpcs(self, Filters):
        return {"Vpcs": self.r.get("vpcs", [])}

    def describe_subnets(self, Filters):
        return {"Subnets": self.r["subnets"]}

    def describe_internet_gateways(self, Filters):
        return {"InternetGateways": self.r["igws"]}

    def describe_security_groups(self, Filters):
        return {"SecurityGroups": self.r["sgs"]}

    def describe_security_group_rules(self, Filters):
        return {"SecurityGroupRules": self.r["rules"]}

    def describe_vpc_peering_connections(self, Filters):
        return {"VpcPeeringConnections": self.r.get("peerings", [])}

    def describe_route_tables(self, Filters):
        return {"RouteTables": self.r["tables"]}


class FakeR53:
    def __init__(self, w):
        self.w = w

    def list_hosted_zones_by_vpc(self, VPCId, VPCRegion):
        if self.w.get("r53_denied"):
            raise Denied()
        return {"HostedZoneSummaries": [{"Name": n} for n in self.w["zones"].get(VPCId, [])]}


class FakeSTS:
    def __init__(self, w):
        self.w = w

    def get_caller_identity(self):
        if self.w.get("signed_out"):
            raise TokenRetrievalError("Token has expired and refresh failed")
        return {"Account": self.w["account"], "Arn": "arn:aws:sts::111111111111:assumed-role/ro/me"}


def run(w):
    def clients(service, region):
        return {"ec2": lambda: FakeEC2(w, region), "route53": lambda: FakeR53(w), "sts": lambda: FakeSTS(w)}[service]()
    return network.run(parse(copy.deepcopy(CFG)), clients)


def statuses(rep, check):
    return [r.status for r in rep.results if r.check == check]


def test_built_as_expected():
    rep = run(built_world())
    assert rep.exit_code == 0, [r.message for r in rep.results if r.status is not Status.PASS]
    assert statuses(rep, "network.routes") == [Status.PASS, Status.PASS]
    assert statuses(rep, "network.private-zone") == [Status.PASS, Status.PASS]


def test_nothing_built_is_todo():
    rep = run({"account": "111111111111"})
    assert rep.exit_code == 3
    assert statuses(rep, "network.vpc") == [Status.TODO, Status.TODO]
    assert statuses(rep, "network.peering") == [Status.TODO]


def test_firewall_open_to_the_internet_fails():
    w = built_world()
    w["r-b"]["rules"].append({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0", "IsEgress": False})
    rep = run(w)
    assert rep.exit_code == 1
    bad = [r for r in rep.results if r.check == "network.sg.extra"]
    assert bad and "0.0.0.0/0" in bad[0].hint and bad[0].where.startswith("site b")


def test_missing_ping_rule_fails():
    w = built_world()
    w["r-a"]["rules"] = [r for r in w["r-a"]["rules"] if r["IpProtocol"] != "icmp"]
    rep = run(w)
    assert statuses(rep, "network.sg.missing") == [Status.FAIL]


def test_missing_route_fails():
    w = built_world()
    w["r-b"]["tables"][1]["Routes"] = []
    rep = run(w)
    assert statuses(rep, "network.routes") == [Status.PASS, Status.FAIL]


def test_main_table_counts_when_a_subnet_uses_it():
    w = built_world()
    w["r-a"]["tables"][1]["Associations"] = [{"SubnetId": "sn-a-1"}]  # sn-a-2 falls back to main, which has no route
    assert statuses(run(w), "network.routes")[0] is Status.FAIL


def test_wrong_subnet_count_fails():
    w = built_world()
    w["r-a"]["subnets"] = w["r-a"]["subnets"][:1]
    assert statuses(run(w), "network.subnets") == [Status.FAIL, Status.PASS]


def test_wrong_account_stops():
    w = built_world()
    w["account"] = "222222222222"
    rep = run(w)
    assert rep.exit_code == 2 and len(rep.results) == 1


def test_signed_out_is_error_with_hint():
    w = built_world()
    w["signed_out"] = True
    rep = run(w)
    assert rep.exit_code == 2 and "sso login" in rep.results[0].hint


def test_permission_gap_is_could_not_check_and_says_what_and_where():
    w = built_world()
    w["r53_denied"] = True
    rep = run(w)
    assert rep.exit_code == 2
    errors = [r for r in rep.results if r.status is Status.ERROR]
    assert len(errors) == 1 and errors[0].count == 2                 # same refusal for both VPCs: merged
    assert "route53:ListHostedZonesByVPC refused (the identity's policy doesn't allow it)" in errors[0].message
    assert "deployed copy is older" in errors[0].hint


@pytest.mark.parametrize("text, layer", [
    ("... because no identity-based policy allows the ec2:X action", "the identity's policy"),
    ("... with an explicit deny in a service control policy", "an SCP denies it"),
    ("... with an explicit deny in an identity-based policy", "explicit Deny in the identity's own policy"),
    ("... with an explicit deny in a permissions boundary", "permissions boundary"),
])
def test_refusal_names_the_layer(text, layer):
    from cloudexpect.aws import explain_denied
    action, got, todo = explain_denied(Exception(f"User x is not authorized to perform: ec2:CreateVpc {text}"))
    assert action == "ec2:CreateVpc" and layer in got and todo


@pytest.mark.parametrize("bad", [{"network": {"sites": {"a": {"region": "r"}}}},
                                 {"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/33"}}}},
                                 {"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16"}},
                                              "peering": {"between": ["a", "x"]}}},
                                 {"target": {"provider": "gcp"}}])
def test_bad_config_is_rejected(bad):
    from cloudexpect.config import ConfigError
    with pytest.raises(ConfigError):
        parse(bad)
