"""snapshot: a stable file of what is in the cloud, and --diff against one (in-memory fakes)."""
import copy
import json
import tomllib
from types import SimpleNamespace

import pytest

from cloudexpect import cli
from cloudexpect.checks import snapshot
from cloudexpect.config import ConfigError
from cloudexpect.result import Status
from test_network import Denied

TAGS = {"Project": "demo", "Env": "lab"}


def tl(name=None, **extra):
    tags = {**TAGS, **({"Name": name} if name else {}), **extra}
    return [{"Key": k, "Value": v} for k, v in tags.items()] + [{"Key": "aws:cloudformation:x", "Value": "y"}]


def world():
    return {
        "account": "111111111111",
        "vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.100.0.0/16", "Tags": tl("demo")},
                 {"VpcId": "vpc-def", "CidrBlock": "172.31.0.0/16", "IsDefault": True}],
        "subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-1", "CidrBlock": "10.100.1.0/24",
                     "AvailabilityZone": "r-a1", "Tags": tl("demo-a")},
                    {"SubnetId": "subnet-def", "VpcId": "vpc-def", "CidrBlock": "172.31.0.0/20"}],
        "igws": [{"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-1"}], "Tags": tl("demo")}],
        "tables": [{"RouteTableId": "rtb-1", "VpcId": "vpc-1", "Tags": tl("demo-public"),
                    "Associations": [{"Main": False, "SubnetId": "subnet-1"}],
                    "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"},
                               {"DestinationCidrBlock": "10.100.0.0/16", "GatewayId": "local"}]}],
        "sgs": [{"GroupId": "sg-web", "GroupName": "demo-web", "VpcId": "vpc-1", "Tags": tl("web")},
                {"GroupId": "sg-db", "GroupName": "demo-db", "VpcId": "vpc-1", "Tags": tl()},
                {"GroupId": "sg-default", "GroupName": "default", "VpcId": "vpc-1"}],
        "rules": [
            {"GroupId": "sg-web", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIpv4": "203.0.113.10/32"},
            {"GroupId": "sg-web", "IpProtocol": "-1", "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0",
             "IsEgress": True},
            {"GroupId": "sg-db", "IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
             "ReferencedGroupInfo": {"GroupId": "sg-web"}},
            {"GroupId": "sg-default", "IpProtocol": "-1", "ReferencedGroupInfo": {"GroupId": "sg-default"}},
        ],
        "peerings": [],
        "machines": [{"InstanceId": "i-1", "InstanceType": "t4g.small", "ImageId": "ami-1", "SubnetId": "subnet-1",
                      "VpcId": "vpc-1", "PrivateIpAddress": "10.100.1.10", "PublicIpAddress": "198.51.100.7",
                      "LaunchTime": "2026-12-01T00:00:00Z", "State": {"Name": "running"},
                      "Placement": {"AvailabilityZone": "r-a1"}, "MetadataOptions": {"HttpTokens": "required"},
                      "IamInstanceProfile": {"Arn": "arn:aws:iam::111111111111:instance-profile/demo-vm"},
                      "SecurityGroups": [{"GroupId": "sg-web"}],
                      "BlockDeviceMappings": [{"DeviceName": "/dev/sda1", "Ebs": {"VolumeId": "vol-1"}}],
                      "Tags": tl("demo-web-1")}],
        "volumes": [{"VolumeId": "vol-1", "Size": 20, "VolumeType": "gp3", "Encrypted": True}],
        "addresses": [{"PublicIp": "198.51.100.7", "AllocationId": "eipalloc-1", "InstanceId": "i-1", "Tags": tl("ip")}],
        "nats": [],
        "dbs": [{"DBInstanceIdentifier": "demo-db", "DBInstanceClass": "db.t4g.micro", "Engine": "mysql",
                 "EngineVersion": "8.4.1", "AllocatedStorage": 20, "StorageType": "gp3", "StorageEncrypted": True,
                 "MultiAZ": False, "PubliclyAccessible": False, "BackupRetentionPeriod": 7,
                 "DeletionProtection": True, "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-db"}], "TagList": tl()},
                {"DBInstanceIdentifier": "not-ours", "TagList": []}],
    }


class FakeEC2:
    def __init__(self, w, region):
        self.w, self.region = w, region

    def _r(self, key):
        if self.region in self.w.get("denied", []):
            raise Denied()
        return self.w[key] if self.region == "r-a" else []

    def describe_vpcs(self, Filters):
        return {"Vpcs": self._r("vpcs")}

    def describe_subnets(self, Filters):
        return {"Subnets": self._r("subnets")}

    def describe_internet_gateways(self, Filters):
        return {"InternetGateways": self._r("igws")}

    def describe_route_tables(self, Filters):
        return {"RouteTables": self._r("tables")}

    def describe_security_groups(self, Filters):
        return {"SecurityGroups": self._r("sgs")}

    def describe_security_group_rules(self, Filters):
        ids = Filters[0]["Values"]
        return {"SecurityGroupRules": [r for r in self._r("rules") if r["GroupId"] in ids]}

    def describe_vpc_peering_connections(self, Filters):
        return {"VpcPeeringConnections": self._r("peerings")}

    def describe_instances(self, Filters):
        return {"Reservations": [{"Instances": self._r("machines")}]}

    def describe_volumes(self, VolumeIds):
        return {"Volumes": [v for v in self._r("volumes") if v["VolumeId"] in VolumeIds]}

    def describe_addresses(self, Filters):
        return {"Addresses": self._r("addresses")}

    def describe_nat_gateways(self, Filters):
        return {"NatGateways": self._r("nats")}


class FakeRDS:
    def __init__(self, w, region):
        self.w, self.region = w, region

    def describe_db_instances(self):
        return {"DBInstances": self.w["dbs"] if self.region == "r-a" else []}


class FakeSTS:
    def __init__(self, w, region):
        self.w = w

    def get_caller_identity(self):
        return {"Account": self.w["account"]}


def clients_for(w):
    return lambda service, region: {"ec2": FakeEC2, "rds": FakeRDS, "sts": FakeSTS}[service](w, region)


def take(w, **kw):
    sc = snapshot.Scope(tags=dict(TAGS), regions=kw.pop("regions", ["r-a", "r-b"]), **kw)
    return snapshot.take(sc, clients_for(w))


def test_snapshot_content():
    snap, rep = take(world())
    assert rep.exit_code == 0
    r = snap["regions"]["r-a"]
    assert snap["regions"]["r-b"] == {}                                    # read, nothing there
    assert r["vpcs"] == {"demo": {"id": "vpc-1", "cidr": "10.100.0.0/16", "tags": {**TAGS, "Name": "demo"}}}
    assert "subnet-def" not in json.dumps(snap) and "vpc-def" not in json.dumps(snap)    # AWS's default VPC
    assert set(r["security_groups"]) == {"web", "demo-db"}                 # Name tag, else group name; no default
    assert r["security_groups"]["web"]["ingress"] == ["tcp 443 from 203.0.113.10/32"]
    assert r["security_groups"]["web"]["egress"] == ["all to 0.0.0.0/0"]
    assert r["security_groups"]["demo-db"]["ingress"] == ["tcp 3306 from @sg:web"]
    assert r["route_tables"]["demo-public"]["routes"] == ["0.0.0.0/0 -> demo", "10.100.0.0/16 -> local"]
    assert r["route_tables"]["demo-public"]["subnets"] == ["demo-a"]
    m = r["machines"]["demo-web-1"]
    assert m["subnet"] == "demo-a" and m["profile"] == "demo-vm" and m["imdsv2"] and m["running"]
    assert m["disks"] == ["/dev/sda1: 20 GiB gp3 encrypted"] and m["security_groups"] == ["web"]
    assert "LaunchTime" not in json.dumps(m) and "public_ip" not in m      # changes by itself
    assert r["addresses"]["198.51.100.7"]["machine"] == "demo-web-1"
    assert set(r["databases"]) == {"demo-db"}                              # only what carries the tags
    assert r["databases"]["demo-db"]["security_groups"] == ["demo-db"]
    assert "aws:cloudformation:x" not in json.dumps(snap)                  # AWS's own tags


def test_defaults_when_asked():
    snap, _ = take(world(), include_defaults=True)
    r = snap["regions"]["r-a"]
    assert "vpc-def" in r["vpcs"] and "default" in r["security_groups"]
    assert r["security_groups"]["default"]["ingress"] == ["all from @sg:default"]


def test_duplicate_names_fall_back_to_ids():
    w = world()
    w["subnets"].append({"SubnetId": "subnet-2", "VpcId": "vpc-1", "CidrBlock": "10.100.2.0/24", "Tags": tl("demo-a")})
    snap, _ = take(w)
    assert set(snap["regions"]["r-a"]["subnets"]) == {"subnet-1", "subnet-2"}


@pytest.mark.parametrize("fmt", ["toml", "json"])
def test_file_round_trip_is_stable(fmt):
    snap, _ = take(world())
    text = snapshot.dumps(snap, fmt)
    assert snapshot.loads(text, fmt) == snap
    again, _ = take(world())
    assert snapshot.dumps(again, fmt) == text                              # same cloud, same bytes
    if fmt == "toml":
        tomllib.loads(text)
        assert '[regions.r-a.machines.demo-web-1]' in text and '[regions.r-b]' in text


def test_toml_and_json_hold_the_same():
    snap, _ = take(world())
    assert snapshot.loads(snapshot.dumps(snap, "toml"), "toml") == snapshot.loads(snapshot.dumps(snap, "json"), "json")


def test_rebuilt_with_new_ids_only_ids_change():
    old, _ = take(world())
    w = world()
    w["machines"][0]["InstanceId"] = "i-2"
    w["addresses"][0]["InstanceId"] = "i-2"
    w["machines"][0]["LaunchTime"] = "2026-12-11T00:00:00Z"
    new, _ = take(w)
    rep = snapshot.diff(old, new)
    assert [(r.message, r.hint) for r in rep.results] == [("changed: machines.demo-web-1.id", "i-1 -> i-2")]


def test_diff_names_added_removed_and_changed():
    old, _ = take(world())
    w = world()
    w["machines"][0]["InstanceType"] = "t4g.medium"
    w["rules"].append({"GroupId": "sg-web", "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"})
    w["dbs"] = []
    w["nats"] = [{"NatGatewayId": "nat-1", "SubnetId": "subnet-1", "Tags": tl("demo-nat")}]
    new, _ = take(w)
    rep = snapshot.diff(old, new, "state.toml")
    got = {(r.check, r.message): r.hint for r in rep.results}
    assert rep.exit_code == 1 and all(r.where == "region r-a" for r in rep.results)
    assert got[("snapshot.changed", "changed: machines.demo-web-1.type")] == "t4g.small -> t4g.medium"
    assert got[("snapshot.changed", "changed: security_groups.web.ingress")] == "+ tcp 22 from 0.0.0.0/0"
    assert ("snapshot.removed", "removed: databases") in got
    assert ("snapshot.added", "added: nat_gateways") in got


def test_no_change_passes():
    snap, _ = take(world())
    rep = snapshot.diff(snap, copy.deepcopy(snap), "state.toml")
    assert rep.exit_code == 0 and rep.results[0].message == "no change since state.toml"


def test_other_format_version_is_an_error():
    snap, _ = take(world())
    assert snapshot.diff({**snap, "format": 99}, snap).exit_code == 2


def test_unreadable_region_gives_no_snapshot():
    w = world()
    w["denied"] = ["r-b"]
    snap, rep = take(w)
    assert snap is None and rep.exit_code == 2


def test_wrong_account_gives_no_snapshot():
    w = world()
    w["account"] = "222222222222"
    snap, rep = take(w, account="111111111111")
    assert snap is None and rep.exit_code == 2


# ---- command line ----

def args(**kw):
    base = {"config": None, "tag": None, "region": None, "out": None, "diff": None, "format": None,
            "include_defaults": False, "profile": None}
    return SimpleNamespace(**{**base, **kw})


@pytest.fixture
def cfg(tmp_path):
    f = tmp_path / "expect.toml"
    f.write_text('[target]\naccount = "111111111111"\nregions = ["r-a", "r-b"]\ntags = { Project = "demo", Env = "lab" }\n')
    return str(f)


def test_cli_write_then_diff(tmp_path, cfg):
    out = tmp_path / "state.toml"
    rep = cli.cmd_snapshot(args(config=cfg, out=str(out)), clients=clients_for(world()))
    assert rep.exit_code == 0 and out.read_text().startswith("# cloudexpect snapshot")
    assert "2 region(s):" in [r.message for r in rep.results if r.check == "snapshot.written"][0]
    assert cli.cmd_snapshot(args(config=cfg, diff=str(out)), clients=clients_for(world())).exit_code == 0
    w = world()
    w["machines"][0]["ImageId"] = "ami-2"
    assert cli.cmd_snapshot(args(config=cfg, diff=str(out)), clients=clients_for(w)).exit_code == 1


def test_cli_json_by_file_name(tmp_path, cfg):
    out = tmp_path / "state.json"
    cli.cmd_snapshot(args(config=cfg, out=str(out)), clients=clients_for(world()))
    assert json.loads(out.read_text())["format"] == 1


def test_cli_nothing_written_on_error(tmp_path, cfg):
    out = tmp_path / "state.toml"
    w = world()
    w["denied"] = ["r-a"]
    rep = cli.cmd_snapshot(args(config=cfg, out=str(out)), clients=clients_for(w))
    assert rep.exit_code == 2 and not out.exists()
    assert any(r.check == "snapshot.incomplete" for r in rep.results)


def test_cli_without_a_file(tmp_path):
    out = tmp_path / "s.json"
    rep = cli.cmd_snapshot(args(tag=["Project=demo", "Env=lab"], region=["r-a"], out=str(out)),
                           clients=clients_for(world()))
    assert rep.exit_code == 0 and "demo-web-1" in out.read_text()


@pytest.mark.parametrize("kw, match", [
    ({}, "--out FILE"),
    ({"out": "x.toml"}, "--region"),
    ({"config": "CFG", "out": "x.toml", "region": ["r-a"]}, "not with -c"),
    ({"region": ["r-a"], "diff": "MISSING"}, "no such file"),
    ({"region": ["r-a"], "diff": "BAD"}, "not a snapshot"),
])
def test_cli_refuses(kw, match, tmp_path, cfg):
    bad = tmp_path / "bad.toml"
    bad.write_text("this is = = not toml")
    kw = {k: ({"CFG": cfg, "MISSING": str(tmp_path / "none.toml"), "BAD": str(bad)}.get(v, v)
              if isinstance(v, str) else v) for k, v in kw.items()}
    with pytest.raises(ConfigError, match=match):
        cli.cmd_snapshot(args(**kw), clients=clients_for(world()))
