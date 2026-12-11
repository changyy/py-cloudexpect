"""`cost` without a file: the signed-in account, every enabled region, optional tag filter and subtotals."""
import copy
from types import SimpleNamespace

import pytest

from cloudexpect import cli
from cloudexpect.checks import cost
from cloudexpect.config import ConfigError
from cloudexpect.result import Status
from test_cost import TAGLIST, FakeBudgets, FakeEC2, FakePricing, FakeRDS, FakeSTS, msgs, total_of, world
from test_network import Denied

OTHER = [{"Key": "Project", "Value": "other"}]


class RegionEC2(FakeEC2):
    """One fake region; `w["regions"]` is what the account lists, `w["denied"]` the regions it may not read."""

    def __init__(self, w, region):
        super().__init__(w)
        self.region = region

    def describe_regions(self):
        if self.w.get("no_list"):
            raise Denied()
        return {"Regions": [{"RegionName": r} for r in self.w["regions"]]}

    def describe_instances(self, Filters):
        if self.region in self.w.get("denied", []):
            raise Denied()
        if self.region != "r-a":
            return {"Reservations": []}
        tags = {f["Name"][4:]: f["Values"][0] for f in Filters if f["Name"].startswith("tag:")}
        return {"Reservations": [{"Instances": [m for m in self.w["machines"]
                                                if all({t["Key"]: t["Value"] for t in m.get("Tags", [])}.get(k) == v
                                                       for k, v in tags.items())]}]}

    def describe_volumes(self, Filters=None, VolumeIds=None):
        return super().describe_volumes(Filters, VolumeIds) if self.region == "r-a" else {"Volumes": []}

    def describe_addresses(self, Filters):
        return super().describe_addresses(Filters) if self.region == "r-a" else {"Addresses": []}

    def describe_network_interfaces(self, NetworkInterfaceIds):
        return {"NetworkInterfaces": [{"NetworkInterfaceId": i, "RequesterManaged": True,
                                       "Description": "RDSNetworkInterface"} for i in NetworkInterfaceIds
                                      if i.startswith("eni-rds")]}


class RegionRDS(FakeRDS):
    def __init__(self, w, region):
        super().__init__(w)
        self.region = region

    def describe_db_instances(self):
        return super().describe_db_instances() if self.region == "r-a" else {"DBInstances": []}


def account_world():
    w = world()
    w["regions"] = ["r-a", "r-b"]
    w["machines"][0]["Tags"] = TAGLIST
    w["machines"][1]["Tags"] = OTHER
    w["volumes"][0]["Tags"] = TAGLIST                          # vol-2 is untagged: it follows its machine
    w["eips"][0]["Tags"] = TAGLIST
    w["eips"].append({"PublicIp": "198.51.100.9", "AssociationId": "a-9", "NetworkInterfaceId": "eni-rds-1"})
    return w


def clients_for(w):
    def clients(service, region):
        if service == "ec2":
            return RegionEC2(w, region)
        if service == "rds":
            return RegionRDS(w, region)
        return {"budgets": FakeBudgets, "sts": FakeSTS, "pricing": FakePricing}[service](w)
    return clients


def run(w, **kw):
    return cost.run_account(clients_for(w), **kw)


def test_the_whole_account_by_project():
    rep = run(account_world(), by="Project")
    assert rep.exit_code == 0, [(r.check, r.message) for r in rep.results if r.status is not Status.PASS]
    assert "account 111111111111" in msgs(rep, "cost.scope")[0] and "2 region(s)" in msgs(rep, "cost.scope")[0]
    items = msgs(rep, "cost.item")
    assert "[Project=demo] 1 × t4g.small running: USD 14.60/month" in items
    assert "[Project=other] 1 machine(s) stopped (only their volumes cost): USD 0.00/month" in items
    assert "[Project=other] 10 GiB gp3 volumes: USD 1.00/month" in items          # untagged, follows its machine
    assert "[(no Project)] 1 public IPv4 address(es), 1 not attached to anything: USD 3.65/month" in items
    # the database's public address (on an RDS interface) is the database's, not counted twice
    assert "[Project=demo] 2 public IPv4 address(es): USD 7.30/month" in items
    groups = msgs(rep, "cost.group")
    assert groups[0].startswith("Project=demo") and any(g.startswith("(no Project)") for g in groups)
    assert total_of(rep) == pytest.approx(sum(float(i.split("USD ")[1].split("/")[0]) for i in items), abs=0.02)


def test_someone_elses_database_counts_in_the_account_view():
    rep = run(account_world())          # db.r6g.large has no list price in the fake: named as unpriced
    assert any("someone-elses" in m for m in msgs(rep, "cost.unpriced"))


def test_a_tag_narrows_it_down():
    rep = run(account_world(), tags={"Project": "demo"})
    assert "Project=demo" in msgs(rep, "cost.scope")[0]
    assert not any("stopped" in i or "someone-elses" in i for i in msgs(rep, "cost.item"))


def test_regions_it_may_not_read_are_left_out_and_said():
    w = account_world()
    w["regions"] = ["r-a", "r-b", "r-c"]
    w["denied"] = ["r-b", "r-c"]
    rep = run(w)
    skipped = [r for r in rep.results if r.check == "cost.skipped"]
    assert rep.exit_code == 0 and skipped[0].status is Status.WARN and skipped[0].hint == "r-b, r-c"
    assert "incomplete: 2 region(s) not read (r-b, r-c)" in msgs(rep, "cost.total")[0]


def test_a_named_region_that_cannot_be_read_is_an_error():
    w = account_world()
    w["denied"] = ["r-b"]
    rep = run(w, regions=["r-a", "r-b"])
    assert rep.exit_code == 2 and not msgs(rep, "cost.total")


def test_when_the_account_may_not_list_regions_every_known_one_is_tried(monkeypatch):
    w = account_world()
    w["no_list"] = True
    monkeypatch.setattr(cost, "known_regions", lambda: ["r-a", "r-z"])
    rep = run(w)
    assert [r.status for r in rep.results if r.check == "cost.regions"] == [Status.WARN]
    assert "2 region(s)" in msgs(rep, "cost.scope")[0] and rep.exit_code == 0


def test_cap_and_budget_without_a_file():
    w = account_world()
    assert run(w, cap=10).exit_code == 1
    w["budgets"] = []
    got = [r for r in run(w).results if r.check == "cost.budget"]
    assert got[0].status is Status.WARN and "management account" in got[0].hint


def test_any_account_is_fine_without_a_file(monkeypatch):
    w = account_world()
    w["account"] = "222222222222"
    monkeypatch.setattr(FakeBudgets, "describe_budgets", lambda self, AccountId: {"Budgets": []})
    assert run(w).exit_code == 0


def test_by_also_works_with_a_file():
    from cloudexpect.config import parse
    from test_cost import CFG, clients_for as file_clients
    w = world()
    w["machines"][0]["Tags"] = TAGLIST
    rep = cost.run(parse(copy.deepcopy(CFG)), file_clients(w), by="Env")
    assert "Env=lab" in " ".join(msgs(rep, "cost.group"))


def test_cli_without_a_file(monkeypatch):
    seen = {}
    monkeypatch.setattr(cost, "run_account", lambda clients, **kw: seen.update(kw) or cost.Report())
    args = SimpleNamespace(config=None, profile=None, tag=["Project=demo", "Env=lab"], region=["r-a"], by="Project",
                           max_monthly_usd=50.0, load_balancers=True)
    cli.cmd_cost(args, clients=object())
    assert seen == {"tags": {"Project": "demo", "Env": "lab"}, "regions": ["r-a"], "by": "Project", "cap": 50.0,
                    "load_balancers": True, "actual": False}


@pytest.mark.parametrize("args, match", [
    ({"config": None, "tag": ["Project"]}, "KEY=VALUE"),
    ({"config": "FILE", "region": ["r-a"]}, "not with -c"),          # the file says where
    ({"config": "FILE", "max_monthly_usd": 5.0}, "not with -c"),
])
def test_cli_refuses(args, match, tmp_path):
    f = tmp_path / "expect.toml"
    f.write_text('[target]\nregions = ["r-a"]\ntags = { Project = "demo" }\n')
    full = {"profile": None, "tag": None, "region": None, "by": None, "max_monthly_usd": None, "load_balancers": False}
    args = {k: (str(f) if v == "FILE" else v) for k, v in {**full, **args}.items()}
    with pytest.raises(ConfigError, match=match):
        cli.cmd_cost(SimpleNamespace(**args), clients=object())
