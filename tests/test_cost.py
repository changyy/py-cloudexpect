"""`cost` (run-rate from list prices, budgets) and `check` (every section, one exit code), against fakes."""
import copy
import json
from types import SimpleNamespace

import pytest

from cloudexpect import cli
from cloudexpect.checks import cost
from cloudexpect.config import ConfigError, parse
from cloudexpect.result import Status

TAGS = {"Project": "demo", "Env": "lab"}
TAGLIST = [{"Key": k, "Value": v} for k, v in TAGS.items()]
CFG = {"target": {"account": "111111111111", "tags": TAGS, "regions": ["r-a"], "max_monthly_usd": 100},
       "cost": {"budget": "*"}}

# list prices of the fake region (USD)
PRICES = {
    ("AmazonEC2", "instanceType", "t4g.small"): ("r-a-BoxUsage:t4g.small", "Hrs", 0.02),
    ("AmazonEC2", "volumeApiName", "gp3"): ("r-a-EBS:VolumeUsage.gp3", "GB-Mo", 0.10),
    ("AmazonRDS", "instanceType", "db.t4g.micro"): ("r-a-InstanceUsage:db.t4g.micro", "Hrs", 0.025),
    ("AmazonRDS", "productFamily", "Database Storage"): ("r-a-RDS:GP3-Storage", "GB-Mo", 0.138),
    ("AmazonEC2", "productFamily", "NAT Gateway"): ("r-a-NatGateway-Hours", "Hrs", 0.062),
    ("AWSELB", "productFamily", "Load Balancer-Application"): ("r-a-LoadBalancerUsage", "Hrs", 0.0243),
}


def product(usage, unit, usd):
    return json.dumps({"product": {"attributes": {"usagetype": usage}},
                       "terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"unit": unit, "pricePerUnit": {"USD": str(usd)}}}}}}})


class FakePricing:
    def __init__(self, w):
        self.w = w

    def get_products(self, ServiceCode, Filters, MaxResults, NextToken=None):
        self.w["pricing_calls"] = self.w.get("pricing_calls", 0) + 1
        f = {x["Field"]: x["Value"] for x in Filters}
        noise = product("r-a-UnusedBox:x", "Hrs", 9.99)          # a product that must not be taken
        for (svc, field, value), (usage, unit, usd) in PRICES.items():
            if svc == ServiceCode and f.get(field) == value and f.get("regionCode") in self.w.get("priced", ["r-a"]):
                if NextToken is None and self.w.get("paged"):
                    return {"PriceList": [noise], "NextToken": "p2"}
                return {"PriceList": [noise, product(usage, unit, usd)]}
        return {"PriceList": []}


class FakeEC2:
    def __init__(self, w):
        self.w = w

    def describe_instances(self, Filters):
        return {"Reservations": [{"Instances": self.w["machines"]}]}

    def describe_volumes(self, Filters=None, VolumeIds=None):
        if VolumeIds:
            return {"Volumes": [v for v in self.w["untagged_volumes"] if v["VolumeId"] in VolumeIds]}
        return {"Volumes": self.w["volumes"]}

    def describe_addresses(self, Filters):
        return {"Addresses": self.w["eips"]}

    def describe_nat_gateways(self, Filters):
        return {"NatGateways": self.w.get("nats", [])}


class FakeRDS:
    def __init__(self, w):
        self.w = w

    def describe_db_instances(self):
        if self.w.get("rds_denied"):
            from test_network import Denied
            raise Denied()
        return {"DBInstances": self.w["dbs"]}


class FakeELB:
    def __init__(self, w):
        self.w = w

    def describe_load_balancers(self):
        return {"LoadBalancers": self.w.get("lbs", [])}

    def describe_tags(self, ResourceArns):
        return {"TagDescriptions": [{"ResourceArn": a, "Tags": TAGLIST if "ours" in a else []} for a in ResourceArns]}


class FakeBudgets:
    def __init__(self, w):
        self.w = w

    def describe_budgets(self, AccountId):
        assert AccountId == "111111111111"
        return {"Budgets": self.w.get("budgets", [])}


class FakeSTS:
    def __init__(self, w):
        self.w = w

    def get_caller_identity(self):
        return {"Account": self.w.get("account", "111111111111"), "Arn": "arn:aws:sts::111111111111:assumed-role/ro/me"}


def world():
    return {
        "machines": [
            {"InstanceType": "t4g.small", "State": {"Name": "running"}, "PublicIpAddress": "198.51.100.1",
             "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-1"}}]},
            {"InstanceType": "t4g.small", "State": {"Name": "stopped"},
             "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-2"}}]},
        ],
        "volumes": [{"VolumeId": "vol-1", "VolumeType": "gp3", "Size": 20}],
        "untagged_volumes": [{"VolumeId": "vol-2", "VolumeType": "gp3", "Size": 10}],   # found via the machine
        "eips": [{"PublicIp": "198.51.100.1", "AssociationId": "a-1"}, {"PublicIp": "198.51.100.2"}],
        "dbs": [{"DBInstanceIdentifier": "demo-db", "DBInstanceClass": "db.t4g.micro", "Engine": "mysql",
                 "MultiAZ": False, "StorageType": "gp3", "AllocatedStorage": 20, "PubliclyAccessible": True,
                 "DBInstanceStatus": "available", "TagList": TAGLIST},
                {"DBInstanceIdentifier": "someone-elses", "DBInstanceClass": "db.r6g.large", "Engine": "mysql",
                 "TagList": [{"Key": "Project", "Value": "other"}]}],
        "budgets": [{"BudgetName": "monthly", "BudgetType": "COST", "BudgetLimit": {"Amount": "100"},
                     "CalculatedSpend": {"ActualSpend": {"Amount": "40"}, "ForecastedSpend": {"Amount": "90"}}}],
    }


def clients_for(w):
    def clients(service, region):
        return {"ec2": FakeEC2, "rds": FakeRDS, "elbv2": FakeELB, "budgets": FakeBudgets, "sts": FakeSTS,
                "pricing": FakePricing}[service](w)
    return clients


def run(w, cfg=None):
    return cost.run(parse(copy.deepcopy(cfg or CFG)), clients_for(w))


def msgs(rep, check):
    return [r.message for r in rep.results if r.check == check]


def total_of(rep):
    return float(msgs(rep, "cost.total")[0].split("USD ")[1].split("/")[0])


def test_run_rate_from_list_prices():
    rep = run(world())
    assert rep.exit_code == 0, [(r.check, r.message) for r in rep.results if r.status is not Status.PASS]
    items = msgs(rep, "cost.item")
    assert "1 × t4g.small running: USD 14.60/month" in items                 # 0.02 × 730; the stopped one is free
    assert "30 GiB gp3 volumes: USD 3.00/month" in items                    # incl. the stopped machine's volume
    assert "database demo-db: db.t4g.micro mysql: USD 18.25/month" in items
    assert "database demo-db: 20 GiB gp3 storage: USD 2.76/month" in items
    # 2 EIPs (one idle) + the public database; the machine's IP is its EIP, not counted twice
    assert "3 public IPv4 address(es), 1 not attached to anything: USD 10.95/month" in items
    assert total_of(rep) == pytest.approx(14.60 + 3.00 + 18.25 + 2.76 + 10.95, abs=0.01)
    assert not any("someone-elses" in r.message for r in rep.results)      # not ours: not counted at all


def test_above_the_cap_fails():
    cfg = copy.deepcopy(CFG)
    cfg["target"]["max_monthly_usd"] = 40
    rep = run(world(), cfg)
    assert rep.exit_code == 1 and "above the cap of USD 40" in msgs(rep, "cost.total")[0]


def test_missing_price_is_a_lower_bound_warning():
    w = world()
    w["machines"][0]["InstanceType"] = "x9.huge"
    rep = run(w)
    warn = [r for r in rep.results if r.check == "cost.unpriced"]
    assert warn and warn[0].status is Status.WARN and "lower bound" in warn[0].hint
    assert rep.exit_code == 0


def test_prices_are_cached_and_paged():
    w = world()
    w["paged"] = True
    rep = run(w)
    assert "1 × t4g.small running: USD 14.60/month" in msgs(rep, "cost.item")
    calls = w["pricing_calls"]
    run(w)                                   # a new run asks again; within one run each product once
    assert w["pricing_calls"] == 2 * calls


def test_nat_and_load_balancers_count_when_asked():
    w = world()
    w["nats"] = [{"NatGatewayId": "nat-1"}]
    w["lbs"] = [{"LoadBalancerArn": "arn:ours", "LoadBalancerName": "web", "Type": "application"},
                {"LoadBalancerArn": "arn:theirs", "LoadBalancerName": "x", "Type": "application"}]
    cfg = copy.deepcopy(CFG)
    cfg["cost"]["load_balancers"] = True
    items = msgs(run(w, cfg), "cost.item")
    assert "1 NAT gateway(s): USD 45.26/month" in items
    assert "load balancer web (application): USD 17.74/month" in items and not any(" x " in i for i in items)
    assert not any("load balancer" in i for i in msgs(run(w), "cost.item"))   # off by default


@pytest.mark.parametrize("spent, forecast, status", [
    ("40", "90", Status.PASS), ("85", "95", Status.WARN), ("50", "120", Status.WARN), ("100", "130", Status.FAIL)])
def test_budget_room(spent, forecast, status):
    w = world()
    w["budgets"][0]["CalculatedSpend"] = {"ActualSpend": {"Amount": spent}, "ForecastedSpend": {"Amount": forecast}}
    got = [r for r in run(w).results if r.check == "cost.budget"][0]
    assert got.status is status
    assert f"USD {float(spent):.2f} of 100.00" in got.message and "room USD" in got.message


def test_named_budget_missing_fails_and_no_budget_is_not_read():
    cfg = copy.deepcopy(CFG)
    cfg["cost"]["budget"] = "nope"
    assert [r.status for r in run(world(), cfg).results if r.check == "cost.budget"] == [Status.FAIL]
    del cfg["cost"]
    w = world()
    w["budgets"] = None                       # would crash if read
    assert not msgs(run(w, cfg), "cost.budget")


def test_refusal_is_could_not_check_and_no_total_is_claimed():
    w = world()
    w["rds_denied"] = True
    rep = run(w)
    assert rep.exit_code == 2 and not msgs(rep, "cost.total")


def test_wrong_account_stops():
    w = world()
    w["account"] = "222222222222"
    rep = run(w)
    assert rep.exit_code == 2 and not msgs(rep, "cost.item")


@pytest.mark.parametrize("bad", [{"cost": {"warn_percent": 0}}, {"cost": {"warn_percent": "x"}}, {"cost": {"budgte": "*"}}])
def test_bad_cost_config_is_refused(bad):
    with pytest.raises(ConfigError):
        parse({"target": {"tags": TAGS}, **bad})


def test_cost_needs_tags_and_a_region():
    assert run(world(), {"target": {}}).exit_code == 2
    assert run(world(), {"target": {"tags": TAGS}}).exit_code == 2


# ---- check: every section, one exit code ----

def test_check_runs_every_section_it_has(tmp_path, monkeypatch):
    f = tmp_path / "expect.toml"
    f.write_text('[target]\naccount = "111111111111"\ntags = { Project = "demo", Env = "lab" }\nmax_monthly_usd = 100\n'
                 '[network.sites.a]\nregion = "r-a"\ncidr = "10.100.0.0/16"\n'
                 '[[http]]\nurl = "https://www.example.com/"\n')
    ran = []
    from cloudexpect.checks import http, network
    from cloudexpect.result import Report

    def fake(name, status):
        def f(*a, **k):
            ran.append(name)
            r = Report()
            r.add(status, f"{name}.x", name)
            return r
        return f
    monkeypatch.setattr(network, "run", fake("network", Status.PASS))
    monkeypatch.setattr(http, "run", fake("http", Status.TODO))
    monkeypatch.setattr(cost, "run", fake("cost", Status.PASS))
    rep = cli.cmd_check(SimpleNamespace(config=str(f), profile=None), clients=lambda s, r: None)
    assert ran == ["network", "http", "cost"]
    assert "checked: network, http, cost" in msgs(rep, "check.sections")[0]
    assert rep.exit_code == 3                       # the worst of them: http's TODO

    monkeypatch.setattr(cost, "run", fake("cost", Status.FAIL))
    assert cli.cmd_check(SimpleNamespace(config=str(f), profile=None), clients=lambda s, r: None).exit_code == 1


def test_check_with_nothing_to_check_is_an_error(tmp_path):
    f = tmp_path / "expect.toml"
    f.write_text('[target]\ntags = { Project = "demo" }\n')
    assert cli.cmd_check(SimpleNamespace(config=str(f), profile=None)).exit_code == 2


def test_check_sections_order():
    cfg = parse({"target": {"tags": TAGS}, "cost": {"budget": "*"},
                 "network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16"}}},
                 "vms": {"web": {"site": "a", "count": 1}}})
    assert cli.check_sections(cfg) == ["network", "vms", "cost"]
