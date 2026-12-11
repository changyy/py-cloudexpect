"""`cost --actual`: what was really spent this month (Cost Explorer, paid, only when asked), and regions that
aren't enabled in the account."""
import copy
from datetime import date
from types import SimpleNamespace

import pytest

from cloudexpect import cli
from cloudexpect.checks import cost
from cloudexpect.result import Status
from test_cost import CFG, msgs
from test_cost_account import RegionEC2, account_world, clients_for
from test_network import Denied


class NoData(Exception):
    def __init__(self):
        super().__init__("An error occurred (DataUnavailableException) when calling the GetCostForecast operation: "
                         "Insufficient amount of historical data.")
        self.response = {"Error": {"Code": "DataUnavailableException"}}


class FakeCE:
    """Pages of USD by group key; records every request (each one is charged)."""

    def __init__(self, w):
        self.w = w
        w.setdefault("ce_calls", [])

    def get_cost_and_usage(self, TimePeriod, Granularity, Metrics, Filter, GroupBy, NextPageToken=None):
        self.w["ce_calls"].append(("usage", TimePeriod, Filter, GroupBy, NextPageToken))
        if self.w.get("ce_denied"):
            raise Denied()
        pages = self.w["ce_pages"][GroupBy[0]["Type"]]
        i = int(NextPageToken or 0)
        page = {"ResultsByTime": [{"Groups": [{"Keys": [k], "Metrics": {"UnblendedCost": {"Amount": str(v)}}}
                                              for k, v in pages[i].items()]}]}
        if i + 1 < len(pages):
            page["NextPageToken"] = str(i + 1)
        return page

    def get_cost_forecast(self, TimePeriod, Metric, Granularity, Filter):
        self.w["ce_calls"].append(("forecast", TimePeriod, Filter))
        if isinstance(self.w.get("forecast"), Exception):
            raise self.w["forecast"]
        return {"Total": {"Amount": str(self.w.get("forecast", 50.0))}}


def ce_world():
    w = account_world()
    w["ce_pages"] = {"DIMENSION": [{"Amazon EC2": 10.0, "Tax": 0.004}, {"Amazon RDS": 5.5}],
                     "TAG": [{"Project$demo": 12.0, "Project$": 3.5}]}
    return w


def ce_clients(w):
    base = clients_for(w)
    return lambda service, region: FakeCE(w) if service == "ce" else base(service, region)


def run(w, **kw):
    kw.setdefault("today", date(2026, 3, 11))
    today = kw.pop("today")
    orig = cost.Scope.__init__

    def init(self, *a, **k):
        orig(self, *a, **k)
        self.today = today
    cost.Scope.__init__ = init
    try:
        return cost.run_account(ce_clients(w), actual=True, **kw)
    finally:
        cost.Scope.__init__ = orig


def test_spent_so_far_by_service_and_the_forecast():
    w = ce_world()
    rep = run(w)
    actual = [r for r in rep.results if r.check == "cost.actual"][0]
    assert actual.message == "account 111111111111, Mar 1–10 (UTC): USD 15.50 spent"
    assert actual.hint == "Amazon EC2: 10.00; Amazon RDS: 5.50"                 # all pages; dust left out
    assert msgs(rep, "cost.forecast") == ["forecast for March 2026: USD 65.50"]  # so far + the rest of the month
    assert msgs(rep, "cost.actual.calls") == ["Cost Explorer: 3 request(s), USD 0.01 each"]
    usage = w["ce_calls"][0]
    assert usage[1] == {"Start": "2026-03-01", "End": "2026-03-11"}             # full days only
    assert usage[2] == {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": ["111111111111"]}}
    assert w["ce_calls"][-1][1] == {"Start": "2026-03-11", "End": "2026-04-01"}
    assert rep.exit_code == 0


def test_tags_narrow_it_and_nothing_tagged_says_why():
    w = ce_world()
    w["ce_pages"]["DIMENSION"] = [{}]
    rep = run(w, tags={"Project": "demo", "Env": "lab"})
    assert w["ce_calls"][0][2] == {"And": [
        {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": ["111111111111"]}},
        {"Tags": {"Key": "Env", "Values": ["lab"], "MatchOptions": ["EQUALS"]}},
        {"Tags": {"Key": "Project", "Values": ["demo"], "MatchOptions": ["EQUALS"]}}]}
    warn = [r for r in rep.results if r.check == "cost.actual.tags"]
    assert warn[0].status is Status.WARN and "cost allocation tag" in warn[0].hint


def test_by_tag():
    rep = run(ce_world(), by="Project")
    assert msgs(rep, "cost.actual.group") == ["Project=demo: USD 12.00", "(no Project): USD 3.50"]
    assert not msgs(rep, "cost.actual.tags")


def test_by_a_tag_billing_doesnt_know():
    w = ce_world()
    w["ce_pages"]["TAG"] = [{"Project$": 15.5}]
    rep = run(w, by="Project")
    assert [r.status for r in rep.results if r.check == "cost.actual.tags"] == [Status.WARN]


def test_first_day_of_the_month_is_forecast_only():
    w = ce_world()
    rep = run(w, today=date(2026, 12, 1))
    assert msgs(rep, "cost.actual") == ["account 111111111111: no full day yet this month (UTC)"]
    assert [c[0] for c in w["ce_calls"]] == ["forecast"]
    assert w["ce_calls"][0][1] == {"Start": "2026-12-01", "End": "2027-01-01"}


def test_no_forecast_yet_is_a_warning_but_a_refusal_is_an_error():
    w = ce_world()
    w["forecast"] = NoData()
    rep = run(w)
    assert [r.status for r in rep.results if r.check == "cost.forecast"] == [Status.WARN] and rep.exit_code == 0
    w = ce_world()
    w["forecast"] = Denied()
    assert run(w).exit_code == 2
    w = ce_world()
    w["ce_denied"] = True
    rep = run(w)
    assert rep.exit_code == 2 and not msgs(rep, "cost.forecast")


def test_forecast_above_the_cap():
    rep = run(ce_world(), cap=60)
    got = [r for r in rep.results if r.check == "cost.forecast"]
    assert got[0].status is Status.WARN and "above the cap of USD 60" in got[0].message


def test_never_called_unless_asked():
    w = ce_world()
    cost.run_account(ce_clients(w))
    from test_cost import clients_for as file_clients, world
    from cloudexpect.config import parse
    fw = world()
    cost.run(parse(copy.deepcopy(CFG)), lambda s, r: FakeCE(w) if s == "ce" else file_clients(fw)(s, r))
    assert w.get("ce_calls", []) == []          # not even a client was made


def test_cli_passes_actual(monkeypatch):
    seen = {}
    monkeypatch.setattr(cost, "run_account", lambda clients, **kw: seen.update(kw) or cost.Report())
    args = SimpleNamespace(config=None, profile=None, tag=None, region=None, by=None, max_monthly_usd=None,
                           load_balancers=False, actual=True)
    cli.cmd_cost(args, clients=object())
    assert seen["actual"] is True


class AuthFailure(Exception):
    def __init__(self):
        super().__init__("An error occurred (AuthFailure) when calling the DescribeInstances operation: AWS was not "
                         "able to validate the provided access credentials")
        self.response = {"Error": {"Code": "AuthFailure"}}


@pytest.fixture
def off_regions(monkeypatch):
    def describe_instances(self, Filters):
        if self.region in self.w.get("off", []):
            raise AuthFailure()
        return orig(self, Filters)
    orig = RegionEC2.describe_instances
    monkeypatch.setattr(RegionEC2, "describe_instances", describe_instances)


def test_regions_not_enabled_are_named_once_and_dont_make_it_incomplete(off_regions):
    w = account_world()
    w["regions"] = ["r-a", "r-b", "r-c"]
    w["off"] = ["r-b", "r-c"]
    rep = cost.run_account(clients_for(w))
    got = [r for r in rep.results if r.check == "cost.regions"]
    assert got[0].status is Status.PASS and got[0].hint == "r-b, r-c" and "not enabled" in got[0].message
    assert "incomplete" not in msgs(rep, "cost.total")[0] and not msgs(rep, "cost.skipped")


def test_every_region_refused_is_not_called_not_enabled(off_regions):
    w = account_world()
    w["off"] = ["r-a", "r-b"]
    rep = cost.run_account(clients_for(w))
    assert "incomplete: 2 region(s)" in msgs(rep, "cost.total")[0]
    assert [r.status for r in rep.results if r.check == "cost.skipped"] == [Status.WARN]
