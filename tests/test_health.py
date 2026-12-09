"""`cloudexpect health`: the access-log script in a real python3, CloudWatch and SSM through the fake cloud,
and --interval."""
import datetime
import json
import shutil
import subprocess
from argparse import Namespace

import pytest

from cloudexpect import cli
from cloudexpect.build import network as build
from cloudexpect.checks import health, probe
from cloudexpect.cli import cmd_apply, cmd_health, cmd_plan
from cloudexpect.config import ConfigError, duration, parse
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import Cloud

HEALTH = '''
[vms.web]
site = "a"
count = 2

[lb.web]
site = "a"
name = "web-alb"

[health.site]
window = "30m"
lb = "web"
max_5xx_percent = 1
max_p95_ms = 800
min_requests = 10

[health.logs]
access_log = { vms = "web", path = "/var/log/nginx/access.log" }
max_5xx_percent = 2
'''
TAGS = {"Project": "demo", "Env": "lab", "Role": "web"}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)
    monkeypatch.setattr(probe, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + HEALTH)
    cloud, out = Cloud(), tmp_path / "plan.json"
    cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)
    cmd_apply(Namespace(plan=str(out), profile=None, yes=True, json=False), clients=cloud)
    r = cloud.regions["r-a"]
    vpc = next(iter(r.vpcs))
    m1, m2 = r.launch(vpc, "a", "ami-1", tags=TAGS), r.launch(vpc, "b", "ami-1", tags=TAGS)
    for m in (m1, m2):
        r.instances[m]["_stdout"] = "LOG\t/var/log/nginx/access.log\t500\t1\t20\n"
    cloud("elbv2", "r-a").add("web-alb", vpc)
    cloud.cloudwatch.metrics = {"RequestCount": [1200, 800], "HTTPCode_Target_5XX_Count": [3], "HTTPCode_ELB_5XX_Count": [1],
                                "TargetResponseTime": [0.42]}
    return cfg, cloud, r, m1, m2


def run(cfg, cloud, only=None):
    return cmd_health(Namespace(config=str(cfg), profile=None, json=False, only=only), clients=cloud)


def of(rep, check, where=""):
    return [r.status for r in rep.results if r.check == check and where in r.where]


def test_healthy(lab):
    cfg, cloud, *_ = lab
    rep = run(cfg, cloud)
    assert rep.exit_code == 0, rep.results
    five = next(r for r in rep.results if r.check == "health.5xx" and "lb web-alb" in r.where)
    assert five.message.startswith("0.20% 5xx (4 of 2000); targets 3, load balancer 1")
    assert "p95 420 ms" in [r.message for r in rep.results if r.check == "health.latency"]
    assert len(of(rep, "health.5xx", "access.log")) == 2


def test_metrics_query_the_window_and_the_alb(lab):
    cfg, cloud, *_ = lab
    now = datetime.datetime(2026, 12, 9, 12, 0, tzinfo=datetime.timezone.utc)
    from cloudexpect.config import load
    health.run(load(cfg), cloud, ["site"], now=now)
    queries, start, end = cloud.cloudwatch.queries[0]
    assert end - start == datetime.timedelta(minutes=30) and end == now
    dims = queries[0]["MetricStat"]["Metric"]["Dimensions"]
    assert dims[0]["Value"].startswith("app/web-alb/") and queries[0]["MetricStat"]["Period"] == 1800


def test_too_many_5xx_fail(lab):
    cfg, cloud, *_ = lab
    cloud.cloudwatch.metrics["HTTPCode_Target_5XX_Count"] = [60]
    rep = run(cfg, cloud, ["site"])
    assert rep.exit_code == 1 and of(rep, "health.5xx") == [Status.FAIL]


def test_slow_fails(lab):
    cfg, cloud, *_ = lab
    cloud.cloudwatch.metrics["TargetResponseTime"] = [1.5]
    assert of(run(cfg, cloud, ["site"]), "health.latency") == [Status.FAIL]


def test_no_traffic_warns(lab):
    cfg, cloud, *_ = lab
    cloud.cloudwatch.metrics = {}
    rep = run(cfg, cloud, ["site"])
    assert of(rep, "health.requests") == [Status.WARN] and of(rep, "health.5xx") == [Status.PASS]
    assert rep.exit_code == 0


def test_one_machine_with_errors_fails_alone(lab):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m2]["_stdout"] = "LOG\t/var/log/nginx/access.log\t400\t40\t3\n"
    rep = run(cfg, cloud, ["logs"])
    fails = [x.where for x in rep.results if x.status == Status.FAIL]
    assert len(fails) == 1 and m2 in fails[0]


@pytest.mark.parametrize("out,says", [("LOG\t/var/log/nginx/access.log\t-\n", "no such file"),
                                      ("LOG\t/var/log/nginx/access.log\t?\n", "no python3"), ("", "no answer")])
def test_unreadable_log_is_error(lab, out, says):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m1]["_stdout"] = out
    rep = run(cfg, cloud, ["logs"])
    assert rep.exit_code == 2 and says in next(x.message for x in rep.results if x.check == "health.log")


def test_no_load_balancer_is_todo(lab):
    cfg, cloud, *_ = lab
    cloud("elbv2", "r-a").lbs.clear()
    assert run(cfg, cloud, ["site"]).exit_code == 3


def test_a_network_load_balancer_is_error(lab):
    cfg, cloud, *_ = lab
    b = cloud("elbv2", "r-a").lbs["web-alb"]
    b["LoadBalancerArn"] = b["LoadBalancerArn"].replace("/app/", "/net/")
    assert run(cfg, cloud, ["site"]).exit_code == 2


# --- the access-log script, in a real python3

@pytest.mark.skipif(not shutil.which("python3"), reason="python3 not installed")
def test_log_script_counts_only_the_window(tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc)
    def line(minutes_ago, status):
        t = (now - datetime.timedelta(minutes=minutes_ago)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        return f'192.0.2.1 - - [{t}] "GET / HTTP/1.1" {status} 12 "-" "curl"\n'
    log = tmp_path / "access.log"
    log.write_text(line(90, 500) + line(45, 500) + line(20, 200) + line(10, 502) + line(5, 404) + "garbage\n" + line(1, 200))
    out = subprocess.run(["sh", "-c", health.log_script(str(log), 1800)], capture_output=True, text=True).stdout
    assert health.parse_log(out) == (4, 1, 1)
    out = subprocess.run(["sh", "-c", health.log_script(str(tmp_path / "nope.log"), 1800)], capture_output=True, text=True).stdout
    assert health.parse_log(out) == "-"


def test_log_path_is_quoted():
    assert "'/var/log/my app.log'" in health.log_script("/var/log/my app.log", 60)


# --- --interval

def test_interval_repeats_with_a_time_on_each_run(lab, monkeypatch, capsys):
    cfg, cloud, *_ = lab
    monkeypatch.setattr(cli, "cmd_health", lambda args: cmd_health(args, clients=cloud))
    slept = []
    monkeypatch.setattr(cli, "SLEEP", slept.append)
    code = cli.main(["health", "-c", str(cfg), "--only", "site", "--interval", "30m", "--times", "3"])
    out = capsys.readouterr().out
    assert code == 0 and out.count("Checked: ") == 3 and slept == [1800, 1800]
    assert "(next run in 30m; Ctrl-C stops)" in out


def test_interval_json_is_one_line_per_run(lab, monkeypatch, capsys):
    cfg, cloud, *_ = lab
    monkeypatch.setattr(cli, "cmd_health", lambda args: cmd_health(args, clients=cloud))
    monkeypatch.setattr(cli, "SLEEP", lambda s: None)
    cli.main(["health", "-c", str(cfg), "--only", "site", "--interval", "1m", "--times", "2", "--json"])
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2 and all(json.loads(x)["checked_at"] for x in lines)


def test_ctrl_c_stops_quietly_with_the_last_exit_code(lab, monkeypatch, capsys):
    cfg, cloud, *_ = lab
    monkeypatch.setattr(cli, "cmd_health", lambda args: cmd_health(args, clients=cloud))

    def interrupt(s):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "SLEEP", interrupt)
    assert cli.main(["health", "-c", str(cfg), "--only", "site", "--interval", "30m"]) == 0


def test_bad_interval_is_refused(capsys, tmp_path):
    assert cli.main(["health", "-c", str(tmp_path / "x.toml"), "--interval", "soon"]) == 2


@pytest.mark.parametrize("text,s", [("30m", 1800), ("1h", 3600), ("90s", 90), ("2h30m", 9000), (45, 45), ("120", 120)])
def test_duration(text, s):
    assert duration(text) == s


@pytest.mark.parametrize("bad,says", [
    ({"lb": "nope"}, "lb"),
    ({}, "needs a source"),
    ({"lb": "web", "window": "90s"}, "whole minutes"),
    ({"access_log": {"vms": "web", "path": "logs/x"}}, "absolute plain path"),
    ({"access_log": {"vms": "nope", "path": "/x"}}, "vms"),
    ({"access_log": {"vms": "web", "path": "/x"}, "max_p95_ms": 500}, "needs lb"),
    ({"lb": "web", "max_5xx_percent": "low"}, "number"),
])
def test_bad_health_is_refused(bad, says):
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}}},
           "vms": {"web": {"site": "a", "count": 1}}, "lb": {"web": {"site": "a"}}, "health": {"h": bad}}
    with pytest.raises(ConfigError, match=says):
        parse(raw)
