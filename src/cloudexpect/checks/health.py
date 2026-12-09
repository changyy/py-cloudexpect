"""`cloudexpect health`: is the service healthy over the last `window` (default 30 minutes)? Read-only.

Per `[health.NAME]`, from one or both sources:
- `lb = "web"`: CloudWatch metrics of the application load balancer of `[lb.web]`: requests, 5xx (from
  the targets and from the load balancer itself), and the 95th percentile response time;
- `access_log = { vms = "web", path = ... }`: the access log (nginx / Apache combined format) on each
  running machine, read through SSM by a fixed script: requests and 5xx in the window.

Results:
- the 5xx share above `max_5xx_percent` → FAIL;
- p95 above `max_p95_ms` → FAIL;
- fewer requests than `min_requests` → WARN (no traffic, or nothing reaches it?);
- a source that can't be read → ERROR.

It runs once and exits (0 / 1 / 2 / 3), for Jenkins or cron every 30 minutes. `--interval 30m` repeats
it in a terminal.

Needs: cloudwatch:GetMetricData and elasticloadbalancing:DescribeLoadBalancers (lb); ssm:SendCommand
and ssm:GetCommandInvocation (access_log).
"""
from __future__ import annotations

import datetime
import shlex

from ..config import Config, Health
from ..result import Report, Status
from . import probe as probe_mod
from .network import Stop, _call, _tag_filters

# Reads the end of the log (at most 64 MB) and counts the lines inside the window. Prints one line:
# LOG <path> <requests> <5xx> <4xx>, or LOG <path> - (no such file) / ! (not readable) / ? (no python3).
_LOG_SCRIPT = r'''command -v python3 >/dev/null 2>&1 || { printf 'LOG\t%s\t?\n' {path}; exit 0; }
python3 - {path} {window} <<'PY'
import os, re, sys, time
from datetime import datetime
path, window = sys.argv[1], int(sys.argv[2])
try:
    f = open(path, "rb")
except FileNotFoundError:
    print(f"LOG\t{path}\t-"); sys.exit(0)
except OSError:
    print(f"LOG\t{path}\t!"); sys.exit(0)
size = os.fstat(f.fileno()).st_size
f.seek(max(0, size - 64 * 1024 * 1024))
since = time.time() - window
rx = re.compile(rb'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "[^"]*" (\d{3}) ')
n = s5 = s4 = 0
for line in f:
    m = rx.search(line)
    if not m:
        continue
    try:
        t = datetime.strptime(m.group(1).decode(), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        continue
    if t < since:
        continue
    n += 1
    c = m.group(2)[:1]
    s5 += c == b"5"
    s4 += c == b"4"
print(f"LOG\t{path}\t{n}\t{s5}\t{s4}")
PY
'''


def log_script(path: str, window_s: int) -> str:
    return _LOG_SCRIPT.replace("{path}", shlex.quote(path)).replace("{window}", str(int(window_s)))


def parse_log(out: str):
    """(requests, 5xx, 4xx), or "-" / "!" / "?" / None."""
    for line in out.splitlines():
        f = line.split("\t")
        if f[0] == "LOG" and len(f) == 3:
            return f[2]
        if f[0] == "LOG" and len(f) == 5 and all(x.isdigit() for x in f[2:]):
            return int(f[2]), int(f[3]), int(f[4])
    return None


def _window(h: Health) -> str:
    s = h.window_s
    return f"{s // 3600}h" if s % 3600 == 0 else f"{s // 60}m"


def judge(rep: Report, h: Health, where: str, requests: float, five: float, p95_ms: float | None = None,
          detail: str = "") -> None:
    w = _window(h)
    if requests < h.min_requests:
        rep.add(Status.WARN, "health.requests", f"{int(requests)} request(s) in the last {w}, expected at least {h.min_requests}",
                "No traffic, or nothing reaches it?", where)
    else:
        rep.add(Status.PASS, "health.requests", f"{int(requests)} request(s) in the last {w}", where=where)
    pct = 100.0 * five / requests if requests else 0.0
    msg = f"{pct:.2f}% 5xx ({int(five)} of {int(requests)})" + (f"; {detail}" if detail else "")
    if pct > h.max_5xx_percent:
        rep.add(Status.FAIL, "health.5xx", msg + f", agreed at most {h.max_5xx_percent:g}%",
                "Look at the errors of that window (logs, the last deployment).", where)
    else:
        rep.add(Status.PASS, "health.5xx", msg, where=where)
    if h.max_p95_ms is not None:
        if p95_ms is None:
            rep.add(Status.PASS, "health.latency", f"no response times in the last {w} (no requests)", where=where)
        elif p95_ms > h.max_p95_ms:
            rep.add(Status.FAIL, "health.latency", f"p95 {p95_ms:.0f} ms, agreed at most {h.max_p95_ms} ms", where=where)
        else:
            rep.add(Status.PASS, "health.latency", f"p95 {p95_ms:.0f} ms", where=where)


def _from_lb(rep: Report, cfg: Config, h: Health, clients, now: datetime.datetime) -> None:
    from .lb import _find
    lb = cfg.lbs[h.lb]
    region = cfg.sites[lb.site].region
    where = f"health {h.name} (lb {lb.lb_name}, last {_window(h)})"
    out = _call(rep, where, f"describe load balancer {lb.lb_name}", _find(clients("elbv2", region), lb.lb_name))
    if out is None:
        return
    if not out.get("LoadBalancers"):
        rep.add(Status.TODO, "health.lb", f"no load balancer named {lb.lb_name}", "Check: cloudexpect lb", where)
        return
    arn = out["LoadBalancers"][0]["LoadBalancerArn"]
    dim = arn.split(":loadbalancer/", 1)[-1]                  # app/NAME/ID
    if not dim.startswith("app/"):
        rep.add(Status.ERROR, "health.lb", f"{lb.lb_name} isn't an application load balancer",
                "health reads the metrics of application load balancers; use access_log instead", where)
        return
    period = h.window_s

    def q(qid, metric, stat):
        return {"Id": qid, "ReturnData": True, "MetricStat": {
            "Metric": {"Namespace": "AWS/ApplicationELB", "MetricName": metric,
                       "Dimensions": [{"Name": "LoadBalancer", "Value": dim}]},
            "Period": period, "Stat": stat}}
    got = _call(rep, where, "read CloudWatch metrics", clients("cloudwatch", region).get_metric_data,
                MetricDataQueries=[q("req", "RequestCount", "Sum"), q("t5", "HTTPCode_Target_5XX_Count", "Sum"),
                                   q("e5", "HTTPCode_ELB_5XX_Count", "Sum"), q("p95", "TargetResponseTime", "p95")],
                StartTime=now - datetime.timedelta(seconds=period), EndTime=now)
    if got is None:
        return
    val = {r["Id"]: (sum(r.get("Values") or []) if r["Id"] != "p95" else (max(r["Values"]) if r.get("Values") else None))
           for r in got.get("MetricDataResults", [])}
    req, t5, e5 = val.get("req") or 0, val.get("t5") or 0, val.get("e5") or 0
    p95 = val.get("p95")
    judge(rep, h, where, req, t5 + e5, None if p95 is None else p95 * 1000,
          detail=f"targets {int(t5)}, load balancer {int(e5)}")


def _from_logs(rep: Report, cfg: Config, h: Health, clients) -> None:
    from . import vms
    group = cfg.vms[h.access_log.vms]
    site = cfg.sites[group.site]
    where = f"health {h.name} (access log, last {_window(h)})"
    ec2 = clients("ec2", site.region)
    out = _call(rep, where, "list VPCs", ec2.describe_vpcs,
                Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
    if out is None:
        return
    if len(out.get("Vpcs", [])) != 1:
        rep.add(Status.TODO, "health.vms", f"site {site.name}'s VPC is not there", "Check: cloudexpect network", where)
        return
    found = vms._instances(rep, where, cfg, group, out["Vpcs"][0]["VpcId"], ec2)
    if found is None:
        return
    running = [(i["InstanceId"], vms._label(i)) for i in found if i["State"]["Name"] == "running"]
    if not running:
        rep.add(Status.TODO, "health.vms", f"no running machine of {group.name}", "Check: cloudexpect vms", where)
        return
    names = dict(running)
    label = f"health {h.name}"
    outputs = probe_mod.run_script(rep, where, clients("ssm", site.region), running,
                                   log_script(h.access_log.path, h.window_s), label,
                                   comment="cloudexpect health: count access log lines (read-only)")
    for iid, text in outputs.items():
        w = f"{label} on {names[iid]} ({h.access_log.path}, last {_window(h)})"
        got = parse_log(text)
        if isinstance(got, tuple):
            n, five, four = got
            judge(rep, h, w, n, five, detail=f"4xx {four}")
        else:
            why = {"-": "no such file", "!": "not readable", "?": "no python3 on the machine"}.get(got, "no answer from the script")
            rep.add(Status.ERROR, "health.log", f"cannot read {h.access_log.path}: {why}", where=w)


def run(cfg: Config, clients, only: list[str] | None = None, now: datetime.datetime | None = None) -> Report:
    rep = Report(agreement=cfg.agreement)
    checks = [h for h in cfg.health.values() if not only or h.name in only]
    if not checks:
        rep.add(Status.ERROR, "config", "no [health.*] in the expectation file" + (f" named {', '.join(only)}" if only else ""),
                "See: cloudexpect schema")
        return rep
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        first = next(iter(cfg.sites.values()))
        ident = _call(rep, "identity", "read the caller identity", clients("sts", first.region).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the agreed account", "identity")
            return rep
        for h in checks:
            if h.lb:
                _from_lb(rep, cfg, h, clients, now)
            if h.access_log:
                _from_logs(rep, cfg, h, clients)
    except Stop:
        pass
    return rep
