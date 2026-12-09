"""Load balancers as agreed? Read-only. Per `[lb.NAME]`:

- the load balancer exists (by name) in the site's VPC and is active (provisioning → TODO);
- `type`, `scheme`; at least `min_azs` AZs;
- listeners: exactly the agreed ports (another open port is FAIL, as with security groups);
- targets: at least `min_healthy` healthy, in at least `min_azs` AZs; with `vms = "web"`, every running
  machine of the group is a target (a machine left out after an update is FAIL; a target outside the
  group is WARN).

The PASS message says how many healthy targets can be taken out at once without going below
`min_healthy`: zero means an update can't keep the service up.

Needs: elasticloadbalancing:DescribeLoadBalancers, DescribeListeners, DescribeTargetGroups,
DescribeTargetHealth; ec2:DescribeVpcs, ec2:DescribeInstances.
"""
from __future__ import annotations

from ..config import Config, LoadBalancer
from ..result import Report, Status
from .network import Stop, _call, _tag_filters

NOT_FOUND = "LoadBalancerNotFound"


def _code(e: Exception) -> str:
    return (getattr(e, "response", None) or {}).get("Error", {}).get("Code", "")


def _find(elb, name: str):
    def call():
        try:
            return elb.describe_load_balancers(Names=[name])
        except Exception as e:  # noqa: BLE001
            if _code(e) == NOT_FOUND:
                return {"LoadBalancers": []}
            raise
    return call


def check_one(rep: Report, cfg: Config, lb: LoadBalancer, clients) -> None:
    site = cfg.sites[lb.site]
    where = f"lb {lb.name} ({lb.lb_name}, {site.region})"
    ec2, elb = clients("ec2", site.region), clients("elbv2", site.region)
    out = _call(rep, where, "list VPCs", ec2.describe_vpcs,
                Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
    if out is None:
        return
    if len(out.get("Vpcs", [])) != 1:
        rep.add(Status.TODO, "lb.vpc", f"site {site.name}'s VPC is not there", "Check the network first: cloudexpect network", where)
        return
    vpc = out["Vpcs"][0]["VpcId"]
    out = _call(rep, where, f"describe load balancer {lb.lb_name}", _find(elb, lb.lb_name))
    if out is None:
        return
    if not out.get("LoadBalancers"):
        rep.add(Status.TODO, "lb.exists", f"no load balancer named {lb.lb_name}", "Not created yet; check again afterwards.", where)
        return
    b = out["LoadBalancers"][0]
    state = (b.get("State") or {}).get("Code", "")
    if b.get("VpcId") != vpc:
        rep.add(Status.FAIL, "lb.vpc", f"{lb.lb_name} is in {b.get('VpcId')}, not in site {site.name}'s VPC {vpc}", where=where)
        return
    if state == "provisioning":
        rep.add(Status.TODO, "lb.state", f"{lb.lb_name} is still provisioning", "Check again in a few minutes.", where)
        return
    rep.add(Status.PASS if state == "active" else Status.FAIL, "lb.state", f"{lb.lb_name} is {state or 'in an unknown state'}",
            where=where)
    for key, want, got in (("type", lb.type, b.get("Type")), ("scheme", lb.scheme, b.get("Scheme"))):
        if want:
            rep.add(Status.PASS if got == want else Status.FAIL, f"lb.{key}",
                    f"{key} {got}" + ("" if got == want else f", agreed {want}"), where=where)
    lb_azs = sorted(z.get("ZoneName", "?") for z in b.get("AvailabilityZones", []))
    rep.add(Status.PASS if len(lb_azs) >= lb.min_azs else Status.FAIL, "lb.azs",
            f"in {len(lb_azs)} AZ(s): {', '.join(lb_azs)}" + ("" if len(lb_azs) >= lb.min_azs else f", agreed at least {lb.min_azs}"),
            where=where)
    arn = b["LoadBalancerArn"]

    if lb.listeners is not None:
        out = _call(rep, where, "list listeners", elb.describe_listeners, LoadBalancerArn=arn)
        if out is not None:
            ports = sorted({x["Port"] for x in out.get("Listeners", [])})
            extra, missing = sorted(set(ports) - set(lb.listeners)), sorted(set(lb.listeners) - set(ports))
            if extra or missing:
                rep.add(Status.FAIL, "lb.listeners", f"listeners on {ports or 'no port'}, agreed exactly {lb.listeners}",
                        "\n".join([f"not agreed: port {p}" for p in extra] + [f"missing: port {p}" for p in missing]), where)
            else:
                rep.add(Status.PASS, "lb.listeners", f"listeners exactly on {ports}", where=where)

    out = _call(rep, where, "list target groups", elb.describe_target_groups, LoadBalancerArn=arn)
    if out is None:
        return
    groups = [g for g in out.get("TargetGroups", []) if not lb.target_group or g.get("TargetGroupName") == lb.target_group]
    if not groups:
        rep.add(Status.FAIL, "lb.targets", "no target group" + (f" named {lb.target_group}" if lb.target_group else ""),
                where=where)
        return
    states: dict[str, str] = {}
    for g in groups:
        th = _call(rep, where, f"read target health of {g.get('TargetGroupName')}", elb.describe_target_health,
                   TargetGroupArn=g["TargetGroupArn"])
        if th is None:
            return
        for d in th.get("TargetHealthDescriptions", []):
            tid = d["Target"]["Id"]
            st = (d.get("TargetHealth") or {}).get("State", "")
            if states.get(tid) != "healthy":           # healthy in any group counts
                states[tid] = st
    healthy = sorted(t for t, s in states.items() if s == "healthy")
    starting = sorted(t for t, s in states.items() if s == "initial")
    azs: dict[str, str] = {}
    if healthy and any(t.startswith("i-") for t in healthy):
        out = _call(rep, where, "describe the targets' machines", ec2.describe_instances,
                    InstanceIds=[t for t in healthy if t.startswith("i-")])
        if out is None:
            return
        azs = {i["InstanceId"]: (i.get("Placement") or {}).get("AvailabilityZone", "?")
               for r in out.get("Reservations", []) for i in r.get("Instances", [])}
    healthy_azs = sorted(set(azs.values()))
    spare = len(healthy) - lb.min_healthy
    others = "\n".join(f"{t}: {s}" for t, s in sorted(states.items()) if s != "healthy")
    msg = f"{len(healthy)} healthy target(s)" + (f" in {len(healthy_azs)} AZ(s)" if azs else "") + f", need {lb.min_healthy}"
    if len(healthy) < lb.min_healthy:
        enough_soon = len(healthy) + len(starting) >= lb.min_healthy and len(starting) == len(states) - len(healthy)
        rep.add(Status.TODO if enough_soon else Status.FAIL, "lb.healthy", msg, others, where)
    else:
        rep.add(Status.PASS, "lb.healthy", msg + f"; {spare} can be taken out at a time for an update"
                + (" (none: an update interrupts the service)" if spare == 0 else ""), others, where)
    if azs and len(healthy_azs) < lb.min_azs:
        rep.add(Status.FAIL, "lb.spread", f"healthy targets in {len(healthy_azs)} AZ(s): {', '.join(healthy_azs)}, "
                f"agreed at least {lb.min_azs}", "An AZ outage takes every healthy target.", where)

    if lb.vms:
        from . import vms
        group = cfg.vms[lb.vms]
        machines = vms._instances(rep, where, cfg, group, vpc, ec2)
        if machines is None:
            return
        running = {i["InstanceId"]: vms._label(i) for i in machines if i["State"]["Name"] == "running"}
        left_out = [running[i] for i in sorted(running) if i not in states]
        outside = sorted(t for t in states if t not in running)
        if left_out:
            rep.add(Status.FAIL, "lb.vms", f"{len(left_out)} running machine(s) of {lb.vms} are not targets",
                    "\n".join(left_out) + "\nRegister them again (after an update?), or update the agreement.", where)
        else:
            rep.add(Status.PASS, "lb.vms", f"every running machine of {lb.vms} is a target", where=where)
        if outside:
            rep.add(Status.WARN, "lb.vms", f"{len(outside)} target(s) are not machines of {lb.vms}", "\n".join(outside), where)


def run(cfg: Config, clients) -> Report:
    rep = Report(agreement=cfg.agreement)
    if not cfg.lbs:
        rep.add(Status.ERROR, "config", "no [lb.*] in the expectation file", "See: cloudexpect schema")
        return rep
    try:
        first = cfg.sites[next(iter(cfg.lbs.values())).site]
        ident = _call(rep, "identity", "read the caller identity", clients("sts", first.region).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the agreed account", "identity")
            return rep
        for lb in cfg.lbs.values():
            check_one(rep, cfg, lb, clients)
    except Stop:
        pass
    return rep
