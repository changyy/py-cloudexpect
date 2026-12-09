"""Machines as agreed? Read-only. Per `[vms.NAME]`, the machines carrying the agreement's tags plus `select`,
inside the site's VPC:

- count: running machines = `count` (none at all is TODO: not launched yet);
- type, image, IMDSv2 tokens: each machine is listed when it differs. A machine from another image is FAIL:
  after a new image, the old machines are what a rolling update hasn't replaced yet;
- spread: at least `min_azs` AZs (with one AZ, an AZ outage or an update takes every machine at once);
- health: at least `min_healthy` (default `count`) running machines with both EC2 status checks ok;
  machines still initializing make it TODO, impaired ones FAIL.

Needs: ec2:DescribeVpcs, ec2:DescribeInstances, ec2:DescribeInstanceStatus, and to resolve the image
ec2:DescribeImages (`name`) or ssm:GetParameter (`ssm`).
"""
from __future__ import annotations

from ..config import Config, VmGroup
from ..result import Report, Status
from .network import Stop, _call, _tag_filters

LIVE_STATES = ["pending", "running", "stopping", "stopped"]


def _tags(obj: dict) -> dict:
    return {t["Key"]: t["Value"] for t in obj.get("Tags", [])}


def _label(i: dict) -> str:
    name = _tags(i).get("Name")
    return f"{i['InstanceId']}" + (f" ({name})" if name else "")


def _expected_image(rep: Report, where: str, group: VmGroup, ec2, clients, region: str):
    """(AMI id, {AMI id: name} of the candidates) or None when it could not be resolved (a result is added)."""
    img = group.image
    if img.id:
        return img.id, {}
    if img.ssm:
        out = _call(rep, where, f"read the SSM parameter {img.ssm}", clients("ssm", region).get_parameter, Name=img.ssm)
        if out is None:
            return None
        return out["Parameter"]["Value"], {}
    out = _call(rep, where, f"list images named {img.name!r}", ec2.describe_images, Owners=[img.owner],
                Filters=[{"Name": "name", "Values": [img.name]}, {"Name": "state", "Values": ["available"]}])
    if out is None:
        return None
    images = sorted(out.get("Images", []), key=lambda x: x.get("CreationDate", ""))
    if not images:
        rep.add(Status.TODO, "vms.image", f"no available image matches {img.name!r} (owner {img.owner})",
                "Build or share the image, then check again.", where)
        return None
    return images[-1]["ImageId"], {x["ImageId"]: x.get("Name", "") for x in images}


def _instances(rep: Report, where: str, cfg: Config, group: VmGroup, vpc: str, ec2) -> list[dict] | None:
    found, token = [], ""
    while True:
        kw = {"Filters": [{"Name": "vpc-id", "Values": [vpc]}, {"Name": "instance-state-name", "Values": LIVE_STATES}]
              + _tag_filters({**cfg.tags, **group.select})}
        if token:
            kw["NextToken"] = token
        out = _call(rep, where, "list instances", ec2.describe_instances, **kw)
        if out is None:
            return None
        found += [i for r in out.get("Reservations", []) for i in r.get("Instances", [])]
        token = out.get("NextToken") or ""
        if not token:
            return sorted(found, key=lambda i: i["InstanceId"])


def check_group(rep: Report, cfg: Config, group: VmGroup, clients, probe: bool = False) -> None:
    site = cfg.sites[group.site]
    where = f"vms {group.name} (site {site.name}, {site.region})"
    ec2 = clients("ec2", site.region)
    out = _call(rep, where, "list VPCs", ec2.describe_vpcs,
                Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
    if out is None:
        return
    vpcs = out.get("Vpcs", [])
    if len(vpcs) != 1:
        rep.add(Status.TODO, "vms.vpc", f"site {site.name}'s VPC is not there ({len(vpcs)} match)",
                "Check the network first: cloudexpect network", where)
        return
    found = _instances(rep, where, cfg, group, vpcs[0]["VpcId"], ec2)
    if found is None:
        return
    select = " ".join(f"{k}={v}" for k, v in group.select.items())
    running = [i for i in found if i["State"]["Name"] in ("pending", "running")]
    others = [i for i in found if i not in running]

    if not found and group.count:
        rep.add(Status.TODO, "vms.count", f"no machines tagged {select} yet, expected {group.count}",
                "Not launched yet (your launch template / IaC); check again afterwards.", where)
        return
    detail = "\n".join(f"{_label(i)} is {i['State']['Name']}" for i in others)
    if len(running) == group.count:
        rep.add(Status.PASS, "vms.count", f"{len(running)} machine(s) running", detail, where)
    else:
        rep.add(Status.FAIL, "vms.count", f"{len(running)} machine(s) running, expected {group.count}", detail, where)
    if not running:
        return

    def each(check: str, bad: list[str], ok: str, what: str, todo: str = "") -> None:
        if bad:
            rep.add(Status.FAIL, check, f"{len(bad)} of {len(running)} machine(s) {what}", "\n".join(bad)
                    + (f"\n{todo}" if todo else ""), where)
        else:
            rep.add(Status.PASS, check, ok, where=where)

    if group.type:
        each("vms.type", [f"{_label(i)}: {i.get('InstanceType')}" for i in running if i.get("InstanceType") != group.type],
             f"all {group.type}", f"are not {group.type}")
    if group.image:
        got = _expected_image(rep, where, group, ec2, clients, site.region)
        if got:
            want, names = got
            shown = f"{want}" + (f" ({names[want]})" if names.get(want) else "")
            each("vms.image",
                 [f"{_label(i)}: {i.get('ImageId')}" + (f" ({names[i.get('ImageId')]})" if names.get(i.get("ImageId")) else "")
                  for i in running if i.get("ImageId") != want],
                 f"all from {shown}", f"run another image than {shown}",
                 "Replace them with machines from the agreed image (one at a time keeps the service up), "
                 "or update the agreement if the old image is the right one.")
    if group.imdsv2:
        each("vms.imdsv2", [_label(i) for i in running if (i.get("MetadataOptions") or {}).get("HttpTokens") != "required"],
             "metadata tokens required (IMDSv2)", "allow metadata without a token (IMDSv1)")

    azs = sorted({(i.get("Placement") or {}).get("AvailabilityZone", "?") for i in running})
    spread = f"{len(azs)} AZ(s): {', '.join(azs)}"
    if len(azs) < group.min_azs:
        rep.add(Status.FAIL, "vms.spread", f"{spread}, expected at least {group.min_azs}",
                "With fewer AZs, an AZ outage or an update can take every machine at once.", where)
    elif len(running) >= 2 and len(azs) == 1:
        rep.add(Status.WARN, "vms.spread", f"all {len(running)} machines in {azs[0]}",
                "An AZ outage takes them all. For zero-downtime updates, agree on min_azs = 2.", where)
    else:
        rep.add(Status.PASS, "vms.spread", spread, where=where)

    if probe and group.probe:
        from . import probe as probe_mod
        probe_mod.run_group(rep, where, group, [(i["InstanceId"], _label(i)) for i in running if i["State"]["Name"] == "running"],
                            clients("ssm", site.region))

    need = group.count if group.min_healthy is None else group.min_healthy
    st = _call(rep, where, "read instance status", ec2.describe_instance_status,
               InstanceIds=[i["InstanceId"] for i in running], IncludeAllInstances=True)
    if st is None:
        return
    healthy, starting, sick = [], [], []
    for s in st.get("InstanceStatuses", []):
        checks = ((s.get("InstanceStatus") or {}).get("Status"), (s.get("SystemStatus") or {}).get("Status"))
        if s.get("InstanceState", {}).get("Name") == "running" and checks == ("ok", "ok"):
            healthy.append(s["InstanceId"])
        elif s.get("InstanceState", {}).get("Name") == "pending" or "initializing" in checks:
            starting.append(s["InstanceId"])
        else:
            sick.append(f"{s['InstanceId']}: instance {checks[0]}, system {checks[1]}")
    msg = f"{len(healthy)} healthy (both status checks ok), need {need}"
    if len(healthy) >= need:
        rep.add(Status.PASS, "vms.healthy", msg, "\n".join(sick), where)
    elif len(healthy) + len(starting) >= need and not sick:
        rep.add(Status.TODO, "vms.healthy", msg, f"still starting: {', '.join(starting)}. Check again in a few minutes.", where)
    else:
        rep.add(Status.FAIL, "vms.healthy", msg, "\n".join(sick + [f"{i}: still starting" for i in starting]), where)


def run(cfg: Config, clients, probe: bool = False) -> Report:
    rep = Report(agreement=cfg.agreement)
    if probe and not any(g.probe for g in cfg.vms.values()):
        rep.add(Status.ERROR, "config", "--probe, but no [vms.*.probe] in the expectation file", "See: cloudexpect schema")
        return rep
    if not cfg.vms:
        rep.add(Status.ERROR, "config", "no [vms.*] in the expectation file", "See: cloudexpect schema")
        return rep
    try:
        first = cfg.sites[next(iter(cfg.vms.values())).site]
        ident = _call(rep, "identity", "read the caller identity", clients("sts", first.region).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the agreed account", "identity")
            return rep
        for group in cfg.vms.values():
            check_group(rep, cfg, group, clients, probe)
    except Stop:
        pass
    return rep


def instance_ids(cfg: Config, region: str, clients) -> set[str]:
    """IDs of the machines the agreement describes in this region (for leftovers); empty if unreadable."""
    ids: set[str] = set()
    scratch = Report()
    for group in (g for g in cfg.vms.values() if cfg.sites[g.site].region == region):
        site = cfg.sites[group.site]
        ec2 = clients("ec2", region)
        out = _call(scratch, "", "list VPCs", ec2.describe_vpcs,
                    Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
        for v in (out or {}).get("Vpcs", []):
            ids.update(i["InstanceId"] for i in _instances(scratch, "", cfg, group, v["VpcId"], ec2) or [])
    return ids


def addresses(rep: Report, cfg: Config, group: VmGroup, clients) -> list[tuple[str, str]] | None:
    """(label, private IP) of the group's running machines, for `http` per machine. Results are added for
    what stops it (no VPC, no machines, a refusal); None then."""
    site = cfg.sites[group.site]
    where = f"vms {group.name} (site {site.name}, {site.region})"
    ec2 = clients("ec2", site.region)
    try:
        out = _call(rep, where, "list VPCs", ec2.describe_vpcs,
                    Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
        if out is None:
            return None
        if len(out.get("Vpcs", [])) != 1:
            rep.add(Status.TODO, "vms.vpc", f"site {site.name}'s VPC is not there", "Check the network first: cloudexpect network", where)
            return None
        found = _instances(rep, where, cfg, group, out["Vpcs"][0]["VpcId"], ec2)
    except Stop:
        return None
    if found is None:
        return None
    running = [(_label(i), i.get("PrivateIpAddress", "")) for i in found if i["State"]["Name"] == "running"]
    if not running:
        rep.add(Status.TODO, "vms.count", f"no running machine of {group.name} to ask", "Check: cloudexpect vms", where)
        return None
    return running
