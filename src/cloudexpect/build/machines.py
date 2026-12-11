"""plan / apply / destroy for machines of `[vms.NAME]` with `build = true`, and their Elastic IPs.

- Machines are named `<Project>-<group>-<n>` (n = 1..count) and carry the project tags, the group's `select`
  tags and `ManagedBy=cloudexpect`. plan compares names: a missing one is launched, one beyond the count is
  terminated, a stopped one is started. A machine that carries the group's tags but isn't ours is a conflict.
- New machines go round-robin over the site's subnets, with the site's security group, IMDSv2 tokens as
  agreed and an encrypted gp3 root volume. An instance profile or key pair is used only by name: cloudexpect
  never creates IAM.
- A running machine whose type or image differs from the agreement is reported, not replaced: replacing a
  machine is a decision (destroy it, or change the file).
- `public = "elastic"`: one Elastic IP per machine, named after it; addresses of machines that are gone are
  released.
"""
from __future__ import annotations

from ..config import Config, VmGroup
from ..result import Report
from ..checks.vms import _expected_image

LIVE = ["pending", "running", "stopping", "stopped"]


def _tagdict(obj: dict) -> dict:
    return {t["Key"]: t["Value"] for t in obj.get("Tags", [])}


def machine_names(cfg: Config, group: VmGroup) -> list[str]:
    prefix = cfg.tags.get("Project", "cloudexpect")
    return [f"{prefix}-{group.name}-{n}" for n in range(1, group.count + 1)]


def machine_tags(cfg: Config, group: VmGroup, name: str, managed: tuple[str, str]) -> list[dict]:
    extra = {"ExpiresAt": cfg.expires} if cfg.expires else {}
    tags = {**cfg.tags, **group.select, managed[0]: managed[1], **extra, "Name": name}
    return [{"Key": k, "Value": v} for k, v in tags.items()]


def group_filters(cfg: Config, group: VmGroup) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in {**cfg.tags, **group.select}.items()]


def observe(cfg: Config, group: VmGroup, ec2, vpc: str | None, managed: tuple[str, str]) -> dict:
    """The group's machines (in the site's VPC) and Elastic IPs. Read-only."""
    machines, token = [], ""
    if vpc:
        while True:
            kw = {"Filters": group_filters(cfg, group) + [{"Name": "vpc-id", "Values": [vpc]},
                                                          {"Name": "instance-state-name", "Values": LIVE}]}
            if token:
                kw["NextToken"] = token
            out = ec2.describe_instances(**kw)
            machines += [i for r in out.get("Reservations", []) for i in r.get("Instances", [])]
            token = out.get("NextToken") or ""
            if not token:
                break
    addrs = ec2.describe_addresses(Filters=group_filters(cfg, group) + [
        {"Name": f"tag:{managed[0]}", "Values": [managed[1]]}]).get("Addresses", [])
    return {"machines": sorted(machines, key=lambda i: i["InstanceId"]), "addresses": addrs}


def resolve_image(rep: Report, where: str, group: VmGroup, ec2, clients, region: str) -> dict | None:
    """{"id", "root", "size"} of the image to launch, or None (a result was added)."""
    got = _expected_image(rep, where, group, ec2, clients, region)
    if got is None:
        return None
    ami = got[0]
    images = ec2.describe_images(ImageIds=[ami]).get("Images", [])
    if not images:
        from ..result import Status
        rep.add(Status.ERROR, "plan.image", f"image {ami} not found in {region}", "", where)
        return None
    img = images[0]
    root = img.get("RootDeviceName", "/dev/xvda")
    size = next((m["Ebs"].get("VolumeSize") for m in img.get("BlockDeviceMappings", [])
                 if m.get("DeviceName") == root and m.get("Ebs")), None)
    return {"id": ami, "root": root, "size": size}


def plan_group(cfg: Config, group: VmGroup, obs: dict, image: dict, subnets: list[str],
               managed: tuple[str, str]) -> tuple[list, list[str], list[str]]:
    """(steps, conflicts, drift notes). `subnets`: the site's subnet CIDRs, in order."""
    from .network import Step

    site = group.site
    steps: list[Step] = []
    conflicts: list[str] = []
    drift: list[str] = []
    ours = []
    for i in obs["machines"]:
        tags = _tagdict(i)
        if tags.get(managed[0]) != managed[1]:
            conflicts.append(f"machine {i['InstanceId']} ({tags.get('Name', 'no Name')}) carries the group's tags "
                             f"but isn't managed by cloudexpect")
        else:
            ours.append(i)
    if conflicts:
        return [], conflicts, []
    wanted = machine_names(cfg, group)
    by_name: dict[str, dict] = {}
    for i in ours:
        name = _tagdict(i).get("Name", "")
        if name in wanted and name not in by_name:
            by_name[name] = i
        else:                               # beyond the count, or a second one of the same name
            steps.append(Step("delete", "machine", site, {"name": name or i["InstanceId"], "_id": i["InstanceId"]}))
    for n, name in enumerate(wanted):
        i = by_name.get(name)
        if i is None:
            detail = {"name": name, "type": group.type, "image": image["id"], "subnet": subnets[n % len(subnets)]}
            steps.append(Step("create", "machine", site, detail))
            continue
        if i["State"]["Name"] in ("stopped", "stopping"):
            steps.append(Step("start", "machine", site, {"name": name, "_id": i["InstanceId"]}))
        if i.get("InstanceType") != group.type:
            drift.append(f"{name} ({i['InstanceId']}) is {i.get('InstanceType')}, agreed {group.type}")
        if i.get("ImageId") != image["id"]:
            drift.append(f"{name} ({i['InstanceId']}) runs {i.get('ImageId')}, agreed {image['id']}")
    addresses = {_tagdict(a).get("Name", ""): a for a in obs["addresses"]}
    for name, a in sorted(addresses.items()):
        if group.public != "elastic" or name not in wanted:
            steps.append(Step("release", "address", site, {"ip": a.get("PublicIp"), "_alloc": a["AllocationId"],
                                                          "_assoc": a.get("AssociationId", "")}))
    if group.public == "elastic":
        for name in wanted:
            a = addresses.get(name)
            i = by_name.get(name)
            if a is None:
                steps.append(Step("create", "address", site, {"machine": name}))
            elif i is None or a.get("InstanceId") != i["InstanceId"]:
                steps.append(Step("associate", "address", site, {"machine": name, "ip": a.get("PublicIp")}))
    return steps, conflicts, drift
