"""Snapshot: what is in the cloud now, as a stable file for git, and what changed since one. Read-only.

`take()` reads everything carrying the given tags in the given regions: VPCs, subnets, internet gateways,
route tables, security groups (rules as one line each), peerings, machines (with their volumes), public
addresses, NAT gateways and databases. Each resource is keyed by its Name tag (its id when it has none, or
when two share a name), and references between them use those keys, so rebuilding the same design gives the
same file. Values that change by themselves (launch times, a machine's public IP without an Elastic IP,
states in between) are left out. AWS defaults (default VPCs, `default` security groups) are left out unless
asked.

`diff()` compares two snapshots: what was added, removed or changed, by path.

Nothing is written when something could not be read: a partial snapshot would show false changes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..result import Report, Status
from .cost import _pages
from .network import Stop, _call

FORMAT = 1


@dataclass
class Scope:
    tags: dict[str, str] = field(default_factory=dict)
    regions: list[str] = field(default_factory=list)
    account: str = ""
    include_defaults: bool = False


def _tags(items: list[dict] | None) -> dict[str, str]:
    return {t.get("Key", ""): t.get("Value", "") for t in items or [] if not str(t.get("Key", "")).startswith("aws:")}


def _filters(tags: dict[str, str]) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in tags.items()]


class _Names:
    """Resource id -> key in the snapshot (its Name tag, unless missing or not unique)."""

    def __init__(self):
        self.ids: dict[str, str] = {}

    def assign(self, items: list[tuple[str, dict[str, str]]]) -> None:
        count: dict[str, int] = {}
        for _, tags in items:
            if tags.get("Name"):
                count[tags["Name"]] = count.get(tags["Name"], 0) + 1
        for rid, tags in items:
            name = tags.get("Name")
            self.ids[rid] = name if name and count[name] == 1 else rid

    def __call__(self, rid: str | None) -> str | None:
        return None if rid is None else self.ids.get(rid, rid)


def _rule(r: dict, names: _Names) -> str:
    proto = str(r.get("IpProtocol", ""))
    proto = "all" if proto == "-1" else proto
    lo, hi = r.get("FromPort"), r.get("ToPort")
    ports = "" if proto == "all" or lo in (None, -1) else (f" {lo}" if lo == hi else f" {lo}-{hi}")
    ref = (r.get("ReferencedGroupInfo") or {}).get("GroupId")
    peer = (r.get("CidrIpv4") or r.get("CidrIpv6") or r.get("PrefixListId")
            or (f"@sg:{names(ref)}" if ref else "?"))
    return f"{proto}{ports} {'to' if r.get('IsEgress') else 'from'} {peer}"


def _route(r: dict, names: _Names) -> str | None:
    dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or r.get("DestinationPrefixListId")
    target = (r.get("GatewayId") or r.get("NatGatewayId") or r.get("TransitGatewayId")
              or r.get("VpcPeeringConnectionId") or r.get("NetworkInterfaceId") or r.get("InstanceId")
              or r.get("EgressOnlyInternetGatewayId") or "?")
    if dest is None:
        return None
    return f"{dest} -> {target if target == 'local' else names(target)}"


def _region(rep: Report, sc: Scope, region: str, clients) -> dict:
    where = f"region {region}"
    ec2 = clients("ec2", region)
    f = _filters(sc.tags)
    names = _Names()
    out: dict[str, dict] = {}

    vpcs = _pages(rep, where, "list VPCs", ec2.describe_vpcs, "Vpcs", Filters=f)
    subnets = _pages(rep, where, "list subnets", ec2.describe_subnets, "Subnets", Filters=f)
    igws = _pages(rep, where, "list internet gateways", ec2.describe_internet_gateways, "InternetGateways", Filters=f)
    tables = _pages(rep, where, "list route tables", ec2.describe_route_tables, "RouteTables", Filters=f)
    groups = _pages(rep, where, "list security groups", ec2.describe_security_groups, "SecurityGroups", Filters=f)
    peerings = _pages(rep, where, "list peerings", ec2.describe_vpc_peering_connections, "VpcPeeringConnections",
                      Filters=f + [{"Name": "status-code", "Values": ["active", "pending-acceptance", "provisioning"]}])
    res = _pages(rep, where, "list machines", ec2.describe_instances, "Reservations",
                 Filters=f + [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}])
    addrs = _call(rep, where, "list public IP addresses", ec2.describe_addresses, Filters=f)
    nats = _pages(rep, where, "list NAT gateways", ec2.describe_nat_gateways, "NatGateways",
                  Filters=f + [{"Name": "state", "Values": ["pending", "available"]}])
    dbs = _pages(rep, where, "list databases", clients("rds", region).describe_db_instances, "DBInstances",
                 token="Marker")
    if any(x is None for x in (vpcs, subnets, igws, tables, groups, peerings, res, addrs, nats, dbs)):
        return {}

    default_vpcs = set() if sc.include_defaults else {v["VpcId"] for v in vpcs if v.get("IsDefault")}
    vpcs = [v for v in vpcs if v["VpcId"] not in default_vpcs]
    subnets = [s for s in subnets if s.get("VpcId") not in default_vpcs]
    tables = [t for t in tables if t.get("VpcId") not in default_vpcs]
    groups = [g for g in groups if g.get("VpcId") not in default_vpcs
              and (sc.include_defaults or g.get("GroupName") != "default")]
    igws = [g for g in igws if not {a.get("VpcId") for a in g.get("Attachments", [])} & default_vpcs]
    machines = [i for r in res for i in r.get("Instances", []) if i.get("VpcId") not in default_vpcs]
    dbs = [d for d in dbs if _tags_match(d.get("TagList"), sc.tags)]

    volume_ids = sorted({b["Ebs"]["VolumeId"] for m in machines for b in m.get("BlockDeviceMappings", [])
                         if b.get("Ebs", {}).get("VolumeId")})
    volumes: dict[str, dict] = {}
    if volume_ids:
        vols = _call(rep, where, "read the machines' volumes", ec2.describe_volumes, VolumeIds=volume_ids)
        if vols is None:
            return {}
        volumes = {v["VolumeId"]: v for v in vols.get("Volumes", [])}

    for kind, items, key in (("vpc", vpcs, "VpcId"), ("subnet", subnets, "SubnetId"),
                             ("igw", igws, "InternetGatewayId"), ("rtb", tables, "RouteTableId"),
                             ("sg", groups, "GroupId"), ("pcx", peerings, "VpcPeeringConnectionId"),
                             ("i", machines, "InstanceId"), ("nat", nats, "NatGatewayId")):
        names.assign([(x[key], _tags(x.get("Tags"))) for x in items])
    for g in groups:                                  # a group without a Name tag: its group name
        if names(g["GroupId"]) == g["GroupId"] and g.get("GroupName"):
            names.ids[g["GroupId"]] = g["GroupName"]

    rules: dict[str, list[dict]] = {}
    if groups:
        rr = _pages(rep, where, "list security group rules", ec2.describe_security_group_rules, "SecurityGroupRules",
                    Filters=[{"Name": "group-id", "Values": sorted(g["GroupId"] for g in groups)}])
        if rr is None:
            return {}
        for r in rr:
            rules.setdefault(r.get("GroupId", ""), []).append(r)

    out["vpcs"] = {names(v["VpcId"]): {"id": v["VpcId"], "cidr": v.get("CidrBlock"), "tags": _tags(v.get("Tags"))}
                   for v in vpcs}
    out["subnets"] = {names(s["SubnetId"]): {
        "id": s["SubnetId"], "vpc": names(s.get("VpcId")), "cidr": s.get("CidrBlock"), "zone": s.get("AvailabilityZone"),
        "public_ip_on_launch": bool(s.get("MapPublicIpOnLaunch")), "tags": _tags(s.get("Tags"))} for s in subnets}
    out["internet_gateways"] = {names(g["InternetGatewayId"]): {
        "id": g["InternetGatewayId"], "vpcs": sorted(names(a.get("VpcId")) for a in g.get("Attachments", [])),
        "tags": _tags(g.get("Tags"))} for g in igws}
    out["route_tables"] = {names(t["RouteTableId"]): {
        "id": t["RouteTableId"], "vpc": names(t.get("VpcId")),
        "main": any(a.get("Main") for a in t.get("Associations", [])),
        "subnets": sorted(names(a["SubnetId"]) for a in t.get("Associations", []) if a.get("SubnetId")),
        "routes": sorted(x for x in (_route(r, names) for r in t.get("Routes", [])) if x),
        "tags": _tags(t.get("Tags"))} for t in tables}
    out["security_groups"] = {names(g["GroupId"]): {
        "id": g["GroupId"], "vpc": names(g.get("VpcId")), "group_name": g.get("GroupName"),
        "ingress": sorted(_rule(r, names) for r in rules.get(g["GroupId"], []) if not r.get("IsEgress")),
        "egress": sorted(_rule(r, names) for r in rules.get(g["GroupId"], []) if r.get("IsEgress")),
        "tags": _tags(g.get("Tags"))} for g in groups}
    out["peerings"] = {names(p["VpcPeeringConnectionId"]): {
        "id": p["VpcPeeringConnectionId"],
        "requester": f"{(p.get('RequesterVpcInfo') or {}).get('Region', '?')}/{names((p.get('RequesterVpcInfo') or {}).get('VpcId'))}",
        "accepter": f"{(p.get('AccepterVpcInfo') or {}).get('Region', '?')}/{names((p.get('AccepterVpcInfo') or {}).get('VpcId'))}",
        "status": (p.get("Status") or {}).get("Code"), "tags": _tags(p.get("Tags"))} for p in peerings}

    def disk(b: dict) -> str:
        v = volumes.get(b.get("Ebs", {}).get("VolumeId", ""), {})
        return (f"{b.get('DeviceName')}: {v.get('Size', '?')} GiB {v.get('VolumeType', '?')}"
                + (" encrypted" if v.get("Encrypted") else ""))

    out["machines"] = {names(m["InstanceId"]): {
        "id": m["InstanceId"], "type": m.get("InstanceType"), "image": m.get("ImageId"),
        "subnet": names(m.get("SubnetId")), "zone": (m.get("Placement") or {}).get("AvailabilityZone"),
        "private_ip": m.get("PrivateIpAddress"),
        "running": (m.get("State") or {}).get("Name") in ("pending", "running"),
        "imdsv2": (m.get("MetadataOptions") or {}).get("HttpTokens") == "required",
        "profile": ((m.get("IamInstanceProfile") or {}).get("Arn") or "").rsplit("/", 1)[-1],
        "security_groups": sorted(names(g.get("GroupId")) for g in m.get("SecurityGroups", [])),
        "disks": sorted(disk(b) for b in m.get("BlockDeviceMappings", [])),
        "tags": _tags(m.get("Tags"))} for m in machines}
    out["addresses"] = {a.get("PublicIp"): {
        "id": a.get("AllocationId"), "machine": names(a.get("InstanceId")) if a.get("InstanceId") else "",
        "tags": _tags(a.get("Tags"))} for a in addrs.get("Addresses", [])}
    out["nat_gateways"] = {names(n["NatGatewayId"]): {
        "id": n["NatGatewayId"], "subnet": names(n.get("SubnetId")), "tags": _tags(n.get("Tags"))} for n in nats}
    out["databases"] = {d.get("DBInstanceIdentifier"): {
        "class": d.get("DBInstanceClass"), "engine": f"{d.get('Engine')} {d.get('EngineVersion')}",
        "storage": f"{d.get('AllocatedStorage')} GiB {d.get('StorageType')}"
                   + (" encrypted" if d.get("StorageEncrypted") else ""),
        "multi_az": bool(d.get("MultiAZ")), "public": bool(d.get("PubliclyAccessible")),
        "backup_days": int(d.get("BackupRetentionPeriod", 0) or 0),
        "deletion_protection": bool(d.get("DeletionProtection")),
        "security_groups": sorted(names(g.get("VpcSecurityGroupId")) for g in d.get("VpcSecurityGroups", [])),
        "tags": _tags(d.get("TagList"))} for d in dbs}
    return {k: v for k, v in out.items() if v}


def _tags_match(tags: list[dict] | None, want: dict[str, str]) -> bool:
    have = {t.get("Key"): t.get("Value") for t in tags or []}
    return all(have.get(k) == v for k, v in want.items())


def take(sc: Scope, clients) -> tuple[dict | None, Report]:
    """(snapshot, report). The snapshot is None when anything could not be read."""
    rep = Report()
    if not sc.regions:
        rep.add(Status.ERROR, "config", "no region: add [network.sites] or [target] regions, or --region")
        return None, rep
    try:
        ident = _call(rep, "identity", "read the caller identity", clients("sts", sc.regions[0]).get_caller_identity)
        if ident is None:
            return None, rep
        if sc.account and ident.get("Account") != sc.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {sc.account}",
                    "Use the profile of the expected account", "identity")
            return None, rep
        regions = {}
        for region in sorted(sc.regions):
            regions[region] = _region(rep, sc, region, clients)
    except Stop:
        return None, rep
    if rep.count(Status.ERROR):
        return None, rep
    snap = {"format": FORMAT, "account": ident.get("Account", ""), "tags": dict(sc.tags), "regions": regions}
    return _clean(snap), rep


def _clean(v):
    """No nulls (TOML has none): the same snapshot in JSON and TOML."""
    if isinstance(v, dict):
        return {str(k): _clean(x) for k, x in v.items() if k is not None}
    if isinstance(v, list):
        return [_clean(x) for x in v]
    return "" if v is None else v


def summary(snap: dict) -> str:
    counts: dict[str, int] = {}
    for region in snap.get("regions", {}).values():
        for kind, items in region.items():
            counts[kind] = counts.get(kind, 0) + len(items)
    parts = [f"{n} {k.replace('_', ' ')}" for k, n in sorted(counts.items())]
    return f"{len(snap.get('regions', {}))} region(s): " + (", ".join(parts) if parts else "nothing found")


# ---- files ----

def dumps(snap: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(snap, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return _toml(snap)


def loads(text: str, fmt: str) -> dict:
    if fmt == "json":
        return json.loads(text)
    import tomllib
    return tomllib.loads(text)


def _key(k: str) -> str:
    return k if k and all(c.isalnum() or c in "-_" for c in k) else json.dumps(k, ensure_ascii=False)


def _value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, list):
        if not v:
            return "[]"
        if len(v) == 1:
            return f"[{_value(v[0])}]"
        return "[\n" + "".join(f"  {_value(x)},\n" for x in v) + "]"
    if v is None:
        return '""'
    return json.dumps(str(v), ensure_ascii=False)


def _toml(snap: dict) -> str:
    """A small, stable TOML writer for snapshots (dicts of scalars, lists of scalars and dicts)."""
    lines = ["# cloudexpect snapshot: what was in the cloud. Compare later with: cloudexpect snapshot --diff FILE", ""]

    def table(path: list[str], d: dict) -> None:
        scalars = {k: v for k, v in d.items() if not isinstance(v, dict)}
        subs = {k: v for k, v in d.items() if isinstance(v, dict)}
        inline = {k: v for k, v in subs.items() if k == "tags"}
        if path and (scalars or inline or not subs):
            lines.append(f"[{'.'.join(_key(p) for p in path)}]")
        for k in sorted(scalars):
            lines.append(f"{_key(k)} = {_value(scalars[k])}")
        for k in sorted(inline):
            pairs = ", ".join(f"{_key(a)} = {_value(b)}" for a, b in sorted(inline[k].items()))
            lines.append(f"{_key(k)} = {{ {pairs} }}" if pairs else f"{_key(k)} = {{}}")
        if path and (scalars or inline or not subs):
            lines.append("")
        for k in sorted(subs):
            if k not in inline:
                table(path + [k], subs[k])

    top = {k: v for k, v in snap.items() if not isinstance(v, dict)}
    for k in sorted(top):
        lines.append(f"{_key(k)} = {_value(top[k])}")
    lines.append(f"tags = {{ {', '.join(f'{_key(a)} = {_value(b)}' for a, b in sorted(snap.get('tags', {}).items()))} }}"
                 if snap.get("tags") else "tags = {}")
    lines.append("")
    table(["regions"], snap.get("regions", {}))
    return "\n".join(lines).rstrip("\n") + "\n"


# ---- diff ----

def diff(old: dict, new: dict, old_name: str = "the snapshot") -> Report:
    """What changed from `old` to `new`: FAIL per change (exit 1), PASS when nothing did."""
    rep = Report()
    changes: list[tuple[str, str, str]] = []          # (kind, path, detail)

    def walk(a, b, path: list[str]) -> None:
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                p = path + [str(k)]
                if k not in a:
                    changes.append(("added", ".".join(p), _short(b[k])))
                elif k not in b:
                    changes.append(("removed", ".".join(p), _short(a[k])))
                else:
                    walk(a[k], b[k], p)
        elif isinstance(a, list) and isinstance(b, list) and a != b:
            gone = [x for x in a if x not in b]
            came = [x for x in b if x not in a]
            detail = "; ".join(([f"- {_short(x)}" for x in gone]) + ([f"+ {_short(x)}" for x in came])) or "order"
            changes.append(("changed", ".".join(path), detail))
        elif a != b:
            changes.append(("changed", ".".join(path), f"{_short(a)} -> {_short(b)}"))

    if old.get("format") != new.get("format"):
        rep.add(Status.ERROR, "snapshot.format", f"{old_name} has format {old.get('format')!r}, expected {FORMAT}",
                "Take a new snapshot with this version of cloudexpect.")
        return rep
    walk({k: v for k, v in old.items() if k != "format"}, {k: v for k, v in new.items() if k != "format"}, [])
    for kind, path, detail in changes:
        where, _, rest = path.partition(".")
        if where == "regions":
            region, _, rest = rest.partition(".")
            where = f"region {region}" if region else "regions"
        rep.add(Status.FAIL, f"snapshot.{kind}", f"{kind}: {rest or path}", detail, where)
    if not changes:
        rep.add(Status.PASS, "snapshot.same", f"no change since {old_name}")
    return rep


def _short(v) -> str:
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {_short(x)}" for k, x in sorted(v.items()) if k != "tags") + "}" if len(
            json.dumps(v)) < 200 else f"{{{len(v)} keys}}"
    return json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
