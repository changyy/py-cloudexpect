"""Leftovers: what carries the agreement's tags but isn't described by it. Read-only.

Found with the Resource Groups Tagging API in each region of the agreement (`[target] regions`, else the
sites' regions):
- network resources (VPC, subnet, internet gateway, route table, security group and rule, peering) that
  are not part of an agreed VPC → FAIL: they shouldn't be there (a stray VPC from an earlier run, an extra
  security group).
- machines of `[vms.*]` are described: not listed;
- anything else tagged (instances, volumes, addresses, NAT gateways, ...) → WARN: cloudexpect doesn't
  describe it, and it may still cost money.

The tagging API only sees resources that carry tags, and may show a deleted resource for a short while.
"""
from __future__ import annotations

from ..config import Config
from ..result import Report, Status
from . import vms
from .network import Stop, _call, _tag_filters

NETWORK_TYPES = {"vpc", "subnet", "internet-gateway", "route-table", "security-group", "security-group-rule",
                 "vpc-peering-connection"}


def _parse(arn: str) -> tuple[str, str]:
    """('vpc', 'vpc-123') from arn:aws:ec2:region:acct:vpc/vpc-123."""
    tail = arn.split(":", 5)[-1]
    kind, _, rid = tail.partition("/")
    return kind, rid or kind


def _agreed_ids(rep: Report, cfg: Config, region: str, ec2) -> set[str] | None:
    """IDs of everything inside the agreement's VPCs in this region, and the peerings between them."""
    ids: set[str] = set()
    vpcs = []
    for site in (s for s in cfg.sites.values() if s.region == region):
        out = _call(rep, region, "list VPCs", ec2.describe_vpcs,
                    Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
        if out is None:
            return None
        vpcs += [v["VpcId"] for v in out.get("Vpcs", [])]
    ids.update(vpcs)
    if not vpcs:
        return ids
    vf = [{"Name": "vpc-id", "Values": vpcs}]
    for call, key, idk, flt in (
            (ec2.describe_subnets, "Subnets", "SubnetId", vf),
            (ec2.describe_route_tables, "RouteTables", "RouteTableId", vf),
            (ec2.describe_security_groups, "SecurityGroups", "GroupId", vf),
            (ec2.describe_internet_gateways, "InternetGateways", "InternetGatewayId",
             [{"Name": "attachment.vpc-id", "Values": vpcs}])):
        out = _call(rep, region, f"list {key}", call, Filters=flt)
        if out is None:
            return None
        ids.update(o[idk] for o in out.get(key, []))
    groups = [i for i in ids if i.startswith("sg-")]
    if groups:
        out = _call(rep, region, "list security group rules", ec2.describe_security_group_rules,
                    Filters=[{"Name": "group-id", "Values": groups}])
        if out is None:
            return None
        ids.update(r["SecurityGroupRuleId"] for r in out.get("SecurityGroupRules", []) if r.get("SecurityGroupRuleId"))
    for va in vpcs:
        out = _call(rep, region, "list peering connections", ec2.describe_vpc_peering_connections,
                    Filters=[{"Name": "requester-vpc-info.vpc-id", "Values": [va]}])
        if out is None:
            return None
        ids.update(p["VpcPeeringConnectionId"] for p in out.get("VpcPeeringConnections", []))
    # the accepter side lives in the other region: peerings whose accepter is ours count too
    out = _call(rep, region, "list peering connections", ec2.describe_vpc_peering_connections,
                Filters=[{"Name": "accepter-vpc-info.vpc-id", "Values": vpcs}])
    if out is None:
        return None
    ids.update(p["VpcPeeringConnectionId"] for p in out.get("VpcPeeringConnections", []))
    return ids


def run(cfg: Config, clients) -> Report:
    rep = Report(agreement=cfg.agreement)
    if not cfg.tags:
        rep.add(Status.ERROR, "leftovers.tags", "[target] tags are required to look for leftovers")
        return rep
    regions = cfg.allowed_regions or cfg.regions
    if not regions:
        rep.add(Status.ERROR, "config", "no regions: add [network.sites] or [target] regions")
        return rep
    try:
        ident = _call(rep, "identity", "read the caller identity", clients("sts", regions[0]).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the agreed account", "identity")
            return rep
        tags = " ".join(f"{k}={v}" for k, v in cfg.tags.items())
        for region in regions:
            tagged, token = [], ""
            while True:
                kw = {"TagFilters": [{"Key": k, "Values": [v]} for k, v in cfg.tags.items()], "ResourcesPerPage": 100}
                if token:
                    kw["PaginationToken"] = token
                out = _call(rep, region, "list tagged resources", clients("resourcegroupstaggingapi", region).get_resources, **kw)
                if out is None:
                    break
                tagged += [m["ResourceARN"] for m in out.get("ResourceTagMappingList", [])]
                token = out.get("PaginationToken") or ""
                if not token:
                    break
            if out is None:
                continue
            agreed = _agreed_ids(rep, cfg, region, clients("ec2", region))
            if agreed is None:
                continue
            machines = vms.instance_ids(cfg, region, clients) if cfg.vms else set()
            stray, other = [], []
            for arn in tagged:
                kind, rid = _parse(arn)
                if kind == "instance" and rid in machines:
                    continue
                if kind in NETWORK_TYPES:
                    if rid not in agreed:
                        stray.append(f"{kind} {rid}")
                elif not arn.startswith("arn:aws:route53:"):
                    other.append(f"{kind} {rid}")
            if stray:
                rep.add(Status.FAIL, "leftovers.network",
                        f"{len(stray)} network resource(s) tagged {tags} but not part of the agreement",
                        "\n".join(sorted(stray)) + "\nDelete them (`cloudexpect destroy` removes only what it built), "
                        "or describe them in the agreement.", region)
            if other:
                rep.add(Status.WARN, "leftovers.other",
                        f"{len(other)} other tagged resource(s) the agreement doesn't describe (they may cost money)",
                        "\n".join(sorted(other)), region)
            if not stray and not other:
                rep.add(Status.PASS, "leftovers.none", f"nothing tagged {tags} outside the agreement", where=region)
    except Stop:
        pass
    return rep
