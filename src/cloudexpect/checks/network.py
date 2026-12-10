"""Network as expected? Per site: VPC (by tags + CIDR), subnets, internet gateway, security group ingress
(exactly the expected rules, nothing more; sources may be other security groups, rules may be pinned to one
group). Per peering: active, routes both ways, private zone on both VPCs. Per isolated pair: no peering and
no route toward the other's CIDR.

TODO = not built yet, FAIL = built but different, ERROR = could not check (sign-in, permission).
"""
from __future__ import annotations

import ipaddress

from ..aws import classify, explain_denied, short
from ..config import Config, Ingress, Site, expired
from ..result import Report, Status

SIGN_IN_HINT = "Sign in first (e.g. aws sso login --profile <profile>), then run again"


class Stop(Exception):
    pass


def _call(rep: Report, where: str, what: str, fn, **kw):
    try:
        return fn(**kw)
    except Exception as e:  # noqa: BLE001 - every AWS error becomes a result
        report_error(rep, where, what, e)
        return None


def report_error(rep: Report, where: str, what: str, e: Exception) -> None:
    """An AWS error as a result: not signed in (and Stop), refused (naming action and layer), or other."""
    kind = classify(e)
    if kind == "sign-in":
        rep.add(Status.ERROR, "aws.sign-in", f"not signed in: {short(e)}", SIGN_IN_HINT, where)
        raise Stop from e
    if kind == "denied":
        action, layer, todo = explain_denied(e)
        msg = f"cannot {what}: {action or 'the call'} refused" + (f" ({layer})" if layer else "")
        rep.add(Status.ERROR, "aws.denied", msg, todo + "\nCheck again afterwards; nothing was concluded about the cloud.", where)
    else:
        rep.add(Status.ERROR, "aws.call", f"cannot {what}: {short(e)}", "", where)


def _tag_filters(tags: dict[str, str]) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in tags.items()]


def _rule_matches(rule: dict, exp: Ingress, names: dict[str, set[str]] | None = None) -> bool:
    """Does an AWS rule match the expectation? `names` maps security group ids to their names (GroupName and
    Name tag); without it, rules on or from named security groups never match."""
    names = names or {}
    proto = str(rule.get("IpProtocol", "")).lower()
    want = {"icmp": "icmp", "tcp": "tcp", "udp": "udp", "-1": "-1", "all": "-1"}.get(exp.proto, exp.proto)
    if proto != want:
        return False
    if exp.port is not None and not (rule.get("FromPort") == exp.port and rule.get("ToPort") == exp.port):
        return False
    if exp.sg is not None and exp.sg not in names.get(rule.get("GroupId", ""), set()):
        return False
    ref = (rule.get("ReferencedGroupInfo") or {}).get("GroupId")
    if ref:
        return any(s.startswith("@sg:") and s[4:] in names.get(ref, set()) for s in exp.sources)
    return rule.get("CidrIpv4") is not None and rule.get("CidrIpv4") in exp.sources


def _group_names(groups: list[dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for g in groups:
        tag = {t.get("Key"): t.get("Value") for t in g.get("Tags", [])}.get("Name")
        out[g["GroupId"]] = {n for n in (g.get("GroupName"), tag) if n}
    return out


def _describe_rule(rule: dict, names: dict[str, set[str]] | None = None) -> str:
    names = names or {}
    ref = (rule.get("ReferencedGroupInfo") or {}).get("GroupId")
    src = rule.get("CidrIpv4") or rule.get("CidrIpv6") or rule.get("PrefixListId") or ref or "?"
    if ref and names.get(ref):
        src = f"{ref} ({', '.join(sorted(names[ref]))})"
    port = rule.get("FromPort")
    port = "" if port in (None, -1) else f" port {port}" + (f"-{rule.get('ToPort')}" if rule.get("ToPort") != port else "")
    on = rule.get("GroupId")
    on = f" on {on} ({', '.join(sorted(names[on]))})" if on and names.get(on) else ""
    return f"{rule.get('IpProtocol')}{port} from {src}{on}"


def _describe_exp(e: Ingress, src: str) -> str:
    return f"{e.proto}{'' if e.port is None else f' port {e.port}'} from {src}" + (f" on {e.sg}" if e.sg else "")


def _check_site(rep: Report, cfg: Config, site: Site, ec2) -> dict | None:
    where = f"site {site.name} ({site.region})"
    out = _call(rep, where, "list VPCs", ec2.describe_vpcs,
                Filters=_tag_filters(cfg.tags) + [{"Name": "cidr", "Values": [site.cidr]}])
    if out is None:
        return None
    vpcs = out.get("Vpcs", [])
    tags = " ".join(f"{k}={v}" for k, v in cfg.tags.items())
    if not vpcs:
        rep.add(Status.TODO, "network.vpc", f"no VPC {site.cidr}" + (f" tagged {tags}" if tags else ""),
                "Not built yet. Build it (your IaC, or later `cloudexpect plan` / `apply`), then check again.", where)
        return None
    if len(vpcs) > 1:
        rep.add(Status.FAIL, "network.vpc", f"{len(vpcs)} VPCs match {site.cidr}, expected one",
                ", ".join(v["VpcId"] for v in vpcs), where)
        return None
    vpc = vpcs[0]["VpcId"]
    rep.add(Status.PASS, "network.vpc", f"VPC {vpc} ({site.cidr})", where=where)
    info = {"vpc": vpc, "subnets": []}

    sn = _call(rep, where, "list subnets", ec2.describe_subnets, Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    if sn is not None:
        info["subnets"] = [s["SubnetId"] for s in sn.get("Subnets", [])]
        n = len(info["subnets"])
        if site.subnets is not None:
            rep.add(Status.PASS if n == site.subnets else Status.FAIL, "network.subnets",
                    f"{n} subnets" + ("" if n == site.subnets else f", expected {site.subnets}"), where=where)

    if site.internet_gateway:
        igw = _call(rep, where, "list internet gateways", ec2.describe_internet_gateways,
                    Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}])
        if igw is not None:
            ids = [g["InternetGatewayId"] for g in igw.get("InternetGateways", [])]
            rep.add(Status.PASS if ids else Status.FAIL, "network.igw",
                    f"internet gateway {ids[0]}" if ids else "no internet gateway attached", where=where)

    if site.ingress:
        sgs = _call(rep, where, "list security groups", ec2.describe_security_groups,
                    Filters=[{"Name": "vpc-id", "Values": [vpc]}] + _tag_filters(cfg.tags))
        if sgs is not None:
            ids = [g["GroupId"] for g in sgs.get("SecurityGroups", [])]
            names = _group_names(sgs.get("SecurityGroups", []))
            if not ids:
                rep.add(Status.FAIL, "network.sg", "no security group carrying the tags in this VPC", where=where)
            else:
                rr = _call(rep, where, "list security group rules", ec2.describe_security_group_rules,
                           Filters=[{"Name": "group-id", "Values": ids}])
                if rr is not None and any(e.check_only for e in site.ingress):
                    # names of every group in the VPC: a rule may come from a group without the agreement's tags
                    every = _call(rep, where, "list security groups", ec2.describe_security_groups,
                                  Filters=[{"Name": "vpc-id", "Values": [vpc]}])
                    names = {**_group_names((every or {}).get("SecurityGroups", [])), **names}
                if rr is not None:
                    ingress = [r for r in rr.get("SecurityGroupRules", []) if not r.get("IsEgress")]
                    extra = [r for r in ingress if not any(_rule_matches(r, e, names) for e in site.ingress)]
                    missing = [_describe_exp(e, src)
                               for e in site.ingress for src in e.sources
                               if not any(_rule_matches(r, Ingress(e.proto, e.port, [src], e.sg), names) for r in ingress)]
                    if extra:
                        rep.add(Status.FAIL, "network.sg.extra", "security group admits more than expected",
                                "\n".join(_describe_rule(r, names) for r in extra), where)
                    if missing:
                        rep.add(Status.FAIL, "network.sg.missing", "security group lacks expected rules",
                                "\n".join(missing), where)
                    if not extra and not missing:
                        rep.add(Status.PASS, "network.sg", f"security group admits exactly the {len(ingress)} expected rules",
                                where=where)
    info["region"] = site.region
    return info


_ACTIVE_PEERING = ["active", "pending-acceptance", "provisioning", "initiating-request"]


def _check_isolated(rep: Report, cfg: Config, iso, found: dict, clients) -> None:
    a, b = cfg.sites[iso.a], cfg.sites[iso.b]
    fa, fb = found.get(iso.a), found.get(iso.b)
    where = f"isolated {iso.a} / {iso.b}"
    if not fa or not fb:
        rep.add(Status.TODO, "network.isolated", "not checked: a VPC is missing", where=where)
        return
    problems: list[str] = []
    seen: set[str] = set()
    for (region, va, vb) in ((a.region, fa["vpc"], fb["vpc"]), (b.region, fb["vpc"], fa["vpc"])):
        out = _call(rep, where, "list peering connections", clients("ec2", region).describe_vpc_peering_connections,
                    Filters=[{"Name": "requester-vpc-info.vpc-id", "Values": [va]},
                             {"Name": "accepter-vpc-info.vpc-id", "Values": [vb]},
                             {"Name": "status-code", "Values": _ACTIVE_PEERING}])
        if out is None:
            return
        for pc in out.get("VpcPeeringConnections", []):
            pid = pc.get("VpcPeeringConnectionId", "?")
            if pid not in seen:
                seen.add(pid)
                problems.append(f"peering {pid} ({(pc.get('Status') or {}).get('Code', 'active')})")
    for site, f, other in ((a, fa, b), (b, fb, a)):
        out = _call(rep, where, "list route tables", clients("ec2", site.region).describe_route_tables,
                    Filters=[{"Name": "vpc-id", "Values": [f["vpc"]]}])
        if out is None:
            return
        target_net = ipaddress.ip_network(other.cidr)
        for t in out.get("RouteTables", []):
            for r in t.get("Routes", []):
                dest = r.get("DestinationCidrBlock")
                if not dest or r.get("GatewayId") == "local":
                    continue
                net = ipaddress.ip_network(dest, strict=False)
                if net.version != target_net.version or not net.overlaps(target_net):
                    continue
                to_internet = net.prefixlen == 0 and (str(r.get("GatewayId", "")).startswith("igw-")
                                                     or r.get("NatGatewayId") or r.get("EgressOnlyInternetGatewayId"))
                if to_internet:
                    continue
                via = (r.get("VpcPeeringConnectionId") or r.get("TransitGatewayId") or r.get("GatewayId")
                       or r.get("NatGatewayId") or r.get("NetworkInterfaceId") or r.get("InstanceId") or "?")
                problems.append(f"{site.name}: route {dest} via {via} in {t.get('RouteTableId')} reaches {other.name} ({other.cidr})")
    if problems:
        rep.add(Status.FAIL, "network.isolated", f"{iso.a} and {iso.b} are not isolated", "\n".join(problems), where)
    else:
        rep.add(Status.PASS, "network.isolated",
                f"no peering and no route between {iso.a} ({a.cidr}) and {iso.b} ({b.cidr})", where=where)


def _check_routes(rep: Report, where: str, ec2, vpc: str, subnets: list[str], dest: str, pcx: str) -> None:
    out = _call(rep, where, "list route tables", ec2.describe_route_tables, Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    if out is None:
        return
    tables = out.get("RouteTables", [])
    explicit = {a.get("SubnetId") for t in tables for a in t.get("Associations", []) if a.get("SubnetId")}
    relevant = [t for t in tables if any(a.get("SubnetId") for a in t.get("Associations", []))
                or (any(a.get("Main") for a in t.get("Associations", [])) and set(subnets) - explicit)]
    bad = [t["RouteTableId"] for t in relevant
           if not any(r.get("DestinationCidrBlock") == dest and r.get("VpcPeeringConnectionId") == pcx
                      for r in t.get("Routes", []))]
    if not relevant:
        rep.add(Status.FAIL, "network.routes", "no route table in use", where=where)
    elif bad:
        rep.add(Status.FAIL, "network.routes", f"no route to {dest} through {pcx}", "in " + ", ".join(bad), where)
    else:
        rep.add(Status.PASS, "network.routes", f"routes {dest} through {pcx}", where=where)


def run(cfg: Config, clients) -> Report:
    rep = Report()
    if not cfg.sites:
        rep.add(Status.ERROR, "config", "no [network.sites] in the expectation file")
        return rep
    first = next(iter(cfg.sites.values()))
    try:
        ident = _call(rep, "identity", "read the caller identity", clients("sts", first.region).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the expected account", "identity")
            return rep
        rep.add(Status.PASS, "aws.identity", f"{ident.get('Arn')}", where="identity")
        if expired(cfg):
            rep.add(Status.WARN, "agreement.expired", f"the agreement expired on {cfg.expires}",
                    "Extend [target] expires if it's still wanted, or tear down what was built.", "identity")

        found = {name: _check_site(rep, cfg, site, clients("ec2", site.region)) for name, site in cfg.sites.items()}

        for p in cfg.peerings:
            a, b = cfg.sites[p.a], cfg.sites[p.b]
            fa, fb = found.get(p.a), found.get(p.b)
            where = f"peering {p.a} <-> {p.b}"
            if not fa or not fb:
                rep.add(Status.TODO, "network.peering", "not checked: a VPC is missing", where=where)
                continue
            pcx = None
            for (ra, va, vb) in ((a.region, fa["vpc"], fb["vpc"]), (b.region, fb["vpc"], fa["vpc"])):
                out = _call(rep, where, "list peering connections", clients("ec2", ra).describe_vpc_peering_connections,
                            Filters=[{"Name": "requester-vpc-info.vpc-id", "Values": [va]},
                                     {"Name": "accepter-vpc-info.vpc-id", "Values": [vb]},
                                     {"Name": "status-code", "Values": ["active"]}])
                if out and out.get("VpcPeeringConnections"):
                    pcx = out["VpcPeeringConnections"][0]["VpcPeeringConnectionId"]
                    break
            if not pcx:
                rep.add(Status.TODO, "network.peering", "no active peering", where=where)
                continue
            rep.add(Status.PASS, "network.peering", f"peering {pcx} active", where=where)
            _check_routes(rep, where, clients("ec2", a.region), fa["vpc"], fa["subnets"], b.cidr, pcx)
            _check_routes(rep, where, clients("ec2", b.region), fb["vpc"], fb["subnets"], a.cidr, pcx)
            if p.private_zone:
                zone = p.private_zone.rstrip(".") + "."
                r53 = clients("route53", a.region)
                for site, f in ((a, fa), (b, fb)):
                    out = _call(rep, where, "list hosted zones by VPC", r53.list_hosted_zones_by_vpc,
                                VPCId=f["vpc"], VPCRegion=site.region)
                    if out is None:
                        continue
                    names = [z.get("Name") for z in out.get("HostedZoneSummaries", [])]
                    rep.add(Status.PASS if zone in names else Status.TODO, "network.private-zone",
                            f"private zone {zone} " + ("attached to " if zone in names else "not attached to ") + site.name,
                            where=where)
        for iso in cfg.isolated:
            _check_isolated(rep, cfg, iso, found, clients)
    except Stop:
        pass
    return rep
