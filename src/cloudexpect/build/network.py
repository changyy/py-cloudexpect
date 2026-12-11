"""plan / apply / destroy for the network of each site: VPC, subnets, internet gateway, route table with
the default route, security group with exactly the agreed ingress rules.

- **plan** is a pure function of the agreement and what exists (read with a read-only identity).
- **apply** recomputes the plan and runs it only if it is identical to the plan that was shown.
- **Ownership by tags:** everything created carries the project tags plus `ManagedBy=cloudexpect`. Only such
  resources are changed or deleted. A resource of the agreement that exists but isn't ours is a conflict:
  it's reported and never touched.
- Between sites: VPC peering (created and accepted, routes both ways) and a private hosted zone
  attached to both VPCs.
- Machines of `[vms.*]` with `build = true` and their Elastic IPs: see machines.py.
- CIDRs: sites may not overlap each other (unless declared isolated), and plan refuses a new site whose CIDR
  overlaps a VPC already in its region: they could never be peered or routed to each other.
"""
from __future__ import annotations

import ipaddress
import itertools
import time
from dataclasses import asdict, dataclass, field

from ..aws import classify, error_code, explain_denied, short
from ..checks.network import _rule_matches
from ..config import Config, ConfigError, Ingress, Site, expired
from ..result import Report, Status
from . import machines

MANAGED = ("ManagedBy", "cloudexpect")
SLEEP = time.sleep          # replaced in tests
RETRY_CODES = ("NotFound", "DependencyViolation", "IncorrectInstanceState", "InvalidInstanceID",
               "InvalidIPAddress.InUse")


@dataclass
class Step:
    action: str             # create | associate | authorize | revoke | delete | detach | disassociate
    what: str               # vpc | subnet | internet_gateway | route_table | route | security_group | ingress
    site: str
    detail: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        d = ",".join(f"{k}={self.detail[k]}" for k in sorted(self.detail) if not k.startswith("_"))
        return f"{self.action} {self.what} {self.site} {d}".strip()

    def describe(self) -> str:
        sign = {"create": "+", "associate": "+", "authorize": "+", "start": "+", "revoke": "-", "delete": "-",
                "detach": "-", "disassociate": "-", "release": "-"}.get(self.action, "~")
        shown = ", ".join(f"{k}={v}" for k, v in self.detail.items() if not k.startswith("_"))
        return f"{sign} {self.action} {self.what}" + (f" ({shown})" if shown else "")


class Conflict(Exception):
    pass


# ---------------------------------------------------------------- helpers

def _tags(cfg: Config, name: str) -> list[dict]:
    extra = {"ExpiresAt": cfg.expires} if cfg.expires else {}
    return [{"Key": k, "Value": v} for k, v in {**cfg.tags, MANAGED[0]: MANAGED[1], **extra, "Name": name}.items()]


def _spec(cfg: Config, rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(cfg, name)}]


def _tagdict(obj: dict) -> dict:
    return {t["Key"]: t["Value"] for t in obj.get("Tags", [])}


def _managed(obj: dict) -> bool:
    return _tagdict(obj).get(MANAGED[0]) == MANAGED[1]


def _project_filters(cfg: Config) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in cfg.tags.items()]


def _name(cfg: Config, site: Site, part: str) -> str:
    prefix = cfg.tags.get("Project", "cloudexpect")
    return f"{prefix}-{site.name}-{part}"


def subnet_cidrs(site: Site) -> list[str]:
    net = ipaddress.ip_network(site.cidr)
    if net.prefixlen > 24:
        raise ConfigError(f"network.sites.{site.name}.cidr: apply needs /24 or larger to carve /{net.prefixlen + 8} subnets")
    subs = list(net.subnets(new_prefix=net.prefixlen + 8))
    return [str(subs[i + 1]) for i in range(site.subnets or 0)]


def check_only_rules(cfg: Config) -> list[str]:
    """Ingress rules plan / apply / export can't build (security group references, pinned groups)."""
    return [f"network.sites.{site.name}.ingress[{i}]" for site in cfg.sites.values()
            for i, e in enumerate(site.ingress) if e.check_only]


def desired_rules(site: Site) -> list[tuple[str, int, int, str]]:
    """(protocol, from, to, cidr) per agreed ingress rule and source."""
    out = []
    for e in site.ingress:
        proto = {"all": "-1"}.get(e.proto, e.proto)
        if proto == "icmp":
            rng = (8, -1)                       # echo request (ping)
        elif proto == "-1":
            rng = (-1, -1)
        elif e.port is None:
            rng = (0, 65535)
        else:
            rng = (e.port, e.port)
        out += [(proto, rng[0], rng[1], src) for src in e.sources]
    return sorted(set(out))


def _retry(fn, **kw):
    for attempt in range(6):
        try:
            return fn(**kw)
        except Exception as e:  # noqa: BLE001
            if attempt == 5 or not any(c in error_code(e) for c in RETRY_CODES):
                raise
            SLEEP(min(2 * (attempt + 1), 10))     # eventual consistency, or a dependency still going away


def _release_address(ec2, d: dict) -> None:
    """Disassociate (if the plan saw an association) and release. Terminating a machine disassociates its
    address, so an association that no longer exists is already done, not an error."""
    if d.get("_assoc"):
        try:
            ec2.disassociate_address(AssociationId=d["_assoc"])
        except Exception as e:  # noqa: BLE001
            if error_code(e) != "InvalidAssociationID.NotFound":
                raise
    _retry(ec2.release_address, AllocationId=d["_alloc"])


# ---------------------------------------------------------------- observe

def observe(cfg: Config, site: Site, ec2) -> dict:
    """What exists for this site. Read-only."""
    vpcs = ec2.describe_vpcs(Filters=_project_filters(cfg) + [{"Name": "cidr", "Values": [site.cidr]}]).get("Vpcs", [])
    if len(vpcs) > 1:
        raise Conflict(f"{len(vpcs)} VPCs carry the project tags and {site.cidr}; expected at most one")
    obs: dict = {"vpc": None, "subnets": {}, "igw": None, "rt": None, "sg": None, "rules": [],
                 "azs": sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
                     Filters=[{"Name": "state", "Values": ["available"]},
                              {"Name": "zone-type", "Values": ["availability-zone"]}]).get("AvailabilityZones", []))}
    if not vpcs:
        return obs
    vpc = vpcs[0]
    obs["vpc"] = {"id": vpc["VpcId"], "managed": _managed(vpc)}
    vid = vpc["VpcId"]
    for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get("Subnets", []):
        obs["subnets"][s["CidrBlock"]] = {"id": s["SubnetId"], "az": s.get("AvailabilityZone"), "managed": _managed(s)}
    igws = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vid]}]).get("InternetGateways", [])
    if igws:
        obs["igw"] = {"id": igws[0]["InternetGatewayId"], "managed": _managed(igws[0])}
    rts = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vid]},
                                             {"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]}]).get("RouteTables", [])
    if rts:
        rt = rts[0]
        obs["rt"] = {"id": rt["RouteTableId"],
                     "routes": {r.get("DestinationCidrBlock") for r in rt.get("Routes", [])},
                     "subnets": {a["SubnetId"] for a in rt.get("Associations", []) if a.get("SubnetId")}}
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vid]},
                                                {"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]}]).get("SecurityGroups", [])
    if sgs:
        obs["sg"] = {"id": sgs[0]["GroupId"]}
        rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sgs[0]["GroupId"]]}])
        obs["rules"] = [r for r in rules.get("SecurityGroupRules", []) if not r.get("IsEgress")]
    return obs


# ---------------------------------------------------------------- plan

def plan_site(cfg: Config, site: Site, obs: dict, peered: bool = False,
              needs_sg: bool = False) -> tuple[list[Step], list[str]]:
    """Steps that make this site match the agreement, and conflicts that block it."""
    steps: list[Step] = []
    conflicts: list[str] = []
    s = site.name
    if obs["vpc"] and not obs["vpc"]["managed"]:
        return [], [f"VPC {obs['vpc']['id']} ({site.cidr}) exists but isn't managed by cloudexpect "
                    f"(no tag {MANAGED[0]}={MANAGED[1]}): not touching it"]
    if not obs["vpc"]:
        steps.append(Step("create", "vpc", s, {"cidr": site.cidr, "region": site.region}))
    azs = obs["azs"] or ["?"]
    wanted = subnet_cidrs(site)
    for i, cidr in enumerate(wanted):
        have = obs["subnets"].get(cidr)
        if have and not have["managed"]:
            conflicts.append(f"subnet {have['id']} ({cidr}) exists but isn't managed by cloudexpect")
        elif not have:
            steps.append(Step("create", "subnet", s, {"cidr": cidr, "az": azs[i % len(azs)]}))
    if site.internet_gateway and not obs["igw"]:
        steps.append(Step("create", "internet_gateway", s, {}))
    if site.internet_gateway or peered:
        if not obs["rt"]:
            steps.append(Step("create", "route_table", s, {}))
        if site.internet_gateway and (not obs["rt"] or "0.0.0.0/0" not in obs["rt"]["routes"]):
            steps.append(Step("create", "route", s, {"destination": "0.0.0.0/0", "via": "internet_gateway"}))
        associated = obs["rt"]["subnets"] if obs["rt"] else set()
        for cidr in wanted:
            sid = (obs["subnets"].get(cidr) or {}).get("id")
            if not sid or sid not in associated:
                steps.append(Step("associate", "route_table", s, {"subnet": cidr}))
    if site.ingress or needs_sg:            # machines built here get the site's group, even without ingress
        if not obs["sg"]:
            steps.append(Step("create", "security_group", s, {}))
        have = obs["rules"]
        for proto, lo, hi, cidr in desired_rules(site):
            exp = Ingress(proto if proto != "-1" else "-1", None if proto in ("icmp", "-1") or (lo, hi) == (0, 65535) else lo, [cidr])
            if not any(_rule_matches(r, exp) for r in have):
                steps.append(Step("authorize", "ingress", s, {"proto": proto, "from": lo, "to": hi, "cidr": cidr}))
        agreed = [Ingress(e.proto, e.port, e.sources) for e in site.ingress]
        for r in have:
            if not any(_rule_matches(r, e) for e in agreed):
                src = r.get("CidrIpv4") or r.get("CidrIpv6") or (r.get("ReferencedGroupInfo") or {}).get("GroupId")
                steps.append(Step("revoke", "ingress", s, {"proto": r.get("IpProtocol"), "from": r.get("FromPort"),
                                                           "to": r.get("ToPort"), "cidr": src,
                                                           "_rule_id": r.get("SecurityGroupRuleId")}))
    return steps, conflicts


def _pcx_between(ec2, va: str, vb: str) -> dict | None:
    for req, acc in ((va, vb), (vb, va)):
        found = ec2.describe_vpc_peering_connections(Filters=[
            {"Name": "requester-vpc-info.vpc-id", "Values": [req]}, {"Name": "accepter-vpc-info.vpc-id", "Values": [acc]},
            {"Name": "status-code", "Values": ["pending-acceptance", "provisioning", "active"]}]).get("VpcPeeringConnections", [])
        if found:
            return found[0]
    return None


def _zone_of(r53, vpc_id: str, region: str, name: str) -> dict | None:
    want = name.rstrip(".") + "."
    for z in r53.list_hosted_zones_by_vpc(VPCId=vpc_id, VPCRegion=region).get("HostedZoneSummaries", []):
        if z.get("Name") == want:
            zid = z["HostedZoneId"].split("/")[-1]
            tags = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zid).get("ResourceTagSet", {}).get("Tags", [])
            return {"id": zid, "managed": {t["Key"]: t["Value"] for t in tags}.get(MANAGED[0]) == MANAGED[1]}
    return None


def plan_peering(cfg: Config, p, obs: dict, clients) -> tuple[list[Step], list[str]]:
    a, b = cfg.sites[p.a], cfg.sites[p.b]
    oa, ob = obs[p.a], obs[p.b]
    steps: list[Step] = []
    conflicts: list[str] = []
    va, vb = (oa["vpc"] or {}).get("id"), (ob["vpc"] or {}).get("id")
    pcx = _pcx_between(clients("ec2", a.region), va, vb) if va and vb else None
    if pcx and not _managed(pcx):
        return [], [f"peering {pcx['VpcPeeringConnectionId']} between the sites exists but isn't managed by cloudexpect"]
    if not pcx:
        steps.append(Step("create", "peering", p.a, {"between": f"{p.a}<->{p.b}"}))
    pid = (pcx or {}).get("VpcPeeringConnectionId")
    for site, o, other in ((a, oa, b), (b, ob, a)):
        routes = (o["rt"] or {}).get("routes", set())
        if not pid or other.cidr not in routes:
            steps.append(Step("create", "route", site.name, {"destination": other.cidr, "via": "peering"}))
    if p.private_zone:
        r53 = clients("route53", a.region)
        za = _zone_of(r53, va, a.region, p.private_zone) if va else None
        zb = _zone_of(r53, vb, b.region, p.private_zone) if vb else None
        for z, site in ((za, a), (zb, b)):
            if z and not z["managed"]:
                conflicts.append(f"private zone {p.private_zone} ({z['id']}) on {site.name} isn't managed by cloudexpect")
        if conflicts:
            return [], conflicts
        if not za and not zb:
            steps.append(Step("create", "private_zone", p.a, {"name": p.private_zone}))
            steps.append(Step("associate", "private_zone", p.b, {"name": p.private_zone}))
        elif za and not zb:
            steps.append(Step("associate", "private_zone", p.b, {"name": p.private_zone}))
        elif zb and not za:
            steps.append(Step("associate", "private_zone", p.a, {"name": p.private_zone}))
    return steps, conflicts


def _overlaps(a: str, b: str) -> bool:
    return ipaddress.ip_network(a, strict=False).overlaps(ipaddress.ip_network(b, strict=False))


def site_overlaps(cfg: Config) -> list[str]:
    """Pairs of sites whose CIDRs overlap and that aren't declared isolated."""
    isolated = {frozenset((i.a, i.b)) for i in cfg.isolated}
    return [f"sites {a.name} ({a.cidr}) and {b.name} ({b.cidr}) overlap"
            for a, b in itertools.combinations(cfg.sites.values(), 2)
            if _overlaps(a.cidr, b.cidr) and frozenset((a.name, b.name)) not in isolated]


def _vpc_cidrs(vpc: dict) -> list[str]:
    extra = [c["CidrBlock"] for c in vpc.get("CidrBlockAssociationSet", [])
             if c.get("CidrBlockState", {}).get("State", "associated") == "associated"]
    return sorted(set([vpc["CidrBlock"]] + extra))


def other_vpcs(cfg: Config, site: Site, obs: dict, ec2) -> list[str]:
    """VPCs in the site's region, other than its own and the other sites', whose CIDRs overlap the site's."""
    mine = {(obs["vpc"] or {}).get("id")}
    ours = {s.cidr for s in cfg.sites.values() if s.region == site.region and s.name != site.name}
    out = []
    for v in ec2.describe_vpcs().get("Vpcs", []):
        tags = _tagdict(v)
        if v["VpcId"] in mine or (v["CidrBlock"] in ours and all(tags.get(k) == x for k, x in cfg.tags.items())):
            continue
        hit = [c for c in _vpc_cidrs(v) if _overlaps(c, site.cidr)]
        if hit:
            out.append(f"{v['VpcId']}" + (f" ({tags['Name']})" if tags.get("Name") else "") + f": {', '.join(hit)}")
    return out


def plan(cfg: Config, clients) -> tuple[Report, list[Step]]:
    rep = Report(agreement=cfg.agreement)
    if not cfg.tags:
        rep.add(Status.ERROR, "plan.tags", "[target] tags are required for plan / apply",
                "cloudexpect finds what it built by these tags (plus ManagedBy=cloudexpect)")
        return rep, []
    only = check_only_rules(cfg)
    if only:
        rep.add(Status.ERROR, "plan.check-only", "these ingress rules are checked, not built, by cloudexpect",
                "\n".join(only) + "\nA source security group (@sg:NAME) or a rule pinned to one group (sg) is for "
                "`cloudexpect network` only. Build those groups with your IaC; plan / apply build one group per site "
                "from CIDRs.", "agreement")
        return rep, []
    clash = site_overlaps(cfg)
    if clash:
        rep.add(Status.FAIL, "plan.cidr", "; ".join(clash), "Give each site its own range. Sites that must never "
                "reach each other may share one: declare them in [[network.isolated]].", "agreement")
        return rep, []
    if not _account_ok(rep, cfg, clients):
        return rep, []
    if expired(cfg):
        rep.add(Status.WARN, "agreement.expired", f"the agreement expired on {cfg.expires}",
                "Extend [target] expires if it's still wanted, or `cloudexpect destroy` what was built.", "agreement")
    all_steps: list[Step] = []
    observed: dict[str, dict] = {}
    blocked: set[str] = set()
    peered = {n for p in cfg.peerings for n in (p.a, p.b)}
    hosts = {g.site for g in cfg.vms.values() if g.build}
    for site in cfg.sites.values():
        where = f"site {site.name} ({site.region})"
        try:
            ec2 = clients("ec2", site.region)
            obs = observe(cfg, site, ec2)
            observed[site.name] = obs
            near = other_vpcs(cfg, site, obs, ec2)
            if near and not obs["vpc"]:
                rep.add(Status.FAIL, "plan.cidr", f"{site.cidr} overlaps VPCs already in {site.region}: not planned",
                        "\n".join(near) + "\nPick a range no VPC of the account uses there, so the networks can "
                        "be peered or routed later.", where)
                blocked.add(site.name)
                continue
            if near:
                rep.add(Status.WARN, "plan.cidr", f"{site.cidr} overlaps other VPCs in {site.region}",
                        "\n".join(near), where)
            steps, conflicts = plan_site(cfg, site, obs, site.name in peered, site.name in hosts)
        except Conflict as e:
            rep.add(Status.FAIL, "plan.conflict", str(e), where=where)
            blocked.add(site.name)
            continue
        except ConfigError:
            raise
        except Exception as e:  # noqa: BLE001
            _report_error(rep, e, where, "read the current state")
            blocked.add(site.name)
            continue
        if conflicts:
            blocked.add(site.name)
        for c in conflicts:
            rep.add(Status.FAIL, "plan.conflict", c, "Resolve it by hand (delete it, or tag it if it really is "
                    "this agreement's), then plan again.", where)
        for st in steps:
            rep.add(Status.TODO, "plan.step", st.describe(), where=where)
        if not steps and not conflicts:
            rep.add(Status.PASS, "plan.site", "nothing to do: matches the agreement", where=where)
        all_steps += steps if not conflicts else []
    for p in cfg.peerings:
        where = f"peering {p.a} <-> {p.b}"
        if blocked & {p.a, p.b}:
            rep.add(Status.FAIL, "plan.conflict", "not planned: a site of this peering is blocked (see above)", where=where)
            continue
        try:
            steps, conflicts = plan_peering(cfg, p, observed, clients)
        except Exception as e:  # noqa: BLE001
            _report_error(rep, e, where, "read the current state")
            continue
        for c in conflicts:
            rep.add(Status.FAIL, "plan.conflict", c, "Resolve it by hand, then plan again.", where)
        for st in steps:
            rep.add(Status.TODO, "plan.step", st.describe(), where=where)
        if not steps and not conflicts:
            rep.add(Status.PASS, "plan.peering", "nothing to do: matches the agreement", where=where)
        all_steps += steps if not conflicts else []
    images: dict[str, dict] = {}
    for group in (g for g in cfg.vms.values() if g.build):
        site = cfg.sites[group.site]
        where = f"vms {group.name} (site {site.name}, {site.region})"
        if site.name in blocked:
            rep.add(Status.FAIL, "plan.conflict", "not planned: its site is blocked (see above)", where=where)
            continue
        try:
            ec2 = clients("ec2", site.region)
            probe = Report()
            image = machines.resolve_image(probe, where, group, ec2, clients, site.region)
            if image is None:
                rep.extend(probe.results)
                rep.add(Status.FAIL, "plan.image", f"no image to launch ({group.image.describe()}): not planned",
                        where=where)
                continue
            images[group.name] = image
            obs = machines.observe(cfg, group, ec2, (observed[site.name]["vpc"] or {}).get("id"), MANAGED)
            steps, conflicts, drift = machines.plan_group(cfg, group, obs, image, subnet_cidrs(site), MANAGED)
        except Exception as e:  # noqa: BLE001
            _report_error(rep, e, where, "read the machines")
            continue
        for c in conflicts:
            rep.add(Status.FAIL, "plan.conflict", c, "Resolve it by hand (terminate it, or change select), then plan "
                    "again.", where)
        for d in drift:
            rep.add(Status.WARN, "plan.drift", d, "apply doesn't replace a running machine: destroy it (then apply "
                    "launches a new one), or change the file.", where)
        for st in steps:
            st.detail["_group"] = group.name
            rep.add(Status.TODO, "plan.step", st.describe(), where=where)
        if not steps and not conflicts:
            rep.add(Status.PASS, "plan.vms", f"nothing to do: {group.count} machine(s) as agreed", where=where)
        all_steps += steps if not conflicts else []
    _cost(rep, cfg, clients, images)
    return rep, all_steps


def _cost(rep: Report, cfg: Config, clients=None, images: dict | None = None) -> None:
    from .cost import PRICES_AS_OF, estimate, estimate_machines

    total, lines, notes = estimate(cfg)
    more, mlines, unpriced = estimate_machines(cfg, clients, images or {}) if clients else (0.0, [], [])
    total += more
    lines = mlines + lines
    hint = "\n".join(lines + [f"+ {n}" for n in notes] + [f"(AWS list prices as of {PRICES_AS_OF}; an estimate, not a bill)"])
    if unpriced and cfg.max_monthly_usd is not None:
        rep.add(Status.FAIL, "plan.cost-cap", f"no list price for {', '.join(unpriced)}: with a cap, plan refuses what "
                "it can't price", hint, "cost")
        return
    if unpriced:
        hint = f"not priced (the total is a lower bound): {', '.join(unpriced)}\n" + hint
    if cfg.max_monthly_usd is not None and total > cfg.max_monthly_usd:
        rep.add(Status.FAIL, "plan.cost-cap", f"estimated USD {total:.2f}/month is above the cap of "
                f"USD {cfg.max_monthly_usd:.2f} ([target] max_monthly_usd): not planned", hint, "cost")
    else:
        cap = f" (cap USD {cfg.max_monthly_usd:.2f})" if cfg.max_monthly_usd is not None else ""
        rep.add(Status.PASS, "plan.cost", f"estimated cost of the agreement: USD {total:.2f}/month{cap}", hint, "cost")


def _account_ok(rep: Report, cfg: Config, clients) -> bool:
    first = next(iter(cfg.sites.values()), None)
    if first is None:
        rep.add(Status.ERROR, "config", "no [network.sites] in the expectation file")
        return False
    try:
        ident = clients("sts", first.region).get_caller_identity()
    except Exception as e:  # noqa: BLE001
        _report_error(rep, e, "identity", "read the caller identity")
        return False
    if cfg.account and ident.get("Account") != cfg.account:
        rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                "Use the profile of the agreed account", "identity")
        return False
    return True


def _report_error(rep: Report, e: Exception, where: str, what: str) -> None:
    kind = classify(e)
    if kind == "denied":
        action, layer, todo = explain_denied(e)
        rep.add(Status.ERROR, "aws.denied", f"cannot {what}: {action or 'the call'} refused" +
                (f" ({layer})" if layer else ""), todo, where)
    elif kind == "sign-in":
        rep.add(Status.ERROR, "aws.sign-in", f"not signed in: {short(e)}", "Sign in, then run again", where)
    else:
        rep.add(Status.ERROR, "aws.call", f"cannot {what}: {short(e)}", "", where)


# ---------------------------------------------------------------- apply

def apply_steps(cfg: Config, steps: list[Step], clients, log) -> None:
    """Run the steps in order. IDs of what exists are looked up again, so a run that stopped halfway
    resumes from a fresh plan."""
    ctx: dict[str, dict] = {}
    for site in cfg.sites.values():
        ec2 = clients("ec2", site.region)
        obs = observe(cfg, site, ec2)
        ctx[site.name] = {"vpc": (obs["vpc"] or {}).get("id"), "igw": (obs["igw"] or {}).get("id"),
                          "rt": (obs["rt"] or {}).get("id"), "sg": (obs["sg"] or {}).get("id"),
                          "subnets": {c: v["id"] for c, v in obs["subnets"].items()}}
    links: dict[str, str] = {}      # site -> peering id
    for p in cfg.peerings:
        va, vb = ctx[p.a]["vpc"], ctx[p.b]["vpc"]
        pcx = _pcx_between(clients("ec2", cfg.sites[p.a].region), va, vb) if va and vb else None
        if pcx:
            links[p.a] = links[p.b] = pcx["VpcPeeringConnectionId"]
    for st in steps:
        site = cfg.sites[st.site]
        ec2 = clients("ec2", site.region)
        c = ctx[st.site]
        d = st.detail
        if st.what in ("machine", "address"):
            _apply_machine_step(cfg, st, ec2, c, ctx.setdefault("_machines", {}))
            log(f"done: {st.describe()}  [{site.name}]")
            continue
        if (st.action, st.what) == ("create", "peering"):
            p = next(p for p in cfg.peerings if p.a == st.site)
            other = cfg.sites[p.b]
            pid = ec2.create_vpc_peering_connection(
                VpcId=c["vpc"], PeerVpcId=ctx[p.b]["vpc"], PeerRegion=other.region,
                TagSpecifications=_spec(cfg, "vpc-peering-connection", _name(cfg, site, f"to-{p.b}"))
            )["VpcPeeringConnection"]["VpcPeeringConnectionId"]
            peer = clients("ec2", other.region)
            _retry(peer.accept_vpc_peering_connection, VpcPeeringConnectionId=pid)
            _retry(peer.create_tags, Resources=[pid], Tags=_tags(cfg, _name(cfg, site, f"to-{p.b}")))
            _wait_active(ec2, pid)
            links[p.a] = links[p.b] = pid
            log(f"done: {st.describe()}  [{site.name}]")
            continue
        if (st.action, st.what) == ("create", "route") and d.get("via") == "peering":
            _retry(ec2.create_route, RouteTableId=c["rt"], DestinationCidrBlock=d["destination"],
                   VpcPeeringConnectionId=links[st.site])
            log(f"done: {st.describe()}  [{site.name}]")
            continue
        if st.what == "private_zone":
            r53 = clients("route53", site.region)
            if st.action == "create":
                zid = r53.create_hosted_zone(
                    Name=d["name"], CallerReference=f"cloudexpect-{c['vpc']}-{d['name']}",
                    VPC={"VPCRegion": site.region, "VPCId": c["vpc"]},
                    HostedZoneConfig={"PrivateZone": True, "Comment": "Managed by cloudexpect"})["HostedZone"]["Id"].split("/")[-1]
                r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zid,
                                             AddTags=_tags(cfg, d["name"]))
                ctx.setdefault("_zones", {})[d["name"]] = zid
            else:
                zid = ctx.get("_zones", {}).get(d["name"])
                if not zid:
                    p = next(p for p in cfg.peerings if p.private_zone == d["name"])
                    holder = p.a if p.b == st.site else p.b
                    zid = _zone_of(r53, ctx[holder]["vpc"], cfg.sites[holder].region, d["name"])["id"]
                _retry(r53.associate_vpc_with_hosted_zone, HostedZoneId=zid,
                       VPC={"VPCRegion": site.region, "VPCId": c["vpc"]})
            log(f"done: {st.describe()}  [{site.name}]")
            continue
        if (st.action, st.what) == ("create", "vpc"):
            c["vpc"] = ec2.create_vpc(CidrBlock=d["cidr"], TagSpecifications=_spec(cfg, "vpc", _name(cfg, site, "vpc")))["Vpc"]["VpcId"]
            _retry(ec2.modify_vpc_attribute, VpcId=c["vpc"], EnableDnsHostnames={"Value": True})
        elif (st.action, st.what) == ("create", "subnet"):
            n = len([k for k in c["subnets"]]) + 1
            c["subnets"][d["cidr"]] = _retry(ec2.create_subnet, VpcId=c["vpc"], CidrBlock=d["cidr"], AvailabilityZone=d["az"],
                                             TagSpecifications=_spec(cfg, "subnet", _name(cfg, site, f"subnet-{n}")))["Subnet"]["SubnetId"]
        elif (st.action, st.what) == ("create", "internet_gateway"):
            c["igw"] = ec2.create_internet_gateway(TagSpecifications=_spec(cfg, "internet-gateway", _name(cfg, site, "igw")))["InternetGateway"]["InternetGatewayId"]
            _retry(ec2.attach_internet_gateway, InternetGatewayId=c["igw"], VpcId=c["vpc"])
        elif (st.action, st.what) == ("create", "route_table"):
            c["rt"] = _retry(ec2.create_route_table, VpcId=c["vpc"],
                             TagSpecifications=_spec(cfg, "route-table", _name(cfg, site, "public")))["RouteTable"]["RouteTableId"]
        elif (st.action, st.what) == ("create", "route"):
            _retry(ec2.create_route, RouteTableId=c["rt"], DestinationCidrBlock=d["destination"], GatewayId=c["igw"])
        elif (st.action, st.what) == ("associate", "route_table"):
            _retry(ec2.associate_route_table, RouteTableId=c["rt"], SubnetId=c["subnets"][d["subnet"]])
        elif (st.action, st.what) == ("create", "security_group"):
            c["sg"] = _retry(ec2.create_security_group, GroupName=_name(cfg, site, "sg"), VpcId=c["vpc"],
                             Description="Managed by cloudexpect: exactly the agreed ingress",
                             TagSpecifications=_spec(cfg, "security-group", _name(cfg, site, "sg")))["GroupId"]
        elif (st.action, st.what) == ("authorize", "ingress"):
            _retry(ec2.authorize_security_group_ingress, GroupId=c["sg"], IpPermissions=[{
                "IpProtocol": d["proto"], "FromPort": d["from"], "ToPort": d["to"], "IpRanges": [{"CidrIp": d["cidr"]}]}],
                TagSpecifications=_spec(cfg, "security-group-rule", _name(cfg, site, "rule")))
        elif (st.action, st.what) == ("revoke", "ingress"):
            _retry(ec2.revoke_security_group_ingress, GroupId=c["sg"], SecurityGroupRuleIds=[d["_rule_id"]])
        else:  # pragma: no cover - plan only makes the steps above
            raise ValueError(f"unknown step {st.key}")
        log(f"done: {st.describe()}  [{site.name}]")


def _machine_id(cfg: Config, ec2, name: str, known: dict) -> str:
    if name in known:
        return known[name]
    out = ec2.describe_instances(Filters=[{"Name": "tag:Name", "Values": [name]},
                                          {"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]},
                                          {"Name": "instance-state-name", "Values": machines.LIVE}])
    found = [i for r in out.get("Reservations", []) for i in r.get("Instances", [])]
    if not found:
        raise RuntimeError(f"machine {name} not found")
    return found[0]["InstanceId"]


def _wait_state(ec2, ids: list[str], state: str, tries: int = 120) -> None:
    for _ in range(tries):
        out = ec2.describe_instances(InstanceIds=ids)
        states = [i["State"]["Name"] for r in out.get("Reservations", []) for i in r.get("Instances", [])]
        if states and all(s == state for s in states):
            return
        SLEEP(5)
    raise TimeoutError(f"{', '.join(ids)} not {state} after {tries * 5} s")


def _apply_machine_step(cfg: Config, st: Step, ec2, c: dict, known: dict) -> None:
    d = st.detail
    group = cfg.vms[d["_group"]]
    if (st.action, st.what) == ("create", "machine"):
        img = ec2.describe_images(ImageIds=[d["image"]]).get("Images", [{}])[0]
        ebs = {"Encrypted": True, "VolumeType": "gp3", "DeleteOnTermination": True}
        if group.disk_gb:
            ebs["VolumeSize"] = group.disk_gb
        tags = machines.machine_tags(cfg, group, d["name"], MANAGED)
        kw = {"ImageId": d["image"], "InstanceType": d["type"], "MinCount": 1, "MaxCount": 1,
              "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": c["subnets"][d["subnet"]], "Groups": [c["sg"]],
                                     "AssociatePublicIpAddress": group.public == "auto"}],
              "BlockDeviceMappings": [{"DeviceName": img.get("RootDeviceName", "/dev/xvda"), "Ebs": ebs}],
              "MetadataOptions": {"HttpTokens": "required" if group.imdsv2 else "optional", "HttpEndpoint": "enabled"},
              "TagSpecifications": [{"ResourceType": t, "Tags": tags} for t in ("instance", "volume", "network-interface")]}
        if group.profile:
            kw["IamInstanceProfile"] = {"Name": group.profile}
        if group.key:
            kw["KeyName"] = group.key
        known[d["name"]] = _retry(ec2.run_instances, **kw)["Instances"][0]["InstanceId"]
    elif (st.action, st.what) == ("start", "machine"):
        _retry(ec2.start_instances, InstanceIds=[d["_id"]])
    elif (st.action, st.what) == ("delete", "machine"):
        _retry(ec2.terminate_instances, InstanceIds=[d["_id"]])
        _wait_state(ec2, [d["_id"]], "terminated")
    elif st.action in ("create", "associate"):
        if st.action == "create":
            tags = machines.machine_tags(cfg, group, d["machine"], MANAGED)
            alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip",
                                                                            "Tags": tags}])["AllocationId"]
        else:
            alloc = next(a["AllocationId"] for a in ec2.describe_addresses(Filters=[
                {"Name": "tag:Name", "Values": [d["machine"]]},
                {"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]}]).get("Addresses", []))
        iid = _machine_id(cfg, ec2, d["machine"], known)
        _wait_state(ec2, [iid], "running")
        _retry(ec2.associate_address, AllocationId=alloc, InstanceId=iid, AllowReassociation=False)
    elif (st.action, st.what) == ("release", "address"):
        _release_address(ec2, d)
    else:  # pragma: no cover - plan only makes the steps above
        raise ValueError(f"unknown step {st.key}")


def _wait_active(ec2, pid: str) -> None:
    for _ in range(30):
        got = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pid]).get("VpcPeeringConnections", [])
        if got and got[0].get("Status", {}).get("Code") == "active":
            return
        SLEEP(2)
    raise TimeoutError(f"peering {pid} did not become active")


# ---------------------------------------------------------------- destroy

def destroy_steps(cfg: Config, clients) -> list[Step]:
    """Everything of this agreement's sites that cloudexpect owns, in the order it can be deleted."""
    steps: list[Step] = []
    tagf = _project_filters(cfg) + [{"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]}]
    ours = {}
    for site in cfg.sites.values():
        for vpc in clients("ec2", site.region).describe_vpcs(Filters=tagf + [{"Name": "cidr", "Values": [site.cidr]}]).get("Vpcs", []):
            ours[site.name] = vpc["VpcId"]
    seen: set[str] = set()
    for site in cfg.sites.values():         # machines first: their interfaces keep subnets and groups busy
        ec2 = clients("ec2", site.region)
        ids = []
        if site.name in ours:
            found, kw = [], {"Filters": tagf + [{"Name": "vpc-id", "Values": [ours[site.name]]},
                                                {"Name": "instance-state-name", "Values": machines.LIVE}]}
            while True:                     # every page: a machine left behind keeps the network busy
                out = ec2.describe_instances(**kw)
                found += [i for r in out.get("Reservations", []) for i in r.get("Instances", [])]
                if not out.get("NextToken"):
                    break
                kw["NextToken"] = out["NextToken"]
            for i in sorted(found, key=lambda i: i["InstanceId"]):
                ids.append(i["InstanceId"])
                steps.append(Step("delete", "machine", site.name, {"name": _tagdict(i).get("Name", i["InstanceId"]),
                                                                   "_id": i["InstanceId"]}))
        if ids:
            steps.append(Step("wait", "machines", site.name, {"until": "terminated", "_ids": ids}))
        for a in ec2.describe_addresses(Filters=tagf).get("Addresses", []):
            if a["AllocationId"] not in seen:
                seen.add(a["AllocationId"])
                steps.append(Step("release", "address", site.name, {"ip": a.get("PublicIp"), "_alloc": a["AllocationId"],
                                                                    "_assoc": a.get("AssociationId", "")}))
    for p in cfg.peerings:
        if p.private_zone:
            for n in (p.a, p.b):
                if n in ours:
                    z = _zone_of(clients("route53", cfg.sites[n].region), ours[n], cfg.sites[n].region, p.private_zone)
                    if z and z["managed"] and z["id"] not in seen:
                        seen.add(z["id"])
                        steps.append(Step("delete", "private_zone", n, {"name": p.private_zone, "id": z["id"]}))
        if p.a in ours and p.b in ours:
            pcx = _pcx_between(clients("ec2", cfg.sites[p.a].region), ours[p.a], ours[p.b])
            if pcx and _managed(pcx) and pcx["VpcPeeringConnectionId"] not in seen:
                seen.add(pcx["VpcPeeringConnectionId"])
                steps.append(Step("delete", "peering", p.a, {"id": pcx["VpcPeeringConnectionId"]}))
    for site in cfg.sites.values():
        ec2 = clients("ec2", site.region)
        for vpc in ec2.describe_vpcs(Filters=tagf + [{"Name": "cidr", "Values": [site.cidr]}]).get("Vpcs", []):
            vid = vpc["VpcId"]
            vf = [{"Name": "vpc-id", "Values": [vid]}]
            for rt in ec2.describe_route_tables(Filters=vf + tagf[-1:]).get("RouteTables", []):
                for a in rt.get("Associations", []):
                    if a.get("SubnetId") and not a.get("Main"):
                        steps.append(Step("disassociate", "route_table", site.name,
                                          {"id": rt["RouteTableId"], "_assoc": a["RouteTableAssociationId"]}))
                steps.append(Step("delete", "route_table", site.name, {"id": rt["RouteTableId"]}))
            for g in ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vid]}] + tagf[-1:]).get("InternetGateways", []):
                steps.append(Step("detach", "internet_gateway", site.name, {"id": g["InternetGatewayId"], "_vpc": vid}))
                steps.append(Step("delete", "internet_gateway", site.name, {"id": g["InternetGatewayId"]}))
            for sn in ec2.describe_subnets(Filters=vf + tagf[-1:]).get("Subnets", []):
                steps.append(Step("delete", "subnet", site.name, {"id": sn["SubnetId"], "cidr": sn["CidrBlock"]}))
            for g in ec2.describe_security_groups(Filters=vf + tagf[-1:]).get("SecurityGroups", []):
                steps.append(Step("delete", "security_group", site.name, {"id": g["GroupId"]}))
            steps.append(Step("delete", "vpc", site.name, {"id": vid, "cidr": vpc["CidrBlock"]}))
    return steps


def run_destroy(cfg: Config, steps: list[Step], clients, log) -> None:
    for st in steps:
        ec2 = clients("ec2", cfg.sites[st.site].region)
        d = st.detail
        if st.what == "machine":
            _retry(ec2.terminate_instances, InstanceIds=[d["_id"]])
        elif st.what == "machines":
            _wait_state(ec2, d["_ids"], "terminated")
        elif st.what == "address":
            _release_address(ec2, d)
        elif st.action == "disassociate":
            _retry(ec2.disassociate_route_table, AssociationId=d["_assoc"])
        elif st.action == "detach":
            _retry(ec2.detach_internet_gateway, InternetGatewayId=d["id"], VpcId=d["_vpc"])
        elif st.what == "route_table":
            _retry(ec2.delete_route_table, RouteTableId=d["id"])
        elif st.what == "internet_gateway":
            _retry(ec2.delete_internet_gateway, InternetGatewayId=d["id"])
        elif st.what == "subnet":
            _retry(ec2.delete_subnet, SubnetId=d["id"])
        elif st.what == "security_group":
            _retry(ec2.delete_security_group, GroupId=d["id"])
        elif st.what == "vpc":
            _retry(ec2.delete_vpc, VpcId=d["id"])
        elif st.what == "private_zone":
            _retry(clients("route53", cfg.sites[st.site].region).delete_hosted_zone, Id=d["id"])
        elif st.what == "peering":
            _retry(ec2.delete_vpc_peering_connection, VpcPeeringConnectionId=d["id"])
        log(f"done: {st.describe()}  [{st.site}]")


def steps_to_json(steps: list[Step]) -> list[dict]:
    return [asdict(s) for s in steps]


def steps_from_json(data: list[dict]) -> list[Step]:
    return [Step(**d) for d in data]
