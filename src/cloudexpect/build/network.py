"""plan / apply / destroy for the network of each site: VPC, subnets, internet gateway, route table with
the default route, security group with exactly the agreed ingress rules.

- **plan** is a pure function of the agreement and what exists (read with a read-only identity).
- **apply** recomputes the plan and runs it only if it is identical to the plan that was shown.
- **Ownership by tags:** everything created carries the project tags plus `ManagedBy=cloudexpect`. Only such
  resources are changed or deleted. A resource of the agreement that exists but isn't ours is a conflict:
  it's reported and never touched.
- Not built here yet: peering and private zones (reported as notes; build them another way for now).
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import asdict, dataclass, field

from ..aws import classify, error_code, explain_denied, short
from ..checks.network import _rule_matches
from ..config import Config, ConfigError, Ingress, Site
from ..result import Report, Status

MANAGED = ("ManagedBy", "cloudexpect")
SLEEP = time.sleep          # replaced in tests
RETRY_CODES = ("NotFound", "DependencyViolation")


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
        sign = {"create": "+", "associate": "+", "authorize": "+", "revoke": "-", "delete": "-",
                "detach": "-", "disassociate": "-"}.get(self.action, "~")
        shown = ", ".join(f"{k}={v}" for k, v in self.detail.items() if not k.startswith("_"))
        return f"{sign} {self.action} {self.what}" + (f" ({shown})" if shown else "")


class Conflict(Exception):
    pass


# ---------------------------------------------------------------- helpers

def _tags(cfg: Config, name: str) -> list[dict]:
    return [{"Key": k, "Value": v} for k, v in {**cfg.tags, MANAGED[0]: MANAGED[1], "Name": name}.items()]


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

def plan_site(cfg: Config, site: Site, obs: dict) -> tuple[list[Step], list[str]]:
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
    if site.internet_gateway:
        if not obs["rt"]:
            steps.append(Step("create", "route_table", s, {}))
        if not obs["rt"] or "0.0.0.0/0" not in obs["rt"]["routes"]:
            steps.append(Step("create", "route", s, {"destination": "0.0.0.0/0", "via": "internet_gateway"}))
        associated = obs["rt"]["subnets"] if obs["rt"] else set()
        for cidr in wanted:
            sid = (obs["subnets"].get(cidr) or {}).get("id")
            if not sid or sid not in associated:
                steps.append(Step("associate", "route_table", s, {"subnet": cidr}))
    if site.ingress:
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


def plan(cfg: Config, clients) -> tuple[Report, list[Step]]:
    rep = Report(agreement=cfg.agreement)
    if not cfg.tags:
        rep.add(Status.ERROR, "plan.tags", "[target] tags are required for plan / apply",
                "cloudexpect finds what it built by these tags (plus ManagedBy=cloudexpect)")
        return rep, []
    if not _account_ok(rep, cfg, clients):
        return rep, []
    all_steps: list[Step] = []
    for site in cfg.sites.values():
        where = f"site {site.name} ({site.region})"
        try:
            obs = observe(cfg, site, clients("ec2", site.region))
            steps, conflicts = plan_site(cfg, site, obs)
        except Conflict as e:
            rep.add(Status.FAIL, "plan.conflict", str(e), where=where)
            continue
        except ConfigError:
            raise
        except Exception as e:  # noqa: BLE001
            _report_error(rep, e, where, "read the current state")
            continue
        for c in conflicts:
            rep.add(Status.FAIL, "plan.conflict", c, "Resolve it by hand (delete it, or tag it if it really is "
                    "this agreement's), then plan again.", where)
        for st in steps:
            rep.add(Status.TODO, "plan.step", st.describe(), where=where)
        if not steps and not conflicts:
            rep.add(Status.PASS, "plan.site", "nothing to do: matches the agreement", where=where)
        all_steps += steps if not conflicts else []
    for p in cfg.peerings:
        rep.add(Status.WARN, "plan.unsupported", "peering" + (" and private zone" if p.private_zone else "") +
                " are not built by apply yet: build them another way", where=f"peering {p.a} <-> {p.b}")
    return rep, all_steps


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
    for st in steps:
        site = cfg.sites[st.site]
        ec2 = clients("ec2", site.region)
        c = ctx[st.site]
        d = st.detail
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


# ---------------------------------------------------------------- destroy

def destroy_steps(cfg: Config, clients) -> list[Step]:
    """Everything of this agreement's sites that cloudexpect owns, in the order it can be deleted."""
    steps: list[Step] = []
    tagf = _project_filters(cfg) + [{"Name": f"tag:{MANAGED[0]}", "Values": [MANAGED[1]]}]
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
        if st.action == "disassociate":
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
        log(f"done: {st.describe()}  [{st.site}]")


def steps_to_json(steps: list[Step]) -> list[dict]:
    return [asdict(s) for s in steps]


def steps_from_json(data: list[dict]) -> list[Step]:
    return [Step(**d) for d in data]
