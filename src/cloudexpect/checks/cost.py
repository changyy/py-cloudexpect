"""What the agreement costs while it runs, and how much budget is left. Read-only, free calls only.

Run-rate: everything carrying the agreement's tags in its regions (machines, their volumes, public IPv4
addresses, databases, NAT gateways, load balancers) × AWS list prices from the Pricing API → USD per month
(730 hours). Stopped machines cost only their volumes. Usage-based charges (data transfer, requests, load
balancer capacity units, backups) depend on traffic: named, not guessed. FAIL above `[target]
max_monthly_usd`.

Budgets (`[cost] budget`): spent this month, forecast and the room left, from AWS Budgets. FAIL when the
spend reached the limit; WARN at `warn_percent` or when the forecast goes over.

Cost Explorer is never called here: it charges per request, so it doesn't belong in a scheduled check.
"""
from __future__ import annotations

import json
import re

from ..config import Config
from ..result import Report, Status
from .network import Stop, _call

HOURS = 730
PUBLIC_IPV4_PER_HOUR = 0.005          # every public IPv4 address, attached or not; AWS list price
PRICES_NOTE = "AWS list prices (on demand) from the Pricing API; public IPv4 at USD 0.005/hour"
NOT_INCLUDED = "not included: data transfer, requests, load balancer capacity units, snapshots, backups beyond the free amount"
_ENGINES = {"mysql": "MySQL", "postgres": "PostgreSQL", "mariadb": "MariaDB"}


class Prices:
    """List prices from the Pricing API, one query per product, cached for the run."""

    def __init__(self, client):
        self.client = client
        self.cache: dict = {}

    def find(self, service: str, filters: dict, usage: str, unit: str) -> float | None:
        """USD per `unit` of the first on-demand price whose usage type matches the regex `usage`."""
        key = (service, tuple(sorted(filters.items())), usage, unit)
        if key in self.cache:
            return self.cache[key]
        found = None
        kw = {"ServiceCode": service, "MaxResults": 100,
              "Filters": [{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in filters.items()]}
        for _ in range(10):
            out = self.client.get_products(**kw)
            for item in out.get("PriceList", []):
                d = json.loads(item) if isinstance(item, str) else item
                if not re.search(usage, d.get("product", {}).get("attributes", {}).get("usagetype", "")):
                    continue
                for term in d.get("terms", {}).get("OnDemand", {}).values():
                    for dim in term.get("priceDimensions", {}).values():
                        if dim.get("unit") == unit and dim.get("pricePerUnit", {}).get("USD") is not None:
                            found = float(dim["pricePerUnit"]["USD"])
                            break
                    if found is not None:
                        break
                if found is not None:
                    break
            if found is not None or not out.get("NextToken"):
                break
            kw["NextToken"] = out["NextToken"]
        self.cache[key] = found
        return found

    def instance(self, region: str, itype: str) -> float | None:
        return self.find("AmazonEC2", {"regionCode": region, "instanceType": itype, "operatingSystem": "Linux",
                                       "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used"},
                         r"BoxUsage:", "Hrs")

    def volume(self, region: str, vtype: str) -> float | None:
        return self.find("AmazonEC2", {"regionCode": region, "productFamily": "Storage", "volumeApiName": vtype},
                         rf"(^|-)EBS:VolumeUsage(\.{re.escape(vtype)})?$" if vtype != "standard" else r"(^|-)EBS:VolumeUsage$",
                         "GB-Mo")

    def database(self, region: str, dclass: str, engine: str, multi_az: bool) -> float | None:
        if engine not in _ENGINES:
            return None
        return self.find("AmazonRDS", {"regionCode": region, "instanceType": dclass, "databaseEngine": _ENGINES[engine],
                                       "deploymentOption": "Multi-AZ" if multi_az else "Single-AZ"},
                         r"InstanceUsage", "Hrs")

    def database_storage(self, region: str, stype: str) -> float | None:
        usage = {"gp3": r"RDS:GP3-Storage$", "gp2": r"RDS:GP2-Storage$", "io1": r"RDS:PIOPS-Storage$"}.get(stype)
        if not usage:
            return None
        return self.find("AmazonRDS", {"regionCode": region, "productFamily": "Database Storage",
                                       "deploymentOption": "Single-AZ"}, usage, "GB-Mo")

    def nat(self, region: str) -> float | None:
        return self.find("AmazonEC2", {"regionCode": region, "productFamily": "NAT Gateway"},
                         r"(^|-)NatGateway-Hours$", "Hrs")

    def load_balancer(self, region: str, lbtype: str) -> float | None:
        family = {"application": "Load Balancer-Application", "network": "Load Balancer-Network"}.get(lbtype)
        if not family:
            return None
        return self.find("AWSELB", {"regionCode": region, "productFamily": family}, r"(^|-)LoadBalancerUsage$", "Hrs")


def _tags_match(tags: list[dict] | None, want: dict[str, str]) -> bool:
    have = {t.get("Key"): t.get("Value") for t in tags or []}
    return all(have.get(k) == v for k, v in want.items())


def _filters(tags: dict[str, str]) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in tags.items()]


class _Lines:
    def __init__(self):
        self.total = 0.0
        self.lines: list[tuple[str, str, float]] = []      # (where, what, USD/month)
        self.unpriced: list[tuple[str, str]] = []

    def add(self, where: str, what: str, per_month: float | None) -> None:
        if per_month is None:
            self.unpriced.append((where, what))
        else:
            self.total += per_month
            self.lines.append((where, what, per_month))


def _region(rep: Report, cfg: Config, region: str, clients, prices: Prices, acc: _Lines) -> None:
    where = f"region {region}"
    ec2 = clients("ec2", region)
    out = _call(rep, where, "list machines", ec2.describe_instances,
                Filters=_filters(cfg.tags) + [{"Name": "instance-state-name",
                                                "Values": ["pending", "running", "stopping", "stopped"]}])
    if out is None:
        return
    machines = [i for r in out.get("Reservations", []) for i in r.get("Instances", [])]
    attached = {m["BlockDeviceMappings"][j]["Ebs"]["VolumeId"]
                for m in machines for j in range(len(m.get("BlockDeviceMappings", [])))
                if m["BlockDeviceMappings"][j].get("Ebs", {}).get("VolumeId")}
    running: dict[str, int] = {}
    stopped = 0
    for m in machines:
        if m.get("State", {}).get("Name") in ("pending", "running"):
            running[m.get("InstanceType", "?")] = running.get(m.get("InstanceType", "?"), 0) + 1
        else:
            stopped += 1
    for itype, n in sorted(running.items()):
        price = prices.instance(region, itype)
        acc.add(where, f"{n} × {itype} running", None if price is None else n * price * HOURS)
    if stopped:
        acc.add(where, f"{stopped} machine(s) stopped (only their volumes cost)", 0.0)

    vols = _call(rep, where, "list volumes", ec2.describe_volumes, Filters=_filters(cfg.tags))
    if vols is None:
        return
    seen = {v["VolumeId"] for v in vols.get("Volumes", [])}
    volumes = list(vols.get("Volumes", []))
    if attached - seen:
        more = _call(rep, where, "list the machines' volumes", ec2.describe_volumes, VolumeIds=sorted(attached - seen))
        volumes += (more or {}).get("Volumes", [])
    by_type: dict[str, int] = {}
    for v in volumes:
        by_type[v.get("VolumeType", "?")] = by_type.get(v.get("VolumeType", "?"), 0) + int(v.get("Size", 0))
    for vtype, gb in sorted(by_type.items()):
        price = prices.volume(region, vtype)
        acc.add(where, f"{gb} GiB {vtype} volumes", None if price is None else gb * price)

    addrs = _call(rep, where, "list public IP addresses", ec2.describe_addresses, Filters=_filters(cfg.tags))
    if addrs is None:
        return
    eips = {a.get("PublicIp") for a in addrs.get("Addresses", [])}
    idle = sum(1 for a in addrs.get("Addresses", []) if not a.get("AssociationId"))
    extra = {m.get("PublicIpAddress") for m in machines if m.get("PublicIpAddress")} - eips
    public = len(eips) + len(extra)

    rds = _call(rep, where, "list databases", clients("rds", region).describe_db_instances)
    if rds is None:
        return
    for d in rds.get("DBInstances", []):
        if not _tags_match(d.get("TagList"), cfg.tags):
            continue
        name, dclass, multi = d.get("DBInstanceIdentifier", "?"), d.get("DBInstanceClass", "?"), bool(d.get("MultiAZ"))
        if d.get("DBInstanceStatus") == "stopped":
            acc.add(where, f"database {name} stopped (storage only)", 0.0)
        else:
            price = prices.database(region, dclass, str(d.get("Engine", "")).lower(), multi)
            acc.add(where, f"database {name}: {dclass} {d.get('Engine')}{' Multi-AZ' if multi else ''}",
                    None if price is None else price * HOURS)
        sprice = prices.database_storage(region, d.get("StorageType", ""))
        gb = int(d.get("AllocatedStorage", 0))
        acc.add(where, f"database {name}: {gb} GiB {d.get('StorageType')} storage",
                None if sprice is None else gb * sprice * (2 if multi else 1))
        if d.get("PubliclyAccessible"):
            public += 1

    if public:
        acc.add(where, f"{public} public IPv4 address(es)" + (f", {idle} not attached to anything" if idle else ""),
                public * PUBLIC_IPV4_PER_HOUR * HOURS)

    nat = _call(rep, where, "list NAT gateways", ec2.describe_nat_gateways,
                Filters=_filters(cfg.tags) + [{"Name": "state", "Values": ["pending", "available"]}])
    if nat is None:
        return
    n = len(nat.get("NatGateways", []))
    if n:
        price = prices.nat(region)
        acc.add(where, f"{n} NAT gateway(s)", None if price is None else n * price * HOURS)

    if cfg.lbs or cfg.cost.load_balancers:
        elb = clients("elbv2", region)
        lbs = _call(rep, where, "list load balancers", elb.describe_load_balancers)
        if lbs is None:
            return
        arns = [lb["LoadBalancerArn"] for lb in lbs.get("LoadBalancers", [])]
        tagged: set[str] = set()
        for i in range(0, len(arns), 20):
            t = _call(rep, where, "read load balancer tags", elb.describe_tags, ResourceArns=arns[i:i + 20])
            for d in (t or {}).get("TagDescriptions", []):
                if _tags_match(d.get("Tags"), cfg.tags):
                    tagged.add(d["ResourceArn"])
        for lb in lbs.get("LoadBalancers", []):
            if lb["LoadBalancerArn"] in tagged:
                price = prices.load_balancer(region, lb.get("Type", ""))
                acc.add(where, f"load balancer {lb.get('LoadBalancerName')} ({lb.get('Type')})",
                        None if price is None else price * HOURS)


def _budgets(rep: Report, cfg: Config, clients, account: str) -> None:
    where = "budgets"
    out = _call(rep, where, "read the budgets", clients("budgets", "us-east-1").describe_budgets, AccountId=account)
    if out is None:
        return
    want = cfg.cost.budget
    found = [b for b in out.get("Budgets", []) if b.get("BudgetType") == "COST"
             and (want == "*" or b.get("BudgetName") == want)]
    if not found:
        rep.add(Status.FAIL, "cost.budget",
                f"no cost budget {'in account ' + account if want == '*' else repr(want) + ' in account ' + account}",
                "Create one (AWS Budgets) so spending has a limit, or remove [cost] budget. A budget kept in the "
                "organization's management account covers this account too, but can't be read from here: check "
                "it there instead.", where)
        return
    for b in found:
        name = b.get("BudgetName", "?")
        limit = float(b.get("BudgetLimit", {}).get("Amount", 0) or 0)
        spend = b.get("CalculatedSpend", {})
        actual = float(spend.get("ActualSpend", {}).get("Amount", 0) or 0)
        forecast = spend.get("ForecastedSpend", {}).get("Amount")
        forecast = float(forecast) if forecast is not None else None
        pct = actual / limit * 100 if limit else 0.0
        msg = (f"{name}: USD {actual:.2f} of {limit:.2f} spent ({pct:.0f} %), room USD {max(limit - actual, 0):.2f}"
               + (f"; forecast USD {forecast:.2f}" if forecast is not None else ""))
        if limit and actual >= limit:
            rep.add(Status.FAIL, "cost.budget", msg, "The budget is used up: anything new adds to the overrun.", where)
        elif forecast is not None and limit and forecast > limit:
            rep.add(Status.WARN, "cost.budget", msg, "The forecast goes over the limit this period.", where)
        elif pct >= cfg.cost.warn_percent:
            rep.add(Status.WARN, "cost.budget", msg, f"At or above {cfg.cost.warn_percent:g} % of the limit.", where)
        else:
            rep.add(Status.PASS, "cost.budget", msg, where=where)


def run(cfg: Config, clients) -> Report:
    rep = Report(agreement=cfg.agreement)
    regions = sorted(set(cfg.regions) | set(cfg.allowed_regions))
    if not cfg.tags:
        rep.add(Status.ERROR, "config", "[target] tags are required: cost counts what carries them")
        return rep
    if not regions:
        rep.add(Status.ERROR, "config", "no region: add [network.sites] or [target] regions")
        return rep
    try:
        ident = _call(rep, "identity", "read the caller identity", clients("sts", regions[0]).get_caller_identity)
        if ident is None:
            return rep
        if cfg.account and ident.get("Account") != cfg.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {ident.get('Account')}, expected {cfg.account}",
                    "Use the profile of the expected account", "identity")
            return rep
        prices = Prices(clients("pricing", "us-east-1"))
        acc = _Lines()
        errors_before = rep.count(Status.ERROR)
        for region in regions:
            _region(rep, cfg, region, clients, prices, acc)
        for where, what, usd in acc.lines:
            rep.add(Status.PASS, "cost.item", f"{what}: USD {usd:.2f}/month", where=where)
        for where, what in acc.unpriced:
            rep.add(Status.WARN, "cost.unpriced", f"{what}: no list price found",
                    "Not counted: the total below is a lower bound.", where)
        if rep.count(Status.ERROR) == errors_before:
            total = f"USD {acc.total:.2f}/month while running ({PRICES_NOTE})"
            cap = cfg.max_monthly_usd
            if cap is not None and acc.total > cap:
                rep.add(Status.FAIL, "cost.total", f"{total}: above the cap of USD {cap:g}",
                        "Stop or remove what isn't needed, or raise [target] max_monthly_usd with the user. "
                        + NOT_INCLUDED, "agreement")
            else:
                rep.add(Status.PASS, "cost.total", total + (f", cap USD {cap:g}" if cap is not None else ""),
                        NOT_INCLUDED, "agreement")
        if cfg.cost.budget:
            _budgets(rep, cfg, clients, ident.get("Account", ""))
    except Stop:
        pass
    return rep
