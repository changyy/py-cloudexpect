"""What the agreement costs while it runs, and how much budget is left. Read-only, free calls only.

Run-rate: everything carrying the agreement's tags in its regions (machines, their volumes, public IPv4
addresses, databases, NAT gateways, load balancers) × AWS list prices from the Pricing API → USD per month
(730 hours). Stopped machines cost only their volumes. Usage-based charges (data transfer, requests, load
balancer capacity units, backups) depend on traffic: named, not guessed. FAIL above `[target]
max_monthly_usd`.

Budgets (`[cost] budget`): spent this month, forecast and the room left, from AWS Budgets. FAIL when the
spend reached the limit; WARN at `warn_percent` or when the forecast goes over.

Without a file (`run_account`): the signed-in account, every enabled region (or the ones asked for),
everything or only what carries the given tags, optionally with subtotals by one tag's value. It only
reports; a cap given on the command line can FAIL. A region the identity may not read (e.g. an SCP that
limits regions) is a WARN and left out of the total, which then says so.

Actual spend (`actual=True`, `cost --actual`): this month so far and the forecast for the month, by
service and optionally by one tag, from Cost Explorer. It charges per request (USD 0.01), so it runs only
when asked, never on its own or on a schedule.

A region that isn't enabled in the account (AWS answers AuthFailure / OptInRequired) holds nothing: it is
named once and doesn't make the total incomplete.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from ..config import Config
from ..result import Report, Status
from .network import Stop, _call, report_error

HOURS = 730
PUBLIC_IPV4_PER_HOUR = 0.005          # every public IPv4 address, attached or not; AWS list price
PRICES_NOTE = "AWS list prices (on demand) from the Pricing API; public IPv4 at USD 0.005/hour"
NOT_INCLUDED = "not included: data transfer, requests, load balancer capacity units, snapshots, backups beyond the free amount"
ACTIVATE = ("Cost Explorer sees a tag only once it is activated as a cost allocation tag (Billing → Cost allocation "
            "tags, in the management account of an organization), and only from then on.")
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


@dataclass
class Scope:
    """What to count, from an expectation file or from the command line."""
    tags: dict[str, str] = field(default_factory=dict)
    regions: list[str] = field(default_factory=list)       # empty: every enabled region of the account
    account: str = ""                                      # expected account; empty: whoever is signed in
    cap: float | None = None
    budget: str = ""                                       # "", "*" or a budget name
    warn_percent: float = 80.0
    load_balancers: bool = False
    by: str = ""                                           # subtotals by this tag's value
    from_file: bool = True
    actual: bool = False                                   # also the actual spend (Cost Explorer, paid)
    today: date | None = None                              # UTC; for tests


def _tags_match(tags: list[dict] | None, want: dict[str, str]) -> bool:
    have = {t.get("Key"): t.get("Value") for t in tags or []}
    return all(have.get(k) == v for k, v in want.items())


def _filters(tags: dict[str, str]) -> list[dict]:
    return [{"Name": f"tag:{k}", "Values": [v]} for k, v in tags.items()]


def _pages(rep: Report, where: str, what: str, fn, key: str, token: str = "NextToken", **kw) -> list | None:
    """Every page of a Describe call (in = out token name, as EC2 / RDS / ELB use them)."""
    items: list = []
    for _ in range(100):
        out = _call(rep, where, what, fn, **kw)
        if out is None:
            return None
        items += out.get(key, [])
        if not out.get(token):
            return items
        kw[token] = out[token]
    return items


class _Lines:
    def __init__(self, by: str = ""):
        self.by = by
        self.total = 0.0
        self.lines: list[tuple[str, str, float]] = []      # (where, what, USD/month)
        self.unpriced: list[tuple[str, str]] = []
        self.groups: dict[str, float] = {}

    def group(self, tags: list[dict] | None) -> str:
        if not self.by:
            return ""
        value = {t.get("Key"): t.get("Value") for t in tags or []}.get(self.by)
        return f"{self.by}={value}" if value is not None else f"(no {self.by})"

    def add(self, where: str, what: str, per_month: float | None, group: str = "") -> None:
        what = f"[{group}] {what}" if group else what
        if per_month is None:
            self.unpriced.append((where, what))
        else:
            self.total += per_month
            self.lines.append((where, what, per_month))
            if self.by:
                self.groups[group] = self.groups.get(group, 0.0) + per_month

    def merge(self, other: "_Lines") -> None:
        self.total += other.total
        self.lines += other.lines
        self.unpriced += other.unpriced
        for g, usd in other.groups.items():
            self.groups[g] = self.groups.get(g, 0.0) + usd


def _count(d: dict, key, n: int = 1) -> None:
    d[key] = d.get(key, 0) + n


def _region(rep: Report, sc: Scope, region: str, clients, prices: Prices, acc: _Lines) -> None:
    where = f"region {region}"
    ec2 = clients("ec2", region)
    res = _pages(rep, where, "list machines", ec2.describe_instances, "Reservations",
                 Filters=_filters(sc.tags) + [{"Name": "instance-state-name",
                                               "Values": ["pending", "running", "stopping", "stopped"]}])
    if res is None:
        return
    machines = [i for r in res for i in r.get("Instances", [])]
    owner: dict[str, str] = {}                         # volume id -> group of its machine
    running: dict[tuple[str, str], int] = {}
    stopped: dict[str, int] = {}
    for m in machines:
        g = acc.group(m.get("Tags"))
        for b in m.get("BlockDeviceMappings", []):
            if b.get("Ebs", {}).get("VolumeId"):
                owner[b["Ebs"]["VolumeId"]] = g
        if m.get("State", {}).get("Name") in ("pending", "running"):
            _count(running, (g, m.get("InstanceType", "?")))
        else:
            _count(stopped, g)
    for (g, itype), n in sorted(running.items()):
        price = prices.instance(region, itype)
        acc.add(where, f"{n} × {itype} running", None if price is None else n * price * HOURS, g)
    for g, n in sorted(stopped.items()):
        acc.add(where, f"{n} machine(s) stopped (only their volumes cost)", 0.0, g)

    volumes = _pages(rep, where, "list volumes", ec2.describe_volumes, "Volumes", Filters=_filters(sc.tags))
    if volumes is None:
        return
    missing = set(owner) - {v["VolumeId"] for v in volumes}
    if missing:
        more = _call(rep, where, "list the machines' volumes", ec2.describe_volumes, VolumeIds=sorted(missing))
        volumes = volumes + (more or {}).get("Volumes", [])
    by_type: dict[tuple[str, str], int] = {}
    for v in volumes:
        g = acc.group(v.get("Tags"))
        if g.startswith("(no ") and v["VolumeId"] in owner:      # an untagged root volume: its machine's group
            g = owner[v["VolumeId"]]
        _count(by_type, (g, v.get("VolumeType", "?")), int(v.get("Size", 0)))
    for (g, vtype), gb in sorted(by_type.items()):
        price = prices.volume(region, vtype)
        acc.add(where, f"{gb} GiB {vtype} volumes", None if price is None else gb * price, g)

    addrs = _call(rep, where, "list public IP addresses", ec2.describe_addresses, Filters=_filters(sc.tags))
    if addrs is None:
        return
    public: dict[str, int] = {}
    idle: dict[str, int] = {}
    eips = set()
    addresses = addrs.get("Addresses", [])
    # A public database's address shows up here too, on an interface RDS manages; the database counts it.
    enis = sorted({a["NetworkInterfaceId"] for a in addresses if a.get("NetworkInterfaceId") and not a.get("InstanceId")})
    if enis:
        out = _call(rep, where, "read the addresses' network interfaces", ec2.describe_network_interfaces,
                    NetworkInterfaceIds=enis)
        rds_enis = {n["NetworkInterfaceId"] for n in (out or {}).get("NetworkInterfaces", [])
                    if n.get("RequesterManaged") and str(n.get("Description", "")).startswith("RDSNetworkInterface")}
        addresses = [a for a in addresses if a.get("NetworkInterfaceId") not in rds_enis]
    for a in addresses:
        eips.add(a.get("PublicIp"))
        g = acc.group(a.get("Tags"))
        _count(public, g)
        if not a.get("AssociationId"):
            _count(idle, g)
    for m in machines:
        if m.get("PublicIpAddress") and m["PublicIpAddress"] not in eips:
            _count(public, acc.group(m.get("Tags")))

    dbs = _pages(rep, where, "list databases", clients("rds", region).describe_db_instances, "DBInstances",
                 token="Marker")
    if dbs is None:
        return
    for d in dbs:
        if not _tags_match(d.get("TagList"), sc.tags):
            continue
        g = acc.group(d.get("TagList"))
        name, dclass, multi = d.get("DBInstanceIdentifier", "?"), d.get("DBInstanceClass", "?"), bool(d.get("MultiAZ"))
        if d.get("DBInstanceStatus") == "stopped":
            acc.add(where, f"database {name} stopped (storage only)", 0.0, g)
        else:
            price = prices.database(region, dclass, str(d.get("Engine", "")).lower(), multi)
            acc.add(where, f"database {name}: {dclass} {d.get('Engine')}{' Multi-AZ' if multi else ''}",
                    None if price is None else price * HOURS, g)
        sprice = prices.database_storage(region, d.get("StorageType", ""))
        gb = int(d.get("AllocatedStorage", 0))
        acc.add(where, f"database {name}: {gb} GiB {d.get('StorageType')} storage",
                None if sprice is None else gb * sprice * (2 if multi else 1), g)
        if d.get("PubliclyAccessible"):
            _count(public, g)

    for g, n in sorted(public.items()):
        acc.add(where, f"{n} public IPv4 address(es)" + (f", {idle[g]} not attached to anything" if idle.get(g) else ""),
                n * PUBLIC_IPV4_PER_HOUR * HOURS, g)

    nats = _pages(rep, where, "list NAT gateways", ec2.describe_nat_gateways, "NatGateways",
                  Filters=_filters(sc.tags) + [{"Name": "state", "Values": ["pending", "available"]}])
    if nats is None:
        return
    per: dict[str, int] = {}
    for n in nats:
        _count(per, acc.group(n.get("Tags")))
    for g, n in sorted(per.items()):
        price = prices.nat(region)
        acc.add(where, f"{n} NAT gateway(s)", None if price is None else n * price * HOURS, g)

    if sc.load_balancers:
        elb = clients("elbv2", region)
        lbs = _pages(rep, where, "list load balancers", elb.describe_load_balancers, "LoadBalancers", token="Marker")
        if lbs is None:
            return
        arns = [lb["LoadBalancerArn"] for lb in lbs]
        ours: dict[str, str] = {}
        for i in range(0, len(arns), 20):
            t = _call(rep, where, "read load balancer tags", elb.describe_tags, ResourceArns=arns[i:i + 20])
            for d in (t or {}).get("TagDescriptions", []):
                if _tags_match(d.get("Tags"), sc.tags):
                    ours[d["ResourceArn"]] = acc.group(d.get("Tags"))
        for lb in lbs:
            if lb["LoadBalancerArn"] in ours:
                price = prices.load_balancer(region, lb.get("Type", ""))
                acc.add(where, f"load balancer {lb.get('LoadBalancerName')} ({lb.get('Type')})",
                        None if price is None else price * HOURS, ours[lb["LoadBalancerArn"]])


def _budgets(rep: Report, sc: Scope, clients, account: str) -> None:
    where = "budgets"
    out = _call(rep, where, "read the budgets", clients("budgets", "us-east-1").describe_budgets, AccountId=account)
    if out is None:
        return
    want = sc.budget
    found = [b for b in out.get("Budgets", []) if b.get("BudgetType") == "COST"
             and (want == "*" or b.get("BudgetName") == want)]
    if not found:
        msg = f"no cost budget {'in account ' + account if want == '*' else repr(want) + ' in account ' + account}"
        mgmt = ("A budget kept in the organization's management account covers this account too, but can't be "
                "read from here: check it there instead.")
        if sc.from_file:
            rep.add(Status.FAIL, "cost.budget", msg,
                    "Create one (AWS Budgets) so spending has a limit, or remove [cost] budget. " + mgmt, where)
        else:
            rep.add(Status.WARN, "cost.budget", msg, mgmt, where)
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
        elif pct >= sc.warn_percent:
            rep.add(Status.WARN, "cost.budget", msg, f"At or above {sc.warn_percent:g} % of the limit.", where)
        else:
            rep.add(Status.PASS, "cost.budget", msg, where=where)


def _not_enabled(message: str) -> bool:
    return "(AuthFailure)" in message or "OptInRequired" in message


def _ce_filter(sc: Scope, account: str) -> dict:
    parts = [{"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [account]}}]       # a management account sees all
    parts += [{"Tags": {"Key": k, "Values": [v], "MatchOptions": ["EQUALS"]}} for k, v in sorted(sc.tags.items())]
    return parts[0] if len(parts) == 1 else {"And": parts}


def _ce_sum(rep: Report, ce, start: date, end: date, flt: dict, group: dict, calls: list) -> dict[str, float] | None:
    """USD per group key over [start, end), all pages."""
    out: dict[str, float] = {}
    kw = {"TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()}, "Granularity": "MONTHLY",
          "Metrics": ["UnblendedCost"], "Filter": flt, "GroupBy": [group]}
    while True:
        calls.append(1)
        page = _call(rep, "actual", "read the actual cost", ce.get_cost_and_usage, **kw)
        if page is None:
            return None
        for period in page.get("ResultsByTime", []):
            for g in period.get("Groups", []):
                key = (g.get("Keys") or ["?"])[0]
                out[key] = out.get(key, 0.0) + float(g["Metrics"]["UnblendedCost"]["Amount"] or 0)
        if not page.get("NextPageToken"):
            return out
        kw["NextPageToken"] = page["NextPageToken"]


def _actual(rep: Report, sc: Scope, clients, account: str) -> None:
    """This month so far (UTC days before today) and the forecast for the whole month, from Cost Explorer."""
    where = "actual"
    today = sc.today or datetime.now(timezone.utc).date()
    first = today.replace(day=1)
    nxt = (first + timedelta(days=32)).replace(day=1)
    ce = clients("ce", "us-east-1")
    flt = _ce_filter(sc, account)
    calls: list = []
    what = " and ".join(f"{k}={v}" for k, v in sc.tags.items()) or f"account {account}"
    so_far = 0.0
    if today > first:
        by_service = _ce_sum(rep, ce, first, today, flt, {"Type": "DIMENSION", "Key": "SERVICE"}, calls)
        if by_service is None:
            return
        so_far = sum(by_service.values())
        top = sorted(((k, v) for k, v in by_service.items() if round(v, 2)), key=lambda x: -x[1])
        rep.add(Status.PASS, "cost.actual", f"{what}, {first:%b} {first.day}–{(today - timedelta(days=1)).day} "
                f"(UTC): USD {so_far:.2f} spent", "; ".join(f"{k}: {v:.2f}" for k, v in top) or "nothing charged",
                where)
        if sc.by:
            by_tag = _ce_sum(rep, ce, first, today, flt, {"Type": "TAG", "Key": sc.by}, calls)
            if by_tag is None:
                return
            for key, usd in sorted(by_tag.items(), key=lambda x: -x[1]):
                value = key.split("$", 1)[1] if "$" in key else key
                rep.add(Status.PASS, "cost.actual.group", f"{sc.by}={value}: USD {usd:.2f}" if value
                        else f"(no {sc.by}): USD {usd:.2f}", where=where)
            if so_far and not any(k.split("$", 1)[-1] for k in by_tag):
                rep.add(Status.WARN, "cost.actual.tags", f"nothing this month carries a {sc.by} tag in billing",
                        ACTIVATE, where)
        if sc.tags and not so_far:
            rep.add(Status.WARN, "cost.actual.tags", f"nothing charged to {what} this month", ACTIVATE, where)
    else:
        rep.add(Status.PASS, "cost.actual", f"{what}: no full day yet this month (UTC)", where=where)
    calls.append(1)
    try:
        fc = ce.get_cost_forecast(TimePeriod={"Start": today.isoformat(), "End": nxt.isoformat()},
                                  Metric="UNBLENDED_COST", Granularity="MONTHLY", Filter=flt)
    except Exception as e:  # noqa: BLE001 - too little history is normal for a new account or tag
        if getattr(e, "response", {}).get("Error", {}).get("Code") != "DataUnavailableException":
            report_error(rep, where, "read the cost forecast", e)
            return
        rep.add(Status.WARN, "cost.forecast", "no forecast yet: Cost Explorer needs more history", where=where)
    else:
        month = so_far + float(fc.get("Total", {}).get("Amount", 0) or 0)
        msg = f"forecast for {first:%B %Y}: USD {month:.2f}"
        if sc.cap is not None and month > sc.cap:
            rep.add(Status.WARN, "cost.forecast", f"{msg}: above the cap of USD {sc.cap:g}",
                    "Actual spend, so it includes traffic and anything not tagged as agreed.", where)
        else:
            rep.add(Status.PASS, "cost.forecast", msg, where=where)
    rep.add(Status.PASS, "cost.actual.calls", f"Cost Explorer: {len(calls)} request(s), USD 0.01 each", where=where)


def known_regions() -> list[str]:
    """Every region the installed AWS SDK knows, for when the account may not list its own."""
    try:
        import botocore.session
        return sorted(botocore.session.get_session().get_available_regions("ec2"))
    except Exception:  # noqa: BLE001 - pragma: no cover - only without boto3
        return []


def _soft(rep: Report, sub: Report, where: str, what: str) -> bool:
    """Without a file, a refusal in an extra (a region, the budgets) is a WARN, not could-not-check.
    True when `sub` had no errors (its results are then kept)."""
    errors = [r for r in sub.results if r.status is Status.ERROR]
    if not errors:
        rep.extend(sub.results)
        return True
    rep.extend(r for r in sub.results if r.status is not Status.ERROR)
    for r in errors:
        rep.add(Status.WARN, "cost.skipped", f"{what} not read: {r.message}", r.hint, where)
    return False


def _run(sc: Scope, clients, agreement: dict | None = None) -> Report:
    rep = Report(agreement=agreement or {})
    try:
        home = sc.regions[0] if sc.regions else "us-east-1"
        ident = _call(rep, "identity", "read the caller identity", clients("sts", home).get_caller_identity)
        if ident is None:
            return rep
        account = ident.get("Account", "")
        if sc.account and account != sc.account:
            rep.add(Status.ERROR, "aws.account", f"signed in to account {account}, expected {sc.account}",
                    "Use the profile of the expected account", "identity")
            return rep
        what = " and ".join(f"{k}={v}" for k, v in sc.tags.items()) or "everything"
        regions = list(sc.regions)
        if not regions:
            probe = Report()
            out = _call(probe, "identity", "list the account's regions", clients("ec2", home).describe_regions)
            if out is not None:
                regions = sorted(r["RegionName"] for r in out.get("Regions", []))
            else:                       # e.g. an SCP that limits regions denies it in us-east-1 too
                regions = known_regions()
                reason = probe.results[0].message if probe.results else "refused"
                rep.add(Status.WARN, "cost.regions", f"{reason}; trying every region AWS has instead",
                        "Faster: name the regions with --region.", "identity")
        rep.add(Status.PASS, "cost.scope",
                f"account {account} as {ident.get('Arn', '?')}: {what} in {len(regions)} region(s)", where="identity")
        prices = Prices(clients("pricing", "us-east-1"))
        acc = _Lines(sc.by)
        errors_before = rep.count(Status.ERROR)
        skipped, disabled = [], []
        reasons: dict[str, list[str]] = {}
        for region in regions:
            part, sub = _Lines(sc.by), Report()
            _region(sub, sc, region, clients, prices, part)
            errors = [r for r in sub.results if r.status is Status.ERROR]
            if sc.from_file or sc.regions or not errors:
                rep.extend(sub.results)
                acc.merge(part)
            elif _not_enabled(errors[0].message):     # nothing can be there
                disabled.append(region)
            else:                       # a region this identity may not read: left out, and said
                skipped.append(region)
                reasons.setdefault(errors[0].message, []).append(region)
        if disabled and len(disabled) < len(regions):
            rep.add(Status.PASS, "cost.regions", f"{len(disabled)} region(s) not enabled in this account: nothing "
                    "there, left out", ", ".join(disabled), "regions")
        elif disabled:                  # every region refused: not a matter of enabling
            skipped += disabled
            for region in disabled:
                reasons.setdefault("not enabled or not signed in", []).append(region)
        for reason, names in reasons.items():
            rep.add(Status.WARN, "cost.skipped", f"{len(names)} region(s) not read: {reason}", ", ".join(names),
                    "regions")
        for where, line, usd in acc.lines:
            rep.add(Status.PASS, "cost.item", f"{line}: USD {usd:.2f}/month", where=where)
        for where, line in acc.unpriced:
            rep.add(Status.WARN, "cost.unpriced", f"{line}: no list price found",
                    "Not counted: the total below is a lower bound.", where)
        for g, usd in sorted(acc.groups.items(), key=lambda x: -x[1]):
            rep.add(Status.PASS, "cost.group", f"{g}: USD {usd:.2f}/month", where="total")
        if rep.count(Status.ERROR) == errors_before:
            total = f"USD {acc.total:.2f}/month while running ({PRICES_NOTE})"
            if skipped:
                total += f"; incomplete: {len(skipped)} region(s) not read ({', '.join(skipped)})"
            where = "agreement" if sc.from_file else "total"
            if sc.cap is not None and acc.total > sc.cap:
                fix = ("raise [target] max_monthly_usd with the user" if sc.from_file else "raise --max-monthly-usd")
                rep.add(Status.FAIL, "cost.total", f"{total}: above the cap of USD {sc.cap:g}",
                        f"Stop or remove what isn't needed, or {fix}. " + NOT_INCLUDED, where)
            else:
                rep.add(Status.PASS, "cost.total", total + (f", cap USD {sc.cap:g}" if sc.cap is not None else ""),
                        NOT_INCLUDED, where)
        if sc.actual:
            _actual(rep, sc, clients, account)
        if sc.budget:
            if sc.from_file:
                _budgets(rep, sc, clients, account)
            else:
                sub = Report()
                _budgets(sub, sc, clients, account)
                _soft(rep, sub, "budgets", "budgets")
    except Stop:
        pass
    return rep


def run(cfg: Config, clients, by: str = "", actual: bool = False) -> Report:
    """`cost -c expect.toml`: what carries the agreement's tags in its regions."""
    regions = sorted(set(cfg.regions) | set(cfg.allowed_regions))
    if not cfg.tags:
        rep = Report(agreement=cfg.agreement)
        rep.add(Status.ERROR, "config", "[target] tags are required: cost counts what carries them",
                "Or leave out -c to count the whole signed-in account: cloudexpect cost [--tag K=V]")
        return rep
    if not regions:
        rep = Report(agreement=cfg.agreement)
        rep.add(Status.ERROR, "config", "no region: add [network.sites] or [target] regions")
        return rep
    sc = Scope(tags=dict(cfg.tags), regions=regions, account=cfg.account, cap=cfg.max_monthly_usd,
               budget=cfg.cost.budget, warn_percent=cfg.cost.warn_percent,
               load_balancers=bool(cfg.lbs) or cfg.cost.load_balancers, by=by, from_file=True, actual=actual)
    return _run(sc, clients, cfg.agreement)


def run_account(clients, tags: dict[str, str] | None = None, regions: list[str] | None = None, by: str = "",
                cap: float | None = None, load_balancers: bool = False, actual: bool = False) -> Report:
    """`cost` without a file: the signed-in account (all enabled regions unless given), all its cost budgets."""
    sc = Scope(tags=dict(tags or {}), regions=list(regions or []), cap=cap, budget="*",
               load_balancers=load_balancers, by=by, from_file=False, actual=actual)
    return _run(sc, clients)
