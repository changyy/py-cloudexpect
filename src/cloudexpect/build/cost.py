"""Estimated monthly cost of what an agreement builds, from AWS list prices (USD). An estimate, not a bill:
usage-based charges (data transfer, DNS queries) depend on traffic and are named, not guessed.

Only what `apply` builds is priced. VPCs, subnets, internet gateways, route tables, security groups and
peering connections have no hourly charge. A private hosted zone is billed per month. Machines (`build =
true`) are priced from the Pricing API (free): type × 730 hours, the gp3 root volume, and a public IPv4
address each when `public` isn't "none".
"""
from __future__ import annotations

from ..config import Config

PRICES_AS_OF = "2026-12"
PER_MONTH = {
    "private_zone": 0.50,          # Route 53 hosted zone, first 25 per account
}
USAGE_NOTES = {
    "peering": "data transfer over inter-region peering is billed per GB in each direction "
               "(often USD 0.01–0.09/GB depending on the regions)",
    "private_zone": "DNS queries are billed per million (private zones: about USD 0.40 per million)",
    "internet_gateway": "data out to the internet is billed per GB",
}


def estimate(cfg: Config) -> tuple[float, list[str], list[str]]:
    """(USD per month, lines of the fixed part, notes on usage-based charges)."""
    total = 0.0
    lines, notes = [], []
    zones = {p.private_zone for p in cfg.peerings if p.private_zone}
    if zones:
        cost = PER_MONTH["private_zone"] * len(zones)
        total += cost
        lines.append(f"{len(zones)} private hosted zone(s): USD {cost:.2f}/month")
        notes.append(USAGE_NOTES["private_zone"])
    if cfg.peerings:
        notes.append(USAGE_NOTES["peering"])
    if any(s.internet_gateway for s in cfg.sites.values()):
        notes.append(USAGE_NOTES["internet_gateway"])
    free = [w for w, n in (("VPC", len(cfg.sites)), ("peering", len(cfg.peerings))) if n]
    if free:
        lines.append(f"{', '.join(free)}, subnets, gateways, routes, security groups: no hourly charge")
    return total, lines, notes


def estimate_machines(cfg: Config, clients, images: dict) -> tuple[float, list[str], list[str]]:
    """(USD per month, lines, what has no list price) of the machines plan / apply build."""
    from ..checks.cost import HOURS, PUBLIC_IPV4_PER_HOUR, Prices

    groups = [g for g in cfg.vms.values() if g.build and g.count]
    if not groups:
        return 0.0, [], []
    prices = Prices(clients("pricing", "us-east-1"))

    def price(fn, *a):
        try:
            return fn(*a)
        except Exception:  # noqa: BLE001 - no price is reported as such, never as zero
            return None

    total, lines, unpriced = 0.0, [], []
    for g in groups:
        region = cfg.sites[g.site].region
        per_hour = price(prices.instance, region, g.type)
        per_gb = price(prices.volume, region, "gp3")
        size = g.disk_gb or (images.get(g.name) or {}).get("size") or 8
        if per_hour is None:
            unpriced.append(f"{g.type} in {region}")
        if per_gb is None:
            unpriced.append(f"gp3 volumes in {region}")
        if per_hour is None or per_gb is None:
            continue
        cost = g.count * (per_hour * HOURS + size * per_gb)
        line = f"{g.count} × {g.type} + {size} GiB gp3 ({g.name})"
        if g.public != "none":
            cost += g.count * PUBLIC_IPV4_PER_HOUR * HOURS
            line += f" + {g.count} public IPv4"
        total += cost
        lines.append(f"{line}: USD {cost:.2f}/month")
    return total, lines, unpriced
