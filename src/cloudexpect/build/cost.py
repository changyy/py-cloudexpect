"""Estimated monthly cost of what an agreement builds, from AWS list prices (USD). An estimate, not a bill:
usage-based charges (data transfer, DNS queries) depend on traffic and are named, not guessed.

Only what `apply` builds is priced. VPCs, subnets, internet gateways, route tables, security groups and
peering connections have no hourly charge. A private hosted zone is billed per month.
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
