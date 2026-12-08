"""The expectation file (TOML). Everything project-specific lives here, nothing in the code.

    [agreement]                         # optional: the conclusion this file records
    summary   = "Two lab regions joined by peering; nothing open to the internet"
    agreed_by = ["a person", "an AI agent"]
    date      = 2026-12-08
    reason    = "Rehearse the network before production"

    [target]
    provider  = "aws"                   # default; the only one implemented so far (GCP planned)
    regions   = ["ap-southeast-5", "ap-northeast-3"]   # optional guard rail: sites only in these
    expires   = 2026-12-31              # optional: tag ExpiresAt on what apply builds; warn after it
    max_monthly_usd = 5                 # optional: plan refuses when the estimate is above it
    account   = "111111111111"          # optional: refuse to check any other account
    partition = "aws"                   # aws | aws-cn | aws-us-gov
    tags      = { Project = "demo", Env = "lab" }

    [network.sites.a]
    region  = "ap-southeast-5"
    cidr    = "10.100.0.0/16"
    subnets = 2
    ingress = [ { proto = "icmp", from = "@sites" },
                { proto = "tcp", port = 22, from = "@sites" } ]

    [network.peering]
    between      = ["a", "b"]
    private_zone = "lab.internal"       # optional

    [lint]
    ignore = ["CE105:policies/full-access.json"]   # rule, or rule:glob relative to this file

    [permissions.readonly]              # used by `cloudexpect lint -c`
    files = ["policies/readonly.json"]  # relative to this file
    allow = ["ec2:DescribeVpcAttribute"]
    deny  = ["ec2:CreateVpc"]
"""
from __future__ import annotations

import datetime
import difflib
import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(ValueError):
    pass


PROVIDERS = {"aws"}  # implemented; "gcp" is planned


@dataclass
class Ingress:
    proto: str                 # icmp | tcp | udp | -1
    port: int | None           # tcp/udp port (None = any / not applicable)
    sources: list[str]         # CIDRs


@dataclass
class Site:
    name: str
    region: str
    cidr: str
    subnets: int | None = None
    ingress: list[Ingress] = field(default_factory=list)
    internet_gateway: bool = True


@dataclass
class Peering:
    a: str
    b: str
    private_zone: str | None = None


@dataclass
class PermissionExpectation:
    name: str
    files: list[Path]
    allow: list[str]
    deny: list[str]


@dataclass
class Config:
    path: Path | None = None
    provider: str = "aws"
    allowed_regions: list[str] = field(default_factory=list)   # [target] regions: guard rail
    expires: str = ""                                          # [target] expires: YYYY-MM-DD
    max_monthly_usd: float | None = None                       # [target] max_monthly_usd: cost cap for apply
    account: str | None = None
    partition: str = "aws"
    tags: dict[str, str] = field(default_factory=dict)
    sites: dict[str, Site] = field(default_factory=dict)
    peerings: list[Peering] = field(default_factory=list)
    permissions: list[PermissionExpectation] = field(default_factory=list)
    lint_known_keys: list[str] = field(default_factory=list)
    lint_ignore: list[str] = field(default_factory=list)   # "CE105" or "CE105:<glob relative to this file>"
    agreement: dict = field(default_factory=dict)          # who agreed, when, why

    @property
    def regions(self) -> list[str]:
        return sorted({s.region for s in self.sites.values()})


def _list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def load(path: str | Path) -> Config:
    path = Path(path)
    try:
        raw = tomllib.loads(path.read_text())
    except FileNotFoundError as e:
        raise ConfigError(f"{path}: not found") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from e
    return parse(raw, path)


def _check_keys(raw: dict) -> None:
    """Refuse keys the schema doesn't know: a typo must not turn into a check that silently never runs."""
    from .schema import unknown_keys

    problems = []
    for where, allowed in unknown_keys(raw):
        key = where.rsplit(".", 1)[-1].split("[")[0]
        close = difflib.get_close_matches(key, allowed, n=1, cutoff=0.6)
        problems.append(f"unknown key '{where}'" + (f" (did you mean '{close[0]}'?)" if close else
                                                     f" (allowed here: {', '.join(allowed)})"))
    if problems:
        raise ConfigError("; ".join(problems) + ". See: cloudexpect schema")


def parse(raw: dict, path: Path | None = None) -> Config:
    _check_keys(raw)
    base = path.parent if path else Path(".")
    t = raw.get("target", {})
    provider = str(t.get("provider", "aws")).lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"target.provider = {provider!r} is not implemented yet (implemented: {', '.join(sorted(PROVIDERS))})")
    cfg = Config(path=path, provider=provider, account=str(t["account"]) if t.get("account") else None,
                 partition=t.get("partition", "aws"), tags={str(k): str(v) for k, v in t.get("tags", {}).items()})

    net = raw.get("network", {})
    sites_raw = net.get("sites", {})
    for name, s in sites_raw.items():
        for key in ("region", "cidr"):
            if key not in s:
                raise ConfigError(f"network.sites.{name}: '{key}' is required")
        try:
            ipaddress.ip_network(s["cidr"])
        except ValueError as e:
            raise ConfigError(f"network.sites.{name}.cidr: {e}") from e
        cfg.sites[name] = Site(name, s["region"], s["cidr"], s.get("subnets"),
                               internet_gateway=s.get("internet_gateway", True))
    all_cidrs = [s.cidr for s in cfg.sites.values()]
    for name, s in sites_raw.items():
        for i, rule in enumerate(s.get("ingress", [])):
            sources: list[str] = []
            for src in _list(rule.get("from")):
                sources.extend(all_cidrs if src == "@sites" else [src])
            if not sources:
                raise ConfigError(f"network.sites.{name}.ingress[{i}]: 'from' is required")
            proto = str(rule.get("proto", "tcp")).lower()
            cfg.sites[name].ingress.append(Ingress(proto, rule.get("port"), sources))

    for p in _list(net.get("peering")):
        between = p.get("between", [])
        if len(between) != 2 or any(b not in cfg.sites for b in between):
            raise ConfigError(f"network.peering.between must name two sites of network.sites, got {between}")
        cfg.peerings.append(Peering(between[0], between[1], p.get("private_zone")))

    for name, p in raw.get("permissions", {}).items():
        files = [(base / f) for f in _list(p.get("files"))]
        if not files:
            raise ConfigError(f"permissions.{name}: 'files' is required")
        cfg.permissions.append(PermissionExpectation(name, files, _list(p.get("allow")), _list(p.get("deny"))))

    cfg.allowed_regions = [str(r) for r in _list(t.get("regions"))]
    cfg.expires = str(t["expires"]) if t.get("expires") else ""
    if t.get("max_monthly_usd") is not None:
        try:
            cfg.max_monthly_usd = float(t["max_monthly_usd"])
        except (TypeError, ValueError) as e:
            raise ConfigError(f"[target] max_monthly_usd must be a number, got {t['max_monthly_usd']!r}") from e
    if cfg.expires:
        try:
            datetime.date.fromisoformat(cfg.expires)
        except ValueError as e:
            raise ConfigError(f"[target] expires must be a date (YYYY-MM-DD), got {cfg.expires!r}") from e
    if cfg.allowed_regions:
        outside = sorted({f"{n} ({s.region})" for n, s in cfg.sites.items() if s.region not in cfg.allowed_regions})
        if outside:
            raise ConfigError(f"site(s) outside [target] regions {cfg.allowed_regions}: {', '.join(outside)}")
    ag = raw.get("agreement", {})
    if ag and not isinstance(ag, dict):
        raise ConfigError("[agreement] must be a table")
    cfg.agreement = {k: (str(v) if k == "date" else v) for k, v in ag.items()}
    cfg.lint_known_keys = _list(raw.get("lint", {}).get("known_condition_keys"))
    cfg.lint_ignore = [str(x) for x in _list(raw.get("lint", {}).get("ignore"))]
    return cfg


def expired(cfg: Config, today: datetime.date | None = None) -> bool:
    return bool(cfg.expires) and datetime.date.fromisoformat(cfg.expires) < (today or datetime.date.today())
