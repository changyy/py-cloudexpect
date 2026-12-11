"""The expectation file (TOML). Everything project-specific lives here, nothing in the code.

    [agreement]                         # optional: the conclusion this file records
    summary   = "Two lab regions joined by peering; nothing open to the internet"
    agreed_by = ["a person", "an AI agent"]
    date      = 2026-12-08
    reason    = "Rehearse the network before production"

    [target]
    provider  = "aws"                   # default; the only one implemented (others planned: PROVIDERS.md)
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

    # or the opposite, for sites that must never reach each other (instead of peering them):
    # [[network.isolated]]
    # between = ["a", "b"]              # FAIL on any peering between them or route to the other's CIDR

    # ingress rules may name another security group and pin a rule to one group (check only):
    #   { proto = "tcp", port = 3306, from = "@sg:web", sg = "db" }

    [vms.web]                           # machines: checked (`cloudexpect vms`); built only with build = true
    site     = "a"                      # a site of [network.sites]
    count    = 2                        # running machines expected
    type     = "t4g.small"              # optional instance type
    image    = { ssm = "/aws/service/debian/release/12/latest/arm64" }   # or { id = "ami-..." },
                                        # or { name = "web-*", owner = "self" }: the newest match
    min_azs  = 2                        # optional: spread over at least this many AZs
    min_healthy = 2                     # optional (default: count): running with both status checks ok
    imdsv2   = true                     # default: tokens required
    select   = { Role = "web" }         # optional (default: Role = <name>): tags that pick these machines
    # build  = true                     # plan / apply / destroy build these machines too (type and image required)
    # public = "elastic"                # "none" (default) | "auto" (AWS's, changes on stop) | "elastic" (one each)
    # profile = "web-role"              # an existing instance profile (cloudexpect never creates IAM)
    # disk_gb = 20                      # root volume (gp3, always encrypted); default: the image's size
    # key    = "my-key"                 # an existing key pair (default: none; use SSM)

    [vms.web.probe]                     # on each machine, read-only, only with `cloudexpect vms --probe`
    packages = { nginx = "1.24*" }      # deb (or rpm) version; * matches anything
    services = ["nginx"]                # systemctl is-active
    git      = [ { path = "/srv/app", branch = "main", commit = "abc1234" } ]   # clean = true by default

    [lb.web]                            # a load balancer: checked (`cloudexpect lb`), not built
    site      = "a"
    name      = "web-alb"               # its name in AWS
    scheme    = "internet-facing"       # optional: or "internal"
    listeners = [443]                   # optional: exactly these ports, nothing more
    vms       = "web"                   # optional: every running machine of [vms.web] is a target
    min_healthy = 2                     # healthy targets (default: the group's count, else 1)
    min_azs   = 2                       # healthy targets in at least this many AZs
    # type = "application" | "network", target_group = "web-tg" (default: all of the load balancer's)

    [health.web]                        # service health over a recent window: `cloudexpect health`
    window   = "30m"                    # look back this long (s, m, h); default 30m
    lb       = "web"                    # optional: CloudWatch metrics of [lb.web]
    access_log = { vms = "web", path = "/var/log/nginx/access.log" }   # optional: on each machine via SSM
    max_5xx_percent = 1                 # FAIL above it; default 1
    max_p95_ms = 1500                   # optional, lb only: FAIL above it
    min_requests = 1                    # fewer → WARN (no traffic?); default 1

    [[http]]                            # from outside: `cloudexpect http`
    name     = "home"                   # optional, defaults to the URL
    url      = "https://www.example.com/health"
    status   = 200                      # default 200; or a list
    contains = "version 1.2.3"          # optional, string or list; not_contains too
    cert_days = 14                      # optional: FAIL when the certificate expires within N days
    max_ms   = 2000                     # optional: slower is FAIL
    vms      = "web"                    # optional: ask each machine of [vms.web] directly (same Host / SNI)
    # headers = { ... }, timeout = 10, ca = "internal-ca.pem" (relative to this file)

    [cost]                              # `cloudexpect cost`: run-rate of what carries the tags (cap: max_monthly_usd)
    budget       = "*"                  # optional: report AWS Budgets ("*" = every cost budget, or one name)
    warn_percent = 80                   # WARN when this share of a budget is spent
    load_balancers = false              # count load balancers (needs elasticloadbalancing read; on with [lb.*])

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
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(ValueError):
    pass


PROVIDERS = {"aws"}  # implemented
PLANNED = {"gcp", "linode", "digitalocean", "cloudflare"}   # room in the design (PROVIDERS.md); contributions welcome


@dataclass
class Ingress:
    proto: str                 # icmp | tcp | udp | -1
    port: int | None           # tcp/udp port (None = any / not applicable)
    sources: list[str]         # CIDRs, or "@sg:NAME" (another security group of the same VPC)
    sg: str | None = None      # only on this security group (GroupName or Name tag); None = any of the site's

    @property
    def check_only(self) -> bool:
        """Uses security-group features that plan / apply / export don't build."""
        return self.sg is not None or any(s.startswith("@sg:") for s in self.sources)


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
class Cost:
    budget: str = ""             # AWS Budgets name to report, "*" = every cost budget, "" = don't read budgets
    warn_percent: float = 80.0   # WARN when this share of the budget is spent
    load_balancers: bool = False  # count load balancers too (needs elasticloadbalancing read); on with [lb.*]


@dataclass
class Isolation:
    a: str
    b: str


@dataclass
class Image:
    id: str = ""
    name: str = ""              # AMI name pattern: the newest match is expected
    owner: str = "self"
    ssm: str = ""               # SSM parameter holding the AMI id (e.g. /aws/service/...)

    def describe(self) -> str:
        return self.id or (f"newest {self.name!r} of {self.owner}" if self.name else f"ssm {self.ssm}")


@dataclass
class GitCheckout:
    path: str
    branch: str = ""
    commit: str = ""            # full or abbreviated (7+) sha
    clean: bool = True          # no local edits


@dataclass
class Probe:
    packages: dict[str, str] = field(default_factory=dict)
    services: list[str] = field(default_factory=list)
    git: list[GitCheckout] = field(default_factory=list)


@dataclass
class VmGroup:
    name: str
    site: str
    count: int
    type: str = ""
    image: Image | None = None
    min_azs: int = 1
    min_healthy: int | None = None
    imdsv2: bool = True
    select: dict[str, str] = field(default_factory=dict)
    probe: Probe | None = None
    build: bool = False         # plan / apply / destroy build these machines
    public: str = "none"        # none | auto | elastic
    profile: str = ""           # existing instance profile name
    disk_gb: int | None = None  # root volume size; default the image's
    key: str = ""               # existing key pair name


@dataclass
class LoadBalancer:
    name: str                   # the group name in the file
    site: str
    lb_name: str
    type: str = ""
    scheme: str = ""
    listeners: list[int] | None = None
    vms: str = ""
    target_group: str = ""
    min_healthy: int = 1
    min_azs: int = 1


@dataclass
class AccessLog:
    vms: str
    path: str


@dataclass
class Health:
    name: str
    window_s: int = 1800
    lb: str = ""
    access_log: AccessLog | None = None
    max_5xx_percent: float = 1.0
    max_p95_ms: int | None = None
    min_requests: int = 1


@dataclass
class HttpCheck:
    name: str
    url: str
    status: list[int] = field(default_factory=lambda: [200])
    contains: list[str] = field(default_factory=list)
    not_contains: list[str] = field(default_factory=list)
    cert_days: int | None = None
    max_ms: int | None = None
    timeout: float = 10.0
    headers: dict[str, str] = field(default_factory=dict)
    ca: Path | None = None
    vms: str = ""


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
    isolated: list[Isolation] = field(default_factory=list)
    cost: Cost = field(default_factory=Cost)
    permissions: list[PermissionExpectation] = field(default_factory=list)
    vms: dict[str, VmGroup] = field(default_factory=dict)
    http: list[HttpCheck] = field(default_factory=list)
    lbs: dict[str, LoadBalancer] = field(default_factory=dict)
    health: dict[str, Health] = field(default_factory=dict)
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
        planned = " It's planned: PROVIDERS.md is the guide for contributing it." if provider in PLANNED else ""
        raise ConfigError(f"target.provider = {provider!r} is not implemented yet (implemented: {', '.join(sorted(PROVIDERS))}).{planned}")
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
                if str(src).startswith("@sg:") and not str(src)[4:].strip():
                    raise ConfigError(f"network.sites.{name}.ingress[{i}].from: '@sg:' needs a security group name")
                sources.extend(all_cidrs if src == "@sites" else [src])
            if not sources:
                raise ConfigError(f"network.sites.{name}.ingress[{i}]: 'from' is required")
            proto = str(rule.get("proto", "tcp")).lower()
            sg = rule.get("sg")
            if sg is not None and not str(sg).strip():
                raise ConfigError(f"network.sites.{name}.ingress[{i}].sg: a security group name is required")
            cfg.sites[name].ingress.append(Ingress(proto, rule.get("port"), sources, str(sg) if sg is not None else None))

    for p in _list(net.get("peering")):
        between = p.get("between", [])
        if len(between) != 2 or any(b not in cfg.sites for b in between):
            raise ConfigError(f"network.peering.between must name two sites of network.sites, got {between}")
        cfg.peerings.append(Peering(between[0], between[1], p.get("private_zone")))

    peered = {frozenset((p.a, p.b)) for p in cfg.peerings}
    for p in _list(net.get("isolated")):
        between = p.get("between", [])
        if len(between) != 2 or between[0] == between[1] or any(b not in cfg.sites for b in between):
            raise ConfigError(f"network.isolated.between must name two different sites of network.sites, got {between}")
        if frozenset(between) in peered:
            raise ConfigError(f"network: sites {between[0]} and {between[1]} can't be both peered and isolated")
        cfg.isolated.append(Isolation(between[0], between[1]))

    for name, v in raw.get("vms", {}).items():
        cfg.vms[name] = _vm_group(name, v, cfg)

    for name, v in raw.get("lb", {}).items():
        cfg.lbs[name] = _load_balancer(name, v, cfg)

    for name, h in raw.get("health", {}).items():
        cfg.health[name] = _health(name, h, cfg)

    for i, h in enumerate(_list(raw.get("http"))):
        cfg.http.append(_http_check(i, h, cfg, base))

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
    c = raw.get("cost", {})
    try:
        cfg.cost = Cost(str(c.get("budget", "")), float(c.get("warn_percent", 80)), bool(c.get("load_balancers", False)))
    except (TypeError, ValueError) as e:
        raise ConfigError(f"[cost] warn_percent must be a number, got {c.get('warn_percent')!r}") from e
    if not 0 < cfg.cost.warn_percent <= 100:
        raise ConfigError(f"[cost] warn_percent must be between 0 and 100, got {cfg.cost.warn_percent:g}")
    ag = raw.get("agreement", {})
    if ag and not isinstance(ag, dict):
        raise ConfigError("[agreement] must be a table")
    cfg.agreement = {k: (str(v) if k == "date" else v) for k, v in ag.items()}
    cfg.lint_known_keys = _list(raw.get("lint", {}).get("known_condition_keys"))
    cfg.lint_ignore = [str(x) for x in _list(raw.get("lint", {}).get("ignore"))]
    return cfg


def _vm_group(name: str, v: dict, cfg: Config) -> VmGroup:
    where = f"vms.{name}"
    if v.get("site") not in cfg.sites:
        raise ConfigError(f"{where}.site must name a site of [network.sites], got {v.get('site')!r}")
    count = v.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ConfigError(f"{where}.count must be a whole number >= 0, got {count!r}")
    img = v.get("image")
    image = None
    if isinstance(img, str):
        image = Image(id=img)
    elif isinstance(img, dict):
        given = [k for k in ("id", "name", "ssm") if img.get(k)]
        if len(given) != 1:
            raise ConfigError(f"{where}.image needs exactly one of id, name, ssm (got {', '.join(given) or 'none'})")
        image = Image(id=str(img.get("id", "")), name=str(img.get("name", "")), owner=str(img.get("owner", "self")),
                      ssm=str(img.get("ssm", "")))
    elif img is not None:
        raise ConfigError(f"{where}.image must be an AMI id or a table with id, name or ssm")
    min_azs = v.get("min_azs", 1)
    min_healthy = v.get("min_healthy")
    for key, val in (("min_azs", min_azs), ("min_healthy", min_healthy)):
        if val is not None and (not isinstance(val, int) or isinstance(val, bool) or val < 0):
            raise ConfigError(f"{where}.{key} must be a whole number >= 0, got {val!r}")
    if min_healthy is not None and min_healthy > count:
        raise ConfigError(f"{where}.min_healthy ({min_healthy}) is more than count ({count})")
    select = {str(k): str(x) for k, x in (v.get("select") or {"Role": name}).items()}
    probe = _probe(f"{where}.probe", v["probe"]) if v.get("probe") is not None else None
    build = v.get("build", False)
    public = v.get("public", "none")
    disk = v.get("disk_gb")
    if not isinstance(build, bool):
        raise ConfigError(f"{where}.build must be true or false, got {build!r}")
    if public not in ("none", "auto", "elastic"):
        raise ConfigError(f"{where}.public must be \"none\", \"auto\" or \"elastic\", got {public!r}")
    if disk is not None and (not isinstance(disk, int) or isinstance(disk, bool) or disk < 1):
        raise ConfigError(f"{where}.disk_gb must be a whole number >= 1, got {disk!r}")
    if build:
        site = cfg.sites[v["site"]]
        missing = [k for k in ("type", "image") if not v.get(k)]
        if missing:
            raise ConfigError(f"{where}: build = true needs {' and '.join(missing)} (what to launch)")
        if not site.subnets:
            raise ConfigError(f"{where}: build = true needs subnets in site {site.name} (network.sites.{site.name}.subnets)")
        if public != "none" and not site.internet_gateway:
            raise ConfigError(f"{where}: public = {public!r} needs an internet gateway in site {site.name}")
    elif any(k in v for k in ("public", "profile", "disk_gb", "key")):
        given = ", ".join(k for k in ("public", "profile", "disk_gb", "key") if k in v)
        raise ConfigError(f"{where}: {given} only apply to machines cloudexpect builds: add build = true")
    return VmGroup(name, v["site"], count, str(v.get("type", "")), image, min_azs, min_healthy,
                   bool(v.get("imdsv2", True)), select, probe, build, public, str(v.get("profile", "")), disk,
                   str(v.get("key", "")))


# What a probe may name. They end up in a shell script on the machines, so only plain names and paths;
# they are quoted as well.
_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]*$")
_PATH = re.compile(r"^/[A-Za-z0-9._@/-]*$")
_VERSION = re.compile(r"^[A-Za-z0-9.+~:*_-]+$")
_REF = re.compile(r"^[A-Za-z0-9._/-]+$")


def _probe(where: str, p) -> Probe:
    if not isinstance(p, dict):
        raise ConfigError(f"{where} must be a table")
    pkgs = p.get("packages") or {}
    if not isinstance(pkgs, dict):
        raise ConfigError(f"{where}.packages must be a table: name = \"version\"")
    out = Probe()
    for name, ver in pkgs.items():
        if not _PACKAGE.match(str(name)) or not _VERSION.match(str(ver)):
            raise ConfigError(f"{where}.packages: {name!r} = {ver!r} is not a plain package name and version")
        out.packages[str(name)] = str(ver)
    for svc in _list(p.get("services")):
        if not _SERVICE.match(str(svc)):
            raise ConfigError(f"{where}.services: {svc!r} is not a plain service name")
        out.services.append(str(svc))
    for i, g in enumerate(_list(p.get("git"))):
        if not isinstance(g, dict) or not _PATH.match(str(g.get("path", ""))) or ".." in str(g.get("path", "")):
            raise ConfigError(f"{where}.git[{i}].path must be an absolute plain path")
        branch, commit = str(g.get("branch", "")), str(g.get("commit", ""))
        if branch and not _REF.match(branch):
            raise ConfigError(f"{where}.git[{i}].branch {branch!r} is not a plain branch name")
        if commit and not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
            raise ConfigError(f"{where}.git[{i}].commit must be a sha (7 to 40 hex digits), got {commit!r}")
        out.git.append(GitCheckout(str(g["path"]), branch, commit.lower(), bool(g.get("clean", True))))
    if not (out.packages or out.services or out.git):
        raise ConfigError(f"{where} names nothing to look at: packages, services or git")
    return out


def _whole(where: str, v, minimum: int = 0) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < minimum:
        raise ConfigError(f"{where} must be a whole number >= {minimum}, got {v!r}")
    return v


def _load_balancer(name: str, v: dict, cfg: Config) -> LoadBalancer:
    where = f"lb.{name}"
    if v.get("site") not in cfg.sites:
        raise ConfigError(f"{where}.site must name a site of [network.sites], got {v.get('site')!r}")
    vms = str(v.get("vms", ""))
    if vms and vms not in cfg.vms:
        raise ConfigError(f"{where}.vms must name a group of [vms.*], got {vms!r}")
    if vms and cfg.vms[vms].site != v["site"]:
        raise ConfigError(f"{where}: its site {v['site']!r} differs from vms.{vms}'s site {cfg.vms[vms].site!r}")
    for key, allowed in (("type", ("application", "network")), ("scheme", ("internet-facing", "internal"))):
        if v.get(key) is not None and v[key] not in allowed:
            raise ConfigError(f"{where}.{key} must be one of {', '.join(allowed)}, got {v[key]!r}")
    listeners = None
    if v.get("listeners") is not None:
        listeners = sorted({_whole(f"{where}.listeners", x, 1) for x in _list(v["listeners"])})
    default = cfg.vms[vms].count if vms else 1
    return LoadBalancer(name, v["site"], str(v.get("name") or name), str(v.get("type", "")), str(v.get("scheme", "")),
                        listeners, vms, str(v.get("target_group", "")),
                        _whole(f"{where}.min_healthy", v.get("min_healthy", default)),
                        _whole(f"{where}.min_azs", v.get("min_azs", 1)))


def duration(text, where: str = "duration") -> int:
    """"30m" -> 1800; "90s", "1h", "2h30m" too; a bare number is seconds."""
    if isinstance(text, int) and not isinstance(text, bool):
        return text
    m = re.fullmatch(r"\s*(?:(\d+)h)?\s*(?:(\d+)m)?\s*(?:(\d+)s?)?\s*", str(text))
    if not m or not any(m.groups()):
        raise ConfigError(f"{where} must be a duration like 30m, 1h, 90s, got {text!r}")
    h, mi, se = (int(x) if x else 0 for x in m.groups())
    return h * 3600 + mi * 60 + se


def _health(name: str, h: dict, cfg: Config) -> Health:
    where = f"health.{name}"
    window = duration(h.get("window", "30m"), f"{where}.window")
    if window < 60 or window % 60:
        raise ConfigError(f"{where}.window must be whole minutes, at least 1m (got {window} s)")
    lb = str(h.get("lb", ""))
    if lb and lb not in cfg.lbs:
        raise ConfigError(f"{where}.lb must name a load balancer of [lb.*], got {lb!r}")
    log = None
    if h.get("access_log") is not None:
        a = h["access_log"]
        if not isinstance(a, dict) or a.get("vms") not in cfg.vms:
            raise ConfigError(f"{where}.access_log.vms must name a group of [vms.*]")
        if not _PATH.match(str(a.get("path", ""))) or ".." in str(a.get("path", "")):
            raise ConfigError(f"{where}.access_log.path must be an absolute plain path")
        log = AccessLog(a["vms"], str(a["path"]))
    if not lb and not log:
        raise ConfigError(f"{where} needs a source: lb, access_log, or both")
    try:
        max5 = float(h.get("max_5xx_percent", 1))
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{where}.max_5xx_percent must be a number") from e
    p95 = h.get("max_p95_ms")
    if p95 is not None and not lb:
        raise ConfigError(f"{where}.max_p95_ms needs lb (access logs in the combined format have no response time)")
    return Health(name, window, lb, log, max5, None if p95 is None else _whole(f"{where}.max_p95_ms", p95, 1),
                  _whole(f"{where}.min_requests", h.get("min_requests", 1)))


def _http_check(i: int, h: dict, cfg: Config, base: Path) -> HttpCheck:
    from urllib.parse import urlsplit

    where = f"http[{i}]" + (f" ({h['name']})" if h.get("name") else "")
    url = str(h.get("url", ""))
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"{where}.url must be an http:// or https:// URL, got {url!r}")
    status = [_whole(f"{where}.status", s, 100) for s in _list(h.get("status", 200))]
    vms = str(h.get("vms", ""))
    if vms and vms not in cfg.vms:
        raise ConfigError(f"{where}.vms must name a group of [vms.*], got {vms!r}")
    if h.get("cert_days") is not None and parts.scheme != "https":
        raise ConfigError(f"{where}.cert_days needs an https:// URL")
    try:
        timeout = float(h.get("timeout", 10))
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{where}.timeout must be a number of seconds") from e
    return HttpCheck(
        name=str(h.get("name") or url), url=url, status=status,
        contains=[str(x) for x in _list(h.get("contains"))], not_contains=[str(x) for x in _list(h.get("not_contains"))],
        cert_days=None if h.get("cert_days") is None else _whole(f"{where}.cert_days", h["cert_days"]),
        max_ms=None if h.get("max_ms") is None else _whole(f"{where}.max_ms", h["max_ms"], 1),
        timeout=timeout, headers={str(k): str(v) for k, v in (h.get("headers") or {}).items()},
        ca=(base / h["ca"]) if h.get("ca") else None, vms=vms)


def expired(cfg: Config, today: datetime.date | None = None) -> bool:
    return bool(cfg.expires) and datetime.date.fromisoformat(cfg.expires) < (today or datetime.date.today())
