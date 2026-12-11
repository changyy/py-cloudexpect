"""JSON Schema of the expectation file (expect.toml), for agents and editors: `cloudexpect schema`.

Kept next to config.py, which parses the same keys; tests check that the two agree.
"""
from __future__ import annotations

_CIDR = {"type": "string", "description": "IPv4 CIDR, e.g. 10.100.0.0/16"}
_STR_LIST = {"type": "array", "items": {"type": "string"}}

SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "cloudexpect expectation file (expect.toml)",
    "description": (
        "The cloud design a person and an AI agreed on, written so it can be checked. "
        "cloudexpect supervises the cloud against it: PASS (as agreed), TODO (not built yet), "
        "FAIL (differs), ERROR (could not check)."),
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "agreement": {
            "type": "object", "additionalProperties": False,
            "description": "What this file records: the conclusion, who agreed, when and why.",
            "properties": {
                "summary": {"type": "string"},
                "agreed_by": {"oneOf": [{"type": "string"}, _STR_LIST]},
                "date": {"type": "string", "description": "YYYY-MM-DD (a TOML date is accepted too)"},
                "reason": {"type": "string"},
                "ref": {"type": "string", "description": "link to the discussion / ticket"},
            },
        },
        "target": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "provider": {"enum": ["aws"], "default": "aws", "description": "only aws is implemented"},
                "account": {"type": "string", "pattern": "^[0-9]{12}$",
                            "description": "refuse to check any other account"},
                "partition": {"enum": ["aws", "aws-cn", "aws-us-gov"], "default": "aws"},
                "tags": {"type": "object", "additionalProperties": {"type": "string"},
                         "description": "tags every resource of this design carries; used to find them"},
                "regions": {**_STR_LIST, "description": "guard rail: sites may only be in these regions"},
                "expires": {"type": "string", "description": "YYYY-MM-DD: apply tags ExpiresAt; check and plan warn after it"},
                "max_monthly_usd": {"type": "number", "minimum": 0,
                                    "description": "cost cap: plan (and so apply) refuses when the estimate is above it; `cost` FAILs when what runs costs more"},
            },
        },
        "network": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "sites": {
                    "type": "object",
                    "description": "one VPC per site; the key is the site name",
                    "additionalProperties": {
                        "type": "object", "additionalProperties": False, "required": ["region", "cidr"],
                        "properties": {
                            "region": {"type": "string", "examples": ["ap-northeast-3"]},
                            "cidr": _CIDR,
                            "subnets": {"type": "integer", "minimum": 0},
                            "internet_gateway": {"type": "boolean", "default": True},
                            "ingress": {
                                "type": "array",
                                "description": "the ONLY inbound rules allowed; anything else is FAIL",
                                "items": {
                                    "type": "object", "additionalProperties": False, "required": ["from"],
                                    "properties": {
                                        "proto": {"enum": ["icmp", "tcp", "udp", "-1", "all"], "default": "tcp"},
                                        "port": {"type": "integer", "minimum": 0, "maximum": 65535},
                                        "from": {"oneOf": [{"type": "string"}, _STR_LIST],
                                                 "description": ("CIDR(s), \"@sites\" for the CIDRs of all sites, or "
                                                                 "\"@sg:NAME\" for another security group of the same "
                                                                 "VPC (GroupName or Name tag; check only)")},
                                        "sg": {"type": "string",
                                               "description": ("only on this security group (GroupName or Name tag): "
                                                               "exact rules per group; check only")},
                                    },
                                },
                            },
                        },
                    },
                },
                "peering": {
                    "oneOf": [{"$ref": "#/$defs/peering"}, {"type": "array", "items": {"$ref": "#/$defs/peering"}}],
                },
                "isolated": {
                    "description": ("pairs of sites that must never reach each other: FAIL on any peering between "
                                    "them or any route toward the other's CIDR (a default route to the internet "
                                    "gateway or NAT doesn't count)"),
                    "oneOf": [{"$ref": "#/$defs/isolated"}, {"type": "array", "items": {"$ref": "#/$defs/isolated"}}],
                },
            },
        },
        "vms": {
            "type": "object",
            "description": ("groups of machines, checked by `cloudexpect vms`, and built by plan / apply / destroy "
                            "with build = true; the key is the group name. Found by the agreement's tags + `select`, "
                            "inside the site's VPC"),
            "additionalProperties": {
                "type": "object", "additionalProperties": False, "required": ["site", "count"],
                "properties": {
                    "site": {"type": "string", "description": "a site of [network.sites]"},
                    "count": {"type": "integer", "minimum": 0, "description": "running machines expected"},
                    "type": {"type": "string", "examples": ["t4g.small"], "description": "instance type"},
                    "image": {
                        "description": ("the image every machine must run; a machine from another (older) image is "
                                        "FAIL. With `name`, the newest matching AMI is expected"),
                        "oneOf": [
                            {"type": "string", "description": "AMI id"},
                            {"type": "object", "additionalProperties": False, "properties": {
                                "id": {"type": "string", "description": "ami-..."},
                                "name": {"type": "string", "description": "AMI name pattern, e.g. web-*"},
                                "owner": {"type": "string", "default": "self",
                                          "description": "with name: self, amazon, or an account id"},
                                "ssm": {"type": "string",
                                        "description": "SSM parameter holding the AMI id, e.g. /aws/service/..."},
                            }},
                        ],
                    },
                    "min_azs": {"type": "integer", "minimum": 0, "default": 1,
                                "description": "spread over at least this many AZs (2+ for zero-downtime updates)"},
                    "min_healthy": {"type": "integer", "minimum": 0,
                                    "description": "default count: running machines with both status checks ok"},
                    "imdsv2": {"type": "boolean", "default": True, "description": "metadata tokens required"},
                    "select": {"type": "object", "additionalProperties": {"type": "string"},
                               "description": "tags picking these machines out (default: Role = <group name>)"},
                    "build": {"type": "boolean", "default": False,
                              "description": ("plan / apply / destroy launch and remove these machines (needs type and "
                                              "image; in the site's subnets, spread over them, with the site's security "
                                              "group, IMDSv2, an encrypted gp3 root volume)")},
                    "public": {"enum": ["none", "auto", "elastic"], "default": "none",
                               "description": ("with build: no public address, AWS's (changes when stopped), or one "
                                               "Elastic IP per machine. Each public IPv4 costs USD 0.005/hour")},
                    "profile": {"type": "string", "description": "with build: an existing instance profile (IAM role) name"},
                    "disk_gb": {"type": "integer", "minimum": 1,
                                "description": "with build: root volume size in GiB (default: the image's)"},
                    "key": {"type": "string", "description": "with build: an existing EC2 key pair (default none: use SSM)"},
                    "probe": {
                        "type": "object", "additionalProperties": False,
                        "description": ("on each running machine, read-only through SSM, only with "
                                        "`cloudexpect vms --probe`: the commands are fixed, the file only names things"),
                        "properties": {
                            "packages": {"type": "object", "additionalProperties": {"type": "string"},
                                         "description": "package = version (deb, or rpm); * matches anything"},
                            "services": {**_STR_LIST, "description": "systemd units that must be active"},
                            "git": {"type": "array", "items": {
                                "type": "object", "additionalProperties": False, "required": ["path"],
                                "properties": {
                                    "path": {"type": "string", "description": "absolute path of the checkout"},
                                    "branch": {"type": "string"},
                                    "commit": {"type": "string", "description": "sha, 7 to 40 hex digits"},
                                    "clean": {"type": "boolean", "default": True, "description": "no local edits"},
                                }}},
                        },
                    },
                },
            },
        },
        "lb": {
            "type": "object",
            "description": ("load balancers, checked by `cloudexpect lb` (not built by apply); the key is a group name. "
                            "For zero-downtime updates: enough healthy targets in enough AZs to take one out"),
            "additionalProperties": {
                "type": "object", "additionalProperties": False, "required": ["site"],
                "properties": {
                    "site": {"type": "string", "description": "a site of [network.sites]: the load balancer is in its VPC"},
                    "name": {"type": "string", "description": "the load balancer's name in AWS (default: the key)"},
                    "type": {"enum": ["application", "network"]},
                    "scheme": {"enum": ["internet-facing", "internal"]},
                    "listeners": {"type": "array", "items": {"type": "integer"},
                                  "description": "exactly these listener ports; another one is FAIL"},
                    "vms": {"type": "string", "description": "a group of [vms.*]: each running machine must be a target"},
                    "target_group": {"type": "string", "description": "only this target group (default: all of the load balancer's)"},
                    "min_healthy": {"type": "integer", "minimum": 0,
                                    "description": "healthy targets needed (default: the vms group's count, else 1)"},
                    "min_azs": {"type": "integer", "minimum": 0, "default": 1,
                                "description": "the load balancer's AZs, and the healthy targets', at least this many"},
                },
            },
        },
        "health": {
            "type": "object",
            "description": ("service health over a recent window, checked by `cloudexpect health`: 5xx share, "
                            "slow answers, traffic. Run it from Jenkins or cron; `--interval` repeats it by hand"),
            "additionalProperties": {
                "type": "object", "additionalProperties": False,
                "properties": {
                    "window": {"type": "string", "default": "30m", "description": "look back this long: 30m, 1h, 90s"},
                    "lb": {"type": "string", "description": "a load balancer of [lb.*]: its CloudWatch metrics"},
                    "access_log": {"type": "object", "additionalProperties": False, "required": ["vms", "path"],
                                   "description": "the access log (combined format) on each machine, read through SSM",
                                   "properties": {"vms": {"type": "string"}, "path": {"type": "string"}}},
                    "max_5xx_percent": {"type": "number", "minimum": 0, "default": 1},
                    "max_p95_ms": {"type": "integer", "minimum": 1, "description": "lb only: 95th percentile response time"},
                    "min_requests": {"type": "integer", "minimum": 0, "default": 1,
                                     "description": "fewer requests in the window is WARN (no traffic?)"},
                },
            },
        },
        "http": {
            "type": "array",
            "description": ("checks from outside, run by `cloudexpect http` from where the users (or the deployment) "
                            "are: status, content, certificate, time. Redirects are not followed"),
            "items": {
                "type": "object", "additionalProperties": False, "required": ["url"],
                "properties": {
                    "name": {"type": "string"},
                    "url": {"type": "string", "examples": ["https://www.example.com/health"]},
                    "status": {"oneOf": [{"type": "integer"}, {"type": "array", "items": {"type": "integer"}}],
                               "default": 200, "description": "expected status code(s); anything else is FAIL"},
                    "contains": {"oneOf": [{"type": "string"}, _STR_LIST],
                                 "description": "text the body must contain, e.g. the version being rolled out"},
                    "not_contains": {"oneOf": [{"type": "string"}, _STR_LIST],
                                     "description": "text the body must not contain, e.g. an error page"},
                    "cert_days": {"type": "integer", "minimum": 0,
                                  "description": "https: FAIL when the certificate expires within this many days"},
                    "max_ms": {"type": "integer", "minimum": 1, "description": "FAIL when slower"},
                    "timeout": {"type": "number", "default": 10, "description": "seconds"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "ca": {"type": "string", "description": "CA file for a private certificate, relative to this file"},
                    "vms": {"type": "string",
                            "description": ("a group of [vms.*]: ask each running machine directly (its private IP), "
                                            "keeping the URL's Host and SNI. The gate of a rolling update")},
                },
            },
        },
        "permissions": {
            "type": "object",
            "description": "per policy set: what it may and may not do (checked offline by `lint -c`)",
            "additionalProperties": {
                "type": "object", "additionalProperties": False, "required": ["files"],
                "properties": {
                    "files": {"oneOf": [{"type": "string"}, _STR_LIST], "description": "relative to this file"},
                    "allow": _STR_LIST,
                    "deny": _STR_LIST,
                },
            },
        },
        "cost": {
            "type": "object", "additionalProperties": False,
            "description": ("`cloudexpect cost`: USD/month of everything carrying the agreement's tags (list prices; "
                            "FAIL above [target] max_monthly_usd) and, optionally, AWS Budgets"),
            "properties": {
                "budget": {"type": "string", "description": "AWS Budgets name to report, or \"*\" for every cost budget"},
                "warn_percent": {"type": "number", "exclusiveMinimum": 0, "maximum": 100, "default": 80,
                                 "description": "WARN when this share of a budget is spent"},
                "load_balancers": {"type": "boolean", "default": False,
                                   "description": "count load balancers too (needs elasticloadbalancing read); on with [lb.*]"},
            },
        },
        "lint": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "known_condition_keys": _STR_LIST,
                "ignore": {**_STR_LIST, "description": "\"CE105\" or \"CE105:<glob relative to this file>\""},
            },
        },
    },
    "$defs": {
        "peering": {
            "type": "object", "additionalProperties": False, "required": ["between"],
            "properties": {
                "between": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 2,
                            "description": "two site names"},
                "private_zone": {"type": "string", "description": "private DNS zone attached to both VPCs"},
            },
        },
        "isolated": {
            "type": "object", "additionalProperties": False, "required": ["between"],
            "properties": {
                "between": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 2,
                            "description": "two site names"},
            },
        },
    },
}


def _resolve(schema: dict) -> dict:
    if "$ref" in schema:
        return SCHEMA["$defs"][schema["$ref"].split("/")[-1]]
    return schema


def _fits(data, schema: dict) -> bool:
    t = schema.get("type")
    return {"object": isinstance(data, dict), "array": isinstance(data, list),
            "string": isinstance(data, str)}.get(t, True)


def unknown_keys(data, schema: dict | None = None, path: str = "") -> list[tuple[str, list[str]]]:
    """Keys in `data` that the schema doesn't define: [(dotted path, keys allowed there)].

    A small walk over the parts of JSON Schema used above (objects, additionalProperties, items, oneOf,
    $ref), so the parser needs no jsonschema dependency. Values are checked by the parser itself.
    """
    schema = _resolve(SCHEMA if schema is None else schema)
    if "oneOf" in schema:
        fitting = [alt for alt in map(_resolve, schema["oneOf"]) if _fits(data, alt)]
        if not fitting:
            return []          # a value of the wrong type: the parser reports it
        options = [unknown_keys(data, alt, path) for alt in fitting]
        return [] if any(not o for o in options) else min(options, key=len)
    found: list[tuple[str, list[str]]] = []
    if isinstance(data, dict) and schema.get("type") == "object":
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties")
        for k, v in data.items():
            where = f"{path}.{k}" if path else k
            if k in props:
                found += unknown_keys(v, props[k], where)
            elif isinstance(extra, dict):
                found += unknown_keys(v, extra, where)
            elif extra is False:
                found.append((where, sorted(props)))
    elif isinstance(data, list) and isinstance(schema.get("items"), dict):
        for i, v in enumerate(data):
            found += unknown_keys(v, schema["items"], f"{path}[{i}]")
    return found
