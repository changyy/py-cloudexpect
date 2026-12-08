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
                                                 "description": "CIDR(s), or \"@sites\" for the CIDRs of all sites"},
                                    },
                                },
                            },
                        },
                    },
                },
                "peering": {
                    "oneOf": [{"$ref": "#/$defs/peering"}, {"type": "array", "items": {"$ref": "#/$defs/peering"}}],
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
    },
}
