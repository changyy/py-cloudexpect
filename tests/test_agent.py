"""What an agent needs to start: the schema, an example to begin with, the agreement in reports."""
import json
import tomllib
from pathlib import Path

from cloudexpect.cli import EXAMPLES, main
from cloudexpect.config import parse
from cloudexpect.result import Report, Status
from cloudexpect.schema import SCHEMA

ROOT = Path(__file__).parent.parent


def keys_allowed(schema: dict, data, path="") -> list[str]:
    """Keys in data that the schema doesn't know (a small walk; no jsonschema dependency)."""
    bad = []
    if isinstance(data, dict) and schema.get("type") == "object":
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties")
        for k, v in data.items():
            if k in props:
                bad += keys_allowed(props[k], v, f"{path}.{k}")
            elif isinstance(extra, dict):
                bad += keys_allowed(extra, v, f"{path}.{k}")
            elif extra is False:
                bad.append(f"{path}.{k}")
    if isinstance(data, list) and isinstance(schema.get("items"), dict):
        for i, v in enumerate(data):
            bad += keys_allowed(schema["items"], v, f"{path}[{i}]")
    if "oneOf" in schema:
        for alt in schema["oneOf"]:
            alt = SCHEMA["$defs"][alt["$ref"].split("/")[-1]] if "$ref" in alt else alt
            if not keys_allowed(alt, data, path):
                return []
        return [path]
    return bad


def test_schema_is_json_and_knows_every_key_of_the_examples():
    json.dumps(SCHEMA)
    for f in [*EXAMPLES.glob("*.toml"), ROOT / "examples" / "expect.toml"]:
        raw = tomllib.loads(f.read_text())
        assert keys_allowed(SCHEMA, raw) == [], f.name
        parse(raw, f)                                   # and the parser accepts it


def test_schema_rejects_an_unknown_key():
    assert keys_allowed(SCHEMA, {"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16", "subnet": 2}}}})


def test_schema_command(capsys):
    assert main(["schema"]) == 0
    assert json.loads(capsys.readouterr().out)["title"].startswith("cloudexpect")


def test_init_writes_an_example_and_refuses_to_overwrite(tmp_path, capsys):
    out = tmp_path / "expect.toml"
    assert main(["init", "--out", str(out)]) == 0
    assert parse(tomllib.loads(out.read_text())).agreement["summary"]
    assert main(["init", "--out", str(out)]) == 2
    assert main(["init", "--out", str(out), "--force"]) == 0
    assert main(["init", "--example", "nope", "--out", str(tmp_path / "x.toml")]) == 2
    assert main(["init", "--list"]) == 0 and "two-region-peering" in capsys.readouterr().out


def test_agreement_in_reports(capsys):
    cfg = parse({"agreement": {"summary": "two sites", "agreed_by": ["Pat", "agent"], "date": "2026-01-01"}})
    rep = Report(agreement=cfg.agreement)
    rep.add(Status.PASS, "x", "fine")
    rep.render()
    assert "Agreement: two sites (agreed by Pat, agent on 2026-01-01)" in capsys.readouterr().out
    data = json.loads(rep.to_json())
    assert data["format"] == 1 and data["agreement"]["summary"] == "two sites"


def test_unknown_agreement_key_is_rejected():
    import pytest
    from cloudexpect.config import ConfigError
    with pytest.raises(ConfigError):
        parse({"agreement": {"sumary": "typo"}})


def test_identical_results_are_merged(capsys):
    rep = Report()
    for _ in range(3):
        rep.add(Status.ERROR, "aws.denied", "same", "hint", "here")
    rep.render()
    assert len(rep.results) == 1 and "(×3)" in capsys.readouterr().out
