"""What an agent needs to start: the schema, an example to begin with, the agreement in reports."""
import json
import tomllib

import pytest
from pathlib import Path

from cloudexpect.cli import EXAMPLES, main
from cloudexpect.config import parse
from cloudexpect.result import Report, Status
from cloudexpect.schema import SCHEMA, unknown_keys

ROOT = Path(__file__).parent.parent


def test_schema_is_json_and_knows_every_key_of_the_examples():
    json.dumps(SCHEMA)
    for f in [*EXAMPLES.glob("*.toml"), ROOT / "examples" / "expect.toml"]:
        raw = tomllib.loads(f.read_text())
        assert unknown_keys(raw) == [], f.name
        parse(raw, f)                                   # and the parser accepts it


def test_schema_finds_an_unknown_key():
    assert unknown_keys({"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16", "subnet": 2}}}}) == [
        ("network.sites.a.subnet", ["cidr", "ingress", "internet_gateway", "region", "subnets"])]


@pytest.mark.parametrize("raw, says", [
    ({"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16", "subnet": 2}}}},
     "unknown key 'network.sites.a.subnet' (did you mean 'subnets'?)"),
    ({"taget": {"account": "111111111111"}}, "unknown key 'taget' (did you mean 'target'?)"),
    ({"network": {"sites": {"a": {"region": "r", "cidr": "10.0.0.0/16",
                                  "ingress": [{"proto": "tcp", "porrt": 22, "from": "10.0.0.0/8"}]}}}},
     "unknown key 'network.sites.a.ingress[0].porrt' (did you mean 'port'?)"),
    ({"network": {"peering": {"between": ["a", "b"], "zone": "x"}}}, "unknown key 'network.peering.zone'"),
    ({"network": {"peering": [{"between": ["a", "b"], "zone": "x"}]}}, "unknown key 'network.peering[0].zone'"),
    ({"agreement": {"sumary": "typo"}}, "did you mean 'summary'?"),
    ({"lint": {"ignores": ["CE105"]}}, "did you mean 'ignore'?"),
])
def test_typos_are_refused_with_a_suggestion(raw, says):
    from cloudexpect.config import ConfigError
    with pytest.raises(ConfigError) as e:
        parse(raw)
    assert says in str(e.value) and "cloudexpect schema" in str(e.value)


def test_cli_typo_is_could_not_check(tmp_path, capsys):
    f = tmp_path / "expect.toml"
    f.write_text('[network.sites.a]\nregion = "r"\ncidr = "10.0.0.0/16"\nsubnet = 2\n')
    assert main(["lint", "-c", str(f)]) == 2
    assert "did you mean 'subnets'?" in capsys.readouterr().out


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


def test_identical_results_are_merged(capsys):
    rep = Report()
    for _ in range(3):
        rep.add(Status.ERROR, "aws.denied", "same", "hint", "here")
    rep.render()
    assert len(rep.results) == 1 and "(×3)" in capsys.readouterr().out


def test_init_agent_claude_writes_a_skill_and_keeps_an_existing_expect(tmp_path, capsys):
    out = tmp_path / "infra.toml"
    out.write_text("# mine\n")
    assert main(["init", "--out", str(out), "--agent", "claude"]) == 0
    assert out.read_text() == "# mine\n"                                   # kept
    skill = (tmp_path / ".claude/skills/cloudexpect/SKILL.md").read_text()
    assert skill.startswith("---\nname: cloudexpect\ndescription: ")
    assert "infra.toml" in skill and "{expect}" not in skill
    assert "Drift is never fixed silently" in skill and "--yes" in skill
    assert "## Building" in skill and "Wait for the user's explicit yes" in skill and "plan.json" in skill
    skill_path = tmp_path / ".claude/skills/cloudexpect/SKILL.md"
    skill_path.write_text("edited")
    main(["init", "--out", str(out), "--agent", "claude"])
    assert skill_path.read_text() == "edited"                             # not overwritten without --force
    assert "kept" in capsys.readouterr().out


def test_init_agents_md_adds_one_section_and_replaces_it_with_force(tmp_path):
    out = tmp_path / "expect.toml"
    agents = tmp_path / "AGENTS.md"
    agents.write_text("# Project rules\n\nBe nice.\n")
    assert main(["init", "--out", str(out), "--agent", "agents-md"]) == 0
    main(["init", "--out", str(out), "--agent", "agents-md"])                # again: not added twice
    text = agents.read_text()
    assert text.startswith("# Project rules\n\nBe nice.\n") and text.count("<!-- cloudexpect:start -->") == 1
    agents.write_text(text.replace("Working with cloudexpect", "OLD") + "\n# After\n")
    main(["init", "--out", str(out), "--agent", "agents-md", "--force"])
    text = agents.read_text()
    assert "OLD" not in text and "Working with cloudexpect" in text and text.rstrip().endswith("# After")
    assert text.count("<!-- cloudexpect:start -->") == 1


def test_init_agent_all(tmp_path):
    assert main(["init", "--out", str(tmp_path / "expect.toml"), "--agent", "all"]) == 0
    assert (tmp_path / ".claude/skills/cloudexpect/SKILL.md").exists() and (tmp_path / "AGENTS.md").exists()


def test_junit_maps_every_status(tmp_path):
    import xml.etree.ElementTree as ET
    rep = Report(agreement={"summary": "two sites"})
    rep.add(Status.PASS, "network.vpc", "VPC ok", where="site a (r-a)")
    rep.add(Status.WARN, "agreement.expired", "expired", "extend it", "identity")
    rep.add(Status.TODO, "network.vpc", "no VPC", where="site b (r-b)")
    rep.add(Status.FAIL, "network.sg.extra", "admits more", "tcp 22 from 0.0.0.0/0", "site a (r-a)")
    rep.add(Status.ERROR, "aws.denied", "refused", "add it", "peering a <-> b")
    ts = ET.fromstring(rep.to_junit("cloudexpect.network"))
    assert (ts.get("tests"), ts.get("failures"), ts.get("errors"), ts.get("skipped")) == ("5", "1", "1", "1")
    cases = ts.findall("testcase")
    assert cases[0].get("classname") == "cloudexpect.network.site_a_r_a" and cases[0].find("failure") is None and cases[1].find("system-out").text.startswith("WARN expired")
    assert cases[2].find("skipped") is not None
    assert cases[3].find("failure").text == "tcp 22 from 0.0.0.0/0"
    assert cases[4].find("error") is not None and cases[4].get("classname") == "cloudexpect.network.peering_a_b"
    assert ts.find("properties/property").get("value") == "two sites"


def test_junit_flag_writes_the_file(tmp_path):
    import xml.etree.ElementTree as ET
    out = tmp_path / "report.xml"
    assert main(["lint", str(ROOT / "tests/fixtures/null-and.json"), "--junit", str(out)]) == 1
    ts = ET.parse(out).getroot()
    assert ts.get("name") == "cloudexpect.lint" and ts.get("failures") == "1"


def test_signed_out_says_the_exact_login_command(tmp_path, capsys, monkeypatch):
    from cloudexpect import cli
    from cloudexpect.result import Report, Status

    def signed_out(args):
        rep = Report()
        rep.add(Status.ERROR, "aws.sign-in", "not signed in: Token has expired", "Sign in", "identity")
        return rep
    cfg = tmp_path / "expect.toml"
    cfg.write_text('[network.sites.a]\nregion = "r-a"\ncidr = "10.0.0.0/16"\n')
    monkeypatch.setattr(cli, "cmd_network", signed_out)
    assert cli.main(["network", "-c", str(cfg), "--profile", "lab-ro"]) == 2
    assert "Run: aws sso login --profile lab-ro" in capsys.readouterr().out


def test_perms_sign_in_hint_uses_the_as_profile():
    from cloudexpect.cli import _sign_in_hints
    from cloudexpect.result import Report, Status
    rep = Report()
    rep.add(Status.ERROR, "aws.sign-in", "not signed in", "", "permissions.readonly as lab-ro")
    _sign_in_hints(rep, None)
    assert "aws sso login --profile lab-ro" in rep.results[0].hint


@pytest.mark.parametrize("provider,planned", [("gcp", True), ("cloudflare", True), ("someother", False)])
def test_providers_not_implemented_are_refused_and_planned_ones_point_to_the_guide(provider, planned):
    from cloudexpect.config import ConfigError, parse
    with pytest.raises(ConfigError) as e:
        parse({"target": {"provider": provider}})
    assert "not implemented yet" in str(e.value) and ("PROVIDERS.md" in str(e.value)) == planned
