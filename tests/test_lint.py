from pathlib import Path

from cloudexpect.cli import main
from cloudexpect.config import parse
from cloudexpect.policy.lint import check_expectations, evaluate, lint_statements, load_statements
from cloudexpect.result import Status

FX = Path(__file__).parent / "fixtures"


def lint(name, **kw):
    stmts, errors = load_statements(FX / name)
    return errors + lint_statements(stmts, **kw)


def ids(results, status=None):
    return [r.check for r in results if status is None or r.status is status]


def test_nonexistent_condition_key_fails_with_dry_run_explanation():
    res = lint("dryrun-key.json")
    assert ids(res, Status.FAIL) == ["CE101"]
    assert "exactly like the real call" in res[0].hint


def test_known_key_option_accepts_a_new_key():
    assert ids(lint("dryrun-key.json", known_keys=["ec2:DryRun"])) == []


def test_several_null_keys_in_one_block_are_anded():
    res = lint("null-and.json")
    assert ids(res, Status.FAIL) == ["CE102"]
    assert "ALL" in res[0].message


def test_region_deny_without_exemption_warns_about_global_services():
    res = lint("region-deny.json")
    assert ids(res, Status.WARN) == ["CE104"]
    assert "iam:GetRole" in res[0].message


def test_good_scp_has_no_findings():
    assert lint("good-scp.json") == []


def test_broken_json_is_reported():
    assert ids(lint("broken.json"), Status.FAIL) == ["CE001"]


def test_malformed_action(tmp_path):
    p = tmp_path / "p.json"
    p.write_text('{"Statement": [{"Effect": "Allow", "Action": "ec2 DescribeVpcs", "Resource": "*"}]}')
    assert ids(lint_statements(load_statements(p)[0]), Status.FAIL) == ["CE103"]


def test_listed_describe_actions_miss_what_terraform_needs():
    """The lesson: a read-only set that lists actions one by one breaks on the first plan of an existing VPC."""
    stmts, _ = load_statements(FX / "readonly-listed.json")
    ok, why = evaluate(stmts, "ec2:DescribeVpcAttribute")
    assert not ok and "no Allow" in why
    ok, why = evaluate(stmts, "ec2:DescribeVpcs")
    assert ok and "with conditions" in why          # conditional deny (IP limit) is not counted


def test_expectations_on_wildcard_policy():
    stmts, _ = load_statements(FX / "readonly-wildcard.json")
    res = check_expectations("ro", stmts, allow=["ec2:DescribeVpcAttribute", "ec2:describevolumes"],
                             deny=["ec2:CreateVpc", "ec2:RunInstances", "s3:CreateBucket"])
    assert [r.status for r in res] == [Status.PASS] * 5


def test_expectation_failures_have_ids():
    stmts, _ = load_statements(FX / "readonly-wildcard.json")
    res = check_expectations("ro", stmts, allow=["ssm:GetParameter"], deny=["ec2:DescribeVpcs"])
    assert ids(res, Status.FAIL) == ["CE201", "CE202"]


def test_not_action_matching():
    stmts, _ = load_statements(FX / "good-scp.json")
    assert stmts[0].matches("ec2:RunInstances") and not stmts[0].matches("iam:GetRole")


def test_cli_exit_codes_and_config(tmp_path, capsys):
    assert main(["lint", str(FX / "good-scp.json")]) == 0
    assert main(["lint", str(FX / "null-and.json")]) == 1
    cfg = tmp_path / "expect.toml"
    cfg.write_text(f'[permissions.ro]\nfiles = ["{FX / "readonly-listed.json"}"]\n'
                   'allow = ["ec2:DescribeVpcAttribute"]\ndeny = ["ec2:CreateVpc"]\n')
    assert main(["lint", "-c", str(cfg), "--json"]) == 1
    out = capsys.readouterr().out
    assert '"CE201"' in out


def test_config_expands_sites_in_ingress():
    cfg = parse({"network": {"sites": {
        "a": {"region": "r1", "cidr": "10.1.0.0/16", "ingress": [{"proto": "icmp", "from": "@sites"}]},
        "b": {"region": "r2", "cidr": "10.2.0.0/16"}}}})
    assert cfg.sites["a"].ingress[0].sources == ["10.1.0.0/16", "10.2.0.0/16"]


def test_each_file_once_and_ignore_by_rule_and_glob(tmp_path, capsys, monkeypatch):
    pol = tmp_path / "policies"
    pol.mkdir()
    (pol / "full-access.json").write_text('{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}')
    (pol / "deny.json").write_text('{"Statement": [{"Sid": "D", "Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "*"}]}')
    cfg = tmp_path / "conf" / "expect.toml"
    cfg.parent.mkdir()
    cfg.write_text('[permissions.a]\nfiles = ["../policies/deny.json", "../policies/full-access.json"]\n'
                   'deny = ["ec2:RunInstances"]\n'
                   '[permissions.b]\nfiles = ["../policies/full-access.json"]\nallow = ["ec2:DescribeVpcs"]\n')
    monkeypatch.chdir(tmp_path)
    assert main(["lint", "-c", str(cfg)]) == 0                       # CE105 is a WARN
    out = capsys.readouterr().out
    assert out.count("== policies/full-access.json") == 1            # once, and without "../"
    assert "CE105" not in out and "allows every action" in out
    cfg.write_text(cfg.read_text() + '[lint]\nignore = ["CE105:../policies/full-*.json"]\n')
    main(["lint", "-c", str(cfg)])
    assert "allows every action" not in capsys.readouterr().out
    main(["lint", str(pol / "full-access.json"), "--ignore", "CE105"])
    assert "allows every action" not in capsys.readouterr().out


def test_lint_with_a_file_without_permissions_has_nothing_to_do(tmp_path, capsys):
    """Found by an agent evaluation: `lint -c` on a network-only file used to end in ERROR (exit 2)."""
    cfg = tmp_path / "expect.toml"
    cfg.write_text('[network.sites.a]\nregion = "r"\ncidr = "10.0.0.0/16"\n')
    assert main(["lint", "-c", str(cfg)]) == 0
    assert "nothing to lint" in capsys.readouterr().out
    assert main(["lint"]) == 2                              # no file and no config: still a usage error
