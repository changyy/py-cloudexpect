import re
import shutil
import subprocess

import pytest

from cloudexpect.cli import main
from cloudexpect.config import parse
from cloudexpect.export.terraform import render
from agreements import AGREEMENT, TWO_SITES
import tomllib


def resources(hcl):
    return re.findall(r'^resource "([a-z0-9_]+)" "([a-z0-9_]+)"', hcl, re.M)


def test_two_sites_render_every_resource_apply_would_build():
    hcl = render(parse(tomllib.loads(TWO_SITES)))
    kinds = [k for k, _ in resources(hcl)]
    assert kinds.count("aws_vpc") == 2 and kinds.count("aws_subnet") == 4
    assert kinds.count("aws_internet_gateway") == 2 and kinds.count("aws_route_table_association") == 4
    assert kinds.count("aws_vpc_security_group_ingress_rule") == 8                  # 2 protocols x 2 CIDRs x 2 sites
    assert kinds.count("aws_vpc_peering_connection") == 1 and kinds.count("aws_vpc_peering_connection_accepter") == 1
    assert kinds.count("aws_route") == 4                                           # 2 to the internet, 2 via peering
    assert kinds.count("aws_route53_zone") == 1 and kinds.count("aws_route53_zone_association") == 1
    assert 'ManagedBy = "terraform"' in hcl and 'allowed_account_ids = ["111111111111"]' in hcl
    assert 'from_port         = 8\n  to_port           = -1' in hcl                  # ping
    assert len(set(resources(hcl))) == len(resources(hcl))                         # unique addresses


def test_export_command_writes_and_refuses_to_overwrite(tmp_path):
    cfg = tmp_path / "e.toml"
    cfg.write_text(AGREEMENT.replace("[target]", "[target]\nexpires = 2099-01-01"))
    out = tmp_path / "tf"
    assert main(["export", "terraform", "-c", str(cfg), "--out", str(out)]) == 0
    assert 'ExpiresAt = "2099-01-01"' in (out / "main.tf").read_text()
    assert main(["export", "terraform", "-c", str(cfg), "--out", str(out)]) == 2
    assert main(["export", "terraform", "-c", str(cfg), "--out", str(out), "--force"]) == 0


@pytest.mark.needs_terraform
@pytest.mark.skipif(not shutil.which("terraform"), reason="terraform not installed")
def test_terraform_validates_it(tmp_path):                      # pragma: no cover - needs terraform
    (tmp_path / "main.tf").write_text(render(parse(tomllib.loads(TWO_SITES))))
    for cmd in (["terraform", "fmt", "-check"], ["terraform", "init", "-backend=false"], ["terraform", "validate"]):
        assert subprocess.run(cmd, cwd=tmp_path, capture_output=True).returncode == 0, cmd
