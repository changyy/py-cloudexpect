"""`cloudexpect vms --probe`: the script in a real shell (real git, stand-in dpkg-query / rpm / systemctl),
the comparison, and the SSM round trip through the fake cloud."""
import os
import shutil
import subprocess
from argparse import Namespace

import pytest

from cloudexpect.build import network as build
from cloudexpect.checks import probe
from cloudexpect.cli import cmd_apply, cmd_plan, cmd_vms
from cloudexpect.config import ConfigError, GitCheckout, Probe, parse
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import Cloud

SH = shutil.which("sh")


def stub(d, name, body):
    f = d / name
    f.write_text("#!" + SH + "\n" + body)
    f.chmod(0o755)


@pytest.fixture
def box(tmp_path):
    """A PATH with only stand-ins and the few real tools the script uses (git, wc, tr)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("git", "wc", "tr"):
        os.symlink(shutil.which(tool), bin_ / tool)
    stub(bin_, "systemctl", 'case "$2" in nginx) echo active ;; *) echo inactive; exit 3 ;; esac\n')
    repo = tmp_path / "app"
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, env=env)
    (repo / "index.html").write_text("v1\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "v1"], check=True, env=env)
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, env=env).stdout.strip()
    return bin_, repo, sha, tmp_path


def run_script(box, p):
    bin_, _, _, home = box
    out = subprocess.run([SH, "-c", probe.script(p)], capture_output=True, text=True,
                         env={"PATH": str(bin_), "HOME": str(home)})
    return probe.parse(out.stdout)


def test_script_reads_dpkg_services_and_git(box):
    bin_, repo, sha, _ = box
    stub(bin_, "dpkg-query", 'case "$3" in nginx) printf "install ok installed 1:1.24.0-2ubuntu7" ;; *) exit 1 ;; esac\n')
    p = Probe({"nginx": "1.24*", "php8.4-fpm": "8.4*"}, ["nginx", "php8.4-fpm"],
              [GitCheckout(str(repo), "main", sha[:7]), GitCheckout(str(repo / "nope"))])
    got = run_script(box, p)
    assert got["pkg"] == {"nginx": "1:1.24.0-2ubuntu7", "php8.4-fpm": "-"}
    assert got["svc"] == {"nginx": "active", "php8.4-fpm": "inactive"}
    assert got["git"][str(repo)] == ("main", sha, 0) and got["git"][str(repo / "nope")] == "-"
    bad = probe.compare(p, got)
    assert bad["package"] == ["php8.4-fpm: not installed, agreed 8.4*"]     # the epoch "1:" is ignored for "1.24*"
    assert bad["service"] == ["php8.4-fpm is inactive"]
    assert bad["git"] == [f"{repo / 'nope'}: not a git checkout"]


def test_script_reads_rpm_without_dpkg(box):
    bin_, *_ = box
    stub(bin_, "rpm", 'case "$*" in *python3*) [ "$2" = --qf ] && printf "3.9.23-1.amzn2023" ; exit 0 ;; *) exit 1 ;; esac\n')
    got = run_script(box, Probe({"python3": "3.9*", "nginx": "*"}))
    assert got["pkg"] == {"python3": "3.9.23-1.amzn2023", "nginx": "-"}


def test_a_hand_edited_checkout_is_seen(box):
    _, repo, sha, _ = box
    (repo / "index.html").write_text("edited by hand\n")
    p = Probe(git=[GitCheckout(str(repo), "main", sha)])
    assert probe.compare(p, run_script(box, p))["git"] == [f"{repo} has 1 local edit(s) (git status --porcelain)"]
    p = Probe(git=[GitCheckout(str(repo), "main", sha, clean=False)])
    assert probe.compare(p, run_script(box, p))["git"] == []


def test_script_without_any_tool_says_unknown(tmp_path):
    out = subprocess.run([SH, "-c", probe.script(Probe({"nginx": "1*"}, [], [GitCheckout("/srv/app")]))],
                         capture_output=True, text=True, env={"PATH": str(tmp_path)})
    bad = probe.compare(Probe({"nginx": "1*"}, [], [GitCheckout("/srv/app")]), probe.parse(out.stdout))
    assert bad["package"] == ["nginx: could not read (no dpkg-query or rpm?)"] and "no git" in bad["git"][0]


def test_names_are_quoted_in_the_script():
    s = probe.script(Probe({"lib+x": "1"}, ["getty@tty1"], [GitCheckout("/srv/my app")]))
    assert "pkg lib+x" in s and "svc getty@tty1" in s and "gitc '/srv/my app'" in s


def test_wrong_branch_and_commit():
    p = Probe(git=[GitCheckout("/srv/app", "main", "abc1234")])
    bad = probe.compare(p, {"pkg": {}, "svc": {}, "git": {"/srv/app": ("hotfix", "def5678" + "0" * 33, 0)}})["git"]
    assert bad == ["/srv/app on hotfix, agreed main", "/srv/app at def567800000, agreed abc1234"]


# --- through SSM, with the fake cloud

PROBED = '''
[vms.web]
site = "a"
count = 2

[vms.web.probe]
packages = { my-app = "2.3.1" }
services = ["nginx"]
git = [ { path = "/srv/app", branch = "main", commit = "abc1234" } ]
'''
TAGS = {"Project": "demo", "Env": "lab", "Role": "web"}
GOOD = {"pkg": {"my-app": "2.3.1"}, "svc": {"nginx": "active"}, "git": {"/srv/app": ("main", "abc1234" + "f" * 33, 0)}}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(build, "SLEEP", lambda s: None)
    monkeypatch.setattr(probe, "SLEEP", lambda s: None)


@pytest.fixture
def lab(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + PROBED)
    cloud, out = Cloud(), tmp_path / "plan.json"
    cmd_plan(Namespace(config=str(cfg), profile=None, out=str(out), json=False), clients=cloud)
    cmd_apply(Namespace(plan=str(out), profile=None, yes=True, json=False), clients=cloud)
    r = cloud.regions["r-a"]
    vpc = next(iter(r.vpcs))
    m1, m2 = r.launch(vpc, "a", "ami-1", tags=TAGS), r.launch(vpc, "b", "ami-1", tags=TAGS)
    for m in (m1, m2):
        r.instances[m]["_probe"] = {k: dict(v) for k, v in GOOD.items()}
    return cfg, cloud, r, m1, m2


def vms(cfg, cloud, probe_=True):
    return cmd_vms(Namespace(config=str(cfg), profile=None, json=False, probe=probe_), clients=cloud)


def probed(rep, kind):
    return [(r.status, r.where) for r in rep.results if r.check == f"probe.{kind}"]


def test_as_agreed_on_every_machine(lab):
    cfg, cloud, r, m1, m2 = lab
    rep = vms(cfg, cloud)
    assert rep.exit_code == 0, rep.results
    assert {s for s, _ in probed(rep, "package") + probed(rep, "service") + probed(rep, "git")} == {Status.PASS}
    assert len(probed(rep, "package")) == 2
    doc, sent = cloud.ssm.sent[0]
    assert doc == "AWS-RunShellScript" and "pkg my-app" in sent and "gitc /srv/app" in sent


def test_without_probe_nothing_is_sent(lab):
    cfg, cloud, *_ = lab
    rep = vms(cfg, cloud, probe_=False)
    assert cloud.ssm.sent == [] and not probed(rep, "package")


def test_a_machine_the_deploy_missed_fails_and_only_that_one(lab):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m2]["_probe"]["pkg"]["my-app"] = "2.3.0"
    rep = vms(cfg, cloud)
    fails = [w for s, w in probed(rep, "package") if s == Status.FAIL]
    assert rep.exit_code == 1 and len(fails) == 1 and m2 in fails[0]
    assert "my-app 2.3.0, agreed 2.3.1" in next(x.hint for x in rep.results if x.status == Status.FAIL)


def test_a_stopped_service_and_a_hand_edit_fail(lab):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m1]["_probe"]["svc"]["nginx"] = "inactive"
    r.instances[m1]["_probe"]["git"]["/srv/app"] = ("main", "abc1234" + "f" * 33, 3)
    rep = vms(cfg, cloud)
    assert (Status.FAIL, f"probe web on {m1}") in probed(rep, "service")
    assert (Status.FAIL, f"probe web on {m1}") in probed(rep, "git")


def test_a_machine_without_ssm_is_error(lab):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m2]["_managed"] = False
    rep = vms(cfg, cloud)
    assert rep.exit_code == 2 and any(x.check == "probe.ssm" and x.status == Status.ERROR for x in rep.results)


def test_a_failed_probe_is_error(lab):
    cfg, cloud, r, m1, m2 = lab
    r.instances[m1]["_status"] = "Failed"
    rep = vms(cfg, cloud)
    assert [x.where for x in rep.results if x.check == "probe.ssm"] == [f"probe web on {m1}"]
    assert len(probed(rep, "package")) == 1


def test_no_answer_in_time_is_error(lab, monkeypatch):
    cfg, cloud, *_ = lab
    monkeypatch.setattr(probe, "WAIT_SECONDS", -1)
    rep = vms(cfg, cloud)
    assert rep.exit_code == 2 and sum(x.check == "probe.ssm" for x in rep.results) == 2


def test_probe_flag_without_probe_config_is_error(tmp_path):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + '[vms.web]\nsite = "a"\ncount = 1\n')
    assert vms(cfg, Cloud()).exit_code == 2


@pytest.mark.parametrize("bad,says", [
    ({"packages": {"nginx; rm -rf /": "1"}}, "plain package"),
    ({"packages": {"nginx": "1.0 && reboot"}}, "plain package"),
    ({"services": ["nginx$(id)"]}, "plain service"),
    ({"git": [{"path": "srv/app"}]}, "absolute plain path"),
    ({"git": [{"path": "/srv/../etc"}]}, "absolute plain path"),
    ({"git": [{"path": "/srv/app", "commit": "main"}]}, "sha"),
    ({"git": [{"path": "/srv/app", "branch": "a b"}]}, "branch"),
    ({}, "names nothing"),
    ({"packages": ["nginx"]}, "table"),
])
def test_unsafe_or_empty_probes_are_refused(bad, says):
    raw = {"network": {"sites": {"a": {"region": "r-a", "cidr": "10.0.0.0/16"}}},
           "vms": {"web": {"site": "a", "count": 1, "probe": bad}}}
    with pytest.raises(ConfigError, match=says):
        parse(raw)
