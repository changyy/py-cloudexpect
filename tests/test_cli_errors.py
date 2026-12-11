"""Sign-in problems raised before any check runs end as an ERROR (exit 2), never as a crash."""
import pytest

from cloudexpect import aws, cli


class ProfileNotFound(Exception):       # named like botocore's, which classify() goes by
    pass


class NoCredentialsError(Exception):
    pass


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "expect.toml"
    p.write_text('[target]\nregions = ["r-1"]\ntags = { Project = "demo" }\n')
    return str(p)


def raising(exc):
    def factory(profile=None):
        def make(service, region):
            raise exc
        return make
    return factory


def test_missing_profile_is_an_error_with_a_hint(monkeypatch, capsys, cfg):
    monkeypatch.setattr(aws, "boto3_factory", raising(ProfileNotFound("The config profile (nope) could not be found")))
    assert cli.main(["cost", "-c", cfg, "--profile", "nope"]) == 2
    out = capsys.readouterr().out
    assert "no such AWS profile" in out and "aws configure list-profiles" in out


def test_missing_credentials_is_a_sign_in_error(monkeypatch, capsys, cfg):
    monkeypatch.setattr(aws, "boto3_factory", raising(NoCredentialsError("Unable to locate credentials")))
    assert cli.main(["cost", "-c", cfg, "--profile", "p"]) == 2
    assert "aws sso login --profile p" in capsys.readouterr().out


def test_other_errors_are_not_hidden(monkeypatch, cfg):
    monkeypatch.setattr(aws, "boto3_factory", raising(ZeroDivisionError("bug")))
    with pytest.raises(ZeroDivisionError):
        cli.main(["cost", "-c", cfg])


def test_no_profile_at_all_lists_the_profiles(monkeypatch, capsys, cfg):
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.setattr(cli, "_profiles", lambda: ["lab-read", "prod-read"])
    monkeypatch.setattr(aws, "boto3_factory", raising(NoCredentialsError("Unable to locate credentials")))
    assert cli.main(["cost", "-c", cfg]) == 2
    out = capsys.readouterr().out
    assert "2 profile(s) in ~/.aws/config: lab-read, prod-read" in out and "--profile NAME" in out


def test_no_profiles_at_all_says_how_to_make_one(monkeypatch, capsys, cfg):
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", "/elsewhere/config")
    monkeypatch.setattr(cli, "_profiles", lambda: [])
    monkeypatch.setattr(aws, "boto3_factory", raising(NoCredentialsError("Unable to locate credentials")))
    assert cli.main(["cost", "-c", cfg]) == 2
    out = capsys.readouterr().out
    assert "/elsewhere/config has none" in out and "aws configure sso" in out


# ---- which profiles exist, in the help ----

def test_profile_names_from_both_files(monkeypatch, tmp_path):
    config, creds = tmp_path / "config", tmp_path / "credentials"
    config.write_text("[default]\nregion = r-a\n[profile lab-read]\nsso_session = s\n[sso-session s]\nsso_region = r-a\n"
                      "[services x]\n")
    creds.write_text("[ci-keys]\naws_access_key_id = x\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    assert aws.profile_names() == ["ci-keys", "default", "lab-read"]       # not the sso-session / services


def test_help_and_no_command_show_the_profiles(monkeypatch, capsys, tmp_path):
    config = tmp_path / "config"
    config.write_text("[profile lab-read]\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_PROFILE", "lab-read")
    assert cli.main([]) == 2
    out = capsys.readouterr().out
    assert f"AWS profiles (for --profile), from {config}" in out and "  lab-read\n" in out
    assert "AWS_PROFILE: lab-read" in out
    from cloudexpect import __version__
    assert f"cloudexpect {__version__}:" in out                            # which build this is
    with pytest.raises(SystemExit):
        cli.main(["cost", "-h"])
    assert "AWS profiles" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["schema", "-h"])                                         # no AWS: no profiles section
    assert "AWS profiles" not in capsys.readouterr().out


def test_no_profiles_says_how_to_make_one(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    text = aws.profiles_help()
    assert "(none yet: make one, below)" in text and "aws configure sso" in text and "http" not in text.split("URL:")[0]


@pytest.mark.parametrize("argv", [["--profile", "lab-read", "cost"], ["cost", "--profile", "lab-read"],
                                  ["--profile", "lab-read", "cost", "--profile", "lab-read"]])
def test_profile_before_or_after_the_command(monkeypatch, argv):
    seen = {}
    monkeypatch.setattr(cli, "cmd_cost", lambda args: seen.update(profile=args.profile) or cli.Report())
    monkeypatch.setattr(cli, "_emit", lambda args, rep: 0)
    assert cli.main(argv) == 0 and seen == {"profile": "lab-read"}


@pytest.mark.parametrize("argv, match", [
    (["--profile", "a", "cost", "--profile", "b"], "two different profiles"),
    (["--profile", "a", "schema"], "doesn't use an AWS profile"),
])
def test_profile_before_the_command_refused(argv, match, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2 and match in capsys.readouterr().err
