import json
import re

import cloudexpect
from cloudexpect._version import __version__
from cloudexpect.cli import main
from cloudexpect.result import Report


def test_version_scheme():
    assert re.fullmatch(r"1\.(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\.1([01]\d|2[0-3])[0-5]\d[0-5]\d", __version__)
    assert cloudexpect.__version__ == __version__


def test_cli_prints_version(capsys):
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    assert capsys.readouterr().out.strip() == f"cloudexpect {__version__}"


def test_json_carries_version():
    assert json.loads(Report().to_json())["version"] == __version__
