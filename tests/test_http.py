"""`cloudexpect http` against real local servers (HTTP, and HTTPS with a short-lived certificate made by
openssl), and per machine through the fake cloud."""
import shutil
import subprocess
import threading
import time
from argparse import Namespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cloudexpect.checks import http
from cloudexpect.cli import cmd_http
from cloudexpect.config import ConfigError, parse
from cloudexpect.result import Status
from agreements import AGREEMENT
from fakes.cloud import Cloud


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path
        if path == "/slow":
            time.sleep(0.3)
        code, body = {"/boom": (500, "Fatal error"), "/moved": (301, "")}.get(path, (200, ""))
        if path == "/old":
            body = "app version 1.2.2"
        elif path == "/host":
            body = f"host={self.headers['Host']}"
        elif code == 200:
            body = "app version 1.2.3 ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if code == 301:
            self.send_header("Location", "/ok")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="module")
def web():
    s = serve(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
    yield f"http://localhost:{s.server_address[1]}"
    s.shutdown()


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """HTTPS on localhost with a certificate valid for 5 days; yields (base url, cert file)."""
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    import ssl
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", str(d / "key.pem"), "-out", str(d / "cert.pem")], check=True, capture_output=True)
    s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "cert.pem", d / "key.pem")
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    serve(s)
    yield f"https://localhost:{s.server_address[1]}", d / "cert.pem"
    s.shutdown()


def run(tmp_path, body, *, target=None, only=None, clients=None, extra=""):
    cfg = tmp_path / "expect.toml"
    cfg.write_text(AGREEMENT + extra + body)
    return cmd_http(Namespace(config=str(cfg), target=target, only=only, profile=None, json=False), clients=clients)


def got(rep):
    return {(r.check, r.status) for r in rep.results}


def test_as_agreed(tmp_path, web):
    rep = run(tmp_path, f'[[http]]\nurl = "{web}/ok"\ncontains = "version 1.2.3"\nnot_contains = "Fatal"\nmax_ms = 5000\n')
    assert rep.exit_code == 0, rep.results
    assert got(rep) == {("http.status", Status.PASS), ("http.contains", Status.PASS),
                        ("http.not-contains", Status.PASS), ("http.time", Status.PASS)}


def test_a_wrong_version_fails_and_shows_the_body(tmp_path, web):
    rep = run(tmp_path, f'[[http]]\nurl = "{web}/old"\ncontains = "version 1.2.3"\n')
    res = next(r for r in rep.results if r.check == "http.contains")
    assert rep.exit_code == 1 and res.status == Status.FAIL and "1.2.2" in res.hint


def test_a_5xx_fails(tmp_path, web):
    rep = run(tmp_path, f'[[http]]\nurl = "{web}/boom"\nnot_contains = "Fatal error"\n')
    assert ("http.status", Status.FAIL) in got(rep) and ("http.not-contains", Status.FAIL) in got(rep)


def test_redirects_are_not_followed(tmp_path, web):
    assert ("http.status", Status.FAIL) in got(run(tmp_path, f'[[http]]\nurl = "{web}/moved"\n'))
    assert run(tmp_path, f'[[http]]\nurl = "{web}/moved"\nstatus = [301, 302]\n').exit_code == 0


def test_slower_than_agreed_fails(tmp_path, web):
    assert ("http.time", Status.FAIL) in got(run(tmp_path, f'[[http]]\nurl = "{web}/slow"\nmax_ms = 100\n'))


def test_unreachable_fails(tmp_path):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    rep = run(tmp_path, f'[[http]]\nurl = "http://127.0.0.1:{port}/"\ntimeout = 2\n')
    res = rep.results[0]
    assert rep.exit_code == 1 and res.check == "http.reach" and "refused" in res.message


def test_target_keeps_the_host_header(tmp_path, web):
    port = web.rsplit(":", 1)[1]
    rep = run(tmp_path, f'[[http]]\nurl = "http://www.example.test:{port}/host"\ncontains = "host=www.example.test"\n',
              target=["127.0.0.1"])
    assert rep.exit_code == 0, rep.results
    assert all("via 127.0.0.1" in r.where for r in rep.results)


def test_only_picks_by_name(tmp_path, web):
    body = f'[[http]]\nname = "good"\nurl = "{web}/ok"\n[[http]]\nname = "bad"\nurl = "{web}/boom"\n'
    assert run(tmp_path, body, only=["good"]).exit_code == 0
    assert run(tmp_path, body).exit_code == 1
    assert run(tmp_path, body, only=["nope"]).exit_code == 2


def test_certificate_expiring_within_cert_days_fails(tmp_path, tls):
    base, cert = tls
    (tmp_path / "ca.pem").write_bytes(cert.read_bytes())
    rep = run(tmp_path, f'[[http]]\nurl = "{base}/ok"\nca = "ca.pem"\ncert_days = 14\n')
    res = next(r for r in rep.results if r.check == "http.cert")
    assert res.status == Status.FAIL and "expires in 4 day" in res.message
    assert ("http.cert", Status.PASS) in got(run(tmp_path, f'[[http]]\nurl = "{base}/ok"\nca = "ca.pem"\ncert_days = 3\n'))


def test_untrusted_certificate_fails(tmp_path, tls):
    base, _ = tls
    res = run(tmp_path, f'[[http]]\nurl = "{base}/ok"\n').results[0]
    assert res.check == "http.reach" and res.status == Status.FAIL and "certificate not valid" in res.message


def test_https_target_keeps_the_tls_name(tmp_path, tls):
    base, cert = tls
    (tmp_path / "ca.pem").write_bytes(cert.read_bytes())
    assert run(tmp_path, f'[[http]]\nurl = "{base}/ok"\nca = "ca.pem"\n', target=["127.0.0.1"]).exit_code == 0


VMS = '''
[vms.web]
site = "a"
count = 2
'''


def test_each_machine_of_a_group_is_asked(tmp_path, monkeypatch):
    """A rolling update half-way: one machine already has the new version."""
    cloud = Cloud()
    r = cloud("ec2", "r-a")
    vpc = r.create_vpc("10.110.0.0/16", [{"ResourceType": "vpc", "Tags": [{"Key": "Project", "Value": "demo"},
                                                                          {"Key": "Env", "Value": "lab"}]}])["Vpc"]["VpcId"]
    tags = {"Project": "demo", "Env": "lab", "Role": "web"}
    new, old = r.launch(vpc, "a", "ami-1", tags=tags, ip="10.110.1.10"), r.launch(vpc, "b", "ami-1", tags=tags, ip="10.110.2.10")
    r.launch(vpc, "b", "ami-1", tags=tags, ip="10.110.2.11", state="stopped")
    asked = []

    def fake_fetch(check, address=""):
        asked.append(address)
        return http.Answer(200, "app version 1.2.3" if address == "10.110.1.10" else "app version 1.2.2", 5, None)
    monkeypatch.setattr(http, "fetch", fake_fetch)
    rep = run(tmp_path, '[[http]]\nurl = "https://www.example.test/"\nvms = "web"\ncontains = "1.2.3"\n', extra=VMS,
              clients=cloud)
    assert sorted(asked) == ["10.110.1.10", "10.110.2.10"]
    fails = [r.where for r in rep.results if r.status == Status.FAIL]
    assert len(fails) == 1 and old in fails[0] and new not in fails[0]


def test_group_without_machines_is_todo(tmp_path):
    cloud = Cloud()
    rep = run(tmp_path, '[[http]]\nurl = "https://www.example.test/"\nvms = "web"\n', extra=VMS, clients=cloud)
    assert rep.exit_code == 3


@pytest.mark.parametrize("bad,says", [
    ({"url": "ftp://x/"}, "http:// or https://"),
    ({"url": "https://x/", "status": "ok"}, "status"),
    ({"url": "https://x/", "vms": "nope"}, "vms"),
    ({"url": "http://x/", "cert_days": 3}, "https"),
    ({"url": "https://x/", "timeout": "soon"}, "timeout"),
    ({"url": "https://x/", "max_ms": 0}, "max_ms"),
])
def test_bad_http_is_refused(bad, says):
    with pytest.raises(ConfigError, match=says):
        parse({"http": [bad]})


def test_no_http_is_error(tmp_path):
    assert run(tmp_path, "").exit_code == 2


def test_cert_days_without_a_readable_certificate_is_error(tmp_path, monkeypatch):
    monkeypatch.setattr(http, "fetch", lambda check, address="": http.Answer(200, "", 5, None))
    rep = run(tmp_path, '[[http]]\nurl = "https://www.example.test/"\ncert_days = 7\n')
    assert ("http.cert", Status.ERROR) in got(rep)


@pytest.mark.parametrize("t,want", [("10.0.1.5", ("10.0.1.5", None)), ("127.0.0.1:8081", ("127.0.0.1", 8081)),
                                    ("[::1]:8081", ("::1", 8081)), ("::1", ("::1", None)),
                                    ("lb-1.elb.example.test", ("lb-1.elb.example.test", None))])
def test_split_target(t, want):
    assert http.split_target(t) == want


def test_target_with_a_port_keeps_the_urls_host(tmp_path, web):
    """As through an SSM port forward: the URL says the real name (port 80), the target says where to connect."""
    port = web.rsplit(":", 1)[1]
    rep = run(tmp_path, '[[http]]\nurl = "http://www.example.test/host"\ncontains = "host=www.example.test"\n',
              target=[f"127.0.0.1:{port}"])
    assert rep.exit_code == 0, rep.results


def test_https_target_with_a_port(tmp_path, tls):
    base, cert = tls
    (tmp_path / "ca.pem").write_bytes(cert.read_bytes())
    port = base.rsplit(":", 1)[1]
    assert run(tmp_path, '[[http]]\nurl = "https://localhost/ok"\nca = "ca.pem"\n', target=[f"127.0.0.1:{port}"]).exit_code == 0
