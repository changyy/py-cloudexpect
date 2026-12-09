"""From outside: does each `[[http]]` URL answer as agreed? Status, content, certificate, time.

Run it from where the users (or the deployment) are: what it sees is what they see. Redirects are not
followed, so a 301 is reported as it is. Nothing is sent but one GET per URL and address.

Per machine, for rolling updates: `vms = "web"` asks each running machine of `[vms.web]` directly at its
private IP, and `--target ADDR[:PORT]` asks the given address (e.g. a load balancer's DNS name before the
domain points at it, or 127.0.0.1:8081 through an SSM port forward); both keep the URL's Host header and TLS name (SNI),
so the machine answers as it would behind the load balancer. Update a machine, check it, then the next.

Unreachable, a wrong status, missing or forbidden text, a certificate that isn't valid or expires within
`cert_days`, or a slower answer than `max_ms` are FAIL: that is what the users would get.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..config import Config, HttpCheck
from ..result import Report, Status

MAX_BODY = 1 << 20
USER_AGENT = "cloudexpect-http-check"


@dataclass
class Answer:
    status: int
    body: str
    ms: int
    not_after: float | None      # certificate expiry (epoch seconds), https only


def split_target(target: str) -> tuple[str, int | None]:
    """'10.0.1.5' -> ('10.0.1.5', None); '127.0.0.1:8081' -> ('127.0.0.1', 8081); '[::1]:8081' -> ('::1', 8081)."""
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    if target.count(":") == 1:
        host, _, port = target.partition(":")
        if port.isdigit():
            return host, int(port)
    return target, None


class _HTTP(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self):
        host, port = split_target(self._address) if self._address else (self.host, None)
        self.sock = socket.create_connection((host, port or self.port), self.timeout)


class _HTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address, self._ctx = address, context
        self.peer_cert: dict = {}

    def connect(self):
        host, port = split_target(self._address) if self._address else (self.host, None)
        sock = socket.create_connection((host, port or self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)
        self.peer_cert = self.sock.getpeercert() or {}


def fetch(check: HttpCheck, address: str = "") -> Answer:
    """One GET. Raises OSError (incl. ssl errors) when there is no answer."""
    u = urlsplit(check.url)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=str(check.ca) if check.ca else None)
        conn = _HTTPS(u.hostname, u.port or 443, address, check.timeout, ctx)
    else:
        conn = _HTTP(u.hostname, u.port or 80, address, check.timeout)
    start = time.monotonic()
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, **check.headers})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        ms = int((time.monotonic() - start) * 1000)
        cert = getattr(conn, "peer_cert", {})
        not_after = ssl.cert_time_to_seconds(cert["notAfter"]) if cert.get("notAfter") else None
        return Answer(resp.status, body.decode(resp.headers.get_content_charset() or "utf-8", "replace"), ms, not_after)
    finally:
        conn.close()


def _snippet(body: str, n: int = 200) -> str:
    one = " ".join(body.split())
    return one[:n] + ("..." if len(one) > n else "")


def _why(e: Exception) -> str:
    if isinstance(e, ssl.SSLCertVerificationError):
        return f"certificate not valid: {e.verify_message or e}"
    if isinstance(e, socket.gaierror):
        return "the name doesn't resolve"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "no answer within the timeout"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    return f"{type(e).__name__}: {e}"


def check_one(rep: Report, check: HttpCheck, address: str = "", label: str = "", now: float | None = None) -> None:
    where = f"http {check.name}" + (f" via {label or address}" if address else "")
    try:
        a = fetch(check, address)
    except (OSError, http.client.HTTPException) as e:
        rep.add(Status.FAIL, "http.reach", f"no answer: {_why(e)}",
                "This is what a user here gets. Check the service, DNS, security groups and the path from here.", where)
        return
    rep.add(Status.PASS if a.status in check.status else Status.FAIL, "http.status",
            f"status {a.status}" + ("" if a.status in check.status else f", expected {' or '.join(map(str, check.status))}"),
            "" if a.status in check.status else f"body: {_snippet(a.body)}", where)
    missing = [c for c in check.contains if c not in a.body]
    if check.contains:
        rep.add(Status.FAIL if missing else Status.PASS, "http.contains",
                ("lacks " + ", ".join(repr(m) for m in missing)) if missing else
                "contains " + ", ".join(repr(c) for c in check.contains),
                f"body: {_snippet(a.body)}" if missing else "", where)
    found = [c for c in check.not_contains if c in a.body]
    if check.not_contains:
        rep.add(Status.FAIL if found else Status.PASS, "http.not-contains",
                ("contains " + ", ".join(repr(f) for f in found)) if found else
                "none of " + ", ".join(repr(c) for c in check.not_contains),
                f"body: {_snippet(a.body)}" if found else "", where)
    if check.cert_days is not None and a.not_after is None:
        rep.add(Status.ERROR, "http.cert", "could not read the certificate's expiry", where=where)
    elif check.cert_days is not None and a.not_after is not None:
        days = int((a.not_after - (now if now is not None else time.time())) // 86400)
        ok = days >= check.cert_days
        rep.add(Status.PASS if ok else Status.FAIL, "http.cert",
                f"certificate expires in {days} day(s)" + ("" if ok else f", agreed at least {check.cert_days}"),
                "" if ok else "Renew it (and check the renewal job).", where)
    if check.max_ms is not None:
        ok = a.ms <= check.max_ms
        rep.add(Status.PASS if ok else Status.FAIL, "http.time", f"answered in {a.ms} ms" + ("" if ok else f", agreed at most {check.max_ms}"),
                where=where)


def run(cfg: Config, clients=None, targets: list[str] | None = None, only: list[str] | None = None) -> Report:
    rep = Report(agreement=cfg.agreement)
    checks = [c for c in cfg.http if not only or c.name in only]
    if not checks:
        rep.add(Status.ERROR, "config", "no [[http]] in the expectation file" + (f" named {', '.join(only)}" if only else ""),
                "See: cloudexpect schema")
        return rep
    for check in checks:
        if targets:
            for t in targets:
                check_one(rep, check, t)
        elif check.vms:
            from . import vms
            machines = vms.addresses(rep, cfg, cfg.vms[check.vms], clients)
            for label, ip in machines or []:
                check_one(rep, check, ip, label)
        else:
            check_one(rep, check)
    return rep
