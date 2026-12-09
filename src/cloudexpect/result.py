"""Check results and the exit-code contract shared by every command.

Exit codes: 0 = everything as expected, 3 = something is not there yet (TODO), 1 = something differs
from what is expected (FAIL), 2 = could not check (ERROR: not signed in, no permission, bad config).
WARN never changes the exit code.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass, field
from enum import Enum


JSON_FORMAT = 1  # bump when the shape of --json changes


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    TODO = "TODO"
    FAIL = "FAIL"
    ERROR = "ERROR"


@dataclass
class Result:
    status: Status
    check: str            # stable id, e.g. "network.vpc" or "CE102"
    message: str
    hint: str = ""
    where: str = ""       # region, file, statement ...
    count: int = 1        # identical results are merged

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Report:
    results: list[Result] = field(default_factory=list)
    agreement: dict = field(default_factory=dict)   # [agreement] of the expectation file, shown in reports
    checked_at: str = ""                            # ISO time of the check (set by the CLI), for logs

    def add(self, status: Status, check: str, message: str, hint: str = "", where: str = "") -> Result:
        for r in self.results:
            if (r.status, r.check, r.message, r.hint, r.where) == (status, check, message, hint, where):
                r.count += 1
                return r
        r = Result(status, check, message, hint, where)
        self.results.append(r)
        return r

    def extend(self, results) -> None:
        self.results.extend(results)

    def count(self, status: Status) -> int:
        return sum(1 for r in self.results if r.status is status)

    @property
    def exit_code(self) -> int:
        if self.count(Status.ERROR):
            return 2
        if self.count(Status.FAIL):
            return 1
        if self.count(Status.TODO):
            return 3
        return 0

    def to_json(self, compact: bool = False) -> str:
        from ._version import __version__

        out = {"format": JSON_FORMAT, "tool": "cloudexpect", "version": __version__, "exit_code": self.exit_code}
        if self.checked_at:
            out["checked_at"] = self.checked_at
        if self.agreement:
            out["agreement"] = self.agreement
        out["results"] = [r.to_dict() for r in self.results]
        return json.dumps(out, separators=(",", ":")) if compact else json.dumps(out, indent=2)

    def to_junit(self, suite: str = "cloudexpect") -> str:
        """JUnit XML for CI (Jenkins, GitLab, GitHub): one test case per result.
        FAIL -> failure, ERROR -> error, TODO -> skipped (not there yet), WARN -> passed, text in system-out."""
        import xml.etree.ElementTree as ET

        counts = {s: self.count(s) for s in Status}
        extra = {"timestamp": self.checked_at[:19]} if self.checked_at else {}
        ts = ET.Element("testsuite", name=suite, tests=str(len(self.results)), **extra,
                        failures=str(counts[Status.FAIL]), errors=str(counts[Status.ERROR]),
                        skipped=str(counts[Status.TODO]))
        if self.agreement.get("summary"):
            props = ET.SubElement(ts, "properties")
            ET.SubElement(props, "property", name="agreement", value=str(self.agreement["summary"]))
        for r in self.results:
            klass = suite + "." + (re.sub(r"[^A-Za-z0-9]+", "_", r.where or "general").strip("_") or "general")
            tc = ET.SubElement(ts, "testcase", classname=klass, name=f"{r.check}: {r.message}"[:250])
            text = r.hint or r.message
            if r.status is Status.FAIL:
                ET.SubElement(tc, "failure", message=r.message[:250], type=r.check).text = text
            elif r.status is Status.ERROR:
                ET.SubElement(tc, "error", message=r.message[:250], type=r.check).text = text
            elif r.status is Status.TODO:
                ET.SubElement(tc, "skipped", message=f"not there yet: {r.message}"[:250])
            elif r.status is Status.WARN:
                ET.SubElement(tc, "system-out").text = f"WARN {r.message}\n{r.hint}".strip()
        ET.indent(ts)
        return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(ts, encoding="unicode") + "\n"

    def render(self, stream=None, color: bool | None = None) -> None:
        stream = stream or sys.stdout
        if color is None:
            color = hasattr(stream, "isatty") and stream.isatty()
        paint = {Status.PASS: "32", Status.WARN: "33", Status.TODO: "33", Status.FAIL: "31", Status.ERROR: "31"}
        if self.checked_at:
            stream.write(f"Checked: {self.checked_at}\n")
        if self.agreement:
            a = self.agreement
            by = ", ".join(a["agreed_by"]) if isinstance(a.get("agreed_by"), list) else a.get("agreed_by", "")
            stream.write(f"Agreement: {a.get('summary', '(no summary)')}"
                         + (f" (agreed by {by}" if by else "") + (f" on {a['date']}" if a.get("date") else "")
                         + (")" if by else "") + "\n")
        last_where = None
        for r in self.results:
            if r.where and r.where != last_where:
                stream.write(f"\n== {r.where}\n")
                last_where = r.where
            tag = f"[{r.status.value}]"
            if color:
                tag = f"\033[{paint[r.status]}m{tag}\033[0m"
            stream.write(f"{tag} {r.message}" + (f" (×{r.count})" if r.count > 1 else "") + "\n")
            if r.hint:
                for line in r.hint.splitlines():
                    stream.write(f"       {line}\n")
        summary = {0: "as expected", 1: "differs from what is expected", 2: "could not check", 3: "not there yet"}
        counts = ", ".join(f"{self.count(s)} {s.value}" for s in Status if self.count(s))
        stream.write(f"\nResult: {summary[self.exit_code]} ({counts or 'nothing checked'})\n")
