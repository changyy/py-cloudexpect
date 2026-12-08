"""Check results and the exit-code contract shared by every command.

Exit codes: 0 = everything as expected, 3 = something is not there yet (TODO), 1 = something differs
from what is expected (FAIL), 2 = could not check (ERROR: not signed in, no permission, bad config).
WARN never changes the exit code.
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from enum import Enum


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

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Report:
    results: list[Result] = field(default_factory=list)

    def add(self, status: Status, check: str, message: str, hint: str = "", where: str = "") -> Result:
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

    def to_json(self) -> str:
        from ._version import __version__

        return json.dumps({"tool": "cloudexpect", "version": __version__, "exit_code": self.exit_code,
                           "results": [r.to_dict() for r in self.results]}, indent=2)

    def render(self, stream=None, color: bool | None = None) -> None:
        stream = stream or sys.stdout
        if color is None:
            color = hasattr(stream, "isatty") and stream.isatty()
        paint = {Status.PASS: "32", Status.WARN: "33", Status.TODO: "33", Status.FAIL: "31", Status.ERROR: "31"}
        last_where = None
        for r in self.results:
            if r.where and r.where != last_where:
                stream.write(f"\n== {r.where}\n")
                last_where = r.where
            tag = f"[{r.status.value}]"
            if color:
                tag = f"\033[{paint[r.status]}m{tag}\033[0m"
            stream.write(f"{tag} {r.message}\n")
            if r.hint:
                for line in r.hint.splitlines():
                    stream.write(f"       {line}\n")
        summary = {0: "as expected", 1: "differs from what is expected", 2: "could not check", 3: "not there yet"}
        counts = ", ".join(f"{self.count(s)} {s.value}" for s in Status if self.count(s))
        stream.write(f"\nResult: {summary[self.exit_code]} ({counts or 'nothing checked'})\n")
