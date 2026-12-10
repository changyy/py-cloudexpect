"""Mutation check: apply each mutation in dev/mutations.toml, run the tests, expect a failure.

    uv run --group dev python dev/mutate.py [--list]

Exit 0 when every mutation is caught. The source is always restored, even on Ctrl+C.
"""
import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _clear_bytecode() -> None:
    for pyc in ROOT.glob("src/**/__pycache__"):
        for f in pyc.iterdir():
            f.unlink()


def main() -> int:
    muts = tomllib.loads((ROOT / "dev" / "mutations.toml").read_text())["mutation"]
    if "--list" in sys.argv:
        for m in muts:
            print(f"- {m['file']}: {m['why']}")
        return 0
    survived = 0
    for i, m in enumerate(muts, 1):
        path = ROOT / m["file"]
        original = path.read_text()
        n = original.count(m["find"])
        if n != 1:
            print(f"  BROKEN  {i:2}. {m['why']}: `find` occurs {n} times in {m['file']} (update dev/mutations.toml)")
            survived += 1
            continue
        try:
            path.write_text(original.replace(m["find"], m["replace"]))
            _clear_bytecode()
            # No bytecode from the mutant: a mutant of the same size, restored within the same second, would
            # otherwise be run again from __pycache__ by the next test run.
            rc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"], cwd=ROOT,
                                capture_output=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}).returncode
        finally:
            path.write_text(original)
            _clear_bytecode()
        caught = rc != 0
        survived += not caught
        print(f"  {'caught ' if caught else 'SURVIVED'}  {i:2}. {m['why']}")
    print(f"\n{len(muts) - survived}/{len(muts)} caught")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
