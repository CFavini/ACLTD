"""Run the reference adapter + MCP test suites and print evidence-style output.

    python adapters/reference/run_tests.py [--evidence tests/evidence/FILE.txt]

Prints one PASS/FAIL/SKIP line per test and a final RESULTADO line, like the
core selftest. Exit 0 only if every test passed. Requires the ``reference``
extra (cryptography, mcp). The core is imported read-only from skill/acltd.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SUITES = [os.path.join(HERE, "tests"), os.path.join(REPO, "mcp", "tests")]
for p in (HERE, os.path.join(REPO, "mcp"), *SUITES):
    if p not in sys.path:
        sys.path.insert(0, p)


class _Result(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.lines = []

    def _name(self, test):
        return test.id().split(".", 1)[-1]

    def addSuccess(self, test):
        super().addSuccess(test)
        self.lines.append("PASS " + self._name(test))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.lines.append("FAIL " + self._name(test) + "  | " + str(err[1]).splitlines()[0][:200])

    def addError(self, test, err):
        super().addError(test, err)
        msg = str(err[1]).splitlines()[0][:200] if str(err[1]) else ""
        self.lines.append("FAIL " + self._name(test) + "  | " + err[0].__name__ + ": " + msg)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.lines.append("SKIP " + self._name(test) + "  | " + reason)


def _versions() -> dict:
    out = {"python": platform.python_version(), "platform": platform.platform()}
    for mod in ("cryptography", "mcp", "keyring"):
        try:
            from importlib.metadata import version
            out[mod] = version(mod)
        except Exception:
            out[mod] = None
    import acltd_reference
    out["acltd_core"] = acltd_reference.CORE_VERSION
    out["reference_adapter"] = acltd_reference.__version__
    core = os.path.join(REPO, "skill", "acltd")
    with open(os.path.join(core, "MANIFEST_SHA256.txt"), "rb") as f:
        out["core_manifest_sha256"] = hashlib.sha256(f.read()).hexdigest()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", help="also write the output to this file")
    args = ap.parse_args()
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for d in SUITES:
        suite.addTests(loader.discover(d, pattern="test_*.py", top_level_dir=d))
    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, resultclass=_Result, verbosity=0)
    t0 = time.time()
    result = runner.run(suite)
    elapsed = time.time() - t0
    total = result.testsRun - len(result.skipped)
    passed = total - len(result.failures) - len(result.errors)
    lines = ["# ACLTD reference adapter + MCP server - REFERENCE ONLY, not production",
             "# " + json.dumps(_versions(), sort_keys=True)]
    lines += sorted(result.lines, key=lambda s: s.split(" ", 1)[1])
    lines.append("RESULTADO: %d/%d testes aprovados (%.1f%%), %d pulados, %.1fs"
                 % (passed, total, 100.0 * passed / max(total, 1), len(result.skipped), elapsed))
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    if not result.wasSuccessful():
        sys.stdout.write(stream.getvalue())
    if args.evidence:
        with open(args.evidence, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
