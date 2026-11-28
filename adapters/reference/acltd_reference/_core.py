"""Locate and import the audited ACLTD core without modifying it.

The core ships as a flat, stdlib-only skill folder (``skill/acltd/scripts``),
not as an installable package. This module puts that folder on ``sys.path``
and imports it read-only. Set ``ACLTD_CORE_DIR`` to point at another copy of
the same audited scripts (for example an extracted release zip).
"""
from __future__ import annotations

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
SUPPORTED_MAJOR = "2."


def core_dir() -> str:
    path = os.environ.get("ACLTD_CORE_DIR") or os.path.join(
        _REPO_ROOT, "skill", "acltd", "scripts")
    path = os.path.abspath(path)
    if not os.path.isfile(os.path.join(path, "acltd_ledger.py")):
        raise ImportError("ACLTD core not found at %r (set ACLTD_CORE_DIR)" % path)
    return path


_path = core_dir()
if _path not in sys.path:
    sys.path.insert(0, _path)

import acltd_checkpoint as checkpoint  # noqa: E402
import acltd_context_pack as context_pack  # noqa: E402
import acltd_ledger as ledger  # noqa: E402

if not ledger.ACLTD_VERSION.startswith(SUPPORTED_MAJOR):
    raise ImportError("reference adapter supports ACLTD 2.x core, found " + ledger.ACLTD_VERSION)

CORE_VERSION = ledger.ACLTD_VERSION
LedgerError = ledger.LedgerError
LedgerBusy = ledger.LedgerBusy
CheckpointError = checkpoint.CheckpointError

__all__ = ["checkpoint", "context_pack", "ledger", "core_dir", "CORE_VERSION",
           "LedgerError", "LedgerBusy", "CheckpointError"]
