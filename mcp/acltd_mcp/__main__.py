"""Run the ACLTD reference MCP server over stdio.

    python -m acltd_mcp --ledger L --state-dir D --witness-db W --mission-id M \
        (--key-file PATH | --keyring)

Run from the ``mcp/`` directory (or put it on PYTHONPATH). Options also read
ACLTD_REF_LEDGER, ACLTD_REF_STATE_DIR, ACLTD_REF_WITNESS_DB,
ACLTD_REF_MISSION_ID and ACLTD_REF_KEY_FILE (a path, never key material).
The server only touches the paths given here; tools cannot choose paths.
"""
from __future__ import annotations

import argparse
import json
import sys

from acltd_reference.adapter import AdapterError
from acltd_reference.admin import add_common, adapter_from_args
from acltd_reference.vault import VaultError

from .server import build_server


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="acltd_mcp", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common(ap)
    ap.add_argument("--token-budget", type=int, default=4000)
    args = ap.parse_args(argv)
    try:
        adapter = adapter_from_args(args)
        # Fail early if the key source is unusable; never print key material.
        adapter.vault.ledger_key()
    except (AdapterError, VaultError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e), "fail_closed": True}), file=sys.stderr)
        return 2
    build_server(adapter, token_budget=args.token_budget).run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
