"""Operator CLI for the reference adapter (human use only; never exposed via MCP).

    python -m acltd_reference.admin init-key --key-file PATH
    python -m acltd_reference.admin init-key --keyring --mission-id ID
    python -m acltd_reference.admin status    <common options>
    python -m acltd_reference.admin reconcile <common options> --approver NAME --reason TEXT

Common options: --ledger --state-dir --witness-db --mission-id and either
--key-file PATH (or env ACLTD_REF_KEY_FILE) or --keyring. Secrets are never
accepted on the command line or from environment values.

``reconcile`` asks for an interactive typed confirmation on a terminal; it
cannot be scripted by an agent through stdin redirection.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .adapter import AdapterError, ReferenceAdapter, open_reference_adapter
from .vault import FileKeySource, KeyringKeySource, KeyVault, VaultError


def add_common(p: argparse.ArgumentParser) -> None:
    env = os.environ.get
    p.add_argument("--ledger", default=env("ACLTD_REF_LEDGER"), help="ledger .jsonl path")
    p.add_argument("--state-dir", default=env("ACLTD_REF_STATE_DIR"), help="checkpoint directory")
    p.add_argument("--witness-db", default=env("ACLTD_REF_WITNESS_DB"), help="witness SQLite path")
    p.add_argument("--mission-id", default=env("ACLTD_REF_MISSION_ID"), help="mission identifier")
    p.add_argument("--key-file", default=None, help="key file path (or env ACLTD_REF_KEY_FILE)")
    p.add_argument("--keyring", action="store_true", help="read key from OS keyring")


def vault_from_args(args) -> KeyVault:
    if not args.mission_id:
        raise VaultError("--mission-id (or ACLTD_REF_MISSION_ID) required")
    source = KeyringKeySource(args.mission_id) if args.keyring else FileKeySource(args.key_file)
    return KeyVault(source, args.mission_id)


def adapter_from_args(args) -> ReferenceAdapter:
    missing = [n for n in ("ledger", "state_dir", "witness_db") if not getattr(args, n)]
    if missing:
        raise AdapterError("missing options: " + ", ".join("--" + m.replace("_", "-") for m in missing))
    return open_reference_adapter(args.ledger, args.state_dir, args.witness_db, vault_from_args(args))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="acltd_reference.admin", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init-key", help="provision a NEW master key (never overwrites)")
    p_init.add_argument("--key-file")
    p_init.add_argument("--keyring", action="store_true")
    p_init.add_argument("--mission-id")
    add_common(sub.add_parser("status", help="verify ledger against witness (read-only)"))
    p_rec = sub.add_parser("reconcile", help="move witness to verified local head (human only)")
    add_common(p_rec)
    p_rec.add_argument("--approver", required=True)
    p_rec.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "init-key":
            if args.keyring:
                if not args.mission_id:
                    raise VaultError("--mission-id required with --keyring")
                KeyringKeySource(args.mission_id).provision()
                out = {"ok": True, "stored": "keyring", "username": args.mission_id}
            else:
                if not args.key_file:
                    raise VaultError("--key-file required")
                out = {"ok": True, "stored": FileKeySource.provision(args.key_file)}
        elif args.cmd == "status":
            adapter = adapter_from_args(args)
            out = adapter.verify()
            out["scope"] = adapter.scope()
        else:
            adapter = adapter_from_args(args)
            if not sys.stdin.isatty():
                raise AdapterError("reconcile requires an interactive terminal")
            print(json.dumps(adapter.verify(), indent=1))
            typed = input("Type RECONCILE %s to move the witness forward: " % adapter.mission_id)
            if typed.strip() != "RECONCILE " + adapter.mission_id:
                raise AdapterError("confirmation not given; nothing changed")
            out = adapter.reconcile_witness(args.approver, args.reason)
    except (AdapterError, VaultError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e), "fail_closed": True,
                          "external_action_allowed": 0}))
        return 2
    print(json.dumps(out, indent=1))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
