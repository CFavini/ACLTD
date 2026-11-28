"""Shared fixtures for reference-layer tests. Test keys are generated per test, never committed."""
from __future__ import annotations

import copy
import os
import shutil
import tempfile

from acltd_reference import FileKeySource, KeyVault, open_reference_adapter

SECRET_FACT = "fato-confidencial-0xC0FFEE"
SECRET_SUMMARY = "resumo-confidencial-42"

BASE_STATE = {
    "mission_id": "ref-demo",
    "pinned_facts": [{"text": SECRET_FACT, "source": "test fixture"}],
    "rolling_summary": SECRET_SUMMARY,
    "last_turns": [{"role": "user", "text": "continuar"},
                   {"role": "assistant", "text": "ok"}],
    "open_questions": ["qual o proximo passo?"],
    "gaps": ["sem confirmacao do passo 3"],
    "provider": {"name": "anthropic"},
}


def state(**changes) -> dict:
    s = copy.deepcopy(BASE_STATE)
    s.update(changes)
    return s


class Mission:
    """Temp mission: key file, ledger dir, checkpoint dir and a SEPARATE witness dir."""

    def __init__(self, mission_id: str = "ref-demo"):
        self.root = tempfile.mkdtemp(prefix="acltd-ref-")
        self.mission_dir = os.path.join(self.root, "mission")
        self.state_dir = os.path.join(self.mission_dir, "state")
        self.witness_dir = os.path.join(self.root, "witness-domain")
        self.secrets_dir = os.path.join(self.root, "secrets")
        for d in (self.mission_dir, self.state_dir, self.witness_dir, self.secrets_dir):
            os.makedirs(d)
        self.key_file = FileKeySource.provision(os.path.join(self.secrets_dir, "master.key"))
        self.ledger = os.path.join(self.mission_dir, "ledger.jsonl")
        self.witness_db = os.path.join(self.witness_dir, "witness.sqlite3")
        self.vault = KeyVault(FileKeySource(self.key_file), mission_id)
        self.adapter = open_reference_adapter(self.ledger, self.state_dir, self.witness_db,
                                              self.vault, lock_timeout=2.0)

    def mission_files(self) -> list[str]:
        out = []
        for base in (self.mission_dir, self.witness_dir):
            for dp, _, fns in os.walk(base):
                out.extend(os.path.join(dp, f) for f in fns)
        return out

    def snapshot(self) -> str:
        """Coherent copy of the local ACLTD set (ledger, anchor, checkpoint). Witness excluded."""
        dst = os.path.join(self.root, "backup-%d" % len(os.listdir(self.root)))
        os.makedirs(os.path.join(dst, "state"))
        for src, rel in ((self.ledger, "ledger.jsonl"), (self.ledger + ".anchor", "ledger.jsonl.anchor"),
                         (os.path.join(self.state_dir, "checkpoint.json"), os.path.join("state", "checkpoint.json"))):
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(dst, rel))
        return dst

    def restore_snapshot(self, snap: str) -> None:
        """Simulate an attacker/operator restoring a whole older local set."""
        shutil.copy2(os.path.join(snap, "ledger.jsonl"), self.ledger)
        shutil.copy2(os.path.join(snap, "ledger.jsonl.anchor"), self.ledger + ".anchor")
        shutil.copy2(os.path.join(snap, "state", "checkpoint.json"),
                     os.path.join(self.state_dir, "checkpoint.json"))

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)
