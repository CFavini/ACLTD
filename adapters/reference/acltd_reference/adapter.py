"""REFERENCE integration adapter: wires vault, cipher and witness into the core.

Every call goes through the public ACLTD 2.0 functions with the documented
contracts (key, encrypt/decrypt, on_head, expected_head, approver, LedgerBusy).
The adapter adds two fail-closed rules the core leaves to integrators:

1. Freshness before use: verify, restore and resume always pass the witness
   head as ``expected_head``. If the witness has no head while the local
   ledger is nonempty, the adapter refuses instead of trusting local files.
2. Freshness before write: appends and checkpoints first verify the ledger
   against the witness while holding the ledger lock, so nothing is appended
   on top of a rolled-back set.

``LedgerBusy`` is never swallowed; it is retryable contention, not corruption.
Nothing here grants authority: results keep ``external_action_allowed = 0``.
"""
from __future__ import annotations

import json
import os
from contextlib import contextmanager

from ._core import LedgerBusy, LedgerError, CheckpointError, checkpoint, context_pack, ledger
from .cipher import AESGCMCipher
from .vault import KeyVault
from .witness import SQLiteWitness, WitnessError

__all__ = ["ReferenceAdapter", "AdapterError", "LedgerBusy"]


class AdapterError(Exception):
    """The reference adapter refused an operation (fail-closed)."""


class ReferenceAdapter:
    reference_only = True

    def __init__(self, ledger_path: str, state_dir: str, vault: KeyVault,
                 witness: SQLiteWitness, *, agent: str = "acltd_reference",
                 lock_timeout: float = 10.0):
        self.ledger_path = os.path.abspath(ledger_path)
        self.anchor_path = ledger.default_anchor_path(self.ledger_path)
        self.state_dir = os.path.abspath(state_dir)
        self.vault = vault
        self.witness = witness
        self.agent = agent
        self.lock_timeout = lock_timeout
        self.cipher = AESGCMCipher(vault.aead_key, context=vault.mission_id.encode("utf-8"))
        self._key = vault.ledger_key  # callable: core resolves it on every use

    @property
    def mission_id(self) -> str:
        return self.vault.mission_id

    def scope(self) -> dict:
        """Every path this adapter may read or write. Nothing else is touched."""
        return {"ledger": self.ledger_path, "anchor": self.anchor_path,
                "lock": self.ledger_path + ".lock",
                "checkpoint": os.path.join(self.state_dir, "checkpoint.json"),
                "witness": os.path.abspath(self.witness.db_path)}

    @contextmanager
    def locked(self):
        """Hold the core ledger lock (reentrant per thread) for a whole transaction."""
        with ledger.ledger_lock(self.ledger_path, self.lock_timeout):
            yield

    # -- freshness -------------------------------------------------------
    def _expected_head(self):
        try:
            expected = self.witness.expected_head()
        except WitnessError as e:
            raise AdapterError("witness invalid: " + str(e)) from None
        if expected is None and os.path.exists(self.ledger_path) and os.path.getsize(self.ledger_path):
            raise AdapterError("witness has no head for a nonempty ledger: reconcile with human approval")
        return expected

    def verify(self) -> dict:
        """Full core verification against the witness head. Never raises except LedgerBusy."""
        try:
            with self.locked():
                expected = self._expected_head()
                ok, det = ledger.verify_chain(self.ledger_path, self.anchor_path, key=self._key,
                                              expected_head=expected, lock_timeout=self.lock_timeout)
        except LedgerBusy:
            raise
        except (AdapterError, LedgerError) as e:
            return {"ok": False, "error": str(e), "fail_closed": True, "external_action_allowed": 0}
        out = {"ok": ok, "external_action_allowed": 0, "witness_head": expected}
        out.update(det)
        if ok:
            out["head_seq"] = det["entries"] - 1
        return out

    def _require_fresh(self) -> None:
        status = self.verify()
        if not status["ok"]:
            raise AdapterError("refusing write: " + str(status.get("error")))

    # -- writes ----------------------------------------------------------
    def append(self, kind: str, payload: dict) -> dict:
        with self.locked():
            self._require_fresh()
            return ledger.append_entry(self.ledger_path, kind, payload, agent=self.agent,
                                       anchor_path=self.anchor_path, key=self._key,
                                       on_head=self.witness.on_head, encrypt=self.cipher.encrypt,
                                       lock_timeout=self.lock_timeout)

    def write_checkpoint(self, state: dict) -> dict:
        if isinstance(state, dict) and "mission_id" in state and state["mission_id"] != self.mission_id:
            raise AdapterError("state mission_id %r does not match adapter mission_id %r"
                               % (state.get("mission_id"), self.mission_id))
        with self.locked():
            self._require_fresh()
            return checkpoint.write_checkpoint(
                self.state_dir, state, self.ledger_path, agent=self.agent,
                anchor_path=self.anchor_path, key=self._key, encrypt=self.cipher.encrypt,
                on_head=self.witness.on_head, lock_timeout=self.lock_timeout)

    # -- reads -----------------------------------------------------------
    def restore(self, repair: bool = False) -> dict:
        """Restore under the witness head. ``repair=False`` performs no write."""
        try:
            with self.locked():
                expected = self._expected_head()
                return checkpoint.restore_checkpoint(
                    self.state_dir, self.ledger_path, self.anchor_path, repair=repair,
                    key=self._key, decrypt=self.cipher.decrypt, encrypt=self.cipher.encrypt,
                    on_head=self.witness.on_head, expected_head=expected,
                    lock_timeout=self.lock_timeout)
        except LedgerBusy:
            raise
        except AdapterError as e:
            return {"ok": False, "error": str(e), "fail_closed": True, "external_action_allowed": 0}

    def build_resume(self, approver: str, token_budget: int = 4000):
        """Restore read-only, then call the core's build_resume_text with the human approver."""
        restored = self.restore(repair=False)
        if not restored.get("ok"):
            return None, restored
        resume, meta = context_pack.build_resume_text(restored["state"], token_budget, approver)
        if resume is None:
            return None, {"ok": False, "error": meta.get("error"), "fail_closed": True,
                          "external_action_allowed": 0}
        meta = dict(meta, ok=True, state_sha256=restored["state_sha256"],
                    recovery_note=restored.get("recovery_note"), external_action_allowed=0)
        return resume, meta

    # -- human-gated maintenance -----------------------------------------
    def reconcile_witness(self, approver: str, reason: str) -> dict:
        """Move the witness forward to the fully verified local head.

        For use after an ``on_head`` failure or to enrol an existing ledger. The
        witness refuses to move backwards, so an older (rolled-back) set cannot
        be re-anchored this way. Intended for an operator CLI, never an MCP tool.
        """
        with self.locked():
            ok, det = ledger.verify_chain(self.ledger_path, self.anchor_path, key=self._key,
                                          lock_timeout=self.lock_timeout)
            if not ok:
                raise AdapterError("local ledger invalid: " + str(det.get("error")))
            if det["entries"] == 0:
                raise AdapterError("empty ledger: nothing to reconcile")
            try:
                prev = self.witness.head()
            except WitnessError as e:
                raise AdapterError("witness invalid: " + str(e)) from None
            if prev is not None and det["entries"] > prev[0]:
                with open(self.ledger_path, "rb") as f:
                    lines = f.read().splitlines()
                if len(lines) <= prev[0] or json.loads(lines[prev[0]].decode("ascii")).get("hash") != prev[1]:
                    raise AdapterError("witness refused reconcile: local ledger forked at witness seq %d" % prev[0])
            try:
                self.witness.reconcile(det["entries"] - 1, det["head_hash"], approver, reason)
            except WitnessError as e:
                raise AdapterError("witness refused reconcile: " + str(e)) from None
            return {"ok": True, "seq": det["entries"] - 1, "head_hash": det["head_hash"],
                    "approver": approver, "external_action_allowed": 0}


def open_reference_adapter(ledger_path: str, state_dir: str, witness_db: str,
                           vault: KeyVault, **kw) -> ReferenceAdapter:
    """Convenience constructor: witness stream = mission_id, key = vault witness key."""
    witness = SQLiteWitness(witness_db, vault.mission_id, vault.witness_key)
    return ReferenceAdapter(ledger_path, state_dir, vault, witness, **kw)


# Re-exported for callers that want to catch core errors explicitly.
CoreErrors = (LedgerError, CheckpointError)
