"""REFERENCE integration adapter: wires vault, cipher and witness into the core.

Every call goes through the public ACLTD 2.0 functions with the documented
contracts (key, encrypt/decrypt, on_head, expected_head, approver, LedgerBusy).
The adapter adds fail-closed rules:

1. Freshness before use: verify, restore and resume always pass the witness
   head as ``expected_head``. If the witness has no head while the local
   ledger is nonempty, the adapter refuses instead of trusting local files.
2. Freshness before write: appends and checkpoints first verify the ledger
   against the witness while holding the ledger lock, so nothing is appended
   on top of a rolled-back set.
3. Context-bound AEAD: every encrypted payload/checkpoint binds
   ``mission_id + object_type + seq + kind`` into the AEAD AAD and key
   commitment, preventing cross-entry or ledger-to-checkpoint ciphertext swaps.
4. Ancestral reconcile: ``reconcile_witness`` passes the full chain consistency
   proof from the prior witnessed head so a forked ledger cannot be adopted.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os

from ._core import LedgerBusy, LedgerError, CheckpointError, checkpoint, context_pack, ledger
from .cipher import AESGCMSIVCipher, CipherError
from .vault import KeyVault
from .witness import SQLiteWitness, WitnessError

__all__ = ["ReferenceAdapter", "AdapterError", "LedgerBusy"]


class AdapterError(Exception):
    """The reference adapter refused an operation (fail-closed)."""


class ReferenceAdapter:
    reference_only = True

    def __init__(self, ledger_path: str, state_dir: str, vault: KeyVault,
                 witness, *, agent: str = "acltd_reference",
                 lock_timeout: float = 10.0):
        self.ledger_path = os.path.abspath(ledger_path)
        self.anchor_path = ledger.default_anchor_path(self.ledger_path)
        self.state_dir = os.path.abspath(state_dir)
        self.vault = vault
        self.witness = witness
        self.agent = agent
        self.lock_timeout = lock_timeout
        self.cipher = AESGCMSIVCipher(
            vault.aead_key,
            context=vault.mission_id.encode("utf-8"),
            key_resolver=vault.aead_key_for,
        )
        self._key = vault.ledger_key  # callable: core resolves it on every use

    @property
    def mission_id(self) -> str:
        return self.vault.mission_id

    def scope(self) -> dict:
        """Every path/endpoint this adapter may read or write. Nothing else is touched."""
        if hasattr(self.witness, "db_path"):
            witness_loc = os.path.abspath(self.witness.db_path)
        else:
            witness_loc = getattr(self.witness, "base_url", repr(self.witness))
        return {"ledger": self.ledger_path, "anchor": self.anchor_path,
                "lock": self.ledger_path + ".lock",
                "checkpoint": os.path.join(self.state_dir, "checkpoint.json"),
                "witness": witness_loc}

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

    def _require_fresh(self) -> dict:
        status = self.verify()
        if not status["ok"]:
            raise AdapterError("refusing write: " + str(status.get("error")))
        return status

    # -- writes ----------------------------------------------------------
    def append(self, kind: str, payload: dict) -> dict:
        with self.locked():
            status = self._require_fresh()
            next_seq = status["entries"]
            return ledger.append_entry(
                self.ledger_path, kind, payload, agent=self.agent,
                anchor_path=self.anchor_path, key=self._key,
                on_head=self.witness.on_head,
                encrypt=self.cipher.bound_encrypt("ledger", next_seq, kind),
                lock_timeout=self.lock_timeout,
            )

    def write_checkpoint(self, state: dict) -> dict:
        if isinstance(state, dict) and "mission_id" in state and state["mission_id"] != self.mission_id:
            raise AdapterError("state mission_id %r does not match adapter mission_id %r"
                               % (state.get("mission_id"), self.mission_id))
        with self.locked():
            status = self._require_fresh()
            base_seq = status["entries"]
            bindings = [
                ("checkpoint", base_seq, "checkpoint_state"),
                ("ledger", base_seq, "checkpoint_intent"),
                ("ledger", base_seq + 1, "checkpoint_commit"),
            ]
            step = [0]

            def staged_encrypt(raw: bytes) -> bytes:
                idx = step[0]
                if idx >= len(bindings):
                    raise CipherError("unexpected encryption call during checkpoint")
                step[0] += 1
                obj_type, seq, kind = bindings[idx]
                return self.cipher.encrypt_for(raw, object_type=obj_type, seq=seq, kind=kind)

            return checkpoint.write_checkpoint(
                self.state_dir, state, self.ledger_path, agent=self.agent,
                anchor_path=self.anchor_path, key=self._key, encrypt=staged_encrypt,
                on_head=self.witness.on_head, lock_timeout=self.lock_timeout)

    # -- reads -----------------------------------------------------------
    def restore_decryptor(self):
        """Build a context-bound ``decrypt`` hook aligned with checkpoint + ledger sequence."""
        ckpt_path = os.path.join(self.state_dir, "checkpoint.json")
        ckpt_sha = None
        if os.path.exists(ckpt_path):
            try:
                ckpt_obj = json.loads(open(ckpt_path, "rb").read().decode("ascii"))
                ckpt_sha = ckpt_obj.get("state_sha256")
            except (OSError, ValueError, UnicodeDecodeError):
                ckpt_sha = None

        ckpt_entries = []
        matched_intent_seq = None
        if os.path.exists(self.ledger_path):
            try:
                raw_lines = open(self.ledger_path, "rb").read().splitlines()
                for raw_ln in raw_lines:
                    obj = json.loads(raw_ln.decode("ascii"))
                    kind = obj.get("kind")
                    if kind in ("checkpoint_intent", "checkpoint_commit"):
                        seq = obj.get("seq")
                        ckpt_entries.append((seq, kind))
                        if kind == "checkpoint_intent" and ckpt_sha is not None and obj.get("encrypted"):
                            try:
                                dec = self.cipher.decrypt_for(
                                    base64.b64decode(obj["payload"], validate=True),
                                    object_type="ledger", seq=seq, kind="checkpoint_intent",
                                )
                                if json.loads(dec.decode("ascii")).get("state_sha256") == ckpt_sha:
                                    matched_intent_seq = seq
                            except Exception:
                                pass
            except (OSError, ValueError, UnicodeDecodeError):
                pass

        call_idx = [0]

        def staged_decrypt(blob: bytes) -> bytes:
            idx = call_idx[0]
            call_idx[0] += 1
            if idx == 0:
                if matched_intent_seq is None:
                    raise CipherError("no matching checkpoint_intent for checkpoint state")
                return self.cipher.decrypt_for(
                    blob, object_type="checkpoint", seq=matched_intent_seq, kind="checkpoint_state"
                )
            pos = idx - 1
            if pos >= len(ckpt_entries):
                raise CipherError("unexpected decryption call")
            e_seq, e_kind = ckpt_entries[pos]
            return self.cipher.decrypt_for(blob, object_type="ledger", seq=e_seq, kind=e_kind)

        return staged_decrypt

    def read_entries(self, kind: str) -> list[dict]:
        """Verify ledger against witness and return decrypted entries of ``kind``."""
        with self.locked():
            self._require_fresh()
            out = []
            for obj in ledger._read_entries(self.ledger_path):
                if obj["kind"] == kind:
                    decrypt_fn = self.cipher.bound_decrypt("ledger", obj["seq"], obj["kind"])
                    obj["payload"] = ledger.decode_data(obj["payload"], obj["encrypted"], decrypt_fn)
                    out.append(obj)
            return out

    def restore(self, repair: bool = False) -> dict:
        """Restore under the witness head. ``repair=False`` performs no write."""
        try:
            with self.locked():
                expected = self._expected_head()
                ok, det = ledger.verify_chain(
                    self.ledger_path, self.anchor_path, key=self._key,
                    expected_head=expected, lock_timeout=self.lock_timeout,
                )
                if not ok:
                    return {"ok": False, "error": "ledger invalido: " + str(det),
                            "fail_closed": True, "external_action_allowed": 0}
                repair_encrypt = (
                    self.cipher.bound_encrypt("ledger", det["entries"], "checkpoint_commit")
                    if repair else None
                )
                return checkpoint.restore_checkpoint(
                    self.state_dir, self.ledger_path, self.anchor_path, repair=repair,
                    key=self._key, decrypt=self.restore_decryptor(), encrypt=repair_encrypt,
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
        """Move the witness forward to the fully verified local head with a chain proof.

        For use after an ``on_head`` failure or to enrol an existing ledger. The
        witness refuses to move backwards or accept a forked history.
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
            proof = None
            if prev is not None and det["entries"] > prev[0]:
                with open(self.ledger_path, "rb") as f:
                    entries = [json.loads(ln.decode("ascii")) for ln in f.read().splitlines()]
                if len(entries) <= prev[0] or entries[prev[0]].get("hash") != prev[1]:
                    raise AdapterError("witness refused reconcile: local ledger forked at witness seq %d" % prev[0])
                proof = [
                    {"seq": e["seq"], "prev_hash": e["prev_hash"], "hash": e["hash"]}
                    for e in entries[prev[0]:]
                ]
            try:
                self.witness.reconcile(det["entries"] - 1, det["head_hash"], approver, reason, proof=proof)
            except WitnessError as e:
                raise AdapterError("witness refused reconcile: " + str(e)) from None
            return {"ok": True, "seq": det["entries"] - 1, "head_hash": det["head_hash"],
                    "approver": approver, "external_action_allowed": 0}


def open_reference_adapter(ledger_path: str, state_dir: str, witness_db: str,
                           vault: KeyVault, **kw) -> ReferenceAdapter:
    """Convenience constructor: witness stream = mission_id, key = vault witness key."""
    witness = SQLiteWitness(witness_db, vault.mission_id, vault.witness_key)
    return ReferenceAdapter(ledger_path, state_dir, vault, witness, **kw)


CoreErrors = (LedgerError, CheckpointError)
