"""Fase C Deep Tech permanent tests: AES-GCM-SIV + key commitment, AAD binding, rotation, remote witness."""
from __future__ import annotations

import base64
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

from acltd_reference import (
    AESGCMSIVCipher,
    CipherError,
    FileKeySource,
    HttpWitnessClient,
    KeyVault,
    ReferenceAdapter,
    RemoteWitnessServer,
    WitnessError,
)
from acltd_reference._core import LedgerError, checkpoint, ledger

import refhelpers


class CipherDeepTechTests(unittest.TestCase):
    def test_nonce_reuse_resistant_aes_gcm_siv(self):
        """RED-CIP-04: under repeated nonce, AES-GCM-SIV does NOT leak P1 ^ P2."""
        c = AESGCMSIVCipher(os.urandom(32), context=b"siv-mission")
        p1 = b"CONFIDENCIAL-AAAA"
        p2 = b"CONFIDENCIAL-BBBB"
        with mock.patch("os.urandom", return_value=b"\xAA" * 12):
            b1 = c.encrypt(p1)
            b2 = c.encrypt(p2)
        ct1, ct2 = b1[49:-16], b2[49:-16]
        xor_ct = bytes(a ^ b for a, b in zip(ct1, ct2))
        xor_pt = bytes(a ^ b for a, b in zip(p1, p2))
        self.assertNotEqual(xor_ct, xor_pt)
        self.assertEqual(c.decrypt(b1), p1)
        self.assertEqual(c.decrypt(b2), p2)

    def test_key_commitment_tamper_rejected(self):
        """RED-CIP-04: explicit 32-byte key commitment rejects multi-key confusion / commitment flip."""
        c = AESGCMSIVCipher(os.urandom(32), context=b"kc-mission")
        blob = bytearray(c.encrypt(b'{"ok":1}'))
        blob[20] ^= 0x01  # flip inside the 32-byte commitment field (bytes 17..49)
        with self.assertRaises(CipherError) as cm:
            c.decrypt(bytes(blob))
        self.assertIn("commitment", str(cm.exception))

    def test_enforced_invocation_limit_and_key_id_rotation(self):
        """RED-CIP-04: invocation cap is enforced in runtime and rotate() advances key_id via HKDF."""
        td = tempfile.mkdtemp(prefix="acltd-rot-")
        try:
            kp = FileKeySource.provision(os.path.join(td, "master.key"))
            vault = KeyVault(FileKeySource(kp), "rot-mission")
            c = AESGCMSIVCipher(
                vault.aead_key,
                context=b"rot-mission",
                key_resolver=vault.aead_key_for,
                max_invocations=3,
            )
            blobs = [c.encrypt(b"msg-%d" % i) for i in range(3)]
            with self.assertRaises(CipherError) as cm:
                c.encrypt(b"msg-4-over-limit")
            self.assertIn("invocation limit", str(cm.exception))
            new_kid = c.rotate()
            self.assertEqual(new_kid, 1)
            self.assertEqual(c.invocations, 0)
            b_new = c.encrypt(b"msg-after-rotate")
            # Both key_id=0 and key_id=1 blobs remain decryptable via key_resolver.
            for i, b in enumerate(blobs):
                self.assertEqual(c.decrypt(b), b"msg-%d" % i)
            self.assertEqual(c.decrypt(b_new), b"msg-after-rotate")
            self.assertNotEqual(vault.aead_key(0), vault.aead_key(1))
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_object_seq_kind_aad_blocks_swap_even_with_forged_core_mac(self):
        """RED-CIP-03: swapping ledger->checkpoint or seq0->seq1 ciphertext fails AEAD even with ledger_key."""
        m = refhelpers.Mission("dt-aad")
        try:
            m.adapter.append("note", {"k": "v0"})  # seq 0
            m.adapter.append("note", {"k": "v1"})  # seq 1
            m.adapter.write_checkpoint(refhelpers.state(mission_id="dt-aad"))

            # Unbound decrypt must fail on adapter-written blob.
            raw_lines = open(m.ledger, "rb").read().splitlines()
            e0 = json.loads(raw_lines[0])
            with self.assertRaises(CipherError):
                m.adapter.cipher.decrypt(base64.b64decode(e0["payload"]))

            # Swap seq 0 payload into checkpoint.json AND forge core state_sha256 + core MAC.
            cp_path = os.path.join(m.state_dir, "checkpoint.json")
            env = json.loads(open(cp_path, "rb").read().decode("ascii"))
            env.pop("mac", None)
            env["state"] = e0["payload"]
            env["state_sha256"] = checkpoint._sha256_text(checkpoint._state_body(e0["payload"]))
            env = ledger._seal(env, m.adapter._key)
            open(cp_path, "wb").write(checkpoint._state_body(env).encode("ascii"))

            res = m.adapter.restore(repair=False)
            self.assertFalse(res["ok"])
            self.assertTrue(res["fail_closed"])

            # Swap seq 0 payload into seq 1 decryptor directly -> must fail AAD check.
            with self.assertRaises(CipherError):
                m.adapter.cipher.decrypt_for(
                    base64.b64decode(e0["payload"]),
                    object_type="ledger", seq=1, kind="note",
                )
        finally:
            m.cleanup()


class RemoteWitnessDeepTechTests(unittest.TestCase):
    def test_remote_witness_end_to_end_reconcile_fork_and_tail_truncation(self):
        """RED-RBK-08: separate trust-domain witness with Ed25519, consistency proof, and head pinning."""
        td = tempfile.mkdtemp(prefix="acltd-rwit-")
        try:
            mission_dir = os.path.join(td, "mission")
            state_dir = os.path.join(mission_dir, "state")
            witness_dir = os.path.join(td, "remote-witness")
            secrets_dir = os.path.join(td, "secrets")
            for d in (mission_dir, state_dir, witness_dir, secrets_dir):
                os.makedirs(d)
            kp = FileKeySource.provision(os.path.join(secrets_dir, "master.key"))
            vault = KeyVault(FileKeySource(kp), "rwit-mission")
            lp = os.path.join(mission_dir, "ledger.jsonl")
            wdb = os.path.join(witness_dir, "remote.sqlite3")

            with RemoteWitnessServer(wdb) as srv:
                client = HttpWitnessClient(srv.url, "rwit-mission", srv.public_key_bytes)
                adapter = ReferenceAdapter(lp, state_dir, vault, client, lock_timeout=2.0)

                adapter.append("decision", {"text": "D0"})
                adapter.write_checkpoint(refhelpers.state(mission_id="rwit-mission", rolling_summary="v1"))
                res = adapter.restore()
                self.assertTrue(res["ok"], res)
                resume, meta = adapter.build_resume("Favini")
                self.assertIsNotNone(resume, meta)

                # Wrong public key rejects witness cosignature.
                bad_client = HttpWitnessClient(srv.url, "rwit-mission", os.urandom(32))
                with self.assertRaises(WitnessError):
                    bad_client.expected_head()

                # Simulate local advance during network outage, then legitimate reconcile with proof.
                snap = [
                    adapter.read_entries("decision"),
                    client.expected_head(),
                ]
                self.assertEqual(snap[1]["seq"], 2)
                ledger.append_entry(
                    lp, "decision", {"text": "D3-offline"},
                    key=adapter._key,
                    encrypt=adapter.cipher.bound_encrypt("ledger", 3, "decision"),
                )
                rec_out = adapter.reconcile_witness("Favini", "recovered after outage")
                self.assertTrue(rec_out["ok"])
                self.assertEqual(rec_out["seq"], 3)
                self.assertTrue(adapter.verify()["ok"])

                # Forked reconcile sent directly to RemoteWitnessServer must be refused by server!
                with self.assertRaises(WitnessError):
                    client.reconcile(
                        5, "f" * 64, "Favini", "forged fork",
                        proof=[
                            {"seq": 3, "prev_hash": "0" * 64, "hash": "1" * 64},
                            {"seq": 4, "prev_hash": "1" * 64, "hash": "2" * 64},
                            {"seq": 5, "prev_hash": "2" * 64, "hash": "f" * 64},
                        ],
                    )

                # RED-RBK-08: even if an attacker truncates the remote SQLite tail,
                # HttpWitnessClient pinning detects rollback fail-closed!
                db = sqlite3.connect(wdb)
                try:
                    db.execute("DROP TRIGGER heads_no_delete")
                    db.execute("DELETE FROM heads WHERE seq = 3")
                    db.commit()
                finally:
                    db.close()

                with self.assertRaises(WitnessError) as cm:
                    client.expected_head()
                self.assertIn("rollback", str(cm.exception))
                status = adapter.verify()
                self.assertFalse(status["ok"])
                self.assertTrue(status["fail_closed"])
        finally:
            shutil.rmtree(td, ignore_errors=True)
