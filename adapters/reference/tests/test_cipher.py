import base64
import json
import os
import unittest

from acltd_reference._core import checkpoint, ledger
from acltd_reference.cipher import AESGCMCipher, CipherError

import refhelpers


class CipherUnitTests(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(32)
        self.c = AESGCMCipher(self.key, context=b"mission-a")

    def test_roundtrip_and_random_nonce(self):
        pt = b'{"a":1}'
        b1, b2 = self.c.encrypt(pt), self.c.encrypt(pt)
        self.assertNotEqual(b1, b2)
        self.assertEqual(self.c.decrypt(b1), pt)
        self.assertEqual(len(b1), 1 + 12 + len(pt) + 16)
        self.assertTrue(AESGCMCipher.reference_only)

    def test_any_bit_flip_rejected(self):
        blob = self.c.encrypt(b"payload-payload")
        for i in range(len(blob)):
            bad = bytearray(blob)
            bad[i] ^= 0x01
            with self.assertRaises(CipherError):
                self.c.decrypt(bytes(bad))

    def test_wrong_key_or_context_rejected(self):
        blob = self.c.encrypt(b"x")
        with self.assertRaises(CipherError):
            AESGCMCipher(os.urandom(32), context=b"mission-a").decrypt(blob)
        with self.assertRaises(CipherError):
            AESGCMCipher(self.key, context=b"mission-b").decrypt(blob)

    def test_malformed_inputs_and_key_size(self):
        for bad in (b"", b"\x01" + b"\x00" * 10, b"\x02" + b"\x00" * 40):
            with self.assertRaises(CipherError):
                self.c.decrypt(bad)
        with self.assertRaises(CipherError):
            AESGCMCipher(os.urandom(16)).encrypt(b"x")
        with self.assertRaises(CipherError):
            self.c.encrypt("text")

    def test_repr_redacts_key(self):
        self.assertNotIn(self.key.hex(), repr(self.c))


class CipherWithCoreTests(unittest.TestCase):
    """The hooks work through the unmodified core; the core MAC covers ciphertext."""

    def setUp(self):
        self.m = refhelpers.Mission()
        self.a = self.m.adapter

    def tearDown(self):
        self.m.cleanup()

    def test_ledger_payload_is_base64_ciphertext(self):
        self.a.append("decision", {"text": refhelpers.SECRET_FACT})
        raw = open(self.m.ledger, "rb").read()
        self.assertNotIn(refhelpers.SECRET_FACT.encode(), raw)
        entry = json.loads(raw.splitlines()[-1])
        self.assertTrue(entry["encrypted"])
        blob = base64.b64decode(entry["payload"], validate=True)
        self.assertEqual(blob[:1], b"\x01")
        entries = ledger.last_entries_of_kind(self.m.ledger, "decision", key=self.a._key,
                                              decrypt=self.a.cipher.decrypt)
        self.assertEqual(entries[-1]["payload"], {"text": refhelpers.SECRET_FACT})

    def test_checkpoint_state_encrypted_and_restored(self):
        self.a.write_checkpoint(refhelpers.state())
        raw = open(os.path.join(self.m.state_dir, "checkpoint.json"), "rb").read()
        self.assertNotIn(refhelpers.SECRET_FACT.encode(), raw)
        self.assertNotIn(refhelpers.SECRET_SUMMARY.encode(), raw)
        self.assertTrue(json.loads(raw)["encrypted"])
        res = self.a.restore()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["state"], refhelpers.state())

    def test_core_mac_covers_ciphertext(self):
        self.a.append("note", {"text": "abc"})
        lines = open(self.m.ledger, "rb").read().splitlines(keepends=True)
        entry = json.loads(lines[-1])
        blob = bytearray(base64.b64decode(entry["payload"]))
        blob[-1] ^= 0x01
        entry["payload"] = base64.b64encode(bytes(blob)).decode()
        lines[-1] = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode()
        open(self.m.ledger, "wb").write(b"".join(lines))
        ok, det = ledger.verify_chain(self.m.ledger, key=self.a._key)
        self.assertFalse(ok)
        self.assertIn("hash adulterado", det["error"])

    def test_wrong_decrypt_hook_fails_closed(self):
        self.a.write_checkpoint(refhelpers.state())
        other = AESGCMCipher(os.urandom(32), context=b"ref-demo")
        res = checkpoint.restore_checkpoint(self.m.state_dir, self.m.ledger, key=self.a._key,
                                            decrypt=other.decrypt, repair=False)
        self.assertFalse(res["ok"])
        self.assertTrue(res["fail_closed"])
