"""Demonstration: whole-set rollback is invisible to local files, caught by the witness."""
import os
import unittest

from acltd_reference import AdapterError
from acltd_reference._core import checkpoint, ledger

import refhelpers


class WholeSetRollbackTests(unittest.TestCase):
    def setUp(self):
        self.m = refhelpers.Mission()
        self.a = self.m.adapter
        # t1: decision A + checkpoint v1, then a coherent backup of the local set.
        self.a.append("decision", {"text": "A: aprovado lote 1"})
        self.a.write_checkpoint(refhelpers.state(rolling_summary="v1"))
        self.snap = self.m.snapshot()
        self.old_head = self.a.witness.expected_head()
        # t2: the mission moves on; decision B ("lote 1 ja enviado") + checkpoint v2.
        self.a.append("decision", {"text": "B: lote 1 ja enviado, nao reenviar"})
        self.a.write_checkpoint(refhelpers.state(rolling_summary="v2"))
        self.new_head = self.a.witness.expected_head()
        # t3: someone restores the ENTIRE older set (ledger + anchor + checkpoint).
        self.m.restore_snapshot(self.snap)

    def tearDown(self):
        self.m.cleanup()

    def test_core_alone_accepts_the_authentic_old_set(self):
        """Baseline: without expected_head the old set is authentic and restores (documented gap)."""
        ok, det = ledger.verify_chain(self.m.ledger, key=self.a._key)
        self.assertTrue(ok, det)
        self.assertEqual(det["entries"] - 1, self.old_head["seq"])
        res = checkpoint.restore_checkpoint(self.m.state_dir, self.m.ledger, key=self.a._key,
                                            decrypt=self.a.restore_decryptor(), repair=False)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["state"]["rolling_summary"], "v1")  # decision B silently lost

    def test_witness_head_detects_rollback_on_verify_and_restore(self):
        self.assertGreater(self.new_head["seq"], self.old_head["seq"])
        status = self.a.verify()
        self.assertFalse(status["ok"])
        self.assertTrue(status["fail_closed"])
        self.assertIn("cabeca externa divergente", status["error"])
        res = self.a.restore()
        self.assertFalse(res["ok"])
        self.assertIn("cabeca externa divergente", res["error"])
        resume, meta = self.a.build_resume("Reviewer")
        self.assertIsNone(resume)
        self.assertFalse(meta["ok"])

    def test_core_with_expected_head_refuses_directly(self):
        res = checkpoint.restore_checkpoint(self.m.state_dir, self.m.ledger, key=self.a._key,
                                            decrypt=self.a.restore_decryptor(), repair=False,
                                            expected_head=self.a.witness.expected_head())
        self.assertFalse(res["ok"])

    def test_no_write_on_top_of_rolled_back_set(self):
        size = os.path.getsize(self.m.ledger)
        with self.assertRaises(AdapterError):
            self.a.append("decision", {"text": "C: reenviar lote 1"})
        with self.assertRaises(AdapterError):
            self.a.write_checkpoint(refhelpers.state(rolling_summary="v3"))
        self.assertEqual(os.path.getsize(self.m.ledger), size)
        self.assertEqual(self.a.witness.expected_head(), self.new_head)

    def test_rolled_back_set_cannot_be_reanchored(self):
        with self.assertRaises(AdapterError) as cm:
            self.a.reconcile_witness("Operator", "try to accept old backup")
        self.assertIn("backwards", str(cm.exception))
        self.assertEqual(self.a.witness.expected_head(), self.new_head)
