import os
import threading
import unittest

from acltd_reference import AdapterError, LedgerBusy
from acltd_reference._core import LedgerError, checkpoint, ledger

import refhelpers


class AdapterFlowTests(unittest.TestCase):
    def setUp(self):
        self.m = refhelpers.Mission()
        self.a = self.m.adapter

    def tearDown(self):
        self.m.cleanup()

    def test_fresh_mission_checkpoint_restore_resume(self):
        self.assertTrue(self.a.verify()["ok"])
        self.assertFalse(self.a.restore()["ok"])  # no checkpoint yet: fail closed
        res = self.a.write_checkpoint(refhelpers.state())
        self.assertTrue(res["ok"])
        self.assertEqual(res["external_action_allowed"], 0)
        head = self.a.witness.expected_head()
        status = self.a.verify()
        self.assertTrue(status["ok"], status)
        self.assertEqual({"seq": status["head_seq"], "head_hash": status["head_hash"]}, head)
        restored = self.a.restore()
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(restored["state"], refhelpers.state())
        resume, meta = self.a.build_resume("Reviewer One")
        self.assertIsNotNone(resume, meta)
        self.assertIn("aprovador: Reviewer One", resume.system)
        self.assertIn(refhelpers.SECRET_FACT, resume.system)
        self.assertIn(refhelpers.SECRET_SUMMARY, resume.data)
        self.assertNotIn(refhelpers.SECRET_SUMMARY, resume.system)
        self.assertEqual(meta["external_action_allowed"], 0)

    def test_resume_requires_approver(self):
        self.a.write_checkpoint(refhelpers.state())
        for bad in ("", "a\nb", "[GAPS x"):
            resume, meta = self.a.build_resume(bad)
            self.assertIsNone(resume)
            self.assertFalse(meta["ok"])

    def test_scope_lists_only_configured_paths(self):
        scope = self.a.scope()
        self.assertEqual(set(scope), {"ledger", "anchor", "lock", "checkpoint", "witness"})
        self.a.write_checkpoint(refhelpers.state())
        written = set(os.path.normcase(p) for p in self.m.mission_files())
        allowed = set(os.path.normcase(p) for p in scope.values())
        # sqlite may keep a transient journal next to the db; nothing else may appear.
        extra = {p for p in written - allowed if not p.endswith("-journal")}
        self.assertEqual(extra, set())

    def test_witness_empty_but_ledger_nonempty_refused(self):
        self.a.write_checkpoint(refhelpers.state())
        os.remove(self.m.witness_db)
        fresh = refhelpers.open_reference_adapter(self.m.ledger, self.m.state_dir,
                                                  self.m.witness_db, self.m.vault)
        for res in (fresh.verify(), fresh.restore()):
            self.assertFalse(res["ok"])
            self.assertIn("witness has no head", res["error"])
        with self.assertRaises(AdapterError):
            fresh.append("note", {"x": 1})
        # Human enrolment re-anchors the verified local head.
        out = fresh.reconcile_witness("Operator", "witness lost; enrol verified ledger")
        self.assertTrue(out["ok"])
        self.assertTrue(fresh.restore()["ok"])

    def test_on_head_failure_stops_writes_until_human_reconcile(self):
        self.a.write_checkpoint(refhelpers.state())
        real = self.a.witness.on_head

        def outage(seq, head_hash):
            raise RuntimeError("witness unreachable")
        self.a.witness.on_head = outage
        with self.assertRaises(LedgerError) as cm:
            self.a.append("decision", {"text": "x"})
        self.assertIn("on_head falhou", str(cm.exception))
        self.a.witness.on_head = real
        # Local line persisted; witness is behind -> every use refuses.
        status = self.a.verify()
        self.assertFalse(status["ok"])
        self.assertIn("expected_head", status["error"])
        with self.assertRaises(AdapterError):
            self.a.append("decision", {"text": "retry"})
        self.assertFalse(self.a.restore()["ok"])
        self.a.reconcile_witness("Operator", "witness outage reconciled")
        self.assertTrue(self.a.verify()["ok"])
        self.a.append("decision", {"text": "after reconcile"})
        self.assertTrue(self.a.restore()["ok"])

    def test_ledger_busy_is_raised_not_swallowed(self):
        self.a.write_checkpoint(refhelpers.state())
        self.a.lock_timeout = 0.2
        held, release = threading.Event(), threading.Event()

        def holder():
            with ledger.ledger_lock(self.m.ledger):
                held.set()
                release.wait(10)
        t = threading.Thread(target=holder)
        t.start()
        try:
            held.wait(5)
            size = os.path.getsize(self.m.ledger)
            for call in (self.a.verify, self.a.restore,
                         lambda: self.a.append("note", {"x": 1}),
                         lambda: self.a.write_checkpoint(refhelpers.state())):
                with self.assertRaises(LedgerBusy):
                    call()
            self.assertEqual(os.path.getsize(self.m.ledger), size)
        finally:
            release.set()
            t.join()
        self.assertTrue(self.a.verify()["ok"])

    def test_pending_commit_repair_is_encrypted_and_witnessed(self):
        real_append = checkpoint.append_entry

        def crash_before_commit(path, kind, payload, **kw):
            if kind == "checkpoint_commit":
                raise OSError("simulated crash before commit")
            return real_append(path, kind, payload, **kw)
        checkpoint.append_entry = crash_before_commit
        try:
            with self.assertRaises(checkpoint.CheckpointError):
                self.a.write_checkpoint(refhelpers.state())
        finally:
            checkpoint.append_entry = real_append
        before = self.a.witness.expected_head()
        ro = self.a.restore(repair=False)
        self.assertTrue(ro["ok"], ro)
        self.assertIn("repair=False", ro["recovery_note"])
        self.assertEqual(self.a.witness.expected_head(), before)  # read-only: no write
        rw = self.a.restore(repair=True)
        self.assertTrue(rw["ok"], rw)
        self.assertIn("commit reparado", rw["recovery_note"])
        self.assertEqual(self.a.witness.expected_head()["seq"], before["seq"] + 1)
        commits = ledger.last_entries_of_kind(self.m.ledger, "checkpoint_commit", key=self.a._key,
                                              decrypt=self.a.cipher.decrypt)
        self.assertTrue(commits[-1]["encrypted"])
        self.assertEqual(commits[-1]["payload"]["repair"], 1)
        self.assertTrue(self.a.verify()["ok"])
