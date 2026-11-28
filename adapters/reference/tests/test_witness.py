import os
import sqlite3
import tempfile
import unittest

from acltd_reference.witness import SQLiteWitness, WitnessError

H = ["%064x" % i for i in range(1, 10)]


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="acltd-wit-")
        self.db = os.path.join(self.dir, "w.sqlite3")
        self.key = os.urandom(32)
        self.w = SQLiteWitness(self.db, "m", self.key)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_contiguous_heads_only(self):
        self.assertIsNone(self.w.expected_head())
        with self.assertRaises(WitnessError):
            self.w.on_head(1, H[0])  # first head must be seq 0
        self.w.on_head(0, H[0])
        self.w.on_head(1, H[1])
        for seq in (1, 0, 3):  # repeat, backwards, gap
            with self.assertRaises(WitnessError):
                self.w.on_head(seq, H[2])
        self.assertEqual(self.w.expected_head(), {"seq": 1, "head_hash": H[1]})

    def test_rejects_malformed(self):
        for seq, h in ((0, "XYZ"), (-1, H[0]), (True, H[0]), (0, ("ab" * 32).upper())):
            with self.assertRaises(WitnessError):
                self.w.on_head(seq, h)

    def test_streams_are_independent(self):
        other = SQLiteWitness(self.db, "other", self.key)
        self.w.on_head(0, H[0])
        self.assertIsNone(other.expected_head())
        other.on_head(0, H[5])
        self.assertEqual(self.w.head(), (0, H[0]))

    def test_triggers_block_update_and_delete(self):
        self.w.on_head(0, H[0])
        db = sqlite3.connect(self.db)
        try:
            for sql in ("UPDATE heads SET seq = 5", "DELETE FROM heads"):
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute(sql)
        finally:
            db.close()

    def _tamper(self, *sql):
        db = sqlite3.connect(self.db)
        try:
            db.execute("DROP TRIGGER heads_no_update")
            db.execute("DROP TRIGGER heads_no_delete")
            for s in sql:
                db.execute(s)
            db.commit()
        finally:
            db.close()

    def test_modified_row_detected(self):
        self.w.on_head(0, H[0])
        self.w.on_head(1, H[1])
        self._tamper("UPDATE heads SET head_hash = '%s' WHERE seq = 1" % H[7])
        with self.assertRaises(WitnessError):
            self.w.head()

    def test_removed_middle_row_detected(self):
        for i in range(3):
            self.w.on_head(i, H[i])
        self._tamper("DELETE FROM heads WHERE seq = 1")
        with self.assertRaises(WitnessError):
            self.w.head()

    def test_wrong_key_detected(self):
        self.w.on_head(0, H[0])
        with self.assertRaises(WitnessError):
            SQLiteWitness(self.db, "m", os.urandom(32)).head()

    def test_reconcile_forward_only_with_approver(self):
        self.w.on_head(0, H[0])
        with self.assertRaises(WitnessError):
            self.w.reconcile(5, H[5], "", "r")
        with self.assertRaises(WitnessError):
            self.w.reconcile(5, H[5], "Ana\nBob", "r")
        with self.assertRaises(WitnessError):
            self.w.reconcile(0, H[1], "Ana", "back")
        self.w.reconcile(5, H[5], "Ana", "on_head outage")
        self.assertEqual(self.w.head(), (5, H[5]))
        self.w.on_head(6, H[6])
        kinds = [r["kind"] for r in self.w.history()]
        self.assertEqual(kinds, ["head", "reconcile", "head"])

    def test_tail_truncation_is_the_documented_limit(self):
        """Dropping the NEWEST rows is not detectable by the witness itself (trust assumption)."""
        for i in range(3):
            self.w.on_head(i, H[i])
        self._tamper("DELETE FROM heads WHERE seq = 2")
        self.assertEqual(self.w.head(), (1, H[1]))
