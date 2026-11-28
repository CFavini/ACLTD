"""REFERENCE external witness for the ACLTD ``on_head`` / ``expected_head`` contract.

Why it exists: authenticated local files cannot detect a *complete*, authentic,
older ledger + anchor + checkpoint set restored from backup (whole-set
rollback). The core exposes two hooks for this; the witness implements them:

* ``on_head(seq, head_hash)``: the core calls it after each durable local
  append (under the ledger lock). The witness appends one signed row.
* ``expected_head()``: returns the last trusted ``{"seq", "head_hash"}`` to
  pass as ``expected_head=`` to ``verify_chain`` / ``restore_checkpoint``,
  which then refuse any ledger whose head differs.

Storage: one SQLite table per database, append-only (UPDATE/DELETE blocked by
triggers), rows chained per stream with HMAC-SHA256 under a witness key that is
separate from the ledger key. Heads must be contiguous: the first head of a
stream is seq 0 and every later head is exactly ``last + 1``. Anything else is
refused, so the core reports ``on_head falhou`` and the caller must stop.

TRUST ASSUMPTION (read before using): the witness only helps if an attacker who
can restore old ACLTD files CANNOT also roll back this database and its key.
A local SQLite file next to the ledger, in the same backup, gives no protection
against that attacker. Truncating the newest witness rows is not detectable
from the witness alone. In production put the witness in a different trust
domain: a separate host/service, WORM/object-lock storage, a transparency log
or a database with its own access control and backups.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from typing import Callable

GENESIS = "0" * 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LINE_BREAKS = "\r\n\v\f\x85\u2028\u2029"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS heads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stream TEXT NOT NULL,
    seq INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('head', 'reconcile')),
    approver TEXT,
    reason TEXT,
    ts TEXT NOT NULL,
    prev_mac TEXT NOT NULL,
    mac TEXT NOT NULL,
    UNIQUE (stream, seq)
);
CREATE TRIGGER IF NOT EXISTS heads_no_update BEFORE UPDATE ON heads
BEGIN SELECT RAISE(ABORT, 'acltd witness is append-only'); END;
CREATE TRIGGER IF NOT EXISTS heads_no_delete BEFORE DELETE ON heads
BEGIN SELECT RAISE(ABORT, 'acltd witness is append-only'); END;
"""


class WitnessError(Exception):
    """Witness refused a head or its own records failed verification."""


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _one_line(value, field):
    if not isinstance(value, str) or not value.strip() or any(c in value for c in _LINE_BREAKS):
        raise WitnessError(field + " required, single line")
    return value


class SQLiteWitness:
    """Signed append-only head log in SQLite. Reference only; see module doc."""

    reference_only = True

    def __init__(self, db_path: str, stream: str, key: bytes | Callable[[], bytes]):
        self.db_path = db_path
        self.stream = _one_line(stream, "stream")
        self._key = key
        db = self._connect()
        try:
            db.executescript(_SCHEMA)
        finally:
            db.close()

    def __repr__(self) -> str:
        return "SQLiteWitness(%r, stream=%r, <key redacted>)" % (self.db_path, self.stream)

    # -- internals -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _key_bytes(self) -> bytes:
        value = self._key() if callable(self._key) else self._key
        if not isinstance(value, bytes) or not value:
            raise WitnessError("witness key must be nonempty bytes")
        return value

    def _mac(self, row: dict) -> str:
        return hmac.new(self._key_bytes(), _canon(row), hashlib.sha256).hexdigest()

    def _rows(self, db) -> list[dict]:
        cur = db.execute(
            "SELECT id, stream, seq, head_hash, kind, approver, reason, ts, prev_mac, mac "
            "FROM heads WHERE stream = ? ORDER BY id", (self.stream,))
        names = [c[0] for c in cur.description]
        return [dict(zip(names, r, strict=True)) for r in cur.fetchall()]

    def _verified(self, db) -> list[dict]:
        rows = self._rows(db)
        prev_mac, prev_seq = GENESIS, None
        for row in rows:
            body = {k: row[k] for k in row if k not in ("id", "mac")}
            if not hmac.compare_digest(str(row["mac"]), self._mac(body)):
                raise WitnessError("witness row MAC invalid (tampered witness)")
            if row["prev_mac"] != prev_mac:
                raise WitnessError("witness chain broken (row removed or reordered)")
            if prev_seq is not None and row["seq"] <= prev_seq:
                raise WitnessError("witness seq not increasing")
            prev_mac, prev_seq = row["mac"], row["seq"]
        return rows

    def _append(self, seq, head_hash, kind, approver=None, reason=None, require_next=True):
        if type(seq) is not int or seq < 0:
            raise WitnessError("seq must be a nonnegative integer")
        if not isinstance(head_hash, str) or not _HEX64.match(head_hash):
            raise WitnessError("head_hash must be 64 lowercase hex chars")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = self._verified(db)
            last = rows[-1] if rows else None
            if require_next:
                wanted = 0 if last is None else last["seq"] + 1
                if seq != wanted:
                    raise WitnessError("head seq %d is not the next expected %d" % (seq, wanted))
            elif last is not None and seq <= last["seq"]:
                raise WitnessError("reconcile cannot move the witness backwards")
            body = {"stream": self.stream, "seq": seq, "head_hash": head_hash, "kind": kind,
                    "approver": approver, "reason": reason,
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "prev_mac": last["mac"] if last else GENESIS}
            db.execute(
                "INSERT INTO heads (stream, seq, head_hash, kind, approver, reason, ts, prev_mac, mac)"
                " VALUES (:stream, :seq, :head_hash, :kind, :approver, :reason, :ts, :prev_mac, :mac)",
                dict(body, mac=self._mac(body)))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    # -- core contract ---------------------------------------------------
    def on_head(self, seq: int, head_hash: str) -> None:
        """``on_head`` hook: record the new durable head; refuse non-contiguous heads."""
        self._append(seq, head_hash, "head")

    def head(self) -> tuple[int, str] | None:
        db = self._connect()
        try:
            rows = self._verified(db)
        finally:
            db.close()
        return (rows[-1]["seq"], rows[-1]["head_hash"]) if rows else None

    def expected_head(self) -> dict | None:
        """Value for the core's ``expected_head=``; None when nothing was witnessed."""
        head = self.head()
        return None if head is None else {"seq": head[0], "head_hash": head[1]}

    # -- human-gated maintenance -----------------------------------------
    def reconcile(self, seq: int, head_hash: str, approver: str, reason: str) -> None:
        """Record a head after an ``on_head`` failure or enrolment of an existing ledger.

        Only moves forward. The caller must have fully verified the local ledger
        and obtained the human decision; ``approver`` and ``reason`` are audit
        text, not proof of identity.
        """
        self._append(seq, head_hash, "reconcile", _one_line(approver, "approver"),
                     _one_line(reason, "reason"), require_next=False)

    def history(self) -> list[dict]:
        db = self._connect()
        try:
            return [{k: r[k] for k in ("seq", "head_hash", "kind", "approver", "reason", "ts")}
                    for r in self._verified(db)]
        finally:
            db.close()
