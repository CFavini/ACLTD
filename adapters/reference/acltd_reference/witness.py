"""REFERENCE external witnesses for the ACLTD ``on_head`` / ``expected_head`` contract.

Includes:

* ``SQLiteWitness``: local signed append-only SQLite log (reference only;
  vulnerable to tail truncation if placed in the same trust/backup domain).
* ``RemoteWitnessServer`` & ``HttpWitnessClient`` (Fase C Deep Tech): separate
  trust-domain witness service with Ed25519 cosignatures, mandatory consistency
  proofs on reconcile, and client-side anti-rollback head pinning.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import sqlite3
import threading
import time
from typing import Callable
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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


def _verify_consistency_proof(last_seq: int, last_hash: str, seq: int,
                              head_hash: str, proof: list[dict]) -> None:
    """Verify contiguous hash-chain ancestry from (last_seq, last_hash) to (seq, head_hash)."""
    if not isinstance(proof, list) or len(proof) < 2:
        raise WitnessError("consistency proof invalid (fork or gap)")
    first = proof[0]
    if (not isinstance(first, dict) or type(first.get("seq")) is not int
            or first.get("seq") != last_seq or first.get("hash") != last_hash):
        raise WitnessError("consistency proof invalid: anchor mismatch (fork)")
    prev_seq = last_seq
    prev_hash = last_hash
    for link in proof[1:]:
        if not isinstance(link, dict):
            raise WitnessError("consistency proof invalid: malformed link")
        l_seq = link.get("seq")
        l_prev = link.get("prev_hash")
        l_hash = link.get("hash")
        if (type(l_seq) is not int or l_seq != prev_seq + 1
                or l_prev != prev_hash
                or not isinstance(l_hash, str) or not _HEX64.match(l_hash)):
            raise WitnessError("consistency proof invalid (fork or gap)")
        prev_seq = l_seq
        prev_hash = l_hash
    if prev_seq != seq or prev_hash != head_hash:
        raise WitnessError("consistency proof invalid: target head mismatch")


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

    def _append(self, seq, head_hash, kind, approver=None, reason=None,
                require_next=True, proof=None, require_proof=False):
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
            elif last is not None:
                if seq <= last["seq"]:
                    raise WitnessError("reconcile cannot move the witness backwards")
                if require_proof and proof is None:
                    raise WitnessError("consistency proof required for reconcile")
                if proof is not None:
                    _verify_consistency_proof(last["seq"], last["head_hash"], seq, head_hash, proof)
            body = {"stream": self.stream, "seq": seq, "head_hash": head_hash, "kind": kind,
                    "approver": approver, "reason": reason,
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "prev_mac": last["mac"] if last else GENESIS}
            db.execute(
                "INSERT INTO heads (stream, seq, head_hash, kind, approver, reason, ts, prev_mac, mac)"
                " VALUES (:stream, :seq, :head_hash, :kind, :approver, :reason, :ts, :prev_mac, :mac)",
                dict(body, mac=self._mac(body)))
            db.execute("COMMIT")
            return body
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
    def reconcile(self, seq: int, head_hash: str, approver: str, reason: str,
                  *, proof: list[dict] | None = None, require_proof: bool = False) -> None:
        """Record a head after an ``on_head`` failure or enrolment of an existing ledger.

        Only moves forward. When ``proof`` is provided (or ``require_proof=True``),
        verifies full hash-chain ancestry from the prior witnessed head.
        """
        self._append(seq, head_hash, "reconcile", _one_line(approver, "approver"),
                     _one_line(reason, "reason"), require_next=False,
                     proof=proof, require_proof=require_proof)

    def history(self) -> list[dict]:
        db = self._connect()
        try:
            return [{k: r[k] for k in ("seq", "head_hash", "kind", "approver", "reason", "ts")}
                    for r in self._verified(db)]
        finally:
            db.close()


# -------------------------------------------- separate trust-domain witness

class RemoteWitnessServer:
    """Reference HTTP witness in a separate trust domain with Ed25519 cosignatures."""

    reference_only = True

    def __init__(
        self,
        db_path: str,
        *,
        signing_key: Ed25519PrivateKey | None = None,
        witness_hmac_key: bytes | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        witness_id: str = "acltd-witness-v1",
    ):
        self.db_path = db_path
        self._priv = signing_key or Ed25519PrivateKey.generate()
        self.public_key_bytes = self._priv.public_key().public_bytes_raw()
        self._hmac_key = witness_hmac_key or os.urandom(32)
        self.host = host
        self.port = port
        self.witness_id = _one_line(witness_id, "witness_id")
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def _witness(self, stream: str) -> SQLiteWitness:
        return SQLiteWitness(self.db_path, stream, self._hmac_key)

    def _sign_head(self, stream: str, seq: int, head_hash: str, ts: str) -> dict:
        payload = {
            "witness_id": self.witness_id,
            "stream": stream,
            "seq": seq,
            "head_hash": head_hash,
            "ts": ts,
        }
        sig = self._priv.sign(_canon(payload))
        return dict(payload, sig=base64.b64encode(sig).decode("ascii"))

    def start(self) -> "RemoteWitnessServer":
        srv_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, obj: dict) -> None:
                body = _canon(obj)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 4 * 1024 * 1024:
                    raise WitnessError("invalid request body length")
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise WitnessError("request body must be a JSON object")
                return data

            def do_GET(self):
                if not self.path.startswith("/v1/heads/"):
                    self._send(404, {"ok": False, "error": "not found"})
                    return
                stream = urllib.parse.unquote(self.path[len("/v1/heads/"):])
                try:
                    with srv_ref._lock:
                        w = srv_ref._witness(stream)
                        hist = w.history()
                        if not hist:
                            self._send(200, {"ok": True, "head": None})
                        else:
                            last = hist[-1]
                            self._send(200, {
                                "ok": True,
                                "head": srv_ref._sign_head(stream, last["seq"], last["head_hash"], last["ts"]),
                            })
                except WitnessError as e:
                    self._send(409, {"ok": False, "error": str(e)})

            def do_POST(self):
                try:
                    data = self._read_json()
                    stream = data.get("stream")
                    seq = data.get("seq")
                    head_hash = data.get("head_hash")
                    with srv_ref._lock:
                        w = srv_ref._witness(stream)
                        if self.path == "/v1/heads":
                            body = w._append(seq, head_hash, "head")
                        elif self.path == "/v1/reconcile":
                            approver = _one_line(data.get("approver"), "approver")
                            reason = _one_line(data.get("reason"), "reason")
                            proof = data.get("proof")
                            body = w._append(
                                seq, head_hash, "reconcile", approver, reason,
                                require_next=False, proof=proof, require_proof=True,
                            )
                        else:
                            self._send(404, {"ok": False, "error": "not found"})
                            return
                        signed = srv_ref._sign_head(stream, body["seq"], body["head_hash"], body["ts"])
                        self._send(200, {"ok": True, "head": signed})
                except (WitnessError, ValueError, TypeError) as e:
                    self._send(409, {"ok": False, "error": str(e)})

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        actual_host, actual_port = self._httpd.server_address
        self.url = f"http://{actual_host}:{actual_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> "RemoteWitnessServer":
        return self.start()

    def __exit__(self, *args) -> None:
        self.close()


class HttpWitnessClient:
    """Client for a separate-domain witness with Ed25519 verification & head pinning."""

    reference_only = True

    def __init__(
        self,
        base_url: str,
        stream: str,
        public_key_bytes: bytes,
        *,
        timeout: float = 5.0,
        witness_id: str | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.stream = _one_line(stream, "stream")
        self._pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        self.timeout = timeout
        self._witness_id = witness_id
        self._pinned: tuple[int, str] | None = None
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "HttpWitnessClient(%r, stream=%r)" % (self.base_url, self.stream)

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        data = None if body is None else _canon(body)
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                err_obj = json.loads(raw)
                raise WitnessError(err_obj.get("error", raw)) from None
            except ValueError:
                raise WitnessError("witness HTTP error %d" % e.code) from None
        except Exception as e:
            raise WitnessError("witness unreachable: " + str(e)) from None

    def _verify_signed(self, signed: dict | None) -> tuple[int, str] | None:
        with self._lock:
            if signed is None:
                if self._pinned is not None:
                    raise WitnessError(
                        "witness rollback/truncation detected against pinned seq %d" % self._pinned[0]
                    )
                return None
            if not isinstance(signed, dict):
                raise WitnessError("invalid witness response")
            sig_b64 = signed.get("sig")
            if not isinstance(sig_b64, str):
                raise WitnessError("invalid witness cosignature")
            try:
                payload = {
                    "witness_id": signed["witness_id"],
                    "stream": signed["stream"],
                    "seq": signed["seq"],
                    "head_hash": signed["head_hash"],
                    "ts": signed["ts"],
                }
                sig = base64.b64decode(sig_b64, validate=True)
                self._pub.verify(sig, _canon(payload))
            except (KeyError, ValueError, InvalidSignature):
                raise WitnessError("invalid witness cosignature") from None
            if payload["stream"] != self.stream:
                raise WitnessError("witness stream mismatch")
            if self._witness_id is not None and payload["witness_id"] != self._witness_id:
                raise WitnessError("witness identity mismatch")
            if self._pinned is not None:
                if payload["seq"] < self._pinned[0]:
                    raise WitnessError("witness rollback detected against pinned head")
                if payload["seq"] == self._pinned[0] and payload["head_hash"] != self._pinned[1]:
                    raise WitnessError("witness equivocation detected against pinned head")
            self._witness_id = payload["witness_id"]
            self._pinned = (payload["seq"], payload["head_hash"])
            return payload["seq"], payload["head_hash"]

    def on_head(self, seq: int, head_hash: str) -> None:
        resp = self._request("POST", "/v1/heads", {"stream": self.stream, "seq": seq, "head_hash": head_hash})
        self._verify_signed(resp.get("head"))

    def head(self) -> tuple[int, str] | None:
        resp = self._request("GET", "/v1/heads/" + urllib.parse.quote(self.stream, safe=""))
        return self._verify_signed(resp.get("head"))

    def expected_head(self) -> dict | None:
        h = self.head()
        return None if h is None else {"seq": h[0], "head_hash": h[1]}

    def reconcile(self, seq: int, head_hash: str, approver: str, reason: str,
                  *, proof: list[dict] | None = None) -> None:
        resp = self._request("POST", "/v1/reconcile", {
            "stream": self.stream,
            "seq": seq,
            "head_hash": head_hash,
            "approver": _one_line(approver, "approver"),
            "reason": _one_line(reason, "reason"),
            "proof": proof,
        })
        self._verify_signed(resp.get("head"))
