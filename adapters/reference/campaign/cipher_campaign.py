# -*- coding: ascii -*-
"""Hostile campaign against the REFERENCE AES-256-GCM cipher hooks.

    python adapters/reference/campaign/cipher_campaign.py \
        [--evidence-json tests/evidence/FILE.json] [--evidence-txt tests/evidence/FILE.txt]

Reference layer only. The audited core (skill/acltd) is imported read-only
and is not modified. Every attack below must fail closed: decrypt raises,
or the core verify_chain refuses. Any accepted mutation counts as a forgery.
Exit 0 only if forgeries_accepted == 0 and every check passed.

Campaigns:
  K1 byte mutations      every byte of version, nonce, ciphertext and tag,
                         XORed with each of the 255 nonzero masks
  K2 wrong key / AAD     random keys, other HKDF purpose keys, other mission
                         key, random and swapped contexts
  K3 truncation/splice   every truncation length, extensions, nonce/tag splices
  K4 nonce freshness     statistical sample of fresh nonces; forced reuse is
                         detected by the nonce audit (on blobs and on a ledger)
  K5 core MAC binding    tampered ciphertext inside a ledger line, with and
                         without a recomputed entry hash: verify_chain refuses
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(REF))
for p in (REF, os.path.join(REF, "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

import acltd_reference  # noqa: E402
from acltd_reference import FileKeySource, KeyVault  # noqa: E402
from acltd_reference import cipher as cipher_mod  # noqa: E402
from acltd_reference._core import ledger  # noqa: E402
from acltd_reference.cipher import NONCE_BYTES, TAG_BYTES, AESGCMCipher, CipherError  # noqa: E402

import refhelpers  # noqa: E402

PLAINTEXT = json.dumps({"kind": "decision", "text": refhelpers.SECRET_FACT, "lot": 1},
                       sort_keys=True, separators=(",", ":")).encode("ascii")


class Tally:
    """Counts attempts; 'accepted' means decrypt/verify returned success (a forgery)."""

    def __init__(self, name):
        self.name = name
        self.volume = 0
        self.accepted = 0
        self.raw_exceptions = 0
        self.examples = []
        self.notes = {}

    def decrypt_attempt(self, c, blob, label=""):
        self.volume += 1
        try:
            c.decrypt(blob)
        except CipherError:
            return
        except Exception as e:  # fails closed, but not with the documented error type
            self.raw_exceptions += 1
            if len(self.examples) < 5:
                self.examples.append("raw %s %s" % (label, type(e).__name__))
            return
        self.accepted += 1
        if len(self.examples) < 5:
            self.examples.append("ACCEPTED " + label)

    def as_dict(self, extra_ok=True):
        d = {"volume": self.volume, "accepted": self.accepted,
             "raw_exceptions": self.raw_exceptions,
             "ok": self.accepted == 0 and self.raw_exceptions == 0 and bool(extra_ok)}
        d.update(self.notes)
        if self.examples:
            d["examples"] = self.examples
        return d


def region(i, n):
    if i == 0:
        return "version"
    if i <= NONCE_BYTES:
        return "nonce"
    if i >= n - TAG_BYTES:
        return "tag"
    return "ciphertext"


def k1_byte_mutations():
    key = os.urandom(32)
    c = AESGCMCipher(key, context=b"mission-k1")
    blob = c.encrypt(PLAINTEXT)
    control = c.decrypt(blob) == PLAINTEXT
    t = Tally("K1")
    per_region = {}
    for i in range(len(blob)):
        r = region(i, len(blob))
        for mask in range(1, 256):
            bad = bytearray(blob)
            bad[i] ^= mask
            before = t.accepted
            t.decrypt_attempt(c, bytes(bad), "byte %d mask %d" % (i, mask))
            stats = per_region.setdefault(r, {"volume": 0, "accepted": 0})
            stats["volume"] += 1
            stats["accepted"] += t.accepted - before
    t.notes["blob_bytes"] = len(blob)
    t.notes["per_region"] = per_region
    t.notes["control_roundtrip"] = control
    return t.as_dict(control)


def _vault(tmp, mission):
    path = FileKeySource.provision(os.path.join(tmp, mission + ".key"))
    return KeyVault(FileKeySource(path), mission)


def k2_wrong_key_and_aad(volume=2000):
    tmp = tempfile.mkdtemp(prefix="acltd-k2-")
    try:
        va = _vault(tmp, "mission-a")
        vb = _vault(tmp, "mission-b")
        c = AESGCMCipher(va.aead_key, context=b"mission-a")
        blob = c.encrypt(PLAINTEXT)
        control = c.decrypt(blob) == PLAINTEXT
        t = Tally("K2")
        for i in range(volume):
            t.decrypt_attempt(AESGCMCipher(os.urandom(32), context=b"mission-a"), blob, "random key %d" % i)
        # Purpose-key confusion: same master, other HKDF purposes; other mission's AEAD key.
        same_master = va.aead_key()
        for label, k in (("ledger-mac key", va.ledger_key()), ("witness-mac key", va.witness_key()),
                         ("mission-b aead key", vb.aead_key()), ("raw master bytes",
                         base64.b64decode(open(os.path.join(tmp, "mission-a.key"), "rb").read().strip()))):
            if k == same_master:
                raise AssertionError("purpose keys not independent: " + label)
            t.decrypt_attempt(AESGCMCipher(k, context=b"mission-a"), blob, label)
        for i in range(volume):
            ctx = os.urandom(1 + i % 31)
            t.decrypt_attempt(AESGCMCipher(va.aead_key, context=ctx), blob, "random context %d" % i)
        for ctx in (b"", b"mission-b", b"mission-a\x00", b"Mission-a", b"mission-", b"mission-aa"):
            t.decrypt_attempt(AESGCMCipher(va.aead_key, context=ctx), blob, "context %r" % ctx)
        # A blob produced for mission-b with mission-b keys must not open as mission-a.
        other = AESGCMCipher(vb.aead_key, context=b"mission-b").encrypt(PLAINTEXT)
        t.decrypt_attempt(c, other, "cross-mission blob")
        t.notes["control_roundtrip"] = control
        return t.as_dict(control)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def k3_truncation_and_splice():
    key = os.urandom(32)
    c = AESGCMCipher(key, context=b"mission-k3")
    blob = c.encrypt(PLAINTEXT)
    blob2 = c.encrypt(PLAINTEXT[::-1])
    control = c.decrypt(blob) == PLAINTEXT and c.decrypt(blob2) == PLAINTEXT[::-1]
    t = Tally("K3")
    for n in range(len(blob)):
        t.decrypt_attempt(c, blob[:n], "truncate to %d" % n)
    for n in range(1, len(blob)):
        t.decrypt_attempt(c, blob[n:], "drop first %d" % n)
    for n in range(1, 65):
        t.decrypt_attempt(c, blob + os.urandom(n), "extend %d" % n)
        t.decrypt_attempt(c, blob + b"\x00" * n, "extend zeros %d" % n)
    n1 = 1 + NONCE_BYTES
    t.decrypt_attempt(c, blob[:1] + blob2[1:n1] + blob[n1:], "nonce from other blob")
    t.decrypt_attempt(c, blob[:-TAG_BYTES] + blob2[-TAG_BYTES:], "tag from other blob")
    t.decrypt_attempt(c, blob[:n1] + b"\x00" * (len(blob) - n1), "zeroed body")
    t.decrypt_attempt(c, blob[:-TAG_BYTES] + b"\x00" * TAG_BYTES, "zero tag")
    t.decrypt_attempt(c, blob[:n1] + blob[-TAG_BYTES:], "empty ciphertext with tag")
    for bad in (b"", b"\x01", "text", None, bytearray(blob)):
        t.decrypt_attempt(c, bad, "type/shape %r" % type(bad).__name__)
    t.notes["control_roundtrip"] = control
    return t.as_dict(control)


def audit_nonces(blobs):
    """Return duplicated nonces among reference blobs (version || nonce || ...)."""
    seen, dup = set(), set()
    for b in blobs:
        if len(b) < 1 + NONCE_BYTES + TAG_BYTES or b[:1] != cipher_mod.VERSION:
            raise ValueError("not a reference ciphertext")
        n = b[1:1 + NONCE_BYTES]
        (dup if n in seen else seen).add(n)
    return dup


def ledger_blobs(path):
    out = []
    with open(path, "rb") as f:
        for line in f.read().splitlines():
            e = json.loads(line)
            if e["encrypted"]:
                out.append(base64.b64decode(e["payload"], validate=True))
    return out


def k4_nonce_freshness(samples=20000, ledger_appends=200):
    key = os.urandom(32)
    c = AESGCMCipher(key, context=b"mission-k4")
    blobs = [c.encrypt(PLAINTEXT) for _ in range(samples)]
    nonces = [b[1:1 + NONCE_BYTES] for b in blobs]
    unique = len(set(nonces))
    distinct_ct = len(set(blobs))
    counts = [0] * 256
    ones = [0] * (8 * NONCE_BYTES)
    for n in nonces:
        for j, byte in enumerate(n):
            counts[byte] += 1
            for bit in range(8):
                ones[8 * j + bit] += (byte >> bit) & 1
    expected = samples * NONCE_BYTES / 256.0
    chi2 = sum((x - expected) ** 2 / expected for x in counts)
    sigma = (samples ** 0.5) / 2.0
    worst_bit_z = max(abs(x - samples / 2.0) / sigma for x in ones)
    # df=255: mean 255, sd 22.6; 400 is > 6 sd, so a false alarm is negligible.
    stat_ok = unique == samples and distinct_ct == samples and chi2 < 400 and worst_bit_z < 6.0
    no_dup = not audit_nonces(blobs)

    # Forced reuse: os.urandom pinned inside the cipher module.
    fixed = b"\x42" * NONCE_BYTES
    p1, p2 = PLAINTEXT, PLAINTEXT.replace(b"lot\":1", b"lot\":2")
    with mock.patch.object(cipher_mod.os, "urandom", return_value=fixed):
        r1, r2 = c.encrypt(p1), c.encrypt(p2)
    reuse_detected = audit_nonces([r1, r2]) == {fixed}
    body1, body2 = r1[1 + NONCE_BYTES:-TAG_BYTES], r2[1 + NONCE_BYTES:-TAG_BYTES]
    leak = bytes(a ^ b for a, b in zip(body1, body2)) == bytes(a ^ b for a, b in zip(p1, p2))

    # Same on a real encrypted ledger written through the adapter and the core.
    m = refhelpers.Mission()
    try:
        for i in range(ledger_appends):
            m.adapter.append("note", {"i": i})
        clean = ledger_blobs(m.ledger)
        ledger_clean = len(clean) == ledger_appends and not audit_nonces(clean)
        with mock.patch.object(cipher_mod.os, "urandom", return_value=fixed):
            m.adapter.append("note", {"forced": 1})
            m.adapter.append("note", {"forced": 2})
        ledger_dup = audit_nonces(ledger_blobs(m.ledger)) == {fixed}
    finally:
        m.cleanup()
    ok = stat_ok and no_dup and reuse_detected and leak and ledger_clean and ledger_dup
    return {"volume": samples + ledger_appends + 4, "ok": bool(ok),
            "samples": samples, "unique_nonces": unique, "distinct_ciphertexts": distinct_ct,
            "chi2_byte_df255": round(chi2, 2), "chi2_limit": 400,
            "worst_bit_bias_sigma": round(worst_bit_z, 3), "bit_limit_sigma": 6.0,
            "forced_reuse_detected_blobs": reuse_detected,
            "forced_reuse_keystream_leak_demonstrated": leak,
            "ledger_appends_clean": ledger_appends, "ledger_clean_no_duplicate": ledger_clean,
            "ledger_forced_reuse_detected": ledger_dup,
            "note": "the cipher does not refuse a reused nonce by itself; reuse is detected by audit_nonces"}


def _rewrite(entry):
    return (json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def k5_core_mac_binding(masks=(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF)):
    m = refhelpers.Mission()
    try:
        a = m.adapter
        for i in range(3):
            a.append("decision", {"text": refhelpers.SECRET_FACT, "i": i})
        original = open(m.ledger, "rb").read()
        lines = original.splitlines(keepends=True)
        control, _ = ledger.verify_chain(m.ledger, key=a._key)
        errors = {}
        volume = accepted = 0
        examples = []

        def attempt(new_lines, label):
            nonlocal volume, accepted
            volume += 1
            with open(m.ledger, "wb") as f:
                f.write(b"".join(new_lines))
            ok, det = ledger.verify_chain(m.ledger, key=a._key)
            if ok:
                accepted += 1
                if len(examples) < 5:
                    examples.append("ACCEPTED " + label)
            else:
                msg = det.get("error", "")
                errors[msg] = errors.get(msg, 0) + 1

        for idx in (1, len(lines) - 1):  # a middle line and the anchored head
            entry = json.loads(lines[idx])
            blob = base64.b64decode(entry["payload"], validate=True)
            for pos in range(len(blob)):
                for mask in masks:
                    bad = bytearray(blob)
                    bad[pos] ^= mask
                    forged = dict(entry)
                    forged["payload"] = base64.b64encode(bytes(bad)).decode("ascii")
                    attempt(lines[:idx] + [_rewrite(forged)] + lines[idx + 1:],
                            "line %d byte %d mask %d" % (idx, pos, mask))
                    # Attacker without the key recomputes the unkeyed entry hash.
                    forged = dict(forged)
                    forged.pop("hash")
                    forged["hash"] = hashlib.sha256(_rewrite(forged)[:-1]).hexdigest()
                    attempt(lines[:idx] + [_rewrite(forged)] + lines[idx + 1:],
                            "rehashed line %d byte %d mask %d" % (idx, pos, mask))
            # Swap in a valid ciphertext from another line (authentic under the AEAD key).
            other = json.loads(lines[0])
            forged = dict(entry)
            forged["payload"] = other["payload"]
            attempt(lines[:idx] + [_rewrite(forged)] + lines[idx + 1:], "payload from line 0")
        with open(m.ledger, "wb") as f:
            f.write(original)
        restored, _ = ledger.verify_chain(m.ledger, key=a._key)
        mac_refusals = sum(v for k, v in errors.items() if "MAC invalido" in k)
        ok = control and restored and accepted == 0 and mac_refusals > 0
        out = {"volume": volume, "accepted": accepted, "ok": bool(ok),
               "control_verify_ok": control, "verify_ok_after_restore": restored,
               "refusals_by_error": dict(sorted(errors.items())),
               "refused_by_core_mac": mac_refusals}
        if examples:
            out["examples"] = examples
        return out
    finally:
        m.cleanup()


CAMPAIGNS = [("K1_byte_mutations", k1_byte_mutations),
             ("K2_wrong_key_and_aad", k2_wrong_key_and_aad),
             ("K3_truncation_and_splice", k3_truncation_and_splice),
             ("K4_nonce_freshness", k4_nonce_freshness),
             ("K5_core_mac_binding", k5_core_mac_binding)]


def _versions():
    from importlib.metadata import version
    out = {"python": platform.python_version(), "platform": platform.platform(),
           "acltd_core": acltd_reference.CORE_VERSION,
           "reference_adapter": acltd_reference.__version__}
    try:
        out["cryptography"] = version("cryptography")
    except Exception:
        out["cryptography"] = None
    with open(os.path.join(REPO, "skill", "acltd", "MANIFEST_SHA256.txt"), "rb") as f:
        out["core_manifest_sha256"] = hashlib.sha256(f.read()).hexdigest()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-json")
    ap.add_argument("--evidence-txt")
    args = ap.parse_args()
    started = time.time()
    results = {}
    for name, fn in CAMPAIGNS:
        t0 = time.time()
        try:
            results[name] = fn()
        except Exception as e:
            results[name] = {"ok": False, "error": repr(e)}
        results[name]["seconds"] = round(time.time() - t0, 3)
    forgeries = sum(r.get("accepted", 0) for r in results.values())
    total = sum(r.get("volume", 0) for r in results.values())
    ok = forgeries == 0 and all(r["ok"] for r in results.values())
    envelope = {"ok": ok, "source": "acltd_reference_cipher_campaign",
                "external_action_allowed": False, "requires_approval": True,
                "approver": "test reviewer", "reference_only": True,
                "data": {"versions": _versions(), "forgeries_accepted": forgeries,
                         "total_attacks": total, "campaigns": results,
                         "seconds": round(time.time() - started, 3)}}
    lines = ["# ACLTD reference cipher hostile campaign - REFERENCE ONLY, not production",
             "# " + json.dumps(envelope["data"]["versions"], sort_keys=True)]
    for name, r in results.items():
        detail = "volume=%s accepted=%s" % (r.get("volume"), r.get("accepted", "-"))
        if "raw_exceptions" in r:
            detail += " raw_exceptions=%d" % r["raw_exceptions"]
        if name == "K4_nonce_freshness" and "unique_nonces" in r:
            detail += " unique=%d/%d chi2=%s bit_sigma=%s forced_reuse_detected=%s" % (
                r["unique_nonces"], r["samples"], r["chi2_byte_df255"], r["worst_bit_bias_sigma"],
                r["forced_reuse_detected_blobs"] and r["ledger_forced_reuse_detected"])
        if name == "K5_core_mac_binding" and "refused_by_core_mac" in r:
            detail += " refused_by_core_mac=%d" % r["refused_by_core_mac"]
        if "error" in r:
            detail += " error=" + r["error"]
        lines.append(("PASS " if r["ok"] else "FAIL ") + name + "  | " + detail)
    lines.append("FORJAS ACEITAS: %d" % forgeries)
    lines.append("RESULTADO: %d/%d campanhas aprovadas, %d ataques, %.1fs"
                 % (sum(1 for r in results.values() if r["ok"]), len(results), total,
                    time.time() - started))
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    if args.evidence_txt:
        with open(args.evidence_txt, "w", encoding="ascii", newline="\n") as f:
            f.write(text)
    if args.evidence_json:
        with open(args.evidence_json, "w", encoding="ascii", newline="\n") as f:
            f.write(json.dumps(envelope, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
