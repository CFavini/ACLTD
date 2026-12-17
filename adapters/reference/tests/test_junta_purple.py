"""Permanent Purple Team regression tests from the ACLTD 2.0 Junta audit."""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from acltd_reference import AdapterError, admin
from acltd_reference._core import LedgerError, checkpoint, ledger
from acltd_reference.cipher import AESGCMCipher, CipherError
from acltd_reference.vault import FileKeySource, VaultError, check_key_file

import refhelpers


class JuntaCipherPurpleTests(unittest.TestCase):
    def test_aead_stops_ciphertext_tamper_even_if_core_mac_is_forged(self):
        """RED-CIP-01: AEAD protects independently if ledger-mac key is compromised."""
        m = refhelpers.Mission("purple-cip01")
        try:
            m.adapter.write_checkpoint(refhelpers.state(mission_id="purple-cip01"))
            cp_path = os.path.join(m.state_dir, "checkpoint.json")
            orig = json.loads(open(cp_path, "rb").read().decode("ascii"))
            blob = bytearray(base64.b64decode(orig["state"]))
            blob[15] ^= 0x01
            bad_b64 = base64.b64encode(bytes(blob)).decode("ascii")
            forged = dict(orig)
            forged.pop("mac", None)
            forged["state"] = bad_b64
            forged["state_sha256"] = checkpoint._sha256_text(checkpoint._state_body(bad_b64))
            forged = ledger._seal(forged, m.adapter._key)
            open(cp_path, "wb").write(checkpoint._state_body(forged).encode("ascii"))
            res = m.adapter.restore(repair=False)
            self.assertFalse(res["ok"])
            self.assertTrue(res["fail_closed"])
        finally:
            m.cleanup()

    def test_wrong_purpose_keys_and_truncations_rejected(self):
        """RED-CIP-02 / RED-CIP-05."""
        m = refhelpers.Mission("purple-cip02")
        try:
            blob = m.adapter.cipher.encrypt(b'{"secret":1}')
            for wrong in (m.vault.ledger_key(), m.vault.witness_key(), os.urandom(16), os.urandom(31), b""):
                with self.assertRaises(CipherError):
                    AESGCMCipher(wrong, context=b"purple-cip02").decrypt(blob)
            for length in (0, 1, 12, 13, 27, 28, 64):
                with self.assertRaises(CipherError):
                    m.adapter.cipher.decrypt(blob[:length])
            with self.assertRaises(CipherError):
                m.adapter.cipher.decrypt(b"\x02" + b"\x00" * 64)
            empty_blob = m.adapter.cipher.encrypt(b"")
            with self.assertRaises(CipherError):
                m.adapter.cipher.decrypt(empty_blob[:-1])
        finally:
            m.cleanup()

    def test_cross_mission_aad_variations_rejected(self):
        """RED-CIP-03."""
        key = os.urandom(32)
        blob = AESGCMCipher(key, context=b"mission-a").encrypt(b"data")
        for ctx in (b"mission-b", b"", b"mission-a\x00", b"MISSION-A"):
            with self.assertRaises(CipherError):
                AESGCMCipher(key, context=ctx).decrypt(blob)


class JuntaRollbackPurpleTests(unittest.TestCase):
    def test_empty_rollback_refused_by_adapter(self):
        """RED-RBK-01/02: deleting local files while witness has head fails closed."""
        m = refhelpers.Mission("purple-rbk01")
        try:
            m.adapter.write_checkpoint(refhelpers.state(mission_id="purple-rbk01"))
            for p in (m.ledger, m.ledger + ".anchor", os.path.join(m.state_dir, "checkpoint.json")):
                os.remove(p)
            self.assertFalse(m.adapter.verify()["ok"])
            r = m.adapter.restore(repair=False)
            self.assertFalse(r["ok"])
            with self.assertRaises(AdapterError):
                m.adapter.append("note", {"x": 1})
        finally:
            m.cleanup()

    def test_reconcile_witness_refuses_forked_history(self):
        """RED-RBK-06: longer or same-length fork must never be consolidated by reconcile_witness."""
        for extra_entries in (3, 1):
            with self.subTest(extra_entries=extra_entries):
                m = refhelpers.Mission("purple-rbk06")
                try:
                    m.adapter.append("decision", {"text": "D0"})
                    m.adapter.append("decision", {"text": "D1"})
                    snap = m.snapshot()
                    m.adapter.append("decision", {"text": "D2-ORIGINAL"})
                    head_before = m.adapter.witness.expected_head()
                    shutil.copy2(os.path.join(snap, "ledger.jsonl"), m.ledger)
                    shutil.copy2(os.path.join(snap, "ledger.jsonl.anchor"), m.ledger + ".anchor")
                    for i in range(extra_entries):
                        ledger.append_entry(m.ledger, "decision", {"text": "FORK-%d" % i},
                                            key=m.adapter._key, encrypt=m.adapter.cipher.encrypt)
                    with self.assertRaises(AdapterError) as cm:
                        m.adapter.reconcile_witness("Favini", "recover after split")
                    self.assertIn("forked", str(cm.exception))
                    self.assertEqual(m.adapter.witness.expected_head(), head_before)
                finally:
                    m.cleanup()

    def test_adapter_blocks_inplace_fingerprint_tamper(self):
        """RED-LCK-03: ReferenceAdapter.append detects same-size in-place tamper even with utime reset."""
        m = refhelpers.Mission("purple-lck03")
        try:
            m.adapter.append("decision", {"msg": "e0"})
            m.adapter.append("decision", {"msg": "e1"})
            st = os.stat(m.ledger)
            raw = bytearray(open(m.ledger, "rb").read())
            idx = raw.find(b"acltd_reference")
            self.assertGreater(idx, 0)
            raw[idx] = ord("X")
            with open(m.ledger, "r+b") as f:
                f.seek(0)
                f.write(bytes(raw))
            os.utime(m.ledger, ns=(st.st_atime_ns, st.st_mtime_ns))
            with self.assertRaises(AdapterError):
                m.adapter.append("decision", {"msg": "e2"})
            ok, _ = ledger.verify_chain(m.ledger, key=m.adapter._key)
            self.assertFalse(ok)
        finally:
            m.cleanup()

    def test_adapter_rejects_mismatched_mission_id(self):
        """RED-MCP-03 (adapter level)."""
        m = refhelpers.Mission("purple-mid")
        try:
            with self.assertRaises(AdapterError):
                m.adapter.write_checkpoint(refhelpers.state(mission_id="other-mission"))
            self.assertFalse(os.path.exists(m.ledger))
        finally:
            m.cleanup()


class JuntaVaultWindowsPurpleTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="acltd-pvlt-")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS ACL checks")
    def test_windows_rejects_null_dacl_users_and_authenticated_users(self):
        """RED-VLT-01."""
        import ntsecuritycon
        import win32security

        for sid_str in ("S-1-5-32-545", "S-1-5-11"):
            kp = FileKeySource.provision(os.path.join(self.td, sid_str + ".key"))
            sd = win32security.GetFileSecurity(kp, win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_GENERIC_READ,
                                     win32security.ConvertStringSidToSid(sid_str))
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            win32security.SetFileSecurity(kp, win32security.DACL_SECURITY_INFORMATION, sd)
            with self.assertRaises(VaultError):
                FileKeySource(kp).load()

        kp_null = FileKeySource.provision(os.path.join(self.td, "null.key"))
        sd = win32security.GetFileSecurity(kp_null, win32security.DACL_SECURITY_INFORMATION)
        sd.SetSecurityDescriptorDacl(1, None, 0)
        win32security.SetFileSecurity(kp_null, win32security.DACL_SECURITY_INFORMATION, sd)
        with self.assertRaises(VaultError):
            FileKeySource(kp_null).load()

    @unittest.skipUnless(os.name == "nt", "Windows owner check")
    def test_windows_rejects_foreign_owner_or_everyone_owner(self):
        """RED-VLT-02: untrusted owner SID must be refused even if DACL only grants that owner."""
        import ntsecuritycon
        import win32security

        kp = FileKeySource.provision(os.path.join(self.td, "own.key"))
        for sid_str in ("S-1-5-21-111-222-333-1009", "S-1-1-0"):
            fsid = win32security.ConvertStringSidToSid(sid_str)
            fdacl = win32security.ACL()
            fdacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, fsid)
            fsd = mock.MagicMock()
            fsd.GetSecurityDescriptorOwner.return_value = fsid
            fsd.GetSecurityDescriptorDacl.return_value = fdacl
            with mock.patch("win32security.GetFileSecurity", return_value=fsd):
                with self.assertRaises(VaultError) as cm:
                    check_key_file(kp)
                self.assertIn("owner", str(cm.exception))

    @unittest.skipUnless(os.name == "nt", "Windows atomic CreateFile provision")
    def test_windows_provision_atomic_protected_dacl_no_inherited_users(self):
        """RED-VLT-03: key file in directory with inheritable Users ACE is born SE_DACL_PROTECTED."""
        import ntsecuritycon
        import win32security

        parent = os.path.join(self.td, "inherited_parent")
        os.makedirs(parent)
        sdd = win32security.GetFileSecurity(parent, win32security.DACL_SECURITY_INFORMATION)
        dacl = sdd.GetSecurityDescriptorDacl()
        dacl.AddAccessAllowedAceEx(
            win32security.ACL_REVISION,
            win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE,
            ntsecuritycon.FILE_GENERIC_READ,
            win32security.ConvertStringSidToSid("S-1-5-32-545"),
        )
        sdd.SetSecurityDescriptorDacl(1, dacl, 0)
        win32security.SetFileSecurity(parent, win32security.DACL_SECURITY_INFORMATION, sdd)

        kp = os.path.join(parent, "atomic.key")
        with mock.patch("acltd_reference.vault.restrict_windows_acl",
                        side_effect=AssertionError("must not restrict post-creation")):
            FileKeySource.provision(kp)

        sd_file = win32security.GetFileSecurity(
            kp, win32security.DACL_SECURITY_INFORMATION | win32security.OWNER_SECURITY_INFORMATION)
        ctrl, _ = sd_file.GetSecurityDescriptorControl()
        self.assertTrue(ctrl & win32security.SE_DACL_PROTECTED)
        fdacl = sd_file.GetSecurityDescriptorDacl()
        sids = [win32security.ConvertSidToStringSid(fdacl.GetAce(i)[-1]) for i in range(fdacl.GetAceCount())]
        self.assertNotIn("S-1-5-32-545", sids)
        self.assertEqual(len(FileKeySource(kp).load()), 32)

    @unittest.skipUnless(os.name == "nt", "Windows pywin32-missing provision")
    def test_windows_provision_without_pywin32_fails_closed_no_orphan(self):
        """RED-VLT-04."""
        kp = os.path.join(self.td, "no_pywin32.key")
        orig_imp = __import__

        def block(name, *a, **kw):
            if name in ("win32security", "ntsecuritycon", "win32file"):
                raise ImportError("missing pywin32")
            return orig_imp(name, *a, **kw)

        with mock.patch("builtins.__import__", side_effect=block):
            with self.assertRaises(VaultError):
                FileKeySource.provision(kp)
        self.assertFalse(os.path.exists(kp))


class JuntaAdminCLITests(unittest.TestCase):
    """BLUE-ADMIN: cover admin.py CLI flows (init-key, status, reconcile)."""

    def _run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = admin.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_admin_init_key_status_and_reconcile_gates(self):
        m = refhelpers.Mission("purple-admin")
        try:
            kp2 = os.path.join(m.secrets_dir, "second.key")
            rc, out = self._run_cli(["init-key", "--key-file", kp2])
            self.assertEqual(rc, 0)
            self.assertTrue(out["ok"])
            # Refuses missing mission_id with keyring
            rc_kr, out_kr = self._run_cli(["init-key", "--keyring"])
            self.assertEqual(rc_kr, 2)
            self.assertFalse(out_kr["ok"])

            m.adapter.append("note", {"a": 1})
            common = ["--ledger", m.ledger, "--state-dir", m.state_dir,
                      "--witness-db", m.witness_db, "--mission-id", "purple-admin",
                      "--key-file", m.key_file]
            rc_st, out_st = self._run_cli(["status", *common])
            self.assertEqual(rc_st, 0)
            self.assertTrue(out_st["ok"])
            self.assertIn("scope", out_st)

            # Create local advance without witness (simulate on_head failure)
            ledger.append_entry(m.ledger, "note", {"b": 2}, key=m.adapter._key,
                                encrypt=m.adapter.cipher.encrypt)

            # Non-TTY stdin must refuse reconcile
            with mock.patch("sys.stdin.isatty", return_value=False):
                rc_ntty, out_ntty = self._run_cli(["reconcile", *common, "--approver", "Favini", "--reason", "outage"])
            self.assertEqual(rc_ntty, 2)
            self.assertIn("interactive terminal", out_ntty["error"])

            # Wrong typed confirmation must refuse
            with mock.patch("sys.stdin.isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="NO"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc_bad = admin.main(["reconcile", *common, "--approver", "Favini", "--reason", "outage"])
            self.assertEqual(rc_bad, 2)

            # Exact confirmation succeeds
            with mock.patch("sys.stdin.isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="RECONCILE purple-admin"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc_ok = admin.main(["reconcile", *common, "--approver", "Favini", "--reason", "outage"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(m.adapter.verify()["ok"])
        finally:
            m.cleanup()
