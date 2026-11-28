import base64
import os
import tempfile
import unittest
from unittest import mock

from acltd_reference.vault import (KEY_FILE_ENV, FileKeySource, KeyringKeySource, KeyVault,
                                   VaultError, check_key_file)

import refhelpers


def _write(path, text):
    with open(path, "w", encoding="ascii") as f:
        f.write(text)


def _open_up(path):
    """Grant access to everyone: POSIX mode 0644 or a Windows Everyone ACE."""
    if os.name == "nt":
        import ntsecuritycon
        import win32security
        sd = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
        dacl = sd.GetSecurityDescriptorDacl()
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_GENERIC_READ,
                                 win32security.ConvertStringSidToSid("S-1-1-0"))
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        win32security.SetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION, sd)
    else:
        os.chmod(path, 0o644)


class FileSourceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="acltd-vault-")
        self.path = FileKeySource.provision(os.path.join(self.dir, "k"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_provision_load_and_never_overwrite(self):
        raw = FileKeySource(self.path).load()
        self.assertEqual(len(raw), 32)
        with self.assertRaises(FileExistsError):
            FileKeySource.provision(self.path)
        self.assertEqual(FileKeySource(self.path).load(), raw)

    def test_env_names_path_only(self):
        with mock.patch.dict(os.environ, {KEY_FILE_ENV: self.path}):
            self.assertEqual(len(FileKeySource().load()), 32)
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(VaultError):
                FileKeySource()

    def test_open_permissions_refused(self):
        _open_up(self.path)
        with self.assertRaises(VaultError) as cm:
            FileKeySource(self.path).load()
        self.assertIn("permissions too open", str(cm.exception))

    def test_malformed_material_refused(self):
        for text in ("not base64!!", base64.b64encode(b"short").decode()):
            p = os.path.join(self.dir, "bad%d" % len(text))
            FileKeySource.provision(p)
            _write(p, text)
            with self.assertRaises(VaultError):
                FileKeySource(p).load()

    @unittest.skipIf(os.name == "nt", "symlink creation needs privilege on Windows")
    def test_symlink_refused(self):
        link = os.path.join(self.dir, "link")
        os.symlink(self.path, link)
        with self.assertRaises(VaultError):
            check_key_file(link)

    def test_missing_file_refused(self):
        with self.assertRaises(VaultError):
            FileKeySource(os.path.join(self.dir, "absent")).load()


class _MemoryKeyring:
    def __init__(self):
        self.store = {}

    def get_password(self, s, u):
        return self.store.get((s, u))

    def set_password(self, s, u, p):
        self.store[(s, u)] = p


class KeyringSourceTests(unittest.TestCase):
    def test_keyring_provision_load_refuse_overwrite(self):
        kr = _MemoryKeyring()
        src = KeyringKeySource("mission-x")
        with mock.patch.object(KeyringKeySource, "_keyring", lambda self: kr):
            with self.assertRaises(VaultError):
                src.load()
            src.provision()
            self.assertEqual(len(src.load()), 32)
            with self.assertRaises(VaultError):
                src.provision()

    def test_keyring_backend_failure_is_vault_error(self):
        class Broken:
            def get_password(self, s, u):
                raise RuntimeError("backend down")
        with mock.patch.object(KeyringKeySource, "_keyring", lambda self: Broken()):
            with self.assertRaises(VaultError):
                KeyringKeySource("m").load()


class _Static:
    def __init__(self, raw):
        self.raw = raw
        self.loads = 0

    def load(self):
        self.loads += 1
        return self.raw


class VaultDerivationTests(unittest.TestCase):
    def test_purpose_keys_are_distinct_and_deterministic(self):
        master = os.urandom(32)
        v1, v2 = KeyVault(_Static(master), "m1"), KeyVault(_Static(master), "m1")
        keys = {v1.ledger_key(), v1.aead_key(), v1.witness_key()}
        self.assertEqual(len(keys), 3)
        self.assertNotIn(master, keys)
        self.assertEqual(v1.ledger_key(), v2.ledger_key())
        self.assertNotEqual(KeyVault(_Static(master), "m2").ledger_key(), v1.ledger_key())

    def test_cache_and_forget(self):
        src = _Static(os.urandom(32))
        v = KeyVault(src, "m")
        v.ledger_key()
        v.ledger_key()
        self.assertEqual(src.loads, 1)
        v.forget()
        v.ledger_key()
        self.assertEqual(src.loads, 2)

    def test_invalid_source_material_refused(self):
        with self.assertRaises(VaultError):
            KeyVault(_Static(b"x" * 31), "m").ledger_key()
        with self.assertRaises(VaultError):
            KeyVault(_Static(os.urandom(32)), " ")

    def test_repr_redacted(self):
        master = os.urandom(32)
        v = KeyVault(_Static(master), "m")
        v.ledger_key()
        self.assertNotIn(master.hex(), repr(v))
        self.assertNotIn(v.ledger_key().hex(), repr(v))


class KeyNeverInJournalTests(unittest.TestCase):
    def test_no_key_material_in_any_persisted_file(self):
        m = refhelpers.Mission()
        try:
            a = m.adapter
            a.write_checkpoint(refhelpers.state())
            a.append("decision", {"text": "d"})
            a.write_checkpoint(refhelpers.state(rolling_summary="v2"))
            master = FileKeySource(m.key_file).load()
            needles = []
            for k in (master, m.vault.ledger_key(), m.vault.aead_key(), m.vault.witness_key()):
                needles += [k, k.hex().encode(), base64.b64encode(k)]
            files = m.mission_files()
            self.assertTrue(any(f.endswith(".jsonl") for f in files))
            self.assertTrue(any(f.endswith(".sqlite3") for f in files))
            for f in files:
                data = open(f, "rb").read()
                for n in needles:
                    self.assertNotIn(n, data, f)
            self.assertFalse(any(os.path.commonpath([f, m.secrets_dir]) == m.secrets_dir
                                 for f in files))
        finally:
            m.cleanup()
