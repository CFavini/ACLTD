"""REFERENCE key service ("cofre de referencia") for the ACLTD ``key`` contract.

NOT a production secret manager. An integrator replaces the source with a real
KMS/HSM/secret service. What this module shows is the shape of the contract:

* The core receives ``key`` as a callable returning nonempty bytes. The core
  never persists it; this module never writes it to the journal directory.
* One 32-byte master secret is read from a protected source and split with
  HKDF-SHA256 into independent purpose keys (ledger MAC, AEAD, witness MAC), so
  a key used for one job is never reused for another.
* No default secret and no secret in environment variables. The environment
  may only name the *path* of the key file (``ACLTD_REF_KEY_FILE``).

Sources:

* ``FileKeySource``: one line of base64 (32 bytes). Refuses symlinks and
  non-regular files. POSIX: refuses unless owned by the current user and mode
  has no group/other bits. Windows: inspects the DACL via pywin32 and refuses
  if any allow-ACE grants access to a SID other than the owner, SYSTEM or
  Administrators. Without pywin32 on Windows it refuses (fail-closed).
* ``KeyringKeySource``: OS keyring (Windows Credential Manager, macOS
  Keychain, Secret Service) through the optional ``keyring`` package.

Python cannot reliably wipe bytes from memory; ``forget()`` only drops
references. Host compromise exposes the key, as the core's SECURITY.md states.
"""
from __future__ import annotations

import base64
import binascii
import os
import stat
from typing import Callable, Protocol

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASTER_BYTES = 32
KEY_FILE_ENV = "ACLTD_REF_KEY_FILE"
KDF_LABEL = b"acltd-reference/v1/"
PURPOSES = ("ledger-mac", "aead", "witness-mac")
KEYRING_SERVICE = "acltd-reference"


class VaultError(Exception):
    """Key material unavailable or its source failed a safety check."""


class KeySource(Protocol):
    def load(self) -> bytes:
        """Return exactly MASTER_BYTES of secret material or raise VaultError."""


def _decode_master(text: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise VaultError("key material is not valid base64") from None
    if len(raw) != MASTER_BYTES:
        raise VaultError("master key must be exactly %d bytes" % MASTER_BYTES)
    return raw


def generate_master() -> str:
    """Fresh random master secret, base64 text, for provisioning only."""
    return base64.b64encode(os.urandom(MASTER_BYTES)).decode("ascii")


# ---------------------------------------------------------------- file source

_WIN_TRUSTED = ("S-1-5-18", "S-1-5-32-544")  # LocalSystem, BUILTIN\Administrators


def _windows_current_user_sid() -> str:
    import win32api
    import win32security
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        user_sid, _ = win32security.GetTokenInformation(
            token, win32security.TokenUser)
    finally:
        win32api.CloseHandle(token)
    return win32security.ConvertSidToStringSid(user_sid)


def _windows_acl_problem(path: str) -> str | None:
    try:
        import ntsecuritycon
        import win32api  # noqa: F401
        import win32security
    except ImportError:
        return "pywin32 unavailable: cannot verify NTFS ACL (use KeyringKeySource or a KMS)"
    info = win32security.DACL_SECURITY_INFORMATION | win32security.OWNER_SECURITY_INFORMATION
    sd = win32security.GetFileSecurity(path, info)
    owner = sd.GetSecurityDescriptorOwner()
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return "NULL DACL grants everyone access"
    owner_sid = win32security.ConvertSidToStringSid(owner)
    trusted = {_windows_current_user_sid(), *_WIN_TRUSTED}
    if owner_sid not in trusted:
        return "key file owner %s is not trusted" % owner_sid
    allow_types = {ntsecuritycon.ACCESS_ALLOWED_ACE_TYPE}
    for name in (
        "ACCESS_ALLOWED_OBJECT_ACE_TYPE",
        "ACCESS_ALLOWED_CALLBACK_ACE_TYPE",
        "ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE",
        "ACCESS_ALLOWED_COMPOUND_ACE_TYPE",
    ):
        if hasattr(ntsecuritycon, name):
            allow_types.add(getattr(ntsecuritycon, name))
    for i in range(dacl.GetAceCount()):
        ace = dacl.GetAce(i)
        ace_type = ace[0][0]
        if ace_type in allow_types:
            sid = win32security.ConvertSidToStringSid(ace[-1])
            if sid not in trusted:
                return "ACL grants access to " + sid
    return None


def restrict_windows_acl(path: str) -> None:
    """Protected DACL: full control for the current owner and SYSTEM only."""
    import ntsecuritycon
    import win32security
    info = win32security.OWNER_SECURITY_INFORMATION
    owner = win32security.GetFileSecurity(path, info).GetSecurityDescriptorOwner()
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, owner)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS,
                             win32security.ConvertStringSidToSid("S-1-5-18"))
    win32security.SetNamedSecurityInfo(
        path, win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)


def check_key_file(path: str) -> None:
    """Raise VaultError unless ``path`` is a regular file only its owner can read."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise VaultError("key file unreadable: " + e.__class__.__name__) from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VaultError("key file must be a regular file, not a link")
    if os.name == "nt":
        problem = _windows_acl_problem(path)
        if problem:
            raise VaultError("key file permissions too open: " + problem)
    else:
        if st.st_uid != os.getuid():
            raise VaultError("key file must be owned by the current user")
        if st.st_mode & 0o077:
            raise VaultError("key file permissions too open: chmod 600 required")


class FileKeySource:
    """Read the master secret from a permission-restricted file."""

    def __init__(self, path: str | None = None):
        path = path or os.environ.get(KEY_FILE_ENV)
        if not path:
            raise VaultError("no key file: pass a path or set " + KEY_FILE_ENV)
        self.path = os.path.abspath(path)

    def __repr__(self) -> str:
        return "FileKeySource(%r)" % self.path

    def load(self) -> bytes:
        check_key_file(self.path)
        try:
            if os.name == "nt":
                with open(self.path, "r", encoding="ascii") as f:
                    return _decode_master(f.read())
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="ascii") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077):
                    raise VaultError("key file permissions changed during open")
                return _decode_master(f.read())
        except VaultError:
            raise
        except (OSError, UnicodeDecodeError):
            raise VaultError("key file unreadable") from None

    @staticmethod
    def provision(path: str) -> str:
        """Create a NEW key file with restricted permissions. Never overwrites."""
        path = os.path.abspath(path)
        payload = (generate_master() + "\n").encode("ascii")
        if os.name == "nt":
            try:
                import ntsecuritycon
                import pywintypes
                import win32api
                import win32con
                import win32file
                import win32security
            except ImportError:
                raise VaultError("pywin32 unavailable: cannot safely provision key file on Windows") from None
            tok = win32security.OpenProcessToken(
                win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            try:
                user_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            finally:
                win32api.CloseHandle(tok)
            dacl = win32security.ACL()
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user_sid)
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS,
                                     win32security.ConvertStringSidToSid("S-1-5-18"))
            sd = win32security.SECURITY_DESCRIPTOR()
            sd.Initialize()
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            sd.SetSecurityDescriptorControl(
                win32security.SE_DACL_PROTECTED, win32security.SE_DACL_PROTECTED)
            sa = win32security.SECURITY_ATTRIBUTES()
            sa.SECURITY_DESCRIPTOR = sd
            sa.bInheritHandle = False
            open_flags = win32con.FILE_ATTRIBUTE_NORMAL | getattr(
                win32file, "FILE_FLAG_OPEN_REPARSE_POINT", 0x00200000)
            try:
                handle = win32file.CreateFile(
                    path, win32con.GENERIC_WRITE, 0, sa, win32con.CREATE_NEW, open_flags, None)
            except pywintypes.error as e:
                if e.winerror in (80, 183):
                    raise FileExistsError(path) from None
                raise VaultError("key file creation failed: " + str(e)) from None
            try:
                win32file.WriteFile(handle, payload)
                win32file.FlushFileBuffers(handle)
            finally:
                win32api.CloseHandle(handle)
        else:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o600)
            try:
                os.write(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
        check_key_file(path)
        return path


# ------------------------------------------------------------- keyring source

class KeyringKeySource:
    """Read the master secret from the OS keyring (optional ``keyring`` extra)."""

    def __init__(self, username: str, service: str = KEYRING_SERVICE):
        if not username:
            raise VaultError("keyring username required")
        self.service = service
        self.username = username

    def __repr__(self) -> str:
        return "KeyringKeySource(service=%r, username=%r)" % (self.service, self.username)

    def _keyring(self):
        try:
            import keyring
        except ImportError:
            raise VaultError("install the 'keyring' extra to use KeyringKeySource") from None
        return keyring

    def load(self) -> bytes:
        try:
            value = self._keyring().get_password(self.service, self.username)
        except VaultError:
            raise
        except Exception:
            raise VaultError("keyring backend failed") from None
        if not value:
            raise VaultError("no key stored in keyring for this mission")
        return _decode_master(value)

    def provision(self) -> None:
        """Store a NEW master secret. Refuses to overwrite an existing one."""
        kr = self._keyring()
        if kr.get_password(self.service, self.username):
            raise VaultError("keyring already holds a key for this mission; refusing to overwrite")
        kr.set_password(self.service, self.username, generate_master())


# ---------------------------------------------------------------------- vault

class KeyVault:
    """Derive purpose keys from a KeySource; hand them to the core as callables."""

    reference_only = True

    def __init__(self, source: KeySource, mission_id: str):
        if not isinstance(mission_id, str) or not mission_id.strip():
            raise VaultError("mission_id required")
        self._source = source
        self.mission_id = mission_id
        self._keys: dict[str, bytes] = {}
        self._aead_keys: dict[int, bytes] = {}

    def __repr__(self) -> str:
        return "KeyVault(%r, mission_id=%r, <keys redacted>)" % (self._source, self.mission_id)

    def _derive(self, purpose: str) -> bytes:
        if purpose not in PURPOSES:
            raise VaultError("unknown key purpose")
        if purpose not in self._keys:
            master = self._source.load()
            if not isinstance(master, bytes) or len(master) != MASTER_BYTES:
                raise VaultError("key source returned invalid material")
            info = KDF_LABEL + purpose.encode("ascii") + b"/" + self.mission_id.encode("utf-8")
            self._keys[purpose] = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                                       info=info).derive(master)
        return self._keys[purpose]

    def ledger_key(self) -> bytes:
        """Use as ``key=vault.ledger_key`` (the callable, not its result)."""
        return self._derive("ledger-mac")

    def aead_key(self, key_id: int = 0) -> bytes:
        if type(key_id) is not int or not 0 <= key_id < (1 << 32):
            raise VaultError("key_id must be a uint32 integer")
        if key_id == 0:
            return self._derive("aead")
        if key_id not in self._aead_keys:
            master = self._source.load()
            if not isinstance(master, bytes) or len(master) != MASTER_BYTES:
                raise VaultError("key source returned invalid material")
            info = (KDF_LABEL + b"aead/" + self.mission_id.encode("utf-8")
                    + b"/k" + str(key_id).encode("ascii"))
            self._aead_keys[key_id] = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=info
            ).derive(master)
        return self._aead_keys[key_id]

    def aead_key_for(self, key_id: int) -> bytes:
        """Resolve the AEAD key for a specific uint32 ``key_id``."""
        return self.aead_key(key_id)

    def witness_key(self) -> bytes:
        return self._derive("witness-mac")

    def forget(self) -> None:
        """Drop cached derived keys; the next use reloads from the source."""
        self._keys.clear()
        self._aead_keys.clear()


KeyCallable = Callable[[], bytes]
