"""REFERENCE cipher for the ACLTD encrypt/decrypt hooks (AES-256-GCM-SIV + key commitment).

This is the reference adapter's cipher, NOT part of the ACLTD core. The core
stays stdlib-only and has no cipher of its own.

Design choice (Fase C Deep Tech):

* **AES-256-GCM-SIV (RFC 8452)** via ``cryptography`` (``AESGCMSIV``): eliminates
  the catastrophic XOR/GHASH break of classic AES-GCM under accidental nonce
  reuse (e.g., VM snapshot/restore or RNG fault), without adding dependencies.
* **Explicit key commitment**: 32-byte HMAC-SHA256 tag over
  ``b"acltd-kc-v2\\x00" || key_id(4B) || nonce(12B) || aad``, verified in
  constant time before decryption and bound into the AEAD AAD. Prevents
  multi-key ciphertext-confusion attacks that plain GCM/GCM-SIV do not block.
* **Context-bound AAD**: ``b"acltd-reference-aead-v2\\x00" + mission_context``
  plus optional ``object_type``, ``seq`` and ``kind`` so ciphertext cannot be
  swapped across missions, between ledger and checkpoint, or across entries.
* **Enforced invocation limit & key rotation**: tracks encryptions under a
  thread lock and refuses once ``max_invocations`` (default ``2**32 - 1``) is
  reached until ``rotate()`` advances the uint32 ``key_id``.

Blob layout: ``0x02 || key_id(4B BE) || nonce(12B) || commit(32B) || AES-GCM-SIV ct+tag(16B)``.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

VERSION = b"\x02"
KEY_ID_BYTES = 4
NONCE_BYTES = 12
COMMIT_BYTES = 32
TAG_BYTES = 16
HEADER_BYTES = 1 + KEY_ID_BYTES + NONCE_BYTES + COMMIT_BYTES  # 49 bytes
KEY_BYTES = 32
MAX_INVOCATIONS_DEFAULT = (1 << 32) - 1
AAD_PREFIX = b"acltd-reference-aead-v2\x00"
KC_PREFIX = b"acltd-kc-v2\x00"


class CipherError(Exception):
    """Reference cipher refused to encrypt or decrypt."""


def _resolve(key: bytes | Callable[[], bytes]) -> bytes:
    try:
        value = key() if callable(key) else key
    except Exception as e:
        raise CipherError("key supplier failed: " + str(e)) from None
    if not isinstance(value, bytes) or len(value) != KEY_BYTES:
        raise CipherError("AES-256-GCM-SIV requires a 32-byte key")
    return value


def make_aad(context: bytes, *, object_type: str | None = None,
             seq: int | None = None, kind: str | None = None) -> bytes:
    if not isinstance(context, bytes):
        raise CipherError("context must be bytes")
    aad = AAD_PREFIX + context
    if object_type is None and seq is None and kind is None:
        return aad
    if not isinstance(object_type, str) or not object_type:
        raise CipherError("object_type must be a nonempty str")
    if type(seq) is not int or seq < 0:
        raise CipherError("seq must be a nonnegative int")
    if not isinstance(kind, str) or not kind:
        raise CipherError("kind must be a nonempty str")
    return (aad
            + b"\x00obj=" + object_type.encode("utf-8")
            + b"\x00seq=" + str(seq).encode("ascii")
            + b"\x00kind=" + kind.encode("utf-8"))


class AESGCMSIVCipher:
    """AES-256-GCM-SIV + key commitment + enforced rotation for ACLTD hooks."""

    reference_only = True

    def __init__(
        self,
        key: bytes | Callable[[], bytes],
        context: bytes = b"",
        *,
        key_id: int = 0,
        key_resolver: Callable[[int], bytes] | None = None,
        max_invocations: int = MAX_INVOCATIONS_DEFAULT,
    ):
        if not isinstance(context, bytes):
            raise CipherError("context must be bytes")
        if type(key_id) is not int or not 0 <= key_id < (1 << 32):
            raise CipherError("key_id must be a uint32 integer")
        if type(max_invocations) is not int or max_invocations <= 0:
            raise CipherError("max_invocations must be a positive integer")
        if key_resolver is not None and not callable(key_resolver):
            raise CipherError("key_resolver must be callable")
        self._keys: dict[int, bytes | Callable[[], bytes]] = {key_id: key}
        self._key_resolver = key_resolver
        self._key_id = key_id
        self._max_invocations = max_invocations
        self._invocations = 0
        self._context = context
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "AESGCMSIVCipher(<key redacted>, key_id=%d, reference_only=True)" % self._key_id

    @property
    def key_id(self) -> int:
        return self._key_id

    @property
    def invocations(self) -> int:
        return self._invocations

    @property
    def max_invocations(self) -> int:
        return self._max_invocations

    def _key_for(self, kid: int) -> bytes:
        supplier = self._keys.get(kid)
        if supplier is not None:
            return _resolve(supplier)
        if self._key_resolver is not None:
            return _resolve(lambda: self._key_resolver(kid))
        raise CipherError("unknown key_id %d" % kid)

    def rotate(
        self,
        new_key_id: int | None = None,
        new_key: bytes | Callable[[], bytes] | None = None,
    ) -> int:
        """Advance to a higher ``key_id`` and reset the invocation counter."""
        with self._lock:
            target = self._key_id + 1 if new_key_id is None else new_key_id
            if type(target) is not int or not self._key_id < target < (1 << 32):
                raise CipherError("new_key_id must be a uint32 greater than current key_id")
            if new_key is not None:
                _resolve(new_key)
                self._keys[target] = new_key
            elif self._key_resolver is not None:
                _resolve(lambda: self._key_resolver(target))
                self._keys[target] = lambda k=target: self._key_resolver(k)
            else:
                raise CipherError("rotation requires new_key or key_resolver")
            self._key_id = target
            self._invocations = 0
            return target

    def _encrypt_aad(self, plaintext: bytes, aad: bytes) -> bytes:
        if not isinstance(plaintext, bytes):
            raise CipherError("plaintext must be bytes")
        with self._lock:
            if self._invocations >= self._max_invocations:
                raise CipherError("invocation limit reached; key rotation required")
            kid = self._key_id
            raw_key = self._key_for(kid)
            self._invocations += 1
        nonce = os.urandom(NONCE_BYTES)
        kid_bytes = struct.pack(">I", kid)
        commit = hmac.new(raw_key, KC_PREFIX + kid_bytes + nonce + aad, hashlib.sha256).digest()
        ct_and_tag = AESGCMSIV(raw_key).encrypt(nonce, plaintext, aad + commit)
        return VERSION + kid_bytes + nonce + commit + ct_and_tag

    def _decrypt_aad(self, blob: bytes, aad: bytes) -> bytes:
        if not isinstance(blob, bytes) or len(blob) < HEADER_BYTES + TAG_BYTES:
            raise CipherError("ciphertext too short")
        if blob[:1] != VERSION:
            raise CipherError("unknown ciphertext version")
        kid_bytes = blob[1:1 + KEY_ID_BYTES]
        kid = struct.unpack(">I", kid_bytes)[0]
        nonce = blob[1 + KEY_ID_BYTES:1 + KEY_ID_BYTES + NONCE_BYTES]
        commit = blob[1 + KEY_ID_BYTES + NONCE_BYTES:HEADER_BYTES]
        ct_and_tag = blob[HEADER_BYTES:]
        raw_key = self._key_for(kid)
        expected_commit = hmac.new(
            raw_key, KC_PREFIX + kid_bytes + nonce + aad, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(commit, expected_commit):
            raise CipherError("key commitment or AAD invalid")
        try:
            return AESGCMSIV(raw_key).decrypt(nonce, ct_and_tag, aad + commit)
        except InvalidTag:
            raise CipherError("authentication tag invalid") from None

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._encrypt_aad(plaintext, make_aad(self._context))

    def decrypt(self, blob: bytes) -> bytes:
        return self._decrypt_aad(blob, make_aad(self._context))

    def encrypt_for(self, plaintext: bytes, *, object_type: str, seq: int, kind: str) -> bytes:
        aad = make_aad(self._context, object_type=object_type, seq=seq, kind=kind)
        return self._encrypt_aad(plaintext, aad)

    def decrypt_for(self, blob: bytes, *, object_type: str, seq: int, kind: str) -> bytes:
        aad = make_aad(self._context, object_type=object_type, seq=seq, kind=kind)
        return self._decrypt_aad(blob, aad)

    def bound_encrypt(self, object_type: str, seq: int, kind: str) -> Callable[[bytes], bytes]:
        aad = make_aad(self._context, object_type=object_type, seq=seq, kind=kind)
        return lambda pt: self._encrypt_aad(pt, aad)

    def bound_decrypt(self, object_type: str, seq: int, kind: str) -> Callable[[bytes], bytes]:
        aad = make_aad(self._context, object_type=object_type, seq=seq, kind=kind)
        return lambda blob: self._decrypt_aad(blob, aad)


# Backward-compatible symbol for callers importing AESGCMCipher.
AESGCMCipher = AESGCMSIVCipher
