"""REFERENCE cipher for the ACLTD encrypt/decrypt hooks (AES-256-GCM).

This is the reference adapter's cipher, NOT part of the ACLTD core. The core
stays stdlib-only and has no cipher of its own.

Contract with the core (``encode_data`` / ``decode_data`` in acltd_ledger):

* ``encrypt(plaintext: bytes) -> bytes`` receives canonical ASCII JSON and
  returns raw ciphertext bytes. The core base64-encodes them into the ledger
  payload or checkpoint ``state``; the core's HMAC then covers that ciphertext.
* ``decrypt(blob: bytes) -> bytes`` receives the base64-decoded bytes and must
  return the original plaintext or raise. The core turns any exception into a
  fail-closed ``LedgerError``.

Blob layout: ``0x01 || nonce(12) || AES-GCM ciphertext+tag(16)``.
Associated data: ``b"acltd-reference-aead-v1\\x00" + context`` so ciphertext
from one mission/context does not decrypt under another.

Limits a production integrator must review:

* Random 96-bit nonces: keep well under 2**32 encryptions per key, then rotate.
* No key rotation or key-id header; a rotation scheme belongs to the real KMS.
* Metadata the core keeps in clear (schema, kind, seq, ts, sizes) stays visible.
"""
from __future__ import annotations

import os
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"
NONCE_BYTES = 12
TAG_BYTES = 16
AAD_PREFIX = b"acltd-reference-aead-v1\x00"
KEY_BYTES = 32


class CipherError(Exception):
    """Reference cipher refused to encrypt or decrypt."""


def _resolve(key: bytes | Callable[[], bytes]) -> bytes:
    value = key() if callable(key) else key
    if not isinstance(value, bytes) or len(value) != KEY_BYTES:
        raise CipherError("AES-256-GCM requires a 32-byte key")
    return value


class AESGCMCipher:
    """AES-256-GCM hooks for ``encrypt=`` / ``decrypt=`` of the ACLTD core."""

    reference_only = True

    def __init__(self, key: bytes | Callable[[], bytes], context: bytes = b""):
        if not isinstance(context, bytes):
            raise CipherError("context must be bytes")
        self._key = key
        self._aad = AAD_PREFIX + context

    def __repr__(self) -> str:
        return "AESGCMCipher(<key redacted>, reference_only=True)"

    def encrypt(self, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, bytes):
            raise CipherError("plaintext must be bytes")
        nonce = os.urandom(NONCE_BYTES)
        return VERSION + nonce + AESGCM(_resolve(self._key)).encrypt(nonce, plaintext, self._aad)

    def decrypt(self, blob: bytes) -> bytes:
        if not isinstance(blob, bytes) or len(blob) < 1 + NONCE_BYTES + TAG_BYTES:
            raise CipherError("ciphertext too short")
        if blob[:1] != VERSION:
            raise CipherError("unknown ciphertext version")
        nonce = blob[1:1 + NONCE_BYTES]
        try:
            return AESGCM(_resolve(self._key)).decrypt(nonce, blob[1 + NONCE_BYTES:], self._aad)
        except InvalidTag:
            raise CipherError("authentication tag invalid") from None
