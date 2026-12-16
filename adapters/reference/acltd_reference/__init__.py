"""ACLTD reference integration adapter (REFERENCE ONLY, not production).

Shows how to honour the ACLTD 2.0 core contracts with real primitives:

* ``cipher.AESGCMCipher``  - encrypt/decrypt hooks (AES-256-GCM, ``cryptography``)
* ``vault.KeyVault``       - ``key`` callable from a protected file or OS keyring
* ``witness.SQLiteWitness`` - ``on_head`` / ``expected_head`` anti-rollback witness
* ``adapter.ReferenceAdapter`` - fail-closed wiring of the three around the core

The audited core in ``skill/acltd`` is imported unmodified. Replace the cipher,
key source and witness with your own infrastructure before production use.
See docs/REFERENCE_ADAPTER.md.
"""
from ._core import CORE_VERSION, LedgerBusy
from .adapter import AdapterError, ReferenceAdapter, open_reference_adapter
from .cipher import AESGCMCipher, AESGCMSIVCipher, CipherError
from .vault import FileKeySource, KeyringKeySource, KeyVault, VaultError
from .witness import HttpWitnessClient, RemoteWitnessServer, SQLiteWitness, WitnessError

__version__ = "0.1.0"
REFERENCE_ONLY = True

__all__ = ["CORE_VERSION", "LedgerBusy", "AdapterError", "ReferenceAdapter",
           "open_reference_adapter", "AESGCMCipher", "AESGCMSIVCipher", "CipherError",
           "FileKeySource", "KeyringKeySource", "KeyVault", "VaultError",
           "SQLiteWitness", "RemoteWitnessServer", "HttpWitnessClient",
           "WitnessError", "REFERENCE_ONLY"]
