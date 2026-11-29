# Reference Adapter and MCP Server

> **Reference only. Not production.** The cipher, key service and witness in
> this layer are examples of how to honour the ACLTD 2.0 contracts. An
> integrator replaces each of them with real infrastructure (KMS/HSM, a witness
> in a separate trust domain, an identity-backed approval flow) before relying
> on it. Passing these tests grants no agent any production or external-action
> authority.

ACLTD 2.0 defines integration contracts and leaves the implementations to
adapters (see [Architecture](ARCHITECTURE.md), section "Contract for
integration adapters"). This layer is one concrete, generic implementation of
those contracts, plus an MCP server built on it, following
[MCP Alignment](MCP_ALIGNMENT.md).

This layer imports the audited core read-only (`skill/acltd/scripts`, `SKILL.md`,
`references/` and the manifest) and never modifies it. The only core change since
this layer was added is the audited Windows directory flush (T59, see the
CHANGELOG); `quick_validate.py` now reports 62/62 and a matching manifest. The core stays stdlib-only. The extra
dependencies (`cryptography`, `mcp`, `pywin32` on Windows, optional `keyring`)
exist only for this layer, declared as the `reference` and `keyring` extras in
`pyproject.toml`.

## Layout

```text
adapters/reference/
  acltd_reference/
    _core.py      locate and import the unmodified core (ACLTD_CORE_DIR to override)
    cipher.py     AES-256-GCM encrypt/decrypt hooks
    vault.py      key service: file or OS keyring source, HKDF purpose keys
    witness.py    SQLite signed append-only head log (on_head / expected_head)
    adapter.py    fail-closed wiring of the three around the core
    admin.py      operator CLI: init-key, status, reconcile (never exposed via MCP)
  tests/          cipher, vault, witness, rollback demonstration, adapter flow
  campaign/       cipher_campaign.py: hostile campaign against the cipher hooks
  run_tests.py    runs both suites, prints PASS/FAIL lines and RESULTADO
mcp/
  acltd_mcp/      MCP server (server.py), approval gate (approval.py), stdio entry
  tests/          in-process MCP client tests (both protocol eras) + stdio smoke test
```

## Install and test

```bash
python -m pip install ".[reference,keyring]"   # extras only; nothing is packaged
python adapters/reference/run_tests.py
python adapters/reference/campaign/cipher_campaign.py   # forgeries accepted must be 0
cd skill/acltd/scripts && python quick_validate.py      # core: 62/62
```

CI runs the core job unchanged and a separate `reference-layer` job (Ubuntu and
Windows, Python 3.11 and 3.12) that installs the extras, runs the suite and then
the hostile cipher campaign.

## Contract mapping

| Core contract | Reference implementation | Replace in production with |
| --- | --- | --- |
| `key` (bytes or callable) | `KeyVault.ledger_key`: HKDF-SHA256 from a 32-byte master read from a permission-checked file or the OS keyring | KMS/HSM or secret manager, with rotation and access audit |
| `encrypt` / `decrypt` | `AESGCMCipher` (AES-256-GCM, random 96-bit nonce, mission-bound associated data) | Your approved AEAD/envelope encryption, key ids, rotation |
| `on_head(seq, head_hash)` | `SQLiteWitness.on_head`: HMAC-chained, append-only, contiguous heads | Witness in another trust domain (separate service, WORM storage, transparency log) |
| `expected_head` | `SQLiteWitness.expected_head()` passed on every verify, restore and resume | Same, read from the external witness |
| `approver` | Typed by a human in an MCP elicitation, bound to a plan code | Identity-backed approval (SSO, signed approvals, four-eyes) |
| `LedgerBusy` | Re-raised by the adapter; reported by MCP as `busy`, `retryable` | Your retry and backoff policy |
| `external_action_allowed` | Always 0 in every result | Unchanged: the core never grants it |

## Cipher (`cipher.py`)

The core calls `encrypt(canonical_ascii_json) -> bytes` and base64-encodes the
result into the ledger payload or checkpoint `state`. The core HMAC then covers
that ciphertext. `decrypt` returns the plaintext or raises, and the core turns
any failure into a fail-closed error.

Blob layout: `0x01 || nonce(12) || ciphertext || tag(16)`. The associated data
is `acltd-reference-aead-v1\0` followed by the mission id, so ciphertext from
one mission does not decrypt in another. The core already refuses moved entries
through its MAC; the binding adds a second, independent check.

Limits: random nonces call for staying well below 2^32 encryptions per key. The
blob has no key-id or rotation scheme. Metadata the core keeps in clear (schema,
kind, seq, timestamps, sizes) stays visible.

## Hostile cipher campaign (`campaign/cipher_campaign.py`)

The campaign attacks the AES-256-GCM hooks in volume, through the cipher and
through the unmodified core. Every attempt must fail closed: `decrypt` raises
`CipherError`, or `verify_chain` returns `ok=False`. Any accepted attempt counts
as a forgery, and the run exits nonzero unless `forgeries_accepted` is 0. Each
campaign also runs a positive control (the untouched blob decrypts, the
untouched ledger verifies), so a broken harness cannot pass by refusing
everything.

| Campaign | Attack | Attempts per run |
| --- | --- | --- |
| K1 byte mutations | Every byte of version, nonce, ciphertext and tag XORed with each of the 255 nonzero masks | 23,460 |
| K2 wrong key / AAD | 2,000 random keys; the `ledger-mac` and `witness-mac` HKDF keys, another mission's AEAD key and the raw master used as AEAD key; 2,000 random contexts plus near-miss contexts; a blob from another mission | 4,011 |
| K3 truncation / splice | Every truncation length, every dropped prefix, 128 extensions, nonce and tag spliced from another blob, zeroed tag or body, wrong types | 321 |
| K4 nonce freshness | 20,000 encryptions: all nonces and ciphertexts distinct, byte chi-square (df 255, limit 400), per-bit bias (limit 6 sigma); 200 ledger appends with no duplicate nonce; forced reuse | 20,204 |
| K5 core MAC binding | Each byte of the ciphertext in a middle ledger line and in the head line, 9 masks each, written back with the old entry hash and with a recomputed SHA256 entry hash; a valid ciphertext moved from another line | 2,594 |

Nonce reuse. The cipher draws a fresh 96-bit nonce from `os.urandom` on every
call and keeps no state, so it cannot refuse a reused nonce by itself. K4 forces
reuse by pinning `os.urandom` and shows that `audit_nonces` detects the
duplicate on raw blobs and on a real encrypted ledger. It also shows the
consequence: the two ciphertext bodies XOR to `plaintext1 XOR plaintext2`. An
integrator that cannot trust its random source should run the same audit over
its ledgers or use a nonce-misuse-resistant AEAD.

Core binding. With the old entry hash, the core refuses with `hash adulterado`.
When the attacker recomputes the unkeyed entry hash, the core refuses with
`entrada: MAC invalido`. The HMAC covers the base64 ciphertext, so a forger
without the ledger key cannot make a tampered ciphertext verify.

Evidence: `tests/evidence/cipher-campaign-2.0-windows.{json,txt}` and
`tests/evidence/cipher-campaign-2.0-linux-debian13.{json,txt}`: 50,590 attempts
each, 0 forgeries accepted. CI runs the campaign on Ubuntu and Windows.

## Key service (`vault.py`)

- One 32-byte master secret, split with HKDF-SHA256 into `ledger-mac`, `aead`
  and `witness-mac` keys (info string includes the mission id). No key serves
  two purposes.
- `FileKeySource`: one line of base64. It refuses symlinks and non-regular
  files. On POSIX the file must be owned by the current user with no
  group/other bits (chmod 600). On Windows the DACL is read with pywin32, and
  any allow entry for a SID other than the owner, SYSTEM or Administrators is
  refused. Without pywin32 on Windows it refuses rather than guessing.
  `provision()` creates a new file, restricts it before writing the secret and
  never overwrites.
- `KeyringKeySource`: Windows Credential Manager, macOS Keychain or Secret
  Service through the optional `keyring` package. `provision()` never
  overwrites.
- The environment may name the key file path (`ACLTD_REF_KEY_FILE`). Key
  material is never accepted from the environment or the command line.
- Tests confirm that no form of any key (raw, hex, base64) appears in the
  ledger, anchor, checkpoint or witness files.

Python cannot reliably wipe memory: `forget()` only drops cached references. A
compromised host or key source can still forge history, as
[SECURITY.md](../SECURITY.md) states for the core.

## Witness (`witness.py`)

Authenticated local files cannot detect a complete, authentic older set of
ledger, anchor and checkpoint restored from backup. The witness closes that gap
through the core hooks:

- `on_head(seq, head_hash)` is called by the core after each durable append,
  under the ledger lock. The witness appends one HMAC-signed row chained to the
  previous row. Heads must be contiguous: seq 0 first, then exactly `last + 1`.
- `expected_head()` returns the last trusted head. The adapter passes it to
  `verify_chain` and `restore_checkpoint`, which refuse any other head with
  `cabeca externa divergente (expected_head)`.
- SQLite triggers block `UPDATE` and `DELETE`. Modified or removed middle rows
  break the MAC chain and are detected.

**Trust assumption.** The witness protects only if whoever can restore old
ACLTD files cannot also roll back the witness database and its key. Removing
the newest witness rows is not detectable from the witness alone; a test
documents this limit. A SQLite file next to the ledger, inside the same backup,
does not protect against that attacker. In production the witness belongs in
another trust domain.

**Rollback demonstration** (`adapters/reference/tests/test_rollback.py`):

1. Decision A and checkpoint v1 are written, then the whole local set is backed up.
2. Decision B ("lot 1 already sent, do not resend") and checkpoint v2 are written.
3. The whole older set is restored over the live files; the witness is untouched.
4. The core alone, without `expected_head`, verifies and restores v1: decision B is lost silently.
5. Through the adapter, verify, restore and resume all fail closed with `cabeca externa divergente`.
6. No append or checkpoint is written on top of the rolled-back set (ledger size unchanged).
7. `reconcile_witness` cannot re-anchor the older set: the witness refuses to move backwards.

**Failure handling.** If `on_head` fails, the core has already persisted the
local line and raises `on_head falhou; append local ja persistido`. The witness
is then behind, so every later verify, restore and write refuses. Recovery is a
human decision. The operator runs `python -m acltd_reference.admin reconcile
... --approver NAME --reason TEXT` on an interactive terminal. It fully verifies
the local ledger and records a `reconcile` row with approver and reason, moving
only forward. The same command enrols an existing ledger into an empty witness.
The adapter refuses a nonempty ledger with an empty witness until then.

## Adapter rules (`adapter.py`)

- Verify, restore and resume always use the witness head as `expected_head`.
- Append and checkpoint first verify the ledger against the witness while
  holding the core ledger lock (reentrant), so nothing is written on top of a
  stale or rolled-back set.
- `restore(repair=False)` performs no write. `repair=True` passes `encrypt`
  and `on_head` so a repaired commit stays encrypted and witnessed.
- `LedgerBusy` is always re-raised.
- `scope()` lists every path the adapter touches: ledger, anchor, lock,
  checkpoint and witness database.

## MCP server (`mcp/acltd_mcp`)

Run over stdio from the `mcp/` directory:

```bash
cd mcp
python -m acltd_mcp --ledger /data/m1/ledger.jsonl --state-dir /data/m1/state \
  --witness-db /witness/m1.sqlite3 --mission-id m1 --key-file /secrets/m1.key
```

Example client entry (adjust paths):

```json
{"mcpServers": {"acltd-reference": {
  "command": "python",
  "args": ["-m", "acltd_mcp", "--ledger", "/data/m1/ledger.jsonl",
           "--state-dir", "/data/m1/state", "--witness-db", "/witness/m1.sqlite3",
           "--mission-id", "m1", "--key-file", "/secrets/m1.key"],
  "cwd": "/path/to/ACLTD/mcp"}}}
```

Paths are fixed at startup. No tool takes a path, so no tool can write outside
the configured scope.

| Surface | Name | Behaviour |
| --- | --- | --- |
| Resource | `acltd://recovery/status` | Full verification against the witness head; read-only |
| Resource | `acltd://recovery/checkpoint` | Checkpoint metadata (digest, counts, recovery note); no summary or turns |
| Resource | `acltd://recovery/pinned-facts` | Pinned facts with sources, labelled as recovered data |
| Resource | `acltd://recovery/gaps` | Declared gaps and open questions, labelled as recovered data |
| Prompt | `acltd_safe_resume(approver)` | Core `build_resume_text`; protocol and recovered data as two separate user messages |
| Prompt | `acltd_incident_review` | The six-point report required by [Recovery Policy](RECOVERY_POLICY.md) |
| Tool | `acltd_validate_state` | Human-gated full verification; no writes |
| Tool | `acltd_write_checkpoint(state)` | Human-gated encrypted checkpoint; records an approval note in the ledger |
| Tool | `acltd_restore_checkpoint(repair_pending_commit=false)` | Human-gated restore; returns state as data plus core resume channels |

Resources and the resume prompt call the core restore with `repair=False` and
the witness head, so they write nothing. The core lock file is created if it is
missing; it is not state. On any failure they return `fail_closed` and no state.

### Human approval

1. The model calls a tool. Its arguments never contain an approver or approval;
   these fields do not exist in any tool's input schema.
2. Before the tool body runs, the server builds a plan: tool, scope, reads,
   writes, witness head, state digest and, for checkpoints, the facts and gaps
   that will be stored. It sends the plan to the client as an MCP elicitation
   with an 8-character code, the SHA256 of the canonical plan.
3. The human enters a name (`approver`) and the code. Declining, cancelling, a
   wrong code, or an approver that is multi-line or contains ACLTD markers
   refuses the call with no write.
4. Under the ledger lock, the plan is computed again. If anything changed (for
   example another writer moved the head), execution is refused.
5. `acltd_write_checkpoint`, and `acltd_restore_checkpoint` with
   `repair_pending_commit=true`, append an encrypted `note` with tool, approver
   and plan code before acting. `external_action_allowed` stays 0.

A client without elicitation support cannot run any tool. This works with both
the 2025-11-25 protocol (standalone elicitation request) and 2026-07-28
(`input_required` rounds); the tests run both.

Not exposed on purpose: installing ACLTD, torn-tail repair, legacy migration,
witness reconciliation, key provisioning, caller-chosen paths, rollback of
production state and any external action.

### MCP trust assumptions

- The client (host application) relays the elicitation to a person. A client
  that auto-accepts elicitations, or an agent that controls the client UI,
  defeats the gate; a server cannot detect that. The approver is audit text,
  not identity proof, exactly as in the core.
- MCP prompts have no system role. The protocol channel and the recovered data
  channel are returned as two separate user messages and never concatenated;
  the client decides how to place them.
- Recovered state stays data. Valid MACs do not make pinned facts true; human
  source validation remains necessary.

## Not validated here

- Power loss, network loss and forced shutdown for this layer. The core's
  field tests do not extend to SQLite durability or the MCP transport.
- Real MCP host applications (desktop or IDE clients). Tests use the SDK
  in-process client and a stdio subprocess.
- Real OS keyrings in CI. Keyring tests use an in-memory backend; the file
  source and Windows ACL checks run for real.
- Concurrency across several MCP server processes on the same ledger beyond
  the core lock guarantees.
- Streamable HTTP transport, authentication and multi-tenant use. Only stdio is
  provided.
