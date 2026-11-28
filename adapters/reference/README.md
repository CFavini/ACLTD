# ACLTD reference adapter

**Reference only, not production.** A generic example of how to integrate the
ACLTD 2.0 core through its contracts: AES-256-GCM `encrypt`/`decrypt` hooks, a
`key` service (permission-checked file or OS keyring), and an external witness
for `on_head` / `expected_head` that detects whole-set rollback.

The core in `skill/acltd` is imported unmodified and stays stdlib-only.

```bash
python -m pip install ".[reference,keyring]"
python adapters/reference/run_tests.py
```

Full description, trust assumptions and limits: [docs/REFERENCE_ADAPTER.md](../../docs/REFERENCE_ADAPTER.md).
