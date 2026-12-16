# ESTADO — Junta de Avaliacao do ACLTD 2.0

- **Repositorio alvo:** `CFavini/ACLTD` (`audit/acltd-2.0-junta`, base `afde7c2`)
- **Nucleo auditado:** `skill/acltd/*` (congelado, stdlib-only, manifesto `33693a9f6601d6edb343cfcf5b8bd2b3fffe9c5d98e615ef5c8395694f60e439`)
- **Camada nova:** `adapters/reference/*`, `mcp/*`
- **Diario ACLTD:** `JUNTA-ACLTD-2.0` (`C:\Users\cefav\.acltd-kiro\JUNTA-ACLTD-2.0\`)
- **Gasto API paga:** US$ 0.00 (teto US$ 10.00)

---

## P0 — Preparo e Baseline

- **OBSERVACAO (P0-BASE-01):** Clone limpo de `https://github.com/CFavini/ACLTD.git` em `Planejamento/ACLTD`, branch `audit/acltd-2.0-junta` criado a partir de `afde7c2`.
- **OBSERVACAO (P0-BASE-02):** `quick_validate.py` em Windows 11 (Python 3.12.10): `manifesto` 12 arquivos divergentes `[]`, `py_compile []`, `ascii_ps51 []`, `selftest` `61/61` aprovados (`100.0%`).
- **OBSERVACAO (P0-BASE-03):** `adapters/reference/run_tests.py` em Windows 11 (Python 3.12.10, `cryptography` 51.0.1, `mcp` 2.3.0, `keyring` 25.7.0, `pywin32` 312): `54/54` aprovados (`100.0%`), `1` pulado (`FileSourceTests.test_symlink_refused`).
- **INFERENCIA:** Baseline do nucleo e da camada de referencia reproduz integralmente os resultados declarados antes de qualquer alteracao.

---

## L1 — RED (Ataques e Ferramentas REA/BLA/Clean-Room)

- **OBSERVACAO (RED-SUM-01):** Executados 26 vetores adversariais contra `afde7c2`. **3 forjas/quebras ALTO aceitas** na camada de referencia:
  - `RED-RBK-06` (`ALTO`, forja aceita): `adapters/reference/acltd_reference/adapter.py:146-165` (`reconcile_witness`) aceitou ledger bifurcado (rollback para `seq=1` + 3 entradas forjadas ate `seq=4` com `seq=2` divergente da witness `5b2ff9437438`), apagando a decisao original `D2-LOTE-JA-ENVIADO` da historia verificada.
  - `RED-VLT-02` (`ALTO`, forja aceita): `adapters/reference/acltd_reference/vault.py:82-86` (`_windows_acl_problem`) inclui `owner` em `trusted` sem comparar com o SID do token do processo atual, aceitando arquivo com owner estrangeiro (`S-1-5-21-111-222-333-1009`) ou `Everyone` (`S-1-1-0`).
  - `RED-VLT-03` (`ALTO`, forja/vazamento aceito): `adapters/reference/acltd_reference/vault.py:160-171` (`FileKeySource.provision`) cria arquivo no Windows via `os.open` (herdando DACL do pai, ex: `BUILTIN\Users`) antes de restringir via `restrict_windows_acl`; um handle de leitura aberto nessa janela leu os 46 bytes da chave mestra apos a gravacao.
- **OBSERVACAO (RED-SUM-02):** **6 achados MEDIO**:
  - `RED-CIP-03`: AAD em `cipher.py`/`adapter.py` vincula `mission_id`, sem diferenciar `ledger` vs `checkpoint` nem `seq`/`kind` (cross-mission e core HMAC bloqueiam).
  - `RED-CIP-06` (nucleo congelado): `repair_torn_tail(..., encrypt=None)` em `acltd_ledger.py:452-456` grava entrada `repair` em plaintext num ledger cifrado.
  - `RED-LCK-03` (nucleo congelado): No Windows, `st_ctime_ns` e tempo de criacao; mutacao in-place de mesmo tamanho + `os.utime` manteve `_fingerprint` identico e `core.append_entry` gravou `seq=3` sobre ledger corrompido (`verify_chain` e `ReferenceAdapter.append` detectaram).
  - `RED-INJ-02` (nucleo congelado): JSON quoting bloqueia breakout estrutural no canal `data`, mas campos do canal `system` aceitam ANSI (`\x1b`), NUL (`\x00`), BiDi (`\u202e`) e homoglyphs; `validate_state` aceita chaves arbitrarias extras (ex: `external_action_allowed: 1`).
  - `RED-MCP-02`: `mcp/acltd_mcp/server.py:198-200` (`acltd_restore_checkpoint(repair_pending_commit=True)`) grava `note_approval` (`ledger_size 435->986`, `witness_seq 0->1`) mesmo quando o restore falha por ausencia de `checkpoint.json`.
  - `RED-MCP-03`: `write_checkpoint` / `acltd_write_checkpoint` aceita `state["mission_id"]` diferente de `adapter.mission_id`.
- **OBSERVACAO (RED-SUM-03):** **4 achados BAIXO** (`RED-CIP-04` sem contador `<2^32` nem rotacao/key-id; `RED-RBK-07` `_head_matches` aceita `bool` para `seq`; `RED-MCP-04` prompt `acltd_safe_resume` com roles `user/user` e ANSI/BiDi em `approver`; `RED-VLT-04` `check_key_file` nao detecta directory junction e `provision()` sem `pywin32` levanta `ImportError` deixando arquivo orfao) e **13 vetores bloqueados (`INFO`)**: `RED-CIP-01` (0/59 bit-flips), `RED-CIP-02` (0/7 chaves erradas), `RED-CIP-05`, `RED-RBK-01`, `RED-RBK-03`, `RED-RBK-08`, `RED-TRN-01`, `RED-LCK-01`, `RED-LCK-02`, `RED-INJ-01`, `RED-MCP-01`, `RED-VLT-01`, `RED-VLT-05`.
- **OBSERVACAO (REA-BLA-CRF):**
  - `BLA-01`: `bla_lint_plaintext_secrets` retornou `reports: []`, `shouldRefuseBankrupt: false`.
  - `BLA-02`: `bla audit` (`rea-bla-sandbox`, v3.6.1) acusou `93-98/100` exposicao estatica (`TRIVIAL_CLONE`) em `acltd_ledger.py`, `vault.py`, `cipher.py`, `witness.py`, `adapter.py`, `server.py`.
  - `REA-01`: `rea audit-release-exposure` (`rea` 6.10.1): 0 source maps, 0 debug companions, 0 payloads extraiveis.
  - `REA-02`: `rea inspect-python-pyc` (`ev_2e6c2722...`, `ev_3f2cdb9d...`) confirmou imports stdlib-only em `acltd_ledger.cpython-311.pyc` e `cryptography` isolado em `vault.cpython-311.pyc`.
  - `REA-03`: `rea inspect-sqlite-database` falhou no container com `capability_unavailable` (Node 22 < 24.15 exigido por `DatabaseSync.limits`).
  - `CRF-01` (`reator_craft`, Ubuntu 26.04.1 LTS, Python 3.14.4): `quick_validate.py` `61/61` PASS; `fcntl.flock` gerou `LedgerBusy`; `os.unlink(.lock)` burlou lock cooperante (limite documentado); `st_ctime_ns` mudou em overwrite in-place (protege `_fingerprint` no POSIX).
- **INFERENCIA:** A criptografia AEAD (`RED-CIP-01/02/05`), o canal de retomada estrutural (`RED-INJ-01`), o rabo rasgado (`RED-TRN-01`) e o gate MCP de elicitacao (`RED-MCP-01`) seguraram. As 3 forjas `ALTO` reais ocorreram em verificacao de ancestralidade na reconciliacao da witness (`RED-RBK-06`) e no cofre de arquivos no Windows (`RED-VLT-02`, `RED-VLT-03`).

---

## L2 — BLUE (Defesa e Cobertura)

- **OBSERVACAO (BLUE-COV-01):** Cobertura de linhas+branches medida na base `afde7c2`:
  - Nucleo (`acltd_selftest.py`): `acltd_checkpoint.py` 91%, `acltd_context_pack.py` 87%, `acltd_ledger.py` 85%, `acltd_legacy.py` 67%, `acltd_regression.py` 85%, `acltd_selftest.py` 90%, `acltd_campaign.py` 0%, `quick_validate.py` 0% (total 76%).
  - Referencia + MCP (`run_tests.py`): `approval.py` 100%, `cipher.py` 96%, `adapter.py` 95%, `witness.py` 95%, `server.py` 92%, `vault.py` 85%, `_core.py` 83%, `mcp/__init__.py` 60%, **`admin.py` 0% (67/67 stmts sem teste)**, `mcp/__main__.py` 0% in-process (coberto via subprocesso em `test_mcp_stdio.py`).
- **INFERENCIA:** Embora a cobertura da camada de referencia seja alta nos caminhos principais (92-100%), a ausencia total de testes para `admin.py` (0%), para falhas de ordenacao em `server.py:199`, para owner estrangeiro/TOCTOU em `vault.py` e para fork em `adapter.py:reconcile_witness` deixou os 3 achados `ALTO` e 2 `MEDIO` passarem despercebidos.

---

## L3 — PURPLE (Hardening e Regressao Permanente)

- **OBSERVACAO (PUR-01):** Aplicadas 5 correcoes cirurgicas fora do nucleo (`adapter.py`: prova de ancestralidade em `reconcile_witness` + validacao de `mission_id` em `write_checkpoint`; `vault.py`: validacao de owner SID no Windows + criacao atomica `CreateFile` `CREATE_NEW` com `SE_DACL_PROTECTED` + erro `VaultError` sem arquivo orfao se `pywin32` faltar + `O_NOFOLLOW`/`fstat` POSIX; `server.py`: validacao de `mission_id` antes da elicitacao + `restore(repair=False)` antes de `note_approval` em `repair_pending_commit=True`).
- **OBSERVACAO (PUR-02):** Adicionados 17 testes permanentes em `adapters/reference/tests/test_junta_purple.py` e `mcp/tests/test_mcp_junta_purple.py` (incluindo `JuntaAdminCLITests`).
- **OBSERVACAO (PUR-03):** `adapters/reference/run_tests.py` pos-hardening: `71/71 testes aprovados (100.0%), 1 pulados` (`18.6s`). Cobertura da camada nova subiu de `79%` para `86%` (`admin.py`: `0% -> 87%`, `server.py`: `92% -> 93%`).
- **INFERENCIA:** Todas as 3 forjas `ALTO` e os 2 achados `MEDIO` da camada de referencia/MCP passaram a falhar fechado e contam com regressao permanente.

---

## L4 — GREEN (Qualidade, Manifesto, Stdlib, CI)

- **OBSERVACAO (GRN-01):** Verificacao AST em `skill/acltd/scripts/*.py` confirmou `third_party: []` (100% stdlib-only). `git diff origin/main -- skill/acltd` = vazio.
- **OBSERVACAO (GRN-02):** `quick_validate.py` em Windows (`Python 3.12.10`) e Ubuntu `reator_craft` (`Python 3.14.4`) manteve `61/61` (`100.0%`) e manifesto `12/12` (`33693a9f6601d6edb343cfcf5b8bd2b3fffe9c5d98e615ef5c8395694f60e439`).
- **OBSERVACAO (GRN-03):** CI GitHub Actions em `afde7c2` (`CI` e `Pages`, runs `46202698281` e `46202698301`) verde em `ubuntu-latest` e `windows-latest`.
- **INFERENCIA:** Nucleo preservado intacto e reproduzivel; restam dividas tecnicas de empacotamento (`pyproject.toml` `license`/`packages=[]`) e cobertura de CI (`ruff`, `acltd_regression.py`, `acceptance_attacks.py`).

---

## L5 — DEEP TECH (Estado da Arte) e Veredito

- **OBSERVACAO (DEEP-01):** Fontes verificadas: NIST SP 800-38D (limite 2^32 nonces aleatorios em AES-GCM), RFC 8452 (AES-GCM-SIV), literatura de Key Commitment, Win32 `FlushFileBuffers` + `FILE_FLAG_BACKUP_SEMANTICS`, RFC 9162 e C2SP (`tlog-checkpoint`/`tlog-witness`/`tlog-cosignature`).
- **OBSERVACAO (VER-01):** Relatorio final emitido em `docs/AUDITORIA-JUNTA-2.0.md`.
- **INFERENCIA:** Veredito = **ENDURECER ANTES DE AVANCAR** (pelo conjunto de lacunas P0/P1 listadas no relatorio: nucleo 2.0.1 para `RED-CIP-06`, `RED-LCK-03`, `RED-INJ-02`, `RED-RBK-07`, e endurecimento criptografico/durabilidade/witness distribuida antes de novos recursos).


---

## F0 — Abertura Fase A (Nucleo) + Fase C (Deep Tech)

- **OBSERVACAO (F0-BRANCH-01):** PR #12 (`audit/acltd-2.0-junta`) ainda `OPEN` (`afde7c2` em `main`, `d8341b6` em `origin/audit/acltd-2.0-junta`). Criado branch `harden/acltd-2.0-core-deeptech` a partir de `origin/audit/acltd-2.0-junta` (`d8341b6`).
- **OBSERVACAO (F0-PROBE-01):** Probes em Windows 11 confirmaram `cryptography 51.0.1` com `AESGCMSIV` funcional, `CreateFileW(GENERIC_WRITE, FILE_FLAG_BACKUP_SEMANTICS) + FlushFileBuffers` no diretorio NTFS (`ok=True`, `0.26 ms/chamada`, ~0.4s em 1500x) e `hashlib.file_digest` (`0.463 ms` para 390 KB) + `FILE_BASIC_INFO.ChangeTime` para `_fingerprint`.
- **INFERENCIA:** Ambiente pronto para implementar Fase A no nucleo e Fase C no nucleo e na camada de referencia sem novas dependencias externas.

## FA — Endurecimento do Nucleo (skill/acltd/*)

- **OBSERVACAO (FA-CORE-01):** Endurecidos `acltd_ledger.py` (`RED-CIP-06` obrigatoriedade de `encrypt` em `repair_torn_tail` para ledger cifrado; `RED-LCK-03` `_win32_change_time` + `_file_sha256` no `_fingerprint` Windows; `RED-RBK-07` `type(seq) is int` em `_head_matches`; `RED-INJ-02` `has_forbidden_controls` em `approval_text`), `acltd_checkpoint.py` (`RED-INJ-02` whitelists `ALLOWED_STATE_KEYS`/`_FACT_KEYS`/`_TURN_KEYS`, NFKC/homoglyph/spacing em `contains_reserved_marker`, controles/BiDi recusados) e `acltd_context_pack.py`.
- **OBSERVACAO (FA-TESTS-01):** Adicionados `T59`–`T62` em `acltd_regression.py`; `acltd_selftest.py` passou `66/66` (`T53` `ratio=1.035`).
- **INFERENCIA:** As 4 pendencias remanescentes no nucleo (`RED-CIP-06`, `RED-LCK-03`, `RED-INJ-02`, `RED-RBK-07`) estao fechadas mantendo stdlib-only e ASCII puro.

## FC — Saltos Deep Tech (Nucleo + Camada de Referencia)

- **OBSERVACAO (FC-WINFSYNC-01):** `fsync_directory` em `acltd_ledger.py` agora executa `_win32_fsync_directory` via `ctypes` (`CreateFileW` `FILE_FLAG_BACKUP_SEMANTICS` + `FlushFileBuffers`, fail-closed), mantendo o caminho POSIX identico (`T54` e `T63` PASS no Windows e no Ubuntu). Documentacao em `SKILL.md` e `PROTOCOLO_ACLTD.md` atualizada.
- **OBSERVACAO (FC-CIPHER-01):** `adapters/reference/acltd_reference/cipher.py` migrado para `AESGCMSIVCipher` (RFC 8452) + HMAC-SHA256 key commitment (32B) + `key_id` uint32 + `max_invocations` enforcado + `rotate()` + AAD vinculando `mission+object_type+seq+kind`; `vault.py` adiciona `aead_key(key_id)`.
- **OBSERVACAO (FC-WITNESS-01):** `witness.py` e `adapter.py` adicionam prova de consistencia em `reconcile`, `RemoteWitnessServer` (assinatura Ed25519) e `HttpWitnessClient` (verificacao Ed25519 + head pinning anti-rollback contra truncamento remoto).
- **INFERENCIA:** Resolvidos `DEEP-WIN-FSYNC`, `RED-CIP-04`, `RED-CIP-03` e `RED-RBK-08` sem novas dependencias externas em `pyproject.toml`.

## FF — Fechamento, Manifesto e Evidencias

- **OBSERVACAO (FF-VAL-01):** `MANIFEST_SHA256.txt` e `.sha256` regenerados (`98a61195414aee640a0ef7ff48f2f2e3978ec6b4d0fcedd35397635b60040450`).
- **OBSERVACAO (FF-EVID-01):** Evidencias salvas em `tests/evidence/quick-2.0-harden-windows.txt` (`66/66` PASS), `tests/evidence/quick-2.0-harden-ubuntu.txt` (`66/66` PASS, Python `3.14.4`) e `tests/evidence/reference-adapter-2.0-harden-windows.txt` (`76/76` PASS, 1 pulado, `10.0s`).
- **OBSERVACAO (FF-STDLIB-01):** AST check em `skill/acltd/scripts/*.py` confirmou `third_party: []`.
- **INFERENCIA:** Tudo validado em Windows e Ubuntu clean room; pronto para abrir PR em `harden/acltd-2.0-core-deeptech` e aguardar decisao de Favini.

---

## R21 — Re-Ataque Adversarial ao Nucleo 2.1 (Segundo Par de Olhos)

- **Branch de verificacao:** `verify/reataque-nucleo-2.1` (a partir de `origin/harden/acltd-2.0-core-deeptech` `9a8fdcb`, **zero** mudancas de codigo)
- **Escopo:** diff `d8341b6..9a8fdcb` (`skill/acltd/scripts/`, `skill/acltd/SKILL.md`, `skill/acltd/references/`, `skill/acltd/MANIFEST_SHA256.txt*`) + passe leve em `mcp/*` e `adapters/reference/*`

- **OBSERVACAO (R21-CROSS-01):** `quick_validate.py` em Windows 11 (`Python 3.12.10`, `EV-WIN-01`) e Ubuntu clean room (`reator_craft` `26.04.1 LTS`, `Python 3.14.4`, `EV-UB-01`) passou `66/66 (100.0%)`, manifesto `12/12` divergentes `[]` (`98a61195414aee640a0ef7ff48f2f2e3978ec6b4d0fcedd35397635b60040450`), `py_compile []`, `ascii_ps51 []`; AST check em 8 scripts do nucleo retornou `third_party: []` em ambas plataformas.
- **OBSERVACAO (R21-REABLA-01):** `rea inspect-python-pyc` (`ac725ac31cf7`, `EV-REA-01`: `ev_b9a26834...`, `ev_c4afb04a...`) confirmou imports exclusivos stdlib + locais em `.pyc`; `bla audit` (`EV-BLA-01`) reportou `96-98/100` (`TRIVIAL_CLONE`, codigo aberto sem ofuscacao).
- **OBSERVACAO (R21-FIND-01):** Re-ataque cirurgico no nucleo 2.1 identificou **0 ALTO, 3 MEDIO, 6 BAIXO, 1 INFO** (`docs/REATAQUE-NUCLEO-2.1.md`):
  - `RE-LCK03-01` (`MEDIO`, `acltd_ledger.py:385-393`): `_file_sha256` restrito ao Windows deixou `_fingerprint` POSIX vulneravel a colisao de `st_ctime_ns` (`198/200` = `99.0%` no `reator_craft`), causando bypass ponta-a-ponta do fast-path `_verified` em `append_entry` (`49/50` em `/dev/shm`; `3/50` em `/tmp` numa corrida anterior).
  - `RE-INJ02-01` (`MEDIO`, `acltd_ledger.py:483-499`, `acltd_checkpoint.py:19-41`, `acltd_context_pack.py:38-46`): `has_forbidden_controls` usa lista fixa em vez de categoria Unicode (`Cf`/`Cc`), deixando passar BiDi `U+061C`, `U+00AD`, `U+2060`, `U+034F`, `U+E0001`; `contains_reserved_marker` traduz homoglyphs antes de `.upper()`, deixando passar `\u03bf`, `\u03b1`, `\u0405`. Todos entram crus em `ResumeText.system`.
  - `RE-CIP06-01` (`MEDIO`, `acltd_ledger.py:426-450`, `acltd_checkpoint.py:166-185`): `append_entry(..., encrypt=None)` e `write_checkpoint(..., encrypt=None)` ainda gravam plaintext em ledger ja cifrado (quebra simetria com `repair_torn_tail` e `restore_checkpoint`).
  - `BAIXO` no nucleo: `RE-CIP06-02` (`encode_data` aceita `b""`), `RE-CIP06-03` (`repair_torn_tail` com `seq=0` rasgado sem `encrypt`), `RE-LCK03-02` (hardlink `os.link` bypassa `ledger_lock` em Windows e Ubuntu), `RE-INJ02-02` (`state["provider"]` sem whitelist), `RE-INJ02-03` (`PROTOCOLO:`/`DADOS RECUPERADOS` fora de `RESERVED_MARKERS`), `RE-FSYNC-01` (`_win32_fsync_directory` aceita arquivo regular como dir_path). `RED-RBK-07` (`type(seq) is int`) fechou `100%` (0 achados). `DEEP-WIN-FSYNC` teve 0 vazamento de handle (`200x delta=0`), fail-closed em dir ausente/junction quebrada e POSIX intacto.
- **OBSERVACAO (R21-REF-01):** Passe leve na camada nova registrou `RE-MCP-01` (`MEDIO`, `mcp/acltd_mcp/approval.py:69` ainda nao usa `contains_reserved_marker`), `RE-REF-01` (`MEDIO`, `RemoteWitnessServer` sem autenticacao em `POST /v1/heads` e `HttpWitnessClient._pinned` apenas em memoria) e `RE-REF-02` (`BAIXO`, `_invocations` apenas em memoria em `AESGCMSIVCipher`).
- **OBSERVACAO (R21-CODE-01):** Nenhuma alteracao realizada em `skill/`, `adapters/` ou `mcp/`; apenas `docs/REATAQUE-NUCLEO-2.1.md`, `tests/evidence/reataque-2.1-quick-*.txt` e `ESTADO.md`. Gasto API paga mantido em `US$ 0.00`.
- **INFERENCIA:** Veredito = **NUCLEO 2.1 NAO LIBERADO PARA SELAR VERSAO — RETORNA PARA ANTY CORRIGIR** (`RE-LCK03-01`, `RE-INJ02-01`, `RE-CIP06-01`, `RE-MCP-01`, `RE-REF-01`). Carimbo verde deliberadamente omitido.
