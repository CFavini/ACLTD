# Auditoria da Junta de Avaliacao — ACLTD 2.0

- **Alvo:** `CFavini/ACLTD` — nucleo `skill/acltd/*` (`v2.0.0`), camada de referencia `adapters/reference/*` e `mcp/*`, CI (`.github/workflows/ci.yml`), manifesto (`skill/acltd/MANIFEST_SHA256.txt`) e documentacao (`docs/*`, `SECURITY.md`, `README.md`).
- **Commit base auditado:** `afde7c2` (`Merge pull request #10 from CFavini/feat/reference-adapter-mcp`).
- **Branch da auditoria:** `audit/acltd-2.0-junta`.
- **Ambientes observados:**
  - Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.12.10`, `cryptography 51.0.1`, `mcp 2.3.0`, `keyring 25.7.0`, `pywin32 312`, `coverage 7.18.0`.
  - Clean room Ubuntu `26.04.1 LTS` (`reator_craft` `de87bdf09a4d`), Python `3.14.4`.
  - Banco de ensaios `rea-bla-sandbox` (`ac725ac31cf7`), `rea 6.10.1`, `bla 3.6.1`, Node `22`.
- **Custo de API paga:** US$ 0,00 (teto autorizado: US$ 10,00).
- **Diario ACLTD:** missao `JUNTA-ACLTD-2.0` (`C:\Users\cefav\.acltd-kiro\JUNTA-ACLTD-2.0\`) e `ESTADO.md`.

---

## Veredito Executivo

**ENDURECER ANTES DE AVANCAR.**

- **OBSERVACAO (VER-01):** Na revisao `afde7c2`, a bateria RED aceitou **3 forjas/quebras de severidade ALTO** (`RED-RBK-06`, `RED-VLT-02`, `RED-VLT-03`), **6 achados MEDIO** (`RED-CIP-03`, `RED-CIP-06`, `RED-LCK-03`, `RED-INJ-02`, `RED-MCP-02`, `RED-MCP-03`) e **4 achados BAIXO** (`RED-CIP-04`, `RED-RBK-07`, `RED-MCP-04`, `RED-VLT-04`).
- **OBSERVACAO (VER-02):** Este PR endurece a camada de referencia e MCP (`adapter.py`, `vault.py`, `server.py`) fechando as **3 forjas ALTO** e **2 achados MEDIO** (`RED-MCP-02`, `RED-MCP-03`) sem tocar em nenhum byte do nucleo `skill/acltd/*`. Apos o endurecimento: `quick_validate.py` segue **61/61 PASS** (Windows e Ubuntu), manifesto **12/12** intacto, e a suite da camada nova subiu de `54/54` para **71/71 PASS** (`1` pulado no Windows: `test_symlink_refused`).
- **INFERENCIA:** O nucleo `acltd 2.0.0` cumpre suas garantias criptograficas basicas (HMAC-SHA256, cadeia, torn-tail, separacao estrutural JSON), mas o conjunto `ACLTD 2.0` **nao** esta pronto para receber novos recursos antes de corrigir as pendencias remanescentes no nucleo (`RED-CIP-06`, `RED-LCK-03`, `RED-INJ-02`, `RED-RBK-07`), endurecer o AAD/rotacao/durabilidade NTFS e substituir os componentes marcados como `reference_only` em qualquer implantacao real.

---

## Placar por Lente

| Lente | Estado na base `afde7c2` | Estado pos-hardening (este PR) | Resumo objetivo |
| :--- | :--- | :--- | :--- |
| **1. RED (Atacar)** | **REPROVADO (3 forjas ALTO)** | **0 forjas ALTO na camada nova; 3 MEDIO remanescentes no nucleo** | 26 vetores proprios + REA/BLA + Ubuntu clean room |
| **2. BLUE (Defender)** | **PARCIAL (`79%` ref+MCP; `admin.py` 0%)** | **MELHORADO (`86%` ref+MCP; `admin.py` 87%)** | Fail-closed confirmado nos controles ativos; lacunas em bordas Windows/nucleo |
| **3. PURPLE (Casar)** | **N/A** | **APROVADO (5 correcoes + 17 testes)** | `test_junta_purple.py` e `test_mcp_junta_purple.py` permanentes |
| **4. GREEN (Qualidade)** | **APROVADO C/ RESSALVAS** | **APROVADO C/ RESSALVAS** | Nucleo stdlib-only e intocado; 61/61; dividas de empacotamento/CI listadas |
| **5. DEEP TECH** | **ABAIXO DO ESTADO DA ARTE EM CAMADAS DE PRODUCAO** | **ENDURECER ANTES DE AVANCAR** | Sem `AES-GCM-SIV`/key commitment, sem dir flush no Windows, witness sem prova de consistencia em dominio separado |

---

## Contagem de Forjas Aceitas

- **Na base `afde7c2` (antes do endurecimento):** **3 forjas/quebras ALTO aceitas** (`RED-RBK-06`, `RED-VLT-02`, `RED-VLT-03`), sobre 26 vetores adversariais testados.
- **Apos o endurecimento neste PR:** **0 forjas aceitas** na camada de referencia/MCP (`71/71` PASS incluindo regressao Purple); **3 fraquezas de severidade MEDIO e 1 BAIXO** permanecem no nucleo `skill/acltd/*` porque o escopo exige manter o nucleo intocado (`quick_validate` 61/61 e manifesto inalterado).

---

## Lente 1 — RED (Ataques, REA, BLA e Clean Room)

### Resultados dos 26 Vetores Adversariais

| ID | Alvo | Vetor de ataque | Base `afde7c2` | Pos-PR | Sev. | Observacao vs Inferencia |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `RED-CIP-01` | `cipher` + core | Bit-flip em todos os 59 bytes do blob (`version`, `nonce`, `ct`, `tag`) + `checkpoint.json` com `mac` do core reforjado | Bloqueado (0/59) | Bloqueado | INFO | **OBS:** 0/59 aceitos no decrypt; `restore` falhou fechado (`gancho decrypt ou dados cifrados invalidos`). **INF:** AEAD protege independente do HMAC do core. |
| `RED-CIP-02` | `cipher` + `vault` | Chave aleatoria, `ledger_key`, `witness_key`, chaves 16/31/33/0B, callable com erro | Bloqueado (0/7) | Bloqueado | INFO | **OBS:** Todas recusadas com `CipherError`/`LedgerError`. **INF:** HKDF separa propositos corretamente. |
| `RED-CIP-03` | `cipher` + `adapter` | AAD cross-mission e swap ciphertext `ledger -> checkpoint` na mesma missao | Bloqueado c/ ressalva | Sem mudanca | MEDIO | **OBS:** Cross-mission recusado; swap bloqueado pelo core MAC (`checkpoint: MAC invalido`); mas a mesma instancia `AESGCMCipher` decifra blob de `ledger` e `checkpoint` na mesma missao. **INF:** Falta vinculo de `seq`/`kind`/objeto no AAD para defesa em profundidade. |
| `RED-CIP-04` | `cipher` | 5000 encriptacoes (colisao de nonce) + reuso forcado sob mock de RNG | Sem colisao (5000/5000) | Sem mudanca | BAIXO | **OBS:** 5000/5000 nonces unicos; sob `os.urandom` mockado `C1^C2 == P1^P2` (`True`). **INF:** Limite de 2^32 (NIST SP 800-38D) e rotacao sao apenas documentados, nao enforcados. |
| `RED-CIP-05` | `cipher` | Truncamento (0,1,12,13,27,28B), blob zerado 29B, `empty[:-1]` | Bloqueado | Bloqueado | INFO | **OBS:** 0 aceitos; tamanho minimo validado = 29B (`1+12+16`). **INF:** Fail-closed em truncamento. |
| `RED-CIP-06` | `acltd_ledger.py` (nucleo) | `repair_torn_tail(..., encrypt=None)` em ledger cifrado vs `restore_checkpoint(repair=True, encrypt=None)` | Downgrade plaintext | Nucleo intocado | MEDIO | **OBS:** `restore_checkpoint` recusou (`encrypt obrigatorio`), mas `repair_torn_tail` sem `encrypt=` gravou `repair` em plaintext (`encrypted=False`, `motivo-segredo-123` legivel no disco). **INF:** Assimetria no nucleo pode vazar `reason`/`approver` em texto claro. |
| `RED-RBK-01` | `adapter` + `witness` | Rollback completo `v2->v1` e `v2->vazio` | Bloqueado | Bloqueado | INFO | **OBS:** `verify`, `restore`, `build_resume`, `append` e `write_checkpoint` falharam fechado em ambos. **INF:** Protecao contra rollback integral com witness funciona. |
| `RED-RBK-03` | `adapter` + `witness` | Witness apagada/zerada com ledger nao vazio | Bloqueado | Bloqueado | INFO | **OBS:** `verify`, `restore` e `append` recusaram (`witness has no head for a nonempty ledger`). **INF:** Impede reset silencioso da witness. |
| `RED-RBK-06` | `adapter.py` | Rollback para `seq=1` + fork com 3 entradas ate `seq=4` (ou mesmo tamanho) seguido de `reconcile_witness` | **FORJA ACEITA** | **Bloqueado** | **ALTO** | **OBS (base):** Witness em `seq=2:5b2ff9437438`; `reconcile_witness` retornou `ok=True`, `verify_after=True`, `D2-LOTE-JA-ENVIADO` apagada. **OBS (pos-PR):** `reconcile_witness` levanta `AdapterError("witness refused reconcile: local ledger forked at witness seq 2")` e preserva witness. **INF:** Bug real corrigido; faltava prova de ancestralidade. |
| `RED-RBK-07` | `acltd_ledger.py` (nucleo) | `expected_head={"seq": False/True, "head_hash": h}` | Aceitou `bool` como `int` | Nucleo intocado | BAIXO | **OBS:** `verify_chain` retornou `True` para `seq=False` (`0`) e `seq=True` (`1`) quando hash bate. **INF:** Laxidade de tipo em `_head_matches` (nao permite forjar hash). |
| `RED-RBK-08` | `witness.py` | `DROP TRIGGER` + `DELETE` da ultima linha SQLite | Limite confirmado | Limite confirmado | INFO | **OBS:** `witness.head()` retornou `(1, ...)` silenciosamente apos deletar `seq=2`. **INF:** Confirma limite documentado em `witness.py:22`: witness local no mesmo dominio de escrita nao resiste a truncamento de cauda. |
| `RED-TRN-01` | `acltd_ledger.py` | Linha parcial, JSON canonico sem LF, prefixo corrompido + tail, CRLF, reparo | Bloqueado | Bloqueado | INFO | **OBS:** Todos os vetores invalidos recusados sem truncar; reparo valido com `encrypt`+`on_head` manteve `verify=True`. **INF:** Tratamento de rabo rasgado no nucleo e solido. |
| `RED-LCK-01` | `acltd_ledger.py` | Contencao cross-process Windows (`msvcrt.locking`) e `lock_timeout` invalido | Bloqueado (`LedgerBusy`) | Bloqueado | INFO | **OBS:** Filho segurou lock; pai recebeu `LedgerBusy` em `verify`, `append` e `restore`; timeouts `-1`, `inf`, `nan`, `True`, `"1"` recusados. **INF:** Serializacao cooperante funciona no Windows. |
| `RED-LCK-02` | `acltd_ledger.py` | Escritor nao cooperante ignora `.lock` e escreve direto no `.jsonl` | Detectado na verificacao | Detectado | INFO | **OBS:** Escrita direta ocorreu, mas `verify` recusou em seguida. **INF:** Comportamento esperado de lock cooperante. |
| `RED-LCK-03` | `acltd_ledger.py` (nucleo) | Mutacao in-place de mesmo tamanho em `seq=0` + `os.utime` no Windows | Cache burlado em `core.append_entry` | Nucleo intocado (`adapter` bloqueia) | MEDIO | **OBS:** No Windows `st_ctime_ns` e criacao (nao muda em escrita); `_fingerprint` permaneceu identico e `core.append_entry` gravou `seq=3` sobre ledger corrompido (`verify_chain` e `ReferenceAdapter.append` detectaram). **INF:** Suposicao POSIX de `ctime` falha no Windows para a otimizacao de append do core. |
| `RED-INJ-01` | `checkpoint` + `context_pack` | Marcadores reservados (case-insensitive, aninhado), quebras Unicode (`\n`, `\r`, `\u2028`, `\x85`), role `system`/`tool`, string achatada, approver invalido | Bloqueado (0 aceitos) | Bloqueado | INFO | **OBS:** Todos os 11 estados invalidos, string achatada e 6 approvers invalidos recusados. **INF:** Controles declarados funcionam. |
| `RED-INJ-02` | `checkpoint` + `context_pack` (nucleo) | ANSI (`\x1b`), NUL (`\x00`), BiDi (`\u202e`), homoglyph no canal `system`; variante com espaco (`===  ACLTD`); chaves extras em `state` | Breakout `data` bloqueado; `system` aceita ctrl/homoglyph; chaves extras aceitas | Nucleo intocado | MEDIO | **OBS:** `ensure_ascii=True` impediu quebra de linha em `data`; mas `system` aceitou `\x1b`, `\x00`, `\u202e` e `\u0410`; `validate_state` aceitou `external_action_allowed=1` extra. **INF:** Embora o envelope mantenha `external_action_allowed=0`, ausencia de whitelist de chaves e saneamento de controle no canal `system` enfraquece a fronteira. |
| `RED-MCP-01` | `mcp/server.py` | Tools sem elicitation (`auto`/`legacy`), args `approval`/`path` injetados, replay de `plan_code` de A em B | Bloqueado (0 bypasses) | Bloqueado | INFO | **OBS:** 0 execucoes sem elicitation valida; replay de `plan_code` recusado (`confirmation code does not match`). **INF:** Gate de aprovacao por plano canonico esta solido. |
| `RED-MCP-02` | `mcp/server.py` | `acltd_restore_checkpoint(repair_pending_commit=True)` sem `checkpoint.json` | Mutou ledger (`435->986B`) e witness (`0->1`) | **Bloqueado (0 bytes)** | MEDIO | **OBS (base):** `note_approval` foi gravada antes de verificar se havia checkpoint/commit pendente. **OBS (pos-PR):** `preview = adapter.restore(repair=False)` roda antes; tamanho do ledger e `witness.expected_head()` ficam intactos em falha. **INF:** Defeito de ordenacao corrigido. |
| `RED-MCP-03` | `adapter.py` + `server.py` | `state["mission_id"]` diferente de `adapter.mission_id` | Gravou missao alheia | **Bloqueado antes da elicitation** | MEDIO | **OBS (base):** `write_checkpoint` aceitou `OUTRA-MISSAO` no escopo de `mcp-03`. **OBS (pos-PR):** Recusado por `AdapterError` e `ToolError` antes de perguntar ao humano. **INF:** Isolamento por missao corrigido. |
| `RED-MCP-04` | `mcp/server.py` | Prompt `acltd_safe_resume` (roles e `approver` com ANSI/BiDi) | Roles `user/user`; ANSI aceito | Sem mudanca | BAIXO | **OBS:** Retornou `['user', 'user']` e aceitou `\x1b[31m\u202e` em `approver`. **INF:** Roles sao limite da spec MCP (documentado); falta saneamento de caracteres de controle. |
| `RED-VLT-01` | `vault.py` | ACLs Windows `Everyone`, `Users`, `Authenticated Users`, `NULL DACL` | Bloqueado (0/4) | Bloqueado | INFO | **OBS:** Todas recusadas com `VaultError`. **INF:** Checagem basica de ACEs permissivas funciona. |
| `RED-VLT-02` | `vault.py` | Windows `_windows_acl_problem` com owner estrangeiro (`S-1-5-21-...-1009`) ou `Everyone` (`S-1-1-0`) | **FORJA ACEITA** | **Bloqueado** | **ALTO** | **OBS (base):** `check_key_file` aceitou porque `owner` entrava cegamente em `trusted`. **OBS (pos-PR):** `_windows_current_user_sid()` confere owner contra `{current_user, SYSTEM, Administrators}` e recusa (`owner ... is not trusted`). **INF:** Falha critica de validacao de posse corrigida. |
| `RED-VLT-03` | `vault.py` | Janela TOCTOU em `FileKeySource.provision()` no Windows (pasta com heranca `BUILTIN\Users`) | **CHAVE ROUBADA (46B)** | **Bloqueado (`SE_DACL_PROTECTED` atomico)** | **ALTO** | **OBS (base):** Entre `os.open` e `restrict_windows_acl`, handle aberto leu os 46B da chave apos escrita. **OBS (pos-PR):** `CreateFile(..., CREATE_NEW, sa com SE_DACL_PROTECTED)` cria ja protegido sem ACE herdada de `Users` e escreve no mesmo handle. **INF:** Condicao de corrida na criacao eliminada. |
| `RED-VLT-04` | `vault.py` | Directory junction Windows (`mklink /J`) + `pywin32` ausente em `provision()`/`load()` | Junction aceita; `provision` sem `pywin32` deixou arquivo vazio + `ImportError` | `provision` sem `pywin32` falha com `VaultError` sem arquivo orfao; junction ancestral permanece | BAIXO | **OBS:** `provision` sem `pywin32` agora levanta `VaultError` sem criar arquivo; `load` via directory junction em pasta ancestral segue aceita. **INF:** Falta resolucao/checagem de reparse points nos diretorios ancestrais. |
| `RED-VLT-05` | `vault.py` + `adapter` | Scan de chave (raw, hex, base64, metades 16B) em todos os artefatos + `repr()` + segredo em `ACLTD_REF_KEY_FILE` | Bloqueado (0 vazamentos) | Bloqueado | INFO | **OBS:** 0 ocorrencias nos 5 arquivos da missao; `repr()` redigido; base64 em env var recusado. **INF:** Sem vazamento de chave em repouso ou logs. |

### Ferramentas REA, BLA e Clean Room Ubuntu

- **OBSERVACAO (`BLA-01`, MCP `bla_lint_plaintext_secrets`):** Varredura do repositorio inteiro retornou `reports: []`, `shouldRefuseBankrupt: false`.
- **OBSERVACAO (`BLA-02`, `rea-bla-sandbox` `ac725ac31cf7`, `bla 3.6.1`):** `bla audit` reportou exposicao estatica `98/100` (`TRIVIAL_CLONE`) para `acltd_ledger.py` (27 nos, $0.49), `vault.py` (22 nos, $0.41), `witness.py` (15 nos, $0.40), `adapter.py` (13 nos, $0.40), `server.py` (23 nos, $0.45) e `93/100` para `cipher.py` (5 nos, $0.30).
  - **INFERENCIA:** Codigo Python aberto sob licenca MIT e naturalmente legivel estaticamente; o resultado apenas reitera que toda seguranca do ACLTD deve depender exclusivamente das chaves e fronteiras de confianca (Principio de Kerckhoffs), nunca de ofuscacao.
- **OBSERVACAO (`REA-01` / `REA-02`, `rea 6.10.1`):** `rea audit-release-exposure` nao encontrou source maps, debug companions nem payloads extraiveis. `rea inspect-python-pyc` em `acltd_ledger.cpython-311.pyc` (`ev_2e6c27221aee75ebf50a4f1e0a3602e5739418665d92d302ea0c79609b734961`) e `vault.cpython-311.pyc` (`ev_3f2cdb9df8815d599ee778957c4d9361ea70103db6360d6e6a13ad02c9f37558`) confirmou imports exclusivamente stdlib no nucleo e `cryptography` restrito a camada de referencia.
- **OBSERVACAO (`REA-03`):** `rea inspect-sqlite-database` contra amostra de `SQLiteWitness` falhou com `capability_unavailable` porque o container possui Node 22 e o analisador exige Node `>= 24.15` com `DatabaseSync.limits`.
- **OBSERVACAO (`CRF-01`, `reator_craft` Ubuntu `26.04.1 LTS`, Python `3.14.4`):** `quick_validate.py` passou `61/61` antes e depois do PR; `fcntl.flock` gerou `LedgerBusy` entre processos; `os.unlink(ledger + ".lock")` permitiu bypass do lock cooperante (limite documentado em `SECURITY.md`); `st_ctime_ns` mudou em overwrite in-place no POSIX (protegendo `_fingerprint` no Linux).

---

## Lente 2 — BLUE (Defesa e Cobertura)

- **OBSERVACAO (`BLUE-COV-01` / `BLUE-COV-02`):** Cobertura de linhas+branches (`coverage 7.18.0 --branch`) medida em ambiente isolado:

| Camada / Arquivo | Baseline `afde7c2` | Pos-PR | Observacao |
| :--- | :---: | :---: | :--- |
| `skill/acltd/scripts/acltd_checkpoint.py` | 91% | 91% | Nucleo intocado (`acltd_selftest.py`) |
| `skill/acltd/scripts/acltd_context_pack.py` | 87% | 87% | Nucleo intocado |
| `skill/acltd/scripts/acltd_ledger.py` | 85% | 85% | Nucleo intocado (`last_entries_of_kind` pouco exercitado no selftest) |
| `skill/acltd/scripts/acltd_legacy.py` | 67% | 67% | Caminhos de erro legado 1.x |
| `adapters/reference/acltd_reference/approval.py` (`mcp`) | 100% | 100% | Totalmente coberto |
| `adapters/reference/acltd_reference/cipher.py` | 96% | 96% | Falta apenas erro de `context` nao-bytes |
| `adapters/reference/acltd_reference/witness.py` | 95% | 95% | Caminhos de erro cobertos |
| `adapters/reference/acltd_reference/adapter.py` | 95% | 94% | Aumentou para 110 stmts; branches de `WitnessError` em `reconcile` nao simulados |
| `mcp/acltd_mcp/server.py` | 92% | 93% | Caminho `repair_pending_commit=True` agora testado em falha e sucesso |
| `adapters/reference/acltd_reference/vault.py` | 85% | 79% | Subiu para 217 stmts com caminhos Win32+POSIX; ramos POSIX nao executam no host Windows |
| `adapters/reference/acltd_reference/admin.py` | **0%** | **87%** | **Gap critico fechado** por `JuntaAdminCLITests` |
| `mcp/acltd_mcp/__main__.py` | 0% (in-proc) | 0% (in-proc) | Executado via subprocesso em `test_mcp_stdio.py` (coverage nao instrumentou subprocesso) |
| **Total Referencia + MCP** | **79%** | **86%** | +7 pontos percentuais apos testes Purple |

- **INFERENCIA:** A postura fail-closed do nucleo e forte nos casos nominais e de corrupcao de bytes, mas a camada nova dependia de premissas de SO nao testadas (`admin.py` em 0%, TOCTOU de `provision`, owner SID no Windows, mutacao previa em `server.py`).

---

## Lente 3 — PURPLE (Hardening e Regressao Permanente)

Foram aplicadas **5 correcoes cirurgicas** fora do nucleo e adicionados **17 testes permanentes** em `adapters/reference/tests/test_junta_purple.py` e `mcp/tests/test_mcp_junta_purple.py`:

1. `adapters/reference/acltd_reference/adapter.py` (`reconcile_witness`): exige que o `seq` anterior da witness exista no ledger local com o mesmo `hash` antes de aceitar avanco (`RED-RBK-06`).
2. `adapters/reference/acltd_reference/adapter.py` (`write_checkpoint`): rejeita `state["mission_id"] != self.mission_id` (`RED-MCP-03`).
3. `adapters/reference/acltd_reference/vault.py` (`_windows_acl_problem`): valida que o `owner` do arquivo pertence a `{current_user_sid, SYSTEM, Administrators}` (`RED-VLT-02`) e amplia `allow_types` (`CALLBACK_OBJECT`, `COMPOUND`).
4. `adapters/reference/acltd_reference/vault.py` (`FileKeySource.provision` e `load`): no Windows usa `CreateFile` `CREATE_NEW` com `SECURITY_ATTRIBUTES` contendo `SE_DACL_PROTECTED` + `FlushFileBuffers` no mesmo handle, e falha com `VaultError` sem criar arquivo se `pywin32` faltar (`RED-VLT-03`, `RED-VLT-04`); no POSIX usa `O_NOFOLLOW` + `fstat` no proprio descritor.
5. `mcp/acltd_mcp/server.py` (`plan_checkpoint`, `acltd_restore_checkpoint`): valida `mission_id` antes da elicitacao (`RED-MCP-03`) e executa `adapter.restore(repair=False)` antes de gravar `note_approval` quando `repair_pending_commit=True` (`RED-MCP-02`).

---

## Lente 4 — GREEN (Construcao, Manifesto, CI e Dividas Tecnicas)

- **OBSERVACAO (`GRN-01`):** Analise AST de todos os scripts em `skill/acltd/scripts/*.py` encontrou `third_party: []` (100% stdlib-only). `git diff origin/main -- skill/acltd` esta vazio.
- **OBSERVACAO (`GRN-02`):** `MANIFEST_SHA256.txt` lista exatamente os 12 arquivos de `skill/acltd/` (0 faltantes, 0 extras nao rastreados) e confere com `MANIFEST_SHA256.txt.sha256` (SHA-256 do manifesto: `33693a9f6601d6edb343cfcf5b8bd2b3fffe9c5d98e615ef5c8395694f60e439`).
- **OBSERVACAO (`GRN-03`):** GitHub Actions CI (`afde7c2`, runs `46202698281` e `46202698301`) verde em `ubuntu-latest` e `windows-latest` (Python `3.11` e `3.12`) nos jobs `validate` e `reference-layer`.
- **OBSERVACAO (`GRN-04` — Dividas tecnicas e empacotamento):**
  1. `pyproject.toml`: `license = { text = "MIT" }` emite aviso de depreciacao no `setuptools` moderno; `packages = []` impede instalar `acltd_reference` ou `acltd_mcp` via `pip install .` (depende de `PYTHONPATH` / `cwd` manual).
  2. CI (`.github/workflows/ci.yml`): nao executa `[tool.ruff]` (definido em `pyproject.toml`), `mypy`, `acltd_regression.py` nem `acceptance_attacks.py`.
  3. `test_symlink_refused` continua `SKIP` no Windows (requer privilegio de symlink).
  4. `mcp/tests/test_mcp_server.py` (`test_whole_set_rollback_fails_closed_everywhere`) emite aviso de `asyncio` slow callback (`0.17s-0.20s`) por I/O sincrono dentro do loop ou `anyio` cleanup.

---

## Lente 5 — DEEP TECH (Estado da Arte)

### 1. Criptografia (`cipher.py`, `vault.py`, `acltd_ledger.py`)
- **OBSERVACAO:** `AESGCMCipher` usa AES-256-GCM com nonce aleatorio de 96 bits via `os.urandom(12)`, AAD `acltd-reference-aead-v1\x00` + `mission_id`, e HKDF-SHA256 (sem salt, com `info` por proposito e `mission_id`) para derivar chaves de 32 bytes.
- **INFERENCIA (vs Estado da Arte):**
  - **AES-GCM com nonce aleatorio (NIST SP 800-38D):** limita a chave a no maximo $2^{32}$ invocacoes devido ao risco de colisao de aniversario e quebra catastrofica em reuso de nonce. O projeto documenta o limite, mas nao ha contador persistido, `key_id` no cabecalho do blob nem mecanismo de rotacao. Em ambientes com snapshot/clone de VM (onde o estado de RNG ou chave pode repetir), o padrao atual de mercado para dados em repouso resistentes a reuso de nonce e **AES-GCM-SIV (RFC 8452)** ou derivacao de subchave por nonce/mensagem (ex.: XAES-256-GCM / HKDF por blob).
  - **Key Commitment e Context Binding:** AES-GCM padrao nao possui *key commitment* (um ciphertext pode decifrar sob duas chaves distintas em ataques multi-chave) e o AAD atual nao vincula `object_type` (`ledger` vs `checkpoint`), `seq` nem `kind` (`RED-CIP-03`).
  - **Wiping de memoria:** Python `bytes` e imutavel (`forget()` nao zera RAM). Aceitavel para camada de referencia, mas em producao requer KMS/HSM com envelope encryption e chaves efemeras.

### 2. Durabilidade em Disco (`acltd_ledger.py:155-173`, `witness.py:98`)
- **OBSERVACAO:** `fsync_directory` executa `os.fsync` no diretorio pai apenas em POSIX (`if os.name != "nt"`). No Windows usa apenas `os.fsync(f.fileno())` no arquivo temporario seguido de `os.replace(tmp, path)`. `SQLiteWitness` usa `PRAGMA synchronous=FULL` (rollback journal padrao).
- **INFERENCIA (vs Estado da Arte):**
  - Em sistemas de arquivos Windows NTFS, `FlushFileBuffers` no arquivo temporario garante os dados do arquivo, mas **nao garante a persistencia do metadado de rename no diretorio pai** sob perda subita de energia; a documentacao tecnica Win32/NTFS exige abrir o diretorio pai com `CreateFileW(..., GENERIC_WRITE, ..., OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, ...)` e chamar `FlushFileBuffers` (suportado em NTFS local, nao em SMB/FAT), alem de considerar `MoveFileExW` com `MOVEFILE_WRITE_THROUGH` ou journal transacional proprio. A stdlib do Python nao expoe isso nativamente, deixando uma janela real em Windows sem UPS/controller cache-protected (como o proprio `SECURITY.md` reconhece).
  - `SQLiteWitness` em modo rollback journal (`synchronous=FULL`) e seguro para ACID local, porem mais lento que WAL (`PRAGMA journal_mode=WAL; synchronous=FULL`) e sujeito a `SQLITE_BUSY` sob multi-processo se `busy_timeout` nao for ajustado para alem de 10s.

### 3. Anti-Rollback e Transparencia (`witness.py`, `adapter.py`)
- **OBSERVACAO:** A witness local armazena uma cadeia HMAC em SQLite com triggers `BEFORE UPDATE/DELETE` e requer reconciliacao manual via CLI (`admin.py`).
- **INFERENCIA (vs Estado da Arte):**
  - Comparada a protocolos modernos de logs verificaveis — **RFC 9162 (CT v2)**, **C2SP (`tlog-checkpoint`, `tlog-witness`, `tlog-cosignature`)** e **Sigstore Rekor** — a referencia atual tem tres distancias estruturais para producao:
    1. **Dominio de confianca unico:** se o SQLite ficar no mesmo host/backup, `DELETE` das ultimas linhas (`RED-RBK-08`) e indetectavel pela witness isolada. Estado da arte exige witness remota assinada (cosignature Ed25519/ECDSA + prova de consistencia de prefixo Merkle ou quorum de testemunhas) ou hardware/cloud imutavel (WORM Object Lock / TPM NV monotonic counter).
    2. **Atomicidade `on_head`:** como o proprio `ARCHITECTURE.md` admite, `append` local e `on_head` externo nao formam transacao atomica; se `on_head` falhar apos o `fsync` local, a missao trava ate `admin reconcile`.
    3. **Prova de consistencia:** ate este PR, `reconcile_witness` sequer checava se a nova cabeca estendia o ultimo hash testemunhado (`RED-RBK-06`). Mesmo com a checagem linear adicionada no adapter, producao com historico longo requer prova de consistencia logaritmica (Merkle tree) e autenticacao forte do aprovador (mTLS/SSO/assinatura, nao string livre).

---

## Lista Priorizada de Melhorias

| Prioridade | ID(s) | Escopo | Acao recomendada |
| :--- | :--- | :--- | :--- |
| **P0 (Nucleo 2.0.1)** | `RED-CIP-06` | `skill/acltd/scripts/acltd_ledger.py` | Em `repair_torn_tail` (e `append_entry` opcionalmente), recusar `encrypt=None` quando o prefixo verificado do ledger contiver entradas `encrypted=True` (espelhando `restore_checkpoint:203`). |
| **P0 (Nucleo 2.0.1)** | `RED-LCK-03` | `skill/acltd/scripts/acltd_ledger.py` | No Windows, nao confiar em `st_ctime_ns` em `_fingerprint`: invalidar o cache por hash de cabeca/tamanho + verificacao rapida ou remover a suposicao de imutabilidade de escrita no Windows. |
| **P1 (Nucleo 2.0.1)** | `RED-INJ-02`, `RED-RBK-07` | `acltd_checkpoint.py`, `acltd_context_pack.py`, `acltd_ledger.py` | Rejeitar caracteres de controle/ANSI (`\x00-\x1f`, `\x7f`, BiDi `U+202A..U+202E`) no canal `system`; restringir chaves de `state` a `REQUIRED_KEYS` (whitelist); exigir `type(seq) is int` em `_head_matches`. |
| **P1 (Camada Ref/Prod)** | `RED-CIP-03`, `RED-CIP-04` | `adapters/reference/cipher.py` (ou adapter prod) | Incluir `object_type` (`ledger`/`ckpt`), `seq` e `key_id` no AAD/cabecalho; adotar **AES-GCM-SIV (RFC 8452)** ou derivacao de chave por mensagem para eliminar fragilidade a reuso de nonce; planejar rotacao antes de 2^32. |
| **P1 (Camada Ref/Prod)** | `RED-VLT-04` | `adapters/reference/vault.py` | Verificar reparse points/junctions (`GetFileAttributesW` / `FILE_ATTRIBUTE_REPARSE_POINT`) em todos os diretorios ancestrais de `key_file` no Windows. |
| **P2 (Durabilidade Win)** | `DEEP-DUR` | `acltd_ledger.py` / adapter prod | Avaliar `FlushFileBuffers` em handle de diretorio (`FILE_FLAG_BACKUP_SEMANTICS` + `GENERIC_WRITE`) via `ctypes` opcional ou `pywin32` no adapter de producao em volumes NTFS locais. |
| **P2 (Witness Prod)** | `RED-RBK-08`, `DEEP-WIT` | Producao (substituir `witness.py`) | Substituir `SQLiteWitness` local por witness remota assinada (modelo C2SP `tlog-witness` ou WORM/Object Lock + quorum/TPM counter), com identidade criptografica de aprovador. |
| **P3 (GREEN / CI)** | `GRN-04` | `pyproject.toml`, `.github/workflows/ci.yml` | Corrigir `license` SPDX em `pyproject.toml`, definir empacotamento explicito para camada de referencia se distribuida via pip, e incluir `ruff`, `acltd_regression.py` e `acceptance_attacks.py` no CI. |

---

## Reconfirmacao Final das Suites

- **Nucleo (`skill/acltd/scripts/quick_validate.py` — Windows 11 Python 3.12.10):**
  - `PASS manifesto  | 12 arquivos, divergentes: []` (`SHA256: 33693a9f6601d6edb343cfcf5b8bd2b3fffe9c5d98e615ef5c8395694f60e439`)
  - `PASS py_compile  | []`
  - `PASS ascii_ps51  | []`
  - `PASS selftest  | RESULTADO: 61/61 testes aprovados (100.0%)`
- **Nucleo (`skill/acltd/scripts/quick_validate.py` — Clean room Ubuntu 26.04.1 LTS Python 3.14.4):**
  - `PASS manifesto | 12 arquivos, divergentes: []`, `PASS py_compile`, `PASS ascii_ps51`, `PASS selftest | RESULTADO: 61/61 testes aprovados (100.0%)`, `UBUNTU_PY_COMPILE_OK`.
- **Integridade do nucleo vs `origin/main`:** `git diff origin/main -- skill/acltd` = vazio (`''`).
- **Camada nova (`adapters/reference/run_tests.py` — Windows 11 Python 3.12.10):**
  - `RESULTADO: 71/71 testes aprovados (100.0%), 1 pulados, 18.6s` (unico pulo: `FileSourceTests.test_symlink_refused` no Windows).

---

## Fechamento Fase A (Nucleo) + Fase C (Deep Tech) — Branch `harden/acltd-2.0-core-deeptech`

Partindo de `origin/audit/acltd-2.0-junta` (`d8341b6`, PR #12 ainda `OPEN`), foram fechadas as **4 pendencias do nucleo (`skill/acltd/*`, mantendo 100% stdlib-only + `ctypes`, ASCII e LF)** e implementados os **saltos Deep Tech** no nucleo e na camada de referencia (`adapters/reference/*`, `mcp/*`).

### Mapa de Fechamento (`ID -> Correcao -> Teste -> Status`)

| ID | Camada | Correcao aplicada (arquivo / simbolo) | Teste permanente | Status |
| :--- | :--- | :--- | :--- | :--- |
| `RED-RBK-06` | Camada nova | `adapters/reference/acltd_reference/adapter.py` (`reconcile_witness` verifica ancestralidade + envia `proof`) | `JuntaRollbackPurpleTests.test_reconcile_witness_refuses_forked_history` (`test_junta_purple.py`) | **FECHADA** |
| `RED-VLT-02` | Camada nova | `adapters/reference/acltd_reference/vault.py` (`_windows_acl_problem`, `_windows_current_user_sid`) | `JuntaVaultWindowsPurpleTests.test_windows_rejects_foreign_owner_or_everyone_owner` (`test_junta_purple.py`) | **FECHADA** |
| `RED-VLT-03` | Camada nova | `adapters/reference/acltd_reference/vault.py` (`FileKeySource.provision` atomico `CreateFile` + `SE_DACL_PROTECTED`) | `JuntaVaultWindowsPurpleTests.test_windows_provision_atomic_protected_dacl_no_inherited_users` (`test_junta_purple.py`) | **FECHADA** |
| `RED-MCP-02` | Camada nova | `mcp/acltd_mcp/server.py` (`acltd_restore_checkpoint` executa `restore(repair=False)` antes de `note_approval`) | `MCPJuntaPurpleTests.test_restore_repair_on_missing_checkpoint_writes_nothing` (`test_mcp_junta_purple.py`) | **FECHADA** |
| `RED-MCP-03` | Camada nova | `adapter.py` (`write_checkpoint`) e `server.py` (`plan_checkpoint`) recusam `mission_id` divergente | `MCPJuntaPurpleTests.test_write_checkpoint_rejects_foreign_mission_id_before_elicitation` (`test_mcp_junta_purple.py`) | **FECHADA** |
| `RED-CIP-06` | **Nucleo (Fase A)** | `skill/acltd/scripts/acltd_ledger.py` (`repair_torn_tail` exige `encrypt` se o prefixo tem entradas `encrypted=True`) | `T59_RED_CIP_06_repair_encrypt_required` (`acltd_regression.py`) | **FECHADA** |
| `RED-LCK-03` | **Nucleo (Fase A)** | `skill/acltd/scripts/acltd_ledger.py` (`_fingerprint` no Windows inclui `_win32_change_time` via `FILE_BASIC_INFO` + `_file_sha256` via `hashlib.file_digest`) | `T60_RED_LCK_03_fingerprint_tamper` (`acltd_regression.py`) | **FECHADA** |
| `RED-INJ-02` | **Nucleo (Fase A)** | `acltd_checkpoint.py` (whitelist `ALLOWED_STATE_KEYS`/`_FACT_KEYS`/`_TURN_KEYS`, `contains_reserved_marker` NFKC/espacos/homoglyphs, `has_forbidden_controls` ANSI/NUL/BiDi), `acltd_ledger.py` (`approval_text`), `acltd_context_pack.py` | `T61_RED_INJ_02_system_ctrl_and_state_keys` (`acltd_regression.py`) + `test_envelope_keeps_external_action_zero_and_blocks_extra_keys_and_spacing` (`test_mcp_junta_purple.py`) | **FECHADA** |
| `RED-RBK-07` | **Nucleo (Fase A)** | `skill/acltd/scripts/acltd_ledger.py` (`_head_matches` exige `type(seq) is int`, recusando `bool`) | `T62_RED_RBK_07_expected_head_strict_int` (`acltd_regression.py`) | **FECHADA** |
| `DEEP-WIN-FSYNC` | **Nucleo (Fase C)** | `skill/acltd/scripts/acltd_ledger.py` (`fsync_directory` -> `_win32_fsync_directory` via `ctypes` `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS) + FlushFileBuffers`, fail-closed) + `SKILL.md` + `PROTOCOLO_ACLTD.md` | `T63_DEEP_win32_dir_fsync` (`acltd_regression.py`) | **FECHADA** |
| `RED-CIP-04` | **Camada nova (Fase C)** | `adapters/reference/acltd_reference/cipher.py` (`AESGCMSIVCipher` RFC 8452 + key commitment HMAC-SHA256 32B + `key_id` uint32 + `max_invocations` enforcado + `rotate()`) + `vault.py` (`aead_key(key_id)`) | `CipherDeepTechTests.test_nonce_reuse_resistant_aes_gcm_siv`, `test_key_commitment_tamper_rejected`, `test_enforced_invocation_limit_and_key_id_rotation` (`test_deeptech_phase_c.py`) | **FECHADA** |
| `RED-CIP-03` | **Camada nova (Fase C)** | `cipher.py` (`make_aad` vincula `mission+object_type+seq+kind`) + `adapter.py` (`append`, `write_checkpoint`, `restore_decryptor`, `read_entries`) | `CipherDeepTechTests.test_object_seq_kind_aad_blocks_swap_even_with_forged_core_mac` (`test_deeptech_phase_c.py`) | **FECHADA** |
| `RED-RBK-08` | **Camada nova (Fase C)** | `adapters/reference/acltd_reference/witness.py` (`RemoteWitnessServer` Ed25519 + `HttpWitnessClient` com pinning anti-rollback + prova de consistencia obrigatoria em `reconcile`) + `adapter.py` | `RemoteWitnessDeepTechTests.test_remote_witness_end_to_end_reconcile_fork_and_tail_truncation` (`test_deeptech_phase_c.py`) | **FECHADA** |

### Justificativa da Escolha Criptografica (Fase C)

- **OBSERVACAO (`DEC-CIP-01`):** Optou-se por **AES-256-GCM-SIV (RFC 8452)** via `cryptography.hazmat.primitives.ciphers.aead.AESGCMSIV` (ja disponivel em `cryptography>=42`, sem nova dependencia no `pyproject.toml`), combinado com **Key Commitment explicito HMAC-SHA256 (32 bytes)** e cabecalho `0x02 || key_id(4B) || nonce(12B) || commit(32B) || ct+tag(16B)`.
- **INFERENCIA:** AES-GCM-SIV elimina o vazamento catastrofico de `P1 ^ P2` e chave GHASH sob reuso acidental de nonce (ex.: restore de snapshot de VM), enquanto o tag HMAC-SHA256 pre-validado no `key_id`, `nonce` e `aad` entrega *key commitment* estrito que nem AES-GCM nem AES-GCM-SIV puros oferecem sozinhos — sem exigir bibliotecas fora de `cryptography>=42`. O contador enforcado (`max_invocations = 2^32 - 1` padrao) e `rotate()` com derivacao HKDF por `key_id` impedem ultrapassar o limite em runtime.

### Pendencias Remanescentes (fora do codigo fechado aqui)

- **`RED-VLT-04` (`BAIXO`):** Checagem de directory junctions/reparse points em diretorios ancestrais de `key_file` no Windows permanece pendente.
- **`GRN-04` (`P3`):** Deprecacao `license = { text = "MIT" }` e `packages = []` em `pyproject.toml`; inclusao de `ruff`/`acltd_regression.py` no CI.
- **Infraestrutura de producao:** `RemoteWitnessServer` continua marcado `reference_only = True` — em producao real deve rodar em host/servico fisicamente separado (ou WORM/Object Lock + quorum + KMS/HSM com identidade criptografica para aprovadores), e o flush de diretorio NTFS depende do suporte do volume/controladora (NTFS local vs SMB/FAT).

### Novo Manifesto e Reconfirmacao Final (Fase A + Fase C)

- **Arquivos do nucleo tocados (`skill/acltd/`):**
  - `skill/acltd/scripts/acltd_ledger.py`
  - `skill/acltd/scripts/acltd_checkpoint.py`
  - `skill/acltd/scripts/acltd_context_pack.py`
  - `skill/acltd/scripts/acltd_regression.py` (`T59`–`T63`)
  - `skill/acltd/SKILL.md` e `skill/acltd/references/PROTOCOLO_ACLTD.md`
  - `skill/acltd/references/selftest_results.json`, `skill/acltd/MANIFEST_SHA256.txt`, `skill/acltd/MANIFEST_SHA256.txt.sha256`
- **Novo SHA-256 do manifesto (`MANIFEST_SHA256.txt.sha256`):** `98a61195414aee640a0ef7ff48f2f2e3978ec6b4d0fcedd35397635b60040450` (12/12 arquivos).
- **Verificacao stdlib-only (`skill/acltd/scripts/*.py`):** `third_party: []` (`ctypes` e stdlib).
- **Evidencia Windows (`tests/evidence/quick-2.0-harden-windows.txt`):** `quick_validate.py` -> `PASS manifesto | 12 arquivos, divergentes: []`, `PASS py_compile | []`, `PASS ascii_ps51 | []`, `PASS selftest | RESULTADO: 66/66 testes aprovados (100.0%)`.
- **Evidencia Ubuntu clean room (`tests/evidence/quick-2.0-harden-ubuntu.txt`, `reator_craft` Python `3.14.4`):** `quick_validate.py` -> `PASS manifesto | 12 arquivos, divergentes: []`, `PASS py_compile | []`, `PASS ascii_ps51 | []`, `PASS selftest | RESULTADO: 66/66 testes aprovados (100.0%)`, `UBUNTU_PY_COMPILE_OK`.
- **Evidencia camada nova + Deep Tech (`tests/evidence/reference-adapter-2.0-harden-windows.txt`):** `adapters/reference/run_tests.py` -> `RESULTADO: 76/76 testes aprovados (100.0%), 1 pulados, 10.0s` (unico pulo: `FileSourceTests.test_symlink_refused` no Windows).
