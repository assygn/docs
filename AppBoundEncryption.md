# CryBound — extração ABE (Chromium)

Notas de manutenção do módulo nativo **App-Bound Encryption** e do **fluxo de extração** que o utiliza. Explica **como** cookies, passwords e autofill passam de bases Chromium encriptadas para ficheiros legíveis, sem detalhar distribuição de binários, empacotamento em memória nem serviços de rede do produto.

---

## 1. Objetivo e divisão de trabalho

| Camada | Responsabilidade |
|--------|------------------|
| **Módulo nativo (`CRYBOUND_BUILD`)** | Correr **no processo do browser**, obter master key ABE via COM, copiar SQLite lockadas para temp, enviar chave + paths pelo **named pipe**. |
| **Cliente Node (orquestrador)** | Descobrir browsers, activar o módulo nativo quando necessário, ler o pipe, **descriptografar** valores SQLite, gravar cookies/passwords/autofill numa pasta de trabalho. |
| **Outros browsers** | Firefox (NSS local). Opera / Vivaldi / similares: leitura por **cópia de perfil** no Node, sem COM ABE. |

A crypto das colunas SQLite (`v10` / `v11` / `v20`) fica **só no Node**; o C++ não implementa decrypt de cookies/passwords em produção.

---

## 2. Visão geral — como a extração é feita

```mermaid
flowchart TB
  subgraph prep [Preparação]
    A[Detectar browsers e perfis User Data]
    B[Módulo nativo + loader disponíveis em memória no cliente]
  end
  subgraph abe [Browsers ABE — Chrome / Edge / Brave]
    C[Associar módulo ao processo do browser]
    D[Named pipe: config → nativo]
    E[COM Elevator → master key ABE]
    F[HandleDuplicator → cópias temp Cookies / Login / Web Data]
    G[Pipe: chave + paths temp por perfil]
  end
  subgraph node [Orquestrador Node]
    H[Guardar chaves em memória por browser]
    I[Abrir SQLite offline nos paths temp]
    J[Decrypt v10/v11/v20 por coluna]
    K[Gravar Cookies/*.txt, Passwords, autofill]
  end
  subgraph alt [Caminhos alternativos]
    L[Legacy DPAPI: só encrypted_key no Local State]
    M[Opera-style: copiar User Data / perfil]
    N[Firefox: perfil + NSS]
  end
  A --> B
  B --> C
  C --> D --> E --> F --> G --> H --> I --> J --> K
  E -.->|sem app_bound| L --> H
  A --> M --> I
  A --> N
```

**Ordem típica num ciclo completo**

1. **Preparar SQL.js** (cold start) e pasta de saída (`Cookies/`, ficheiros de passwords, etc.).
2. **Fase de chaves (ABE)** — para Chrome, Edge e Brave: por browser instalado, o cliente Node liga um **named pipe**, carrega o par payload+loader **no processo do browser** (mecanismo de carga não documentado aqui) e espera mensagens do módulo nativo.
3. **Fase paralela por browser** — com chaves (ou caminho só-DPAPI) já conhecidas, cada browser da lista de extração corre em paralelo: perfis `Default`, `Profile 1`, …
4. **Firefox** — passo separado após Chromium (NSS, sem este módulo C++).
5. **Validação** — o orquestrador pode repetir leitura ou segunda passagem se cookies/passwords ficaram vazios ou `<encrypted>` (lógica no Node).

---

## 3. Fase nativa (dentro do processo do browser)

### 3.1 Arranque e config

1. O módulo liga-se ao pipe indicado pelo cliente.
2. Envia **Stage** inicial (arranque OK).
3. Lê **config** do pipe: tipo de browser (`chrome`, `edge`, `brave`, …), flags.
4. Resolve paths em `browser_config.hpp` (User Data, nome do processo para handles).

### 3.2 Master key ABE

1. Abre `Local State` no User Data.
2. Procura `app_bound_encrypted_key` (base64, prefixo de 4 bytes antes do blob COM).
3. **Se não existir**  
   - Existe `encrypted_key` clássico → sinal **legacy DPAPI** (Node usa só DPAPI, sem ABE).  
   - Não existe → sinal **sem ABE**.
4. **Se existir** → `Com::Elevator` com CLSID/IID do produto → **32 bytes** master key → mensagem **Key** no pipe.
5. **Edge**: se existir `aster_app_bound_encrypted_key`, segunda chave (**AsterKey**) para alguns dados.

A master key **não** é escrita em disco pelo nativo.

### 3.3 Export das bases SQLite (com browser aberto)

Para cada perfil e ficheiro relevante:

| Ficheiro | Uso na extração |
|----------|-----------------|
| `Network/Cookies` ou `Cookies` | Coluna `encrypted_value` → cookies Netscape |
| `Login Data` | `password_value` → passwords |
| `Login Data For Account` | contas Microsoft/Google no login |
| `Web Data` | autofill, cartões (campos encriptados) |

**Locks:** o browser mantém SQLite abertas. Fluxo:

1. Tentar abrir/copiar o ficheiro directamente.
2. Se falhar → **`HandleDuplicator`**: enumerar handles do processo do browser, duplicar o handle do ficheiro, ler para `%TEMP%` (cópia consistente).
3. Enviar no pipe: `nomePerfil\0caminhoUtf8DaCopiaTemp` + tipo (cookies / login / web data).

O Node **nunca** precisa de vencer o lock no path original — só abre a cópia temp.

### 3.4 Fim

Mensagens **Stage** intermédias marcam key OK, início de DBs, fim por perfil. **Done** fecha o fluxo no nativo; o cliente fecha o pipe e segue para SQLite.

---

## 4. Fase Node — do pipe aos ficheiros finais

### 4.1 O que chega do pipe

- **appBoundKey** (32 B) quando ABE activo.
- **asterKey** (Edge, opcional).
- Sinais **NoAbeLegacy** / **NoAbeMissing**.
- Mapa **perfil → path temp** para cookies, login, login account, web data (paths recebidos na fase nativa; se inject falhou parcialmente, o Node ainda pode tentar paths directos no disco quando não há lock).

Paralelamente, o Node pode ler **`encrypted_key`** do `Local State` e derivar **masterKey DPAPI** (legacy) para prefixos `v10`.

### 4.2 Abrir SQLite

- Motor **sql.js** (WASM) ou equivalente no cliente — ficheiro temp ou cópia local.
- Queries por tabela (`cookies`, `logins`, `credit_cards`, … conforme extractor).

### 4.3 Descriptografia por valor

Cada blob encriptado começa por um **prefixo de versão**:

| Prefixo | Significado | Chave |
|---------|-------------|--------|
| **v10** | Legacy DPAPI | `masterKey` do `Local State` (DPAPI) |
| **v11** | Transição | Conforme implementação Node (often ABE ou DPAPI) |
| **v20** | AES-GCM Chromium moderno | **appBoundKey** (ABE) |

Algoritmo típico `v20`: nonce + ciphertext + tag GCM; IV nos primeiros bytes após o prefixo. Edge Aster pode exigir **asterKey** em campos específicos.

Se a chave correcta não estiver disponível, o valor fica marcado como não decryptado (ex. placeholder `<encrypted>`) — daí a importância da fase ABE **antes** do parse paralelo.

### 4.4 Saída em disco

- **Cookies**: formato texto tab-separado (domínio, path, secure, expiry, name, value) sob `Cookies/<Browser>_<Profile>.txt` (convenção do orquestrador).
- **Passwords**: ficheiros agregados por browser/perfil (`URL`, user, password).
- **Autofill / cartões**: extractors dedicados a partir de `Web Data`.

Estatísticas (totais por perfil) são registadas no cliente para logs e validação — não fazem parte deste módulo C++.

### 4.5 Browsers sem passagem ABE nesta DLL

| Caso | Comportamento |
|------|----------------|
| **Legacy DPAPI** | Pipe indica legacy; Node usa só `encrypted_key` + v10 nos ficheiros copiados ou legíveis. |
| **Opera / Opera GX / Vivaldi** | Cópia de User Data ou perfil para temp; SQLite directo; sem COM Elevator. |
| **Brave (variante produto)** | Pode combinar CDP para cookies visíveis + ABE para passwords — lógica no Node, não no CryBound. |
| **Firefox** | Biblioteca NSS + `logins.json` / `key4.db` — fora deste repositório C++. |

---

## 5. IPC (named pipe)

Implementação: `pipe_client.hpp`. Tipos de mensagem (manutenção interna): Key, AsterKey, NoAbeLegacy, NoAbeMissing, CookieDb, LoginDb, LoginAcctDb, WebDataDb, Stage, Done.

Qualquer alteração ao enum exige **actualização espelhada** no leitor do pipe no Node.

---

## 6. Build

- **Payload principal** + **loader auxiliar** (x64), `CRYBOUND_BUILD=1`.
- Scripts: `Setup Build.bat`, `build_run.bat` — destinos de saída definidos no script, não listados aqui.
- VS 2022 x64, Windows SDK.

| Macro | Uso |
|-------|-----|
| **`CRYBOUND_BUILD`** | Produção Cry: pipe binário, sem `DataExtractor` injectado. |
| **Sem macro** | Debug upstream: logs `KEY:`, SQLite embebido no standalone. |

---

## 7. Criptografia (referência rápida)

- **ABE**: blob em `Local State` → COM no **contexto do browser** → master key.
- **SQLite**: decrypt no Node; `src/crypto/` alimenta só build standalone.
- **Edge Aster**: segundo blob + IID no Elevator.

---

## 8. Browsers suportados (nativo)

`browser_config.hpp`: display name, process name (handles), User Data, CLSID/IID. Novos Chromium: validar Elevator antes de alterar o cliente Node.

---

## 9. Manutenção

1. Não mover decrypt de colunas SQLite para o C++ em produção.
2. Não persistir master key em ficheiro a partir do nativo.
3. Novo tipo de DB Chromium: enum pipe + `sendProfileDbs` + handler Node.
4. Testar três cenários: **ABE pleno**, **legacy DPAPI**, **Edge Aster**.
5. Apagar temporários no Node após parse; nativo já usa temp para locks.

---

## 10. Proveniência

Base **Chrome App-Bound Encryption Decryption** (Alexander Hagenah, MIT). Adaptações Cry: `CRYBOUND_BUILD`, pipe binário, `HandleDuplicator`, hardening.

---

## 11. Âmbito

**Inclui:** fluxo completo de extração (nativo + Node), ABE, COM, cópias consistentes, decrypt v10/v20, caminhos alternativos por tipo de browser.

**Exclui:** como o par nativo é obtido ou serializado, injeção/carga no processo, evasão, APIs HTTP, entrega remota, árvore do monorepo e qualquer infraestrutura além do pipe local.

Resumo para agentes: `AGENTS.md`.
