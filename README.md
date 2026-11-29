# EP2 — Análise da CVE-2025-59304 (Swetrix Web Analytics API)

Repositório do **Exercício-Programa 2 (EP2 — Vulnerabilidades de Segurança)** da disciplina **MAC0696 / MAC6988 — Cibersegurança e Privacidade (2026)** no **IME-USP**.

- **Docentes:** Prof. Fabio Kon, Prof. Alfredo Goldman e Lucas Asperti
- **Integrantes:** Rafael Lombardi, Bianca Galvão e Felipe Cordeiro
- **Apresentação Oral:** 02/12/2026
- **Entrega do Relatório (2 CVEs):** 09/12/2026

---

## Sobre a Vulnerabilidade

| Campo | Detalhe |
| :--- | :--- |
| **CVE** | `CVE-2025-59304` |
| **CWE** | `CWE-22` (*Path Traversal*) |
| **Software Afetado** | Swetrix Web Analytics API (`Swetrix/swetrix-api`), versões `<= 3.1.1` (commit anterior: `50b23bbdf`) |
| **Severidade (NVD)** | CVSS v3.1 `9.8` (Crítica) |
| **Correção Oficial** | PR #397 — commit `f2e89a862` (merge `7d8b972` em 28/08/2025) |
| **Créditos** | Descoberta e patch por **DepthFirst Security**, mergeado por **Andrii Romasiun** |

### Causa Raiz (Resumo)

Em `backend/apps/cloud/src/marketplace/cdn/cdn.service.ts` (linhas 21–43, commit `50b23bbdf`), o método `uploadFile(file)` concatenava diretamente `file.originalName` (controlado pelo cliente via `multipart/form-data` / `nestjs-form-data`) com `os.tmpdir()`:

```ts
const filePath = `${tmpdir()}/${file.originalName}`
await writeFile(filePath, file.buffer)
```

Sem sanitização de `../` ou separadores de diretório — e com `await unlink(filePath)` dentro do bloco `try` (sem `finally`) — um upload com `../` permite gravar arquivos arbitrários fora de `/tmp`, persistindo em disco caso o envio subsequente ao CDN falhe.

O patch oficial (`f2e89a862` / `7d8b972`) elimina a causa raiz descartando o nome enviado pelo cliente e gerando um nome seguro com `uuidv4()` + `path.extname(file.originalName || '')`.

---

## Estrutura do Repositório

```text
EP_CYBER/
├── docker-compose.yml              # Orquestra os dois containers isolados (:8080 e :8081)
├── RUNBOOK.MD                      # Roteiro rápido para executar a demonstração ao vivo
├── lab/                            # Harness local (Express + CdnService autêntico dos commits)
│   ├── Dockerfile
│   ├── server.ts
│   ├── package.json
│   └── tsconfig.json
├── poc/                            # Script de PoC do trio (PowerShell) e payload HTML
│   ├── poc.ps1
│   └── pwned.html
├── docs/                           # Slides da apresentação, roteiro, RCA e relatório EP2
│   ├── EP2_CVE-2025-59304_Slides.pptx
│   ├── Apresentacao_02_12.md
│   ├── CVE-2025-59304_RCA.md
│   └── Relatorio_EP2.md / .pdf
├── figures/                        # Capturas em Light Mode usadas na documentação e slides
├── swetrix-vulnerable/             # Código-fonte do Swetrix no commit vulnerável (50b23bbdf)
├── swetrix-patched/                # Código-fonte do Swetrix no commit corrigido (7d8b972)
└── swetrix-api/                    # Referência completa do repositório Swetrix API
```

---

## Como Executar o Laboratório Localmente

> **Aviso Ético:** Todo o laboratório roda **100% localmente** em containers Docker isolados (`127.0.0.1`). Nunca execute testes contra serviços reais sem autorização.

### 1. Subir os containers (vulnerável `:8080` e corrigido `:8081`)

```powershell
docker compose up -d --build
```

Verifique se ambos estão saudáveis:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health   # vulnerable-50b23bbdf
Invoke-RestMethod http://127.0.0.1:8081/health   # patched-7d8b972
```

### 2. Executar o PoC

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
cd poc
.\poc.ps1
```

- **Porta `:8080` (`50b23bbdf`):** o payload `filename=../app/pwned.html` escapa de `/tmp`, grava `/app/pwned.html` e fica acessível em `http://127.0.0.1:8080/pwned.html`.
- **Porta `:8081` (`7d8b972`):** o mesmo payload é confinado em `/tmp/<uuid>.html` e `http://127.0.0.1:8081/pwned.html` retorna `HTTP 404 (Cannot GET /pwned.html)`.

Para detalhes completos de reset e troubleshooting, consulte [`RUNBOOK.MD`](RUNBOOK.MD).

---

## Créditos e Referências

- **CVE Record:** https://www.cve.org/CVERecord?id=CVE-2025-59304
- **DepthFirst Security:** descoberta da vulnerabilidade e submissão do **PR #397** (`f2e89a862`)
- **Swetrix (`Swetrix/swetrix-api`):** repositório oficial e merge do patch por **Andrii Romasiun** (`7d8b972`)
- **Nota de Transparência:** o harness `lab/server.ts` instancia o `CdnService` real dos commits `50b23bbdf` e `7d8b972`, adicionando apenas `/lab/cdn-fail` e `express.static('/app')` para demonstração didática local.
