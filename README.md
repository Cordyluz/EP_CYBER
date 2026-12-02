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
│   ├── index.html                 # Interface local para upload e comparação
│   ├── package.json
│   └── tsconfig.json
├── poc/                            # PoC PowerShell e script visual seguro
│   ├── poc.ps1
│   ├── pwnd.js
│   └── poc-file.txt                # Exemplo de upload comum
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

Verifique se ambos estão saudáveis e abra as páginas no navegador:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health   # vulnerable-50b23bbdf
Invoke-RestMethod http://127.0.0.1:8081/health   # patched-7d8b972
Start-Process http://127.0.0.1:8080/
Start-Process http://127.0.0.1:8081/
```

Em cada página, selecione qualquer arquivo de até 1 MiB (por exemplo,
`poc/poc-file.txt`) e clique em **Enviar e verificar**. Arquivos comuns são
enviados ao CDN simulado com sucesso e o temporário é removido. Para demonstrar
a falha, selecione `poc/pwnd.js`: só esse payload recebe uma falha controlada
do CDN; a vulnerável o deixa gravado e a corrigida o mantém confinado ao
diretório temporário.

O script PowerShell em `poc/poc.ps1` continua disponível como alternativa de
demonstração automatizada. Consulte [`RUNBOOK.MD`](RUNBOOK.MD) para os passos e
limites do laboratório.


---

## Créditos e Referências

- **CVE Record:** https://www.cve.org/CVERecord?id=CVE-2025-59304
- **DepthFirst Security:** descoberta da vulnerabilidade e submissão do **PR #397** (`f2e89a862`)
- **Swetrix (`Swetrix/swetrix-api`):** repositório oficial e merge do patch por **Andrii Romasiun** (`7d8b972`)
- **Nota de Transparência:** o harness `lab/server.ts` instancia o `CdnService` real dos commits `50b23bbdf` e `7d8b972`, com endpoints e interface específicos do laboratório para demonstrar o resultado localmente.
