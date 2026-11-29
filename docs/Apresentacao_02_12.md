# Roteiro de Apresentação — EP2 (02/12)

**Disciplina:** MAC0696 / MAC6988 — Cibersegurança e Privacidade (IME-USP)  
**Tema:** CVE-2025-59304 — Path Traversal (CWE-22) no Swetrix Web Analytics API  
**Trio:** Rafael Lombardi, Bianca Galvão e Felipe Cordeiro  
**Tempo alvo:** 17–18 minutos (limite máximo: 20 minutos)  
**Divisão igualitária:** ~6 minutos por integrante  

---

## Divisão de Tempo e Falas

| Bloco | Slides | Tempo | Responsável |
| :--- | :--- | :--- | :--- |
| 1. Capa, Contexto e RCA no Código | Slides 1 a 4 | ~6 min | **Rafael Lombardi** |
| 2. Dinâmica da Falha, Código do PoC e Demo no Ambiente Vulnerável (`:8080`) | Slides 5 a 7 | ~6 min | **Bianca Galvão** |
| 3. Workarounds, Patch (`7d8b972`) e Validação no Ambiente Corrigido (`:8081`) | Slides 8 a 10 | ~6 min | **Felipe Cordeiro** |

---

## Estrutura Slide a Slide

### Slide 1 — Capa (1 min — Rafael)
- Título: **EP2 — Análise da CVE-2025-59304 (Swetrix Web Analytics API)**
- Integrantes: Rafael Lombardi, Bianca Galvão, Felipe Cordeiro
- Disciplina e data: MAC0696/MAC6988 — 02/12/2026

### Slide 2 — Contexto: O que é o Swetrix e o que é a CVE-2025-59304? (1,5 min — Rafael)
- **Swetrix:** plataforma open-source de *Web Analytics* focada em privacidade (alternativa ao Google Analytics), com backend em NestJS/TypeScript (`Swetrix/swetrix-api`).
- **CVE-2025-59304:** falha de *Directory / Path Traversal* (`CWE-22`) presente na versão `3.1.1` (antes do commit `7d8b972`), com potencial de escrita arbitrária de arquivos e escalada para Execução Remota de Código (RCE).
- **Créditos:** descoberta e patch submetidos pela equipe **DepthFirst Security** (PR #397), mergeado por Andrii Romasiun em 28/08/2025.

### Slide 3 — Arquitetura e Fluxo da Requisição (1,5 min — Rafael)
- Mostrar o caminho do dado controlado pelo usuário:
  1. Requisição `multipart/form-data` para `POST /extensions` (linhas 387–390) ou `PATCH /extensions/:extensionId` (linhas 410–413) em `ExtensionsController` (`@Auth([UserType.CUSTOMER, UserType.ADMIN])`, decorator `@FormDataRequest()`).
  2. `ExtensionsService` encaminha arquivos enviados (`mainImage`, `additionalImages`, `extensionScript`) para `this.cdnService.uploadFile(file)` (linhas 189, 195, 202, 239, 276 e 280).
  3. `CdnService.uploadFile` grava o arquivo temporariamente no disco antes de enviá-lo ao CDN.

### Slide 4 — Root Cause Analysis (RCA) no Código-Fonte (2 min — Rafael)
- Projetar `backend/apps/cloud/src/marketplace/cdn/cdn.service.ts` (commit `50b23bbdf`, linhas 21–43) em **tema claro e fonte grande**:
```ts
async uploadFile(file: any): Promise<{ filename: string }> {
  try {
    const filePath = `${tmpdir()}/${file.originalName}`
    await writeFile(filePath, file.buffer)
    ...
    await unlink(filePath)
    return data
  } catch (error) { ... }
}
```
- Destacar os dois problemas centrais:
  1. **Ausência de sanitização:** `file.originalName` vem direto do cabeçalho HTTP e é concatenado sem remover separadores ou sequências de navegação de diretório.
  2. **Ausência de `finally`:** se o envio ao CDN falhar, `unlink(filePath)` não é executado e o arquivo permanece gravado no disco.

### Slide 5 — Como o Path Traversal Escala para RCE (Conceitual) (2 min — Bianca)
- Explicar conceitualmente a cadeia:
  1. **CWE-22 (Path Traversal):** a falta de validação permite escapar de `tmpdir()` ao resolver o caminho do arquivo.
  2. **Escrita Arbitrária:** `writeFile` grava o conteúdo em qualquer diretório onde o processo Node.js possua permissão de escrita.
  3. **RCE:** se o processo tiver permissão sobre scripts ou pontos de entrada da aplicação, a sobrescrita de código executável pode levar à execução de código arbitrário no servidor.

### Slide 6 — Estrutura do PoC (Inserir código próprio/atribuído pelo trio) (2 min — Bianca)
- Critério obrigatório da avaliação (**3,0 pts** junto com o RCA): explicar o código-fonte do *exploit* / PoC utilizado pelo grupo e dar os devidos créditos caso seja adaptado.
- Espaço reservado para Bianca projetar o script local do trio (em **tema claro e fonte grande**), destacando:
  - Como a requisição `multipart/form-data` é montada e enviada ao endpoint local do laboratório (`:8080`).
  - Qual parâmetro de entrada (`filename` / `Content-Disposition`) exerce controle sobre `file.originalName`.
  - Como o resultado é verificado localmente no container sem atingir serviços externos.

### Slide 7 — Demonstração ao Vivo: Ambiente Vulnerável (`:8080`) (2 min — Bianca)
- Mostrar os dois containers rodando localmente via `docker compose ps` (`:8080` vulnerável e `:8081` corrigido).
- Exibir o Wireshark / `tshark` capturando a interface de loopback filtrada por `tcp.port == 8080 || tcp.port == 8081` (ou lado do container).
- Demonstrar o comportamento da versão `50b23bbdf` (`:8080`) no ambiente local isolado e destacar a requisição HTTP capturada.

### Slide 8 — Mitigações Paliativas (Workarounds) (2 min — Felipe)
- Medidas aplicáveis antes do patch oficial:
  1. **WAF / Proxy Reverso:** bloquear caracteres de traversal no campo de nome de arquivo em `Content-Disposition` nas rotas `/extensions`.
  2. **Princípio do Menor Privilégio:** rodar o processo Node.js como usuário sem permissão de escrita no diretório da aplicação.
  3. **Filesystem Read-Only:** montar a raiz do container como `read_only: true` e restringir escrita apenas a `/tmp` com `noexec,nosuid,nodev`.
  4. **Desativação temporária:** bloquear o endpoint de upload do Marketplace até a atualização.

### Slide 9 — Análise do Patch (`7d8b972` / `f2e89a862`) (2 min — Felipe)
- Projetar o `git diff` exato do commit `f2e89a862` (em **tema claro e fonte grande**):
```diff
- const filePath = `${tmpdir()}/${file.originalName}`
+ const fileExtension = extname(file.originalName || '')
+ const safeFilename = `${uuidv4()}${fileExtension}`
+ const filePath = `${tmpdir()}/${safeFilename}`
```
- Explicar por que resolve a causa raiz:
  - O nome fornecido pelo usuário é descartado e substituído por um UUID aleatório (`uuidv4()`).
  - `path.extname()` extrai apenas a extensão final, ignorando qualquer prefixo de diretório.
  - Sugestão de melhoria adicional (defesa em profundidade): mover `unlink(filePath)` para um bloco `finally`.

### Slide 10 — Demonstração ao Vivo: Validação da Correção (`:8081`) e Conclusão (2 min — Felipe)
- Executar a verificação contra o container corrigido (`:8081`, commit `7d8b972`), demonstrando que o arquivo é confinado ao diretório temporário com nome UUID seguro.
- Encerrar resumindo as lições aprendidas e abrir para perguntas da banca.

---

## Checklist Obrigatório Pré-Apresentação

- [ ] **Light Mode (Tema Claro) e Fontes Grandes:** IDE, terminal (PowerShell/WSL), navegador e Wireshark configurados em fundo claro com fonte ≥ 16pt para leitura no projetor.
- [ ] **Teste Offline:** Desligar o Wi-Fi antes da aula e validar `docker compose up -d` e `curl http://localhost:8080/health` + `http://localhost:8081/health`.
- [ ] **Vídeo de Backup:** Gravar a tela com a demonstração completa em *light mode* caso ocorra algum imprevisto técnico.
- [ ] **Alinhamento de Q&A:** Rafael, Bianca e Felipe devem saber responder juntos:
  - Por que `file.originalName` (com `N` maiúsculo) e não `originalname`? *(Porque o Swetrix usa `nestjs-form-data`, não Multer diretamente.)*
  - Por que `path.extname()` não permite traversal? *(Porque analisa apenas o segmento após o último separador de diretório.)*
  - O que acontece se o CDN estiver fora do ar no código original? *(O `unlink` dentro do `try` não executa e o arquivo fica no disco.)*
  - Por que a NVD registra CVSS `9.8` (`PR:N`) se o controller possui `@Auth([UserType.CUSTOMER, UserType.ADMIN])`? *(Em instâncias com registro público habilitado, qualquer usuário pode criar uma conta `CUSTOMER` sem privilégios administrativos prévios; ainda assim, no código há exigência de autenticação de cliente.)*
