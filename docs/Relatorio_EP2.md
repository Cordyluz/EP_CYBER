# EP2 — Análise de Vulnerabilidades de Segurança (`CVE-2025-59304` e `CVE-2025-1647`)

**Universidade de São Paulo — Instituto de Matemática, Estatística e Ciência da Computação (IME-USP)**  
**Disciplina:** MAC0696 / MAC6988 — Cibersegurança e Privacidade (2026)  
**Docentes:** Prof. Fabio Kon, Prof. Alfredo Goldman e Lucas Asperti  
**Integrantes:** Rafael Lombardi, Bianca Galvão e Felipe Cordeiro  
**Data de Entrega:** 09/12/2026  

---

## 1. Introdução

Este relatório apresenta o estudo técnico aprofundado de duas vulnerabilidades de segurança descobertas em 2025 em camadas distintas da pilha de software moderna: uma falha crítica de sistema de arquivos no **backend** (API NestJS/TypeScript) e uma falha de sanitização no **frontend** (biblioteca de interface Bootstrap 3). Em ambos os casos, analisamos a arquitetura do componente afetado, a causa raiz (*Root Cause Analysis — RCA*) em nível de código-fonte, o mecanismo conceitual de impacto, as mitigações paliativas (*workarounds*) aplicáveis antes da atualização e as correções definitivas.

| Critério | Vulnerabilidade 1 (`CVE-2025-59304`) | Vulnerabilidade 2 (`CVE-2025-1647`) |
| :--- | :--- | :--- |
| **Software / Componente** | Swetrix Web Analytics API (`Swetrix/swetrix-api`) | Bootstrap Frontend Framework (`twbs/bootstrap`) |
| **Camada de Software** | Backend / API (Node.js, NestJS, TypeScript) | Frontend / UI (JavaScript no navegador, jQuery) |
| **Classificação (CWE)** | `CWE-22` (*Path Traversal*) | `CWE-79` (*Cross-Site Scripting — XSS*) |
| **Versões Afetadas** | `<= 3.1.1` (anteriores ao commit `7d8b972`) | `>= 3.4.1` e `< 4.0.0` (linha 3.x em *End-of-Life*) |
| **Severidade (CVSS v3.1)** | `9.8` Crítica (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | `5.6` Média (`AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L`) |
| **Descoberta / CNA** | DepthFirst Security (PR #397) | Johan Carlsson (`joaxcar`) / CNA HeroDevs |
| **Status da Correção** | Patch oficial mergeado (`f2e89a862` / `7d8b972`) | EOL oficial; mitigação via HeroDevs NES `3.4.7` ou upgrade para v4/v5 |

---

## 2. `CVE-2025-59304` — Swetrix Web Analytics API (*Path Traversal*)

### 2.1 Descrição do Serviço e Arquitetura
O **Swetrix** é uma plataforma open-source de *Web Analytics* focada em privacidade, projetada como alternativa ao Google Analytics. Seu backend (`Swetrix/swetrix-api`) é estruturado em **NestJS** (TypeScript) sobre Node.js. Na edição *Cloud* (`backend/apps/cloud`), a aplicação oferece um módulo de **Marketplace de Extensões**, no qual usuários autenticados podem submeter e atualizar extensões acompanhadas de ícones, imagens adicionais e scripts executáveis enviados via requisições HTTP `multipart/form-data`.

Para abstrair o armazenamento de mídias, a aplicação recebe o arquivo na memória em seu servidor de API, grava-o temporariamente no diretório temporário do sistema operacional (`os.tmpdir()`), envia um stream desse arquivo para um serviço de CDN externo e, por fim, remove o arquivo temporário local.

### 2.2 Root Cause Analysis (RCA) no Código-Fonte
O fluxo de dados provenientes do cliente HTTP percorre três camadas antes de atingir o sistema de arquivos:

1. **Camada de Controle (`backend/apps/cloud/src/marketplace/extensions/extensions.controller.ts`):**
   - As rotas `POST /extensions` (`@Post()` na linha 387, método `createExtension` na linha 390) e `PATCH /extensions/:extensionId` (`@Patch(':extensionId')` na linha 410, método `updateExtension` na linha 413) recebem uploads via decorator `@FormDataRequest()` (linhas 389 e 412), fornecido pelo pacote `nestjs-form-data`.
   - Diferentemente do `multer` puro (que expõe `originalname`), o `nestjs-form-data` popula o objeto do arquivo com a propriedade `file.originalName`, preservando o valor textual enviado pelo cliente no cabeçalho `Content-Disposition`.
   - Ambas as rotas são protegidas por `@Auth([UserType.CUSTOMER, UserType.ADMIN])` (linhas 388 e 411). *Observação técnica:* embora a entrada oficial da NVD atribua vetor `PR:N` no score `9.8`, no código-fonte de produção existe exigência de autenticação como usuário `CUSTOMER` — o que mantém a barreira de exploração baixa em implantações onde o autocadastro de contas de cliente é aberto ao público.

2. **Camada de Serviço (`backend/apps/cloud/src/marketplace/extensions/extensions.service.ts`):**
   - Ao criar uma extensão (`createExtension`) ou atualizá-la (`updateExtension`), os campos `mainImage`, `additionalImages` e `extensionScript` são encaminhados diretamente para `this.cdnService.uploadFile(...)` nas linhas **189**, **195**, **202**, **239**, **276** e **280**, sem validação prévia de nome ou formato de caminho.

3. **Ponto Exato da Falha (`backend/apps/cloud/src/marketplace/cdn/cdn.service.ts`, commit `50b23bbdf`, linhas 21–43):**

```ts
async uploadFile(file: any): Promise<{ filename: string }> {
  try {
    const filePath = `${tmpdir()}/${file.originalName}`
    await writeFile(filePath, file.buffer)

    const form = new FormData()
    form.append('token', this.configService.get('CDN_ACCESS_TOKEN'))
    form.append('file', createReadStream(filePath))
    const { data } = await this.httpService.axiosRef.post('file', form, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    })

    await unlink(filePath)
    return data
  } catch (error) {
    console.error(error)
    throw new InternalServerErrorException(
      'Failed to upload extension to the CDN.',
    )
  }
}
```

**Análise das falhas no código:**
- **Interpolação direta de entrada não confiável (CWE-22):** na linha 23, `${tmpdir()}/${file.originalName}` concatena diretamente o nome vindo da requisição HTTP. Não há remoção de separadores de diretório (`/` ou `\`), não há bloqueio de sequências de navegação relativa (`../`) nem verificação de confinamento via `path.resolve()`.
- **Escrita arbitrária de conteúdo (`writeFile`):** na linha 24, o conteúdo binário controlado pelo usuário (`file.buffer`) é gravado no caminho resolvido pelo sistema operacional, permitindo escapar de `/tmp` caso o nome contenha referências a diretórios superiores.
- **Ausência de bloco `finally` para limpeza:** a chamada `await unlink(filePath)` (linha 35) ocorre apenas no caminho de sucesso dentro do `try`. Caso a comunicação subsequente com o CDN falhe (por erro de rede, timeout ou resposta `4xx`/`5xx`), a exceção salta para o bloco `catch` e o arquivo gravado fora do diretório temporário permanece indefinidamente no sistema de arquivos.

### 2.3 Impacto Conceitual e Escalada para RCE
Como `CdnService.uploadFile` permite gravar bytes arbitrários em qualquer caminho onde o processo Node.js detenha permissão de escrita, a falha `CWE-22` não se limita à corrupção de arquivos temporários. Em cenários onde o servidor ou container executa com privilégios amplos sobre o diretório da aplicação (por exemplo, rodando como `root` ou com o mesmo usuário dono do código compilado), um atacante pode sobrescrever arquivos de configuração, dependências ou pontos de entrada da própria aplicação. Quando o processo é reiniciado ou quando um módulo modificado é carregado, o conteúdo gravado passa a ser executado no contexto do servidor, caracterizando **Execução Remota de Código (RCE)**.

### 2.4 Mitigações Paliativas (Workarounds)
Antes de aplicar a atualização de código definitiva, equipes de operação podem reduzir significativamente a superfície de risco com medidas em camadas:
1. **Filtragem em WAF / Proxy Reverso:** configurar regras no Nginx, Traefik ou WAF de borda para inspecionar requisições `multipart/form-data` direcionadas a `POST /extensions` e `PATCH /extensions/*`, rejeitando cabeçalhos `Content-Disposition` cujo parâmetro `filename` contenha `..`, `/`, `\` ou suas variantes percent-encoded (`%2e%2e`, `%2f`, `%5c`).
2. **Princípio do Menor Privilégio no Processo:** executar o runtime Node.js com usuário dedicado sem privilégios (`USER node`), garantindo que o diretório da aplicação (`/app`, `dist/`, `node_modules/`) tenha permissão somente de leitura para esse usuário.
3. **Sistema de Arquivos Imutável (`read_only: true`):** nos containers Docker/Kubernetes, montar o sistema de arquivos raiz como somente leitura (`read_only: true`), liberando escrita exclusivamente em `/tmp` via `tmpfs` configurado com as flags de segurança `noexec,nosuid,nodev`.
4. **Desativação Temporária da Funcionalidade:** caso o Marketplace não seja crítico no curto prazo, bloquear temporariamente as rotas `/extensions` no gateway até a implantação da versão corrigida.

### 2.5 Análise do Patch Definitivo (`f2e89a862` / `7d8b972`)
A correção oficial foi submetida pela equipe **DepthFirst Security** no **PR #397** (commit `f2e89a862`, mergeado no commit `7d8b972` por Andrii Romasiun em 28/08/2025):

```diff
diff --git a/backend/apps/cloud/src/marketplace/cdn/cdn.service.ts b/backend/apps/cloud/src/marketplace/cdn/cdn.service.ts
index 7dd2c4b22..2d44c8066 100644
--- a/backend/apps/cloud/src/marketplace/cdn/cdn.service.ts
+++ b/backend/apps/cloud/src/marketplace/cdn/cdn.service.ts
@@ -1,10 +1,12 @@
 import { createReadStream } from 'fs'
 import { unlink, writeFile } from 'fs/promises'
 import { tmpdir } from 'os'
+import { extname } from 'path'
 import { ConfigService } from '@nestjs/config'
 import { Injectable, InternalServerErrorException } from '@nestjs/common'
 import FormData from 'form-data'
 import { HttpService } from '@nestjs/axios'
+import { v4 as uuidv4 } from 'uuid'
 
 @Injectable()
 export class CdnService {
@@ -20,7 +22,10 @@ export class CdnService {
    */
   async uploadFile(file: any): Promise<{ filename: string }> {
     try {
-      const filePath = `${tmpdir()}/${file.originalName}`
+      // Generate a safe filename using UUID to prevent path traversal attacks
+      const fileExtension = extname(file.originalName || '')
+      const safeFilename = `${uuidv4()}${fileExtension}`
+      const filePath = `${tmpdir()}/${safeFilename}`
       await writeFile(filePath, file.buffer)
```

**Por que a correção elimina a causa raiz:**
- **Quebra da cadeia de controle do usuário:** o nome enviado em `file.originalName` deixa de compor o nome do arquivo no disco. Todo arquivo gravado recebe um identificador aleatório gerado por `uuidv4()`.
- **Extração segura de extensão:** `path.extname()` avalia somente o último segmento do caminho após o último separador (`/` ou `\`), retornando apenas a extensão (ou string vazia), sem propagar sequências `../`.
- **Confinamento estrito a `tmpdir()`:** como `safeFilename` contém apenas caracteres hexadecimais, hífens e a extensão final, o arquivo permanece confinado ao diretório temporário.

**Recomendações adicionais de Defesa em Profundidade (além do PR #397):**
- Mover `await unlink(filePath)` para um bloco `try { ... } finally { ... }` (tratando eventual ausência do arquivo), evitando vazamento de espaço em `/tmp` caso o envio ao CDN falhe.
- Adotar `path.join(tmpdir(), safeFilename)` e validar com `path.resolve()` que o caminho final inicia com `path.resolve(tmpdir()) + path.sep`, além de validar extensões contra uma *allowlist* estrita.

### 2.6 Evidências do Ambiente Local e PoC *(Seção Reservada para o Trio)*
> **Instruções de preenchimento antes da entrega final (09/12):**
> 1. **Código-fonte do PoC do grupo:** inserir aqui o código comentado desenvolvido ou adaptado pelo trio (explicitando autoria) explicando cada etapa da requisição local ao laboratório em `:8080` e `:8081`.
> 2. **Ambiente Docker isolado (light mode):** inserir captura de `docker compose ps` e das respostas de `/health` em `:8080` (`vulnerable-50b23bbdf`) e `:8081` (`patched-7d8b972`).
> 3. **Captura de tráfego local (`tshark` / Wireshark):** inserir captura em tema claro filtrada por `tcp.port == 8080 || tcp.port == 8081` destacando a requisição `multipart/form-data`.
> 4. **Comparativo Antes vs. Depois:** inserir capturas do comportamento observado no container vulnerável (`:8080`) e da rejeição/confinamento no container corrigido (`:8081`).

---

## 3. `CVE-2025-1647` — Bootstrap 3.4.1 (*Cross-Site Scripting* via *DOM Clobbering*)

### 3.1 Descrição do Componente e Contexto
O **Bootstrap** é um dos frameworks frontend mais difundidos da web para estilização CSS e componentes JavaScript interativos baseados em jQuery. Embora a série **Bootstrap 3.x** (cuja última versão open-source foi a `3.4.1`) tenha atingido o fim oficial de suporte (*End-of-Life — EOL*) em julho de 2019, ela permanece presente em grande volume de aplicações corporativas legadas.

A vulnerabilidade **CVE-2025-1647** (CVSS v3.1 `5.6`, descoberta por Johan Carlsson / `joaxcar` e publicada sob a CNA HeroDevs) afeta versões do Bootstrap de **`3.4.1` até anteriores à `4.0.0`** especificamente nos componentes **Tooltip** e **Popover**.

### 3.2 Root Cause Analysis (RCA) no Código-Fonte
Os componentes *Tooltip* e *Popover* oferecem a opção de renderizar marcação HTML rica em seus conteúdos (`data-html="true"` ou opção JS `html: true`), lida a partir de atributos como `title` e `data-content`. Para evitar injeção de scripts quando essa opção está habilitada, o Bootstrap 3.4.1 introduziu uma rotina interna chamada `sanitizeHtml` em `js/tooltip.js` (reutilizada pelo `popover.js`), que filtra tags e atributos usando uma lista branca (*allowlist*).

O problema central reside no modo como `sanitizeHtml` verifica a disponibilidade da API nativa `document.implementation.createHTMLDocument` para criar um documento isolado de análise:

```js
// Padrão vulnerável presente no sanitizador interno do Bootstrap 3.4.1 (js/tooltip.js)
function sanitizeHtml(unsafeHtml, whiteList, sanitizeFn) {
  if (unsafeHtml.length === 0) {
    return unsafeHtml
  }

  if (sanitizeFn && typeof sanitizeFn === 'function') {
    return sanitizeFn(unsafeHtml)
  }

  // FALHA (Fail-Open): se document.implementation ou createHTMLDocument
  // não estiverem disponíveis ou forem sobrescritos, retorna o HTML bruto sem sanitização!
  if (!document.implementation || !document.implementation.createHTMLDocument) {
    return unsafeHtml
  }

  var createdDocument = document.implementation.createHTMLDocument('sanitization')
  createdDocument.body.innerHTML = unsafeHtml
  // ... itera sobre os nós e remove tags/atributos fora da whiteList ...
  return createdDocument.body.innerHTML
}
```

**Mecanismo de falha (*DOM Clobbering* + *Fail-Open*):**
1. **Comportamento histórico dos navegadores (*DOM Clobbering*):** navegadores permitem que determinados elementos HTML com atributo `name` ou `id` (por exemplo, elementos de mídia ou formulários nomeados como `implementation`) criem propriedades diretamente no escopo de `document`, sombreando (*clobbering*) propriedades nativas como `document.implementation`.
2. **Desvio silencioso da sanitização:** se a página contiver um elemento controlado pelo usuário que sombreie `document.implementation`, esse atributo deixa de apontar para o objeto nativo `DOMImplementation` e passa a referenciar o elemento DOM injetado — que não possui o método `.createHTMLDocument`.
3. **Retorno inseguro (`Fail-Open`):** a condição `if (!document.implementation || !document.implementation.createHTMLDocument)` torna-se verdadeira e a função executa `return unsafeHtml`, entregando a string original intacta diretamente para inserção no DOM via jQuery (`.html()`), anulando por completo a proteção da *allowlist*.

### 3.3 Impacto Conceitual
Quando uma aplicação legada com Bootstrap `3.4.1` habilita renderização HTML (`data-html="true"`) em *Tooltips* ou *Popovers* alimentados por conteúdo parcialmente controlado por usuários e permite a existência de marcação HTML simples (mesmo que aparentemente inofensiva, sem `<script>`), o mecanismo de *DOM Clobbering* desarma o sanitizador. Ao interagir com o componente na interface, o navegador da vítima interpreta a carga não sanitizada como código ativo no contexto da origem da aplicação, possibilitando leitura de dados sensíveis no DOM, exfiltração de tokens armazenados em sessão acessível ou execução de requisições autenticadas em nome do usuário (*Cross-Site Scripting — CWE-79*).

### 3.4 Mitigações Paliativas (Workarounds)
Para sistemas que ainda não podem migrar de versão imediatamente:
1. **Manter `html: false` (padrão seguro):** desabilitar `data-html="true"` em todos os *Tooltips* e *Popovers* que exibam dados dinâmicos ou provenientes de entrada de usuários, tratando o texto como texto puro (`text()`).
2. **Sanitização Externa via `sanitizeFn`:** o próprio Bootstrap 3.4.1 aceita uma função customizada (`sanitizeFn`) nas opções do componente; configurar uma biblioteca moderna e resiliente a *DOM Clobbering*, como **DOMPurify**, impede o bypass do sanitizador interno.
3. **Content Security Policy (CSP) Restritiva:** publicar cabeçalhos `Content-Security-Policy` rigorosos (removendo `'unsafe-inline'`, utilizando *nonces* ou *hashes* criptográficos e restringindo `script-src`) como camada secundária para bloquear a execução de eventuais scripts injetados.
4. **Isolamento de Atributos `name`/`id`:** em editores ou sanitizadores de entrada que aceitem HTML limitado, aplicar prefixação obrigatória (ou remoção) de atributos `name` e `id` para prevenir *DOM Clobbering* sobre objetos globais de `window` e `document`.

### 3.5 Correção Definitiva
Por se tratar de uma ramificação em **End-of-Life (EOL)**, a equipe principal do Bootstrap não emite correções oficiais para a linha `3.x`. Existem duas vias definitivas de remediação:

1. **Migração para Bootstrap 5.x (Recomendado):** as versões modernas do Bootstrap substituíram a dependência frágil de `document.implementation` por mecanismos atualizados (como `DOMParser`) e arquiteturas sem jQuery, eliminando a vulnerabilidade e trazendo suporte contínuo de segurança.
2. **Backport de Suporte Estendido (ex.: HeroDevs NES `3.4.7`):** para aplicações legadas que exigem compatibilidade binária com Bootstrap 3, pacotes mantidos comercialmente aplicam correção em nível de código-fonte seguindo dois princípios:
   - **Substituição por `DOMParser` e/ou falha segura (*Fail-Closed*):** em vez de retornar `unsafeHtml` quando a API de criação de documento parece indisponível ou adulterada, o código deve lançar erro ou retornar string vazia (`''`).
   - **Verificação de autenticidade de `DOMImplementation`:** validar que `document.implementation instanceof DOMImplementation` (ou utilizar o método via protótipo nativo `DOMParser.prototype.parseFromString`), garantindo que um nó HTML comum não engane a verificação de tipo.

```js
// Princípio de correção segura (Fail-Closed + verificação de tipo / DOMParser)
function sanitizeHtmlSecure(unsafeHtml, whiteList, sanitizeFn) {
  if (!unsafeHtml || unsafeHtml.length === 0) return unsafeHtml
  if (sanitizeFn && typeof sanitizeFn === 'function') {
    return sanitizeFn(unsafeHtml)
  }

  // Fail-closed: se o ambiente DOM estiver comprometido ou clobbered, nunca retornar HTML bruto
  if (
    typeof window.DOMParser !== 'function' &&
    !(document.implementation instanceof DOMImplementation)
  ) {
    return ''
  }

  var doc = typeof window.DOMParser === 'function'
    ? new window.DOMParser().parseFromString(unsafeHtml, 'text/html')
    : document.implementation.createHTMLDocument('sanitization')
  // ... prossegue com a filtragem estrita por allowlist antes de retornar ...
}
```

---

## 4. Síntese Comparativa e Lições Aprendidas

Embora `CVE-2025-59304` e `CVE-2025-1647` ocorram em linguagens e camadas totalmente distintas (backend NestJS vs. frontend jQuery/DOM), ambas evidenciam três princípios fundamentais de engenharia de software segura:
- **Nunca confiar em entradas controladas pelo cliente na fronteira do sistema:** seja um cabeçalho `filename` concatenado em caminhos de disco (`CWE-22`), seja um atributo HTML `name` capaz de sombrear APIs globais do navegador (`CWE-79`).
- **Adotar comportamento *Fail-Closed* e limpeza determinística:** falhas silenciosas ou desvios por exceção devem abortar a operação com segurança (como falhar fechado na sanitização e garantir limpeza de arquivos temporários em bloco `finally`).
- **Gerenciar o ciclo de vida de dependências (EOL):** componentes sem manutenção oficial acumulam riscos mesmo em funções secundárias de interface, exigindo plano contínuo de atualização ou mitigação em profundidade.

---

## 5. Referências e Créditos

1. **CVE Program — CVE-2025-59304:** https://www.cve.org/CVERecord?id=CVE-2025-59304
2. **NVD (NIST) — CVE-2025-59304:** registro público com classificação `CWE-22` e severidade CVSS v3.1 `9.8`.
3. **DepthFirst Security — Descoberta e Patch da CVE-2025-59304:** relato técnico *Anatomy of an Automated Patch Fixing a File Upload RCE (CVE-2025-59304)* e **PR #397** (`Swetrix/swetrix-api`, commits `50b23bbdf`, `f2e89a862` e `7d8b972`).
4. **Repositório Oficial Swetrix API:** https://github.com/Swetrix/swetrix-api
5. **CVE Program — CVE-2025-1647:** https://www.cve.org/CVERecord?id=CVE-2025-1647
6. **HeroDevs Security Advisory — CVE-2025-1647:** análise de *DOM Clobbering* no sanitizador de Bootstrap `3.4.1` e nota de correção na versão `3.4.7` (descoberta atribuída a Johan Carlsson / `joaxcar`).
7. **Nota de Autoria Acadêmica:** todas as análises de código-fonte, diagramas arquiteturais e código de laboratório neste trabalho referenciam explicitamente os autores originais das descobertas e patches (`DepthFirst Security`, `Swetrix`, `Johan Carlsson` e `HeroDevs`), conforme as diretrizes da disciplina.
