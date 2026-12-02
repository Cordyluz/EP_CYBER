# CVE-2025-59304 — demonstracao local pelo navegador

O laboratorio oferece uma pagina de upload em cada instancia Docker. A porta
8080 usa o `CdnService` do commit vulneravel; a porta 8081 usa a versao corrigida.
As portas devem ficar publicadas somente em `127.0.0.1`.

## Iniciar

Na raiz do repositorio, no PowerShell:

```powershell
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8080/health
Invoke-RestMethod http://127.0.0.1:8081/health
```

Abra `http://127.0.0.1:8080/` e `http://127.0.0.1:8081/` no navegador.
Cada pagina informa qual versao esta atendendo.

## Demonstrar

1. Em cada pagina, selecione qualquer arquivo de ate 1 MiB. Para ver a alteracao
   visual, use `poc/pwnd.js`; para comparar uma gravacao comum, use
   `poc/poc-file.txt` ou outro arquivo.
2. Clique **Enviar e verificar**.
3. Arquivos comuns devem retornar sucesso e ser removidos do temporario apos o
   envio simulado ao CDN. O `pwnd.js` aciona uma falha simulada: na vulneravel,
   ele permanece em `/app` e substitui a pagina pelo painel **YOU HAVE BEEN
   PWNED**; na corrigida, fica confinado ao diretorio temporario.

A pagina envia o nome original para uploads comuns e `../app/pwnd.js` para o
payload visual. Somente o conteudo exato do `poc/pwnd.js` aciona a falha
simulada do CDN; outros uploads seguem o fluxo de sucesso. O harness rejeita
separadores de caminho em uploads comuns e limita o upload a 1 MiB.
O endpoint e uma simplificacao didatica; nao reproduz a autenticacao, o
controller ou todo o processamento multipart da aplicacao Swetrix.

## Limpar

Recriar os containers remove os arquivos da camada gravavel:

```powershell
docker compose down
docker compose up -d --build
```

## Limites e seguranca

Use somente este laboratorio local, nunca contra servicos reais. As portas
8080 e 8081 precisam estar mapeadas como `127.0.0.1:8080:8080` e
`127.0.0.1:8081:8081` em `docker-compose.yml`. O laboratorio demonstra o
comportamento do metodo real `CdnService.uploadFile` nos dois commits, mas nao
e uma implantacao completa do Swetrix.
