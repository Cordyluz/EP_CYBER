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

1. Em cada pagina, selecione `poc/pwnd.js` (ate 1 MiB).
2. Clique **Enviar e verificar**.
3. Na instancia vulneravel, o script substitui o conteudo da pagina pelo painel
   **YOU HAVE BEEN PWNED**, semelhante ao `pwned.html`. Na corrigida, o arquivo
   fica confinado ao diretorio temporario e a pagina permanece inalterada.

A pagina envia `../app/pwnd.js` como nome do arquivo no proprio campo
multipart. O arquivo de demonstracao so altera o conteudo visual da pagina; nao
acessa rede, cookies ou outros dados. O harness rejeita outros arquivos e
destinos, limita o upload a 1 MiB e simula uma falha do CDN para que a gravacao
persista e possa ser observada.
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
