# 🔍 Scanner de Vulnerabilidades Web (em Go)

Aponta pra um site **seu ou autorizado**, mano, e ele te devolve um relatório de segurança com **nota de A a F**, os achados por severidade e **como corrigir cada um** — com exemplo de configuração, tá ligado?

> ⚠️ **Regra ética fixa:** só analise site próprio ou com autorização por escrito. Escanear site de terceiro sem autorização pode ser ilegal e é falta de ética profissional. A interface web nem deixa analisar sem confirmar isso.

## O que ele checa

- **HTTPS e certificado TLS** — validade (vencido / vencendo em <7 ou <30 dias), emissor, versão do TLS negociada e se a cadeia é confiável de verdade (verificação com `x509.Verify`, não só "conectou")
- **Cabeçalhos de segurança** — HSTS (inclusive `max-age` curto), CSP (inclusive `'unsafe-inline'`/`'unsafe-eval'`), proteção contra clickjacking (`X-Frame-Options` **ou** `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`
- **Cookies** — flags `Secure`, `HttpOnly` e `SameSite`, cookie por cookie
- **Redirecionamento** — `http://` cai pra `https://`? E o contrário: algum redirect faz downgrade de HTTPS pra HTTP?
- **Conteúdo misto** — página HTTPS carregando script/imagem por HTTP
- **Tecnologia exposta** — `X-Powered-By` e `Server` anunciando versão
- **Portas comuns abertas** — FTP, SSH, Telnet, SMTP, HTTP/HTTPS, MySQL, RDP, PostgreSQL, Redis, MongoDB etc. Banco/RDP/Telnet expostos pesam na nota; SSH/SMTP entram como informação, porque podem ser legítimos

Cada achado vem com: **o que é, por que importa, a evidência encontrada e como corrigir**. E o relatório também lista o que **passou** — porque saber o que já tá certo importa tanto quanto o problema.

## A nota

Começa em 100 e desconta por severidade: **crítica −25, alta −15, média −8, baixa −3, info −0**. Letra: A ≥90, B ≥80, C ≥65, D ≥50, E ≥35, F abaixo disso.

É uma heurística nossa, documentada e auditável no código (`pkg/scanner/checks.go`) — não é nota de auditoria oficial nem substitui pentest. A ideia é dar um número rápido pra acompanhar evolução: "semana passada era C, corrigi os cabeçalhos, agora é A".

## Como rodar

Precisa do [Go](https://go.dev/dl/) instalado (1.22+). Zero dependência externa: só biblioteca padrão, então compila um **binário único** que roda em qualquer máquina sem instalar nada junto.

```bash
# direto do código
go run . https://meusite.com.br

# ou compila o binário e usa onde quiser
go build -o scanner .
./scanner https://meusite.com.br
```

No Windows é o mesmo esquema: `go build -o scanner.exe .` e `.\scanner.exe https://meusite.com.br`.

### CLI

```bash
scanner https://meusite.com.br              # relatório no terminal
scanner meusite.com.br                      # sem esquema, assume https
scanner https://meusite.com.br --json       # JSON pra script/CI
scanner https://meusite.com.br --html relatorio.html   # relatório exportável/compartilhável (imprimível)
scanner https://meusite.com.br --pdf relatorio.pdf     # relatório em PDF binário
scanner https://meusite.com.br --no-ports   # pula a sondagem de portas
scanner https://meusite.com.br --fail-under 80         # sai com erro se nota < 80 (CI)
scanner https://meusite.com.br --no-history # não grava no histórico
scanner historico                        # lista as análises salvas (posição, nota, host, ID)
scanner historico --host meusite.com.br  # filtra por host
scanner comparar                         # última vs. anterior do mesmo host
scanner comparar 3 1                     # análise 3 (antiga) vs. 1 (nova) — posição ou ID
scanner comparar --json                  # comparação em JSON (pra script)
scanner comparar --html relatorio.html --pdf relatorio.pdf
```

Cada análise vai pro histórico local `scanner-history.json` (últimas 50 **por dono**, arquivo com permissão `0600`, gravação atômica via arquivo temporário + rename, cada entrada com ID estável tipo `20261218-070659-0f4d26df`), pra comparar a evolução do mesmo domínio.

### Histórico e comparação (diff)

Depois de cada análise, se já existe uma anterior **do mesmo host**, o scanner mostra automaticamente a comparação: nota antes → depois (com delta e veredito melhorou/piorou/igual), achados **resolvidos** (sumiram), **novos** (apareceram) e **persistentes**, delta por severidade, portas que abriram/fecharam, checagens que passaram a passar (ou pararam) e variação dos dias restantes do certificado. Exemplo real contra servidor local, antes/depois de corrigir os cabeçalhos:

```
--- Comparação com a análise anterior ---
127.0.0.1: E (35/100) -> C (72/100)  [+37, melhorou]
Achados por severidade: alta -1 · media -2 · baixa -2
✅ Resolvidos (sumiram): 5
  [ALTA] Content-Security-Policy (CSP) ausente
  ...
```

`--no-compare` desliga a comparação automática; no `--json` ela só entra com `--compare` (aí a saída vira `{relatorio, comparacao}`, sem quebrar script que já consome o JSON puro). O subcomando `comparar` compara quaisquer duas análises do histórico, por posição (`1` = mais recente) ou por ID/prefixo.

### Relatório HTML e PDF

O `--html` gera arquivo único (sem dependência externa) com cara de **relatório de auditoria premium**: papel timbrado digital claro (folha marfim sobre fundo creme), títulos em serifada, filetes finos, nota A–F como **carimbo/selo** inclinado na cor da letra, parecer editorial abrindo o documento, ficha técnica do alvo, barra de distribuição por severidade em cores de tinta, achados **numerados e agrupados por severidade** (crítica → info) com evidência e recomendação, comparação antes → depois com delta em destaque, checagens aprovadas, tabela de portas e layout responsivo (mobile empilha tudo). Como a folha já é clara, imprimir (botão ou Ctrl+P, `@media print` + `@page A4`) sai igualzinho ao documento na tela — pronto pra mandar pro cliente. A interface web local segue a mesma identidade: é a "requisição de auditoria" que emite esse relatório.

E tem PDF binário de verdade com `--pdf`, gerado **na mão só com a biblioteca padrão** (`pkg/scanner/pdf.go`): fonte base Helvetica, paginação, quebra de linha, rodapé com número da página e xref calculada dos offsets reais. Sem lib externa — a promessa de zero dependência e binário único continua de pé.

### Interface web

```bash
scanner serve                    # http://127.0.0.1:8080
scanner serve --addr 127.0.0.1:9000
```

HTML puro servido pelo próprio Go, sem build de frontend. A tela mostra o histórico recente em tabela (nota, variação ▲/▼ vs. análise anterior do mesmo host) com links por análise: relatório **HTML**, **PDF** e **comparar com anterior** (`/comparar?a=<antiga>&b=<nova>`, também com `format=json`). Escuta só em localhost por padrão — ferramenta de scan não nasce exposta pra rede, né? No modo web, host que resolve pra IP privado/loopback é **bloqueado por padrão** (pra ninguém usar a ferramenta como ponte pra rede interna de quem hospeda — SSRF). Pra testar seu site local rodando na sua máquina: `scanner serve --allow-private`.

### Contas e histórico isolado (web)

A interface web pede **criar conta + login** (tela no mesmo papel timbrado editorial do relatório). Cada scan nasce com o dono (`usuario_id`) e **cada conta só enxerga o próprio histórico**: lista, `historico.json`, relatório HTML/PDF e comparação só resolvem dentro da própria conta — análise alheia responde igual a inexistente, e o scan de uma conta nunca vira "anterior" na comparação da outra. O corte de 50 do histórico também é por dono.

- Senha só como hash **PBKDF2-HMAC-SHA256 com salt** (600 mil iterações), implementado na mão sobre `crypto/hmac`+`crypto/sha256` da biblioteca padrão e conferido contra vetores públicos — zero dependência continua valendo, nada de serviço externo.
- Sessão por token opaco guardado só como hash (SHA-256) em `scanner-usuarios.json` (`0600`, gravação atômica), cookie `httpOnly`/`SameSite=Lax` de 7 dias; **sair revoga a sessão no servidor**, não só apaga o cookie. Trava após 10 falhas de login em 15 min e erro genérico que não entrega se o e-mail existe. `--users outro.json` troca o arquivo de contas.
- A **CLI continua sem login**: quem tem o terminal e o arquivo já é o dono da máquina. Análise da CLI ou de histórico antigo nasce **sem dono** e não aparece pra conta nenhuma na web (mostrar pra todo mundo quebraria o isolamento); na CLI ela continua listável/comparável normalmente.

### Online (Vercel): login admin único

A versão online roda como **uma função Go na Vercel** (`api/index.go` + `vercel.json` reescrevendo todas as rotas pra ela) atrás de **login admin único**: usuário `admin`, **sem cadastro público**, e sem login nada escaneia (nem a home abre). A senha vem **só da variável de ambiente `SCANNER_ADMIN_PASSWORD`** configurada no projeto da Vercel — nunca do código nem do repositório. Sem a variável, ou com menos de 12 caracteres, o login fica **desligado** (fail-closed): ninguém entra. A sessão é cookie `httpOnly`/`SameSite=Strict`/`Secure` com token assinado por HMAC cuja chave deriva da senha do ambiente — **trocar a senha invalida as sessões antigas**.

Pra definir/trocar a senha: painel da Vercel → projeto → **Settings → Environment Variables** → editar `SCANNER_ADMIN_PASSWORD` (Production) com um valor forte → **redeploy** (Deployments → ⋯ → Redeploy), porque variável nova só vale em deploy novo.

Limite de uso online: **20 análises/hora por IP, 60/hora no total, no máximo 2 simultâneas** (estourou = HTTP 429 com `Retry-After`) e trava de login após 10 falhas em 15 min por IP. Host privado/loopback continua bloqueado (SSRF). O histórico online mora num **Vercel Blob privado** conectado ao projeto (`BLOB_READ_WRITE_TOKEN` injetado pela Vercel, blob `scanner/historico.json` com `access=private`): persiste entre cold starts/redeploys e continua atrás do login admin — relatório de vulnerabilidade não fica público, sem token a URL do blob não entrega nada. Gravação condicional por ETag: se outra instância gravar no meio, recarrega e reaplica. Sem o store conectado, cai no `/tmp` da instância (efêmero, some no cold start) como fallback. Localmente, o mesmo modo liga com `SCANNER_ADMIN_PASSWORD=... scanner serve` (sem a variável, o `serve` continua com as contas acima).

## Exemplo real

Rodando contra um servidor local pelado (sem HTTPS, sem cabeçalho nenhum), a saída foi essa — nota **E (35/100)** em 6 ms:

```
=== Scanner de Vulnerabilidades Web ===
URL:        http://127.0.0.1:18099
Status:     HTTP 200

NOTA: E  (35/100)

--- Achados (7) ---

[CRITICA] Site sem HTTPS (transporte)
  Por que importa: Sem HTTPS, tudo que trafega (senha, cookie de sessão...)
  vai em texto puro e pode ser lido ou alterado por quem estiver no caminho.
  Como corrigir: Instale um certificado (Let's Encrypt é grátis) e
  redirecione todo o HTTP pra HTTPS.

[ALTA] Content-Security-Policy (CSP) ausente (cabecalhos)
  ...
```

## Por que Go, mano?

Porque ferramenta de segurança/rede séria usa Go, tá ligado? As checagens aqui são quase tudo **espera de rede**: buscar a página, inspecionar o TLS, sondar o redirect e tentar 13 portas. Em Go isso roda **em paralelo com goroutines** — o relatório demora mais ou menos o tempo da checagem mais lenta, não a soma de todas. E no fim sai **um binário único**, que é como ferramenta de segurança é distribuída no mundo real: baixou, rodou, sem instalar runtime nem dependência.

Detalhe de implementação que vale saber defender: a conexão de inspeção usa `InsecureSkipVerify` **de propósito** — scanner não pode abortar justamente no site com certificado quebrado, ele precisa coletar o certificado e reportar o problema. A verificação de verdade acontece logo depois, explicitamente, com `x509.Verify` contra as raízes do sistema. Cliente normal jamais deve fazer isso; ferramenta de análise, sim.

## Arquitetura

```
main.go                          CLI (scan/serve) — camada fina
pkg/scanner/
  types.go                       Report, Finding, severidades e pesos da nota
  checks.go                      regras puras: cabeçalhos, cookies, TLS, portas, nota
  scanner.go                     orquestra as checagens em paralelo (goroutines)
  tls.go                         inspeção + verificação do certificado
  ports.go                       sondagem TCP das portas comuns
  history.go                     histórico (JSON local 0600; online, Blob privado via history_blob.go)
  diff.go                        comparação entre duas análises (nota/achados/portas)
  report.go                      relatório em texto e HTML (agrupado, imprimível)
  pdf.go                         PDF binário só com stdlib (Helvetica, xref na mão)
pkg/web/web.go              interface web (HTML servido pelo Go)
pkg/web/auth.go             contas da web: PBKDF2 na mão (stdlib), sessões, login/cadastro
pkg/web/admin.go            admin único online: senha de env, sessão HMAC, limite de uso
api/index.go                     entrada na Vercel (função Go, admin único, histórico no Blob privado)
```

O motor (`pkg/scanner`) não sabe nada de CLI nem de web: recebe URL, devolve `Report`. As regras de avaliação são funções puras (entram cabeçalhos, saem achados), o que permite testar cada regra isolada sem rede.

## Testes

```bash
go test ./...
```

**52 testes passando** (suíte rodada também com `-race`), incluindo:

- cada regra de cabeçalho/cookie/TLS/porta isolada, e a matemática da nota nas bordas (90=A, 89=B...)
- integração com servidor local de teste (`httptest`): site pelado tira nota baixa com achado crítico; site com cabeçalhos bons + certificado autoassinado reporta "não confiável" sem abortar
- bloqueio de rede interna no modo web, detecção de porta aberta/fechada de verdade
- histórico com corte em 50, permissão `0600`, ID único, gravação atômica sem temporário sobrando, arquivo corrompido dando erro sem ser apagado e histórico legado (sem ID) carregando
- diff: melhorou/piorou/igual, resolvidos/novos/persistentes, multiconjunto de cookies, mudança de severidade, porta só sondada numa análise não virando "abriu"
- PDF: estrutura validada (cada offset da xref aponta pro objeto certo, `startxref` confere), escape de parênteses, paginação com 40+ achados — e conferido abrindo num leitor de verdade (`pdftotext`)
- relatório HTML escapando conteúdo vindo do site analisado (relatório de segurança com XSS seria ironia demais)
- web: sem confirmar autorização, a análise é bloqueada com HTTP 400
- admin online: sem login não escaneia (alvo nem é acessado), cadastro público desligado, senha de ambiente ausente/curta = login desligado (503), cookie adulterado e sessão de senha antiga barrados, limite de scans (429 + `Retry-After`) e trava de login
- contas/isolamento: PBKDF2 contra vetores públicos, cadastro duplicado (409), login errado genérico, trava anti-força-bruta (429), senha e token nunca em texto puro no arquivo (`0600`), sair revogando a sessão, e histórico/relatório/comparação de uma conta invisíveis pra outra (por lista, posição e ID), inclusive análise legada sem dono e scan que não compara com histórico alheio

Nenhum teste escaneia site de terceiro: tudo roda contra servidor local de teste.

## Limitações honestas

- Analisa **só a página inicial** da URL informada: sem login, sem crawl, sem testar formulário/injeção. É hardening de superfície, não pentest.
- A qualidade da CSP é avaliada de forma superficial (presença + `unsafe-inline`/`unsafe-eval`), não é análise completa de diretivas.
- Porta que não responde é reportada como "fechada/filtrada" sem diferenciar os dois casos.
- A requisição HTTP respeita `HTTP(S)_PROXY` do ambiente, mas a inspeção TLS e a sondagem de portas discam direto — atrás de proxy sem saída direta, essas duas partes podem não enxergar o alvo.
- O bloqueio de IP privado no modo web tem uma janela conhecida de DNS rebinding entre a checagem e a requisição; fechar de vez exige discar direto no IP validado (evolução mapeada).
- Histórico e contas são arquivos JSON locais, não banco: perfeito pro binário único; se um dia virar serviço multiusuário de verdade, aí entra Postgres/Supabase. Online (Vercel) o histórico persiste no Blob privado (sem o store conectado, cai no `/tmp` efêmero) e o limite de uso é contador em memória por instância — segura abuso/custo, mas não é rate limiter distribuído.
- Sem recuperação de senha por e-mail (sem serviço externo): esqueceu, cria outra conta e o histórico da antiga fica inacessível pela web. A trava anti-força-bruta é em memória (reiniciar zera) e o cookie `Secure` só liga atrás de HTTPS — não exponha o `serve` em HTTP na rede. CSRF mitigado pelo `SameSite=Lax`; token por formulário é evolução se sair do localhost.

## O que isso demonstra pra recrutador

- **Segurança na prática:** hardening web, TLS, cabeçalhos, cookies, exposição de serviço — tema clássico de entrevista pra dev júnior e SOC N1, aqui demonstrado em código que roda, não só teoria.
- **Go de verdade:** concorrência com goroutines onde ela faz sentido (I/O de rede em paralelo), biblioteca padrão sem dependência, binário único.
- **Engenharia:** regras puras testáveis, 52 testes, separação motor/interface, relatório em texto/JSON/HTML/PDF, histórico com diff entre análises, contas com isolamento por usuário e PBKDF2 só com stdlib, modo CI com `--fail-under`.
- **Postura ética:** aviso de uso autorizado na tela, bloqueio de rede interna no modo web, localhost por padrão. Ferramenta de defesa, não de ataque.

## Próximos passos possíveis

- Analisar o próprio portfólio e mostrar a nota como prova (corrigir o que faltar até tirar A)
- Checagem de expiração de domínio, registros SPF/DMARC/DKIM do e-mail
- Gráfico de evolução da nota no histórico (hoje é tabela + diff)
