package scanner

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Este arquivo concentra as regras de avaliação como funções puras:
// entram cabeçalhos/cookies/certificado, saem achados. Sem rede aqui.
// Isso é o que permite testar cada regra isolada, sem subir servidor —
// e é também o que torna a nota auditável: dá pra apontar exatamente
// qual regra gerou cada achado.

// Score calcula a nota 0–100 e a letra A–F a partir dos achados.
// Começa em 100 e desconta o peso de cada severidade (ver types.go).
func Score(findings []Finding) (int, string) {
	score := 100
	for _, f := range findings {
		score -= severityWeight[f.Severity]
	}
	if score < 0 {
		score = 0
	}
	return score, Grade(score)
}

// Grade converte a nota numérica pra letra.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	case score >= 35:
		return "E"
	default:
		return "F"
	}
}

// sortFindings ordena do pior pro menos pior (e por título, pra ser estável).
func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if severityOrder[findings[i].Severity] != severityOrder[findings[j].Severity] {
			return severityOrder[findings[i].Severity] < severityOrder[findings[j].Severity]
		}
		return findings[i].Title < findings[j].Title
	})
}

// CheckHeaders avalia os cabeçalhos de segurança, os cookies e exposição
// de tecnologia. isHTTPS indica se a resposta final veio por HTTPS
// (HSTS e cookie Secure só fazem sentido aí). body é um trecho do HTML,
// usado só pra detectar conteúdo misto.
func CheckHeaders(h http.Header, isHTTPS bool, cookies []*http.Cookie, body string) (findings []Finding, passed []string) {
	// --- HTTPS em si -------------------------------------------------
	if isHTTPS {
		passed = append(passed, "Site responde por HTTPS")
	} else {
		findings = append(findings, Finding{
			ID: "sem-https", Title: "Site sem HTTPS", Severity: SevCritica, Category: "transporte",
			Description: "Sem HTTPS, tudo que trafega (senha, cookie de sessão, dados do formulário) vai em texto puro e pode ser lido ou alterado por quem estiver no caminho da rede.",
			Fix:         "Instale um certificado (Let's Encrypt é grátis) e redirecione todo o HTTP pra HTTPS.",
		})
	}

	// --- HSTS --------------------------------------------------------
	if isHTTPS {
		hsts := h.Get("Strict-Transport-Security")
		switch {
		case hsts == "":
			findings = append(findings, Finding{
				ID: "hsts-ausente", Title: "HSTS ausente", Severity: SevAlta, Category: "cabecalhos",
				Description: "Sem HSTS, o navegador aceita voltar pro HTTP se alguém forçar (ataque de downgrade/SSL stripping), mesmo com certificado válido.",
				Fix:         "Strict-Transport-Security: max-age=31536000; includeSubDomains",
			})
		case hstsMaxAge(hsts) < 31536000:
			findings = append(findings, Finding{
				ID: "hsts-fraco", Title: "HSTS com max-age curto", Severity: SevMedia, Category: "cabecalhos",
				Description: "O HSTS existe, mas o max-age é menor que 1 ano, então a proteção expira rápido e o navegador volta a aceitar HTTP.",
				Evidence:    hsts,
				Fix:         "Strict-Transport-Security: max-age=31536000; includeSubDomains",
			})
		default:
			passed = append(passed, "HSTS presente com max-age de pelo menos 1 ano")
		}
	}

	// --- CSP ---------------------------------------------------------
	csp := h.Get("Content-Security-Policy")
	switch {
	case csp == "":
		findings = append(findings, Finding{
			ID: "csp-ausente", Title: "Content-Security-Policy (CSP) ausente", Severity: SevAlta, Category: "cabecalhos",
			Description: "Sem CSP, se um atacante injetar script na página (XSS), o navegador executa sem questionar. A CSP é a rede de proteção que limita de onde script/estilo pode vir.",
			Fix:         "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'  (ajuste pras fontes/CDNs que o site realmente usa)",
		})
	default:
		passed = append(passed, "CSP presente")
		if strings.Contains(csp, "'unsafe-inline'") || strings.Contains(csp, "'unsafe-eval'") {
			findings = append(findings, Finding{
				ID: "csp-fraca", Title: "CSP permite script inline/eval", Severity: SevMedia, Category: "cabecalhos",
				Description: "'unsafe-inline'/'unsafe-eval' afrouxam a CSP justamente onde ela mais protege: script injetado volta a poder rodar.",
				Evidence:    csp,
				Fix:         "Mova o script inline pra arquivo externo ou use nonce/hash na CSP, e remova 'unsafe-inline'/'unsafe-eval'.",
			})
		}
	}

	// --- Clickjacking: X-Frame-Options OU frame-ancestors na CSP -----
	xfo := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	switch {
	case xfo == "DENY" || xfo == "SAMEORIGIN":
		passed = append(passed, "Proteção contra clickjacking (X-Frame-Options)")
	case strings.Contains(csp, "frame-ancestors"):
		passed = append(passed, "Proteção contra clickjacking (frame-ancestors na CSP)")
	default:
		findings = append(findings, Finding{
			ID: "clickjacking", Title: "Sem proteção contra clickjacking", Severity: SevMedia, Category: "cabecalhos",
			Description: "Sem X-Frame-Options nem frame-ancestors, outro site pode embutir o seu num iframe invisível e enganar o usuário pra clicar onde não deve.",
			Fix:         "X-Frame-Options: SAMEORIGIN  (ou frame-ancestors 'self' na CSP)",
		})
	}

	// --- X-Content-Type-Options --------------------------------------
	if strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		passed = append(passed, "X-Content-Type-Options: nosniff")
	} else {
		findings = append(findings, Finding{
			ID: "nosniff-ausente", Title: "X-Content-Type-Options ausente ou diferente de nosniff", Severity: SevMedia, Category: "cabecalhos",
			Description: "Sem nosniff, o navegador pode \"adivinhar\" o tipo do arquivo e executar como script algo que era pra ser imagem/texto (MIME sniffing).",
			Evidence:    h.Get("X-Content-Type-Options"),
			Fix:         "X-Content-Type-Options: nosniff",
		})
	}

	// --- Referrer-Policy / Permissions-Policy (menores, mas contam) --
	if h.Get("Referrer-Policy") != "" {
		passed = append(passed, "Referrer-Policy presente")
	} else {
		findings = append(findings, Finding{
			ID: "referrer-ausente", Title: "Referrer-Policy ausente", Severity: SevBaixa, Category: "cabecalhos",
			Description: "Sem Referrer-Policy, a URL completa da página pode vazar pra sites externos quando o usuário clica num link (e URL às vezes carrega token/ID).",
			Fix:         "Referrer-Policy: strict-origin-when-cross-origin",
		})
	}
	if h.Get("Permissions-Policy") != "" {
		passed = append(passed, "Permissions-Policy presente")
	} else {
		findings = append(findings, Finding{
			ID: "permissions-ausente", Title: "Permissions-Policy ausente", Severity: SevBaixa, Category: "cabecalhos",
			Description: "Sem Permissions-Policy, qualquer iframe/script embutido pode pedir câmera, microfone e geolocalização em nome do site.",
			Fix:         "Permissions-Policy: camera=(), microphone=(), geolocation=()  (libere só o que o site usa)",
		})
	}

	// --- Tecnologia exposta ------------------------------------------
	if powered := h.Get("X-Powered-By"); powered != "" {
		findings = append(findings, Finding{
			ID: "x-powered-by", Title: "X-Powered-By expõe a tecnologia", Severity: SevBaixa, Category: "exposicao",
			Description: "Anunciar a stack e a versão facilita a vida de quem procura vulnerabilidade conhecida daquela versão exata.",
			Evidence:    powered,
			Fix:         "Remova o cabeçalho X-Powered-By (ex.: app.disable('x-powered-by') no Express, expose_php=Off no PHP).",
		})
	}
	if server := h.Get("Server"); server != "" && hasVersionNumber(server) {
		findings = append(findings, Finding{
			ID: "server-versao", Title: "Cabeçalho Server expõe versão", Severity: SevBaixa, Category: "exposicao",
			Description: "O Server anuncia nome e versão do servidor. Não é a falha em si, mas entrega de graça o mapa pra procurar falha conhecida.",
			Evidence:    server,
			Fix:         "Esconda a versão (ex.: server_tokens off; no Nginx, ServerTokens Prod no Apache).",
		})
	}

	// --- Cookies -------------------------------------------------------
	findings = append(findings, checkCookies(cookies, isHTTPS, &passed)...)

	// --- Conteúdo misto ------------------------------------------------
	if isHTTPS && mixedContentRe.MatchString(body) {
		findings = append(findings, Finding{
			ID: "conteudo-misto", Title: "Conteúdo misto (recurso HTTP dentro de página HTTPS)", Severity: SevMedia, Category: "transporte",
			Description: "A página é HTTPS mas carrega script/imagem por HTTP. Esse recurso pode ser alterado no caminho e quebra a garantia do HTTPS.",
			Fix:         "Troque os recursos http:// por https:// (ou URL relativa //) e considere upgrade-insecure-requests na CSP.",
		})
	}

	return findings, passed
}

var mixedContentRe = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']http://`)

func hasVersionNumber(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

// hstsMaxAge extrai o max-age de um cabeçalho HSTS; -1 se não achar.
func hstsMaxAge(hsts string) int64 {
	for _, part := range strings.Split(hsts, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "max-age=") {
			n, err := strconv.ParseInt(strings.TrimSpace(part[len("max-age="):]), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	return -1
}

func checkCookies(cookies []*http.Cookie, isHTTPS bool, passed *[]string) []Finding {
	if len(cookies) == 0 {
		return nil
	}
	var findings []Finding
	allSecure, allHTTPOnly, allSameSite := true, true, true
	for _, c := range cookies {
		if isHTTPS && !c.Secure {
			allSecure = false
			findings = append(findings, Finding{
				ID: "cookie-sem-secure", Title: fmt.Sprintf("Cookie %q sem flag Secure", c.Name), Severity: SevAlta, Category: "cookies",
				Description: "Cookie sem Secure pode trafegar por HTTP puro numa requisição qualquer e ser capturado, mesmo o site sendo HTTPS.",
				Fix:         "Set-Cookie: " + c.Name + "=...; Secure; HttpOnly; SameSite=Lax",
			})
		}
		if !c.HttpOnly {
			allHTTPOnly = false
			findings = append(findings, Finding{
				ID: "cookie-sem-httponly", Title: fmt.Sprintf("Cookie %q sem flag HttpOnly", c.Name), Severity: SevMedia, Category: "cookies",
				Description: "Sem HttpOnly, qualquer script na página (inclusive um XSS) lê o cookie. Em cookie de sessão, isso é roubo de sessão.",
				Fix:         "Set-Cookie: " + c.Name + "=...; Secure; HttpOnly; SameSite=Lax",
			})
		}
		// Sem SameSite explícito o valor vem DefaultMode (parse de
		// Set-Cookie) ou zero (cookie montado na mão); só Lax/Strict/None
		// contam como decisão tomada.
		if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode && c.SameSite != http.SameSiteNoneMode {
			allSameSite = false
			findings = append(findings, Finding{
				ID: "cookie-sem-samesite", Title: fmt.Sprintf("Cookie %q sem SameSite", c.Name), Severity: SevBaixa, Category: "cookies",
				Description: "Sem SameSite explícito, o cookie pode acompanhar requisição vinda de outro site, que é a base do CSRF.",
				Fix:         "Set-Cookie: " + c.Name + "=...; Secure; HttpOnly; SameSite=Lax",
			})
		}
	}
	if isHTTPS && allSecure && allHTTPOnly && allSameSite {
		*passed = append(*passed, fmt.Sprintf("Cookies com Secure + HttpOnly + SameSite (%d cookie(s))", len(cookies)))
	}
	return findings
}

// CheckTLS avalia o certificado já coletado. now é injetado pra teste
// conseguir simular "certificado vencendo" sem depender do relógio real.
func CheckTLS(info *TLSInfo, now time.Time) (findings []Finding, passed []string) {
	if info == nil {
		return nil, nil
	}
	switch {
	case now.After(info.NotAfter):
		findings = append(findings, Finding{
			ID: "cert-vencido", Title: "Certificado TLS vencido", Severity: SevCritica, Category: "tls",
			Description: "Certificado vencido faz o navegador mostrar tela de erro e treina o usuário a clicar em \"continuar mesmo assim\" — exatamente o hábito que um ataque quer.",
			Evidence:    "venceu em " + info.NotAfter.Format("02/01/2006"),
			Fix:         "Renove o certificado e automatize a renovação (certbot/ACME com timer).",
		})
	case info.DaysLeft < 7:
		findings = append(findings, Finding{
			ID: "cert-vencendo", Title: "Certificado TLS vence em menos de 7 dias", Severity: SevAlta, Category: "tls",
			Description: "Tá em cima da hora: se a renovação falhar, o site sai do ar pros navegadores.",
			Evidence:    fmt.Sprintf("%d dia(s) restantes, vence em %s", info.DaysLeft, info.NotAfter.Format("02/01/2006")),
			Fix:         "Renove agora e automatize (certbot/ACME).",
		})
	case info.DaysLeft < 30:
		findings = append(findings, Finding{
			ID: "cert-vencendo-30", Title: "Certificado TLS vence em menos de 30 dias", Severity: SevMedia, Category: "tls",
			Description: "Ainda dá tempo, mas certificado não se renova sozinho se ninguém automatizou.",
			Evidence:    fmt.Sprintf("%d dias restantes, vence em %s", info.DaysLeft, info.NotAfter.Format("02/01/2006")),
			Fix:         "Confira a renovação automática (certbot/ACME).",
		})
	default:
		passed = append(passed, fmt.Sprintf("Certificado válido por mais %d dias (emissor: %s)", info.DaysLeft, info.Issuer))
	}

	if !info.Verified {
		findings = append(findings, Finding{
			ID: "cert-nao-confiavel", Title: "Certificado não confiável (cadeia não verificou)", Severity: SevAlta, Category: "tls",
			Description: "O certificado apresentado não fecha a cadeia até uma autoridade confiável pro nome acessado: pode ser autoassinado, pra outro domínio ou incompleto.",
			Evidence:    "emissor: " + info.Issuer,
			Fix:         "Instale a cadeia completa (fullchain) de uma CA pública pro domínio certo.",
		})
	}

	if info.Version == "TLS 1.0" || info.Version == "TLS 1.1" || info.Version == "SSL 3.0" {
		findings = append(findings, Finding{
			ID: "tls-antigo", Title: "Versão antiga de TLS negociada (" + info.Version + ")", Severity: SevAlta, Category: "tls",
			Description: "TLS 1.0/1.1 são obsoletos e têm ataques conhecidos; navegador moderno já nem aceita direito.",
			Evidence:    info.Version,
			Fix:         "Aceite só TLS 1.2 e 1.3 no servidor.",
		})
	} else if info.Version != "" {
		passed = append(passed, "TLS moderno negociado ("+info.Version+")")
	}
	return findings, passed
}

// CheckPorts transforma portas abertas em achados. Porta de banco/RDP/
// Telnet aberta pra internet é problema; 80/443 abertas são o esperado
// num site e entram só como informação.
func CheckPorts(ports []PortResult) (findings []Finding, passed []string) {
	risky := map[int]struct {
		sev Severity
		why string
		fix string
	}{
		21:    {SevMedia, "FTP transmite usuário, senha e arquivo em texto puro.", "Feche o FTP e use SFTP/SCP."},
		23:    {SevAlta, "Telnet é texto puro total, inclusive a senha. Não tem uso legítimo exposto hoje.", "Feche o Telnet e use SSH."},
		3306:  {SevAlta, "MySQL exposto pra internet é alvo direto de força bruta e exploração.", "Banco só escuta na rede interna/localhost; acesso externo via VPN ou túnel SSH."},
		5432:  {SevAlta, "PostgreSQL exposto pra internet é alvo direto de força bruta e exploração.", "Banco só escuta na rede interna/localhost; acesso externo via VPN ou túnel SSH."},
		6379:  {SevAlta, "Redis exposto costuma nem ter senha e vira porta de entrada pro servidor.", "Redis só em localhost/rede interna, com senha."},
		27017: {SevAlta, "MongoDB exposto é clássico de vazamento: muita instância sobe sem autenticação.", "Mongo só em rede interna, com autenticação ligada."},
		3389:  {SevAlta, "RDP exposto é um dos vetores mais usados pra invasão e ransomware.", "RDP atrás de VPN/gateway, nunca direto pra internet."},
		22:    {SevInfo, "SSH aberto é comum e pode ser legítimo; o risco é senha fraca/sem MFA.", "Prefira chave SSH, desative login por senha e limite por IP se der."},
		25:    {SevInfo, "SMTP aberto pode ser legítimo (servidor de e-mail) ou relay mal configurado.", "Confirme que não é open relay e que o servidor de e-mail é intencional."},
	}
	open := 0
	for _, p := range ports {
		if !p.Open {
			continue
		}
		open++
		if r, ok := risky[p.Port]; ok {
			findings = append(findings, Finding{
				ID: fmt.Sprintf("porta-%d", p.Port), Title: fmt.Sprintf("Porta %d (%s) aberta", p.Port, p.Service),
				Severity: r.sev, Category: "portas", Description: r.why,
				Evidence: fmt.Sprintf("conexão TCP aceita na porta %d", p.Port), Fix: r.fix,
			})
		}
	}
	if len(ports) > 0 && open == 0 {
		passed = append(passed, "Nenhuma porta comum aberta respondeu")
	}
	return findings, passed
}
