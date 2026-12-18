package scanner

import (
	"net/http"
	"testing"
	"time"
)

func findByID(findings []Finding, id string) *Finding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

func goodHeaders() http.Header {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=()")
	return h
}

func TestGrade(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{{100, "A"}, {90, "A"}, {89, "B"}, {80, "B"}, {79, "C"}, {65, "C"}, {64, "D"}, {50, "D"}, {49, "E"}, {35, "E"}, {34, "F"}, {0, "F"}}
	for _, c := range cases {
		if got := Grade(c.score); got != c.want {
			t.Errorf("Grade(%d) = %s, queria %s", c.score, got, c.want)
		}
	}
}

func TestScoreDescontaPorSeveridade(t *testing.T) {
	findings := []Finding{
		{Severity: SevCritica}, // -25
		{Severity: SevAlta},    // -15
		{Severity: SevMedia},   // -8
		{Severity: SevBaixa},   // -3
		{Severity: SevInfo},    // -0
	}
	score, grade := Score(findings)
	if score != 49 || grade != "E" {
		t.Errorf("Score = %d/%s, queria 49/E", score, grade)
	}
	// Nunca abaixo de zero.
	muitos := make([]Finding, 10)
	for i := range muitos {
		muitos[i] = Finding{Severity: SevCritica}
	}
	if score, _ := Score(muitos); score != 0 {
		t.Errorf("Score com 10 críticos = %d, queria 0", score)
	}
	if score, grade := Score(nil); score != 100 || grade != "A" {
		t.Errorf("Score sem achados = %d/%s, queria 100/A", score, grade)
	}
}

func TestCheckHeadersSiteBom(t *testing.T) {
	findings, passed := CheckHeaders(goodHeaders(), true, nil, "<html></html>")
	if len(findings) != 0 {
		t.Errorf("site com todos os cabeçalhos gerou achados: %+v", findings)
	}
	if len(passed) < 5 {
		t.Errorf("esperava várias checagens OK, veio %v", passed)
	}
}

func TestCheckHeadersSitePelado(t *testing.T) {
	findings, _ := CheckHeaders(http.Header{}, true, nil, "")
	for _, id := range []string{"hsts-ausente", "csp-ausente", "clickjacking", "nosniff-ausente", "referrer-ausente", "permissions-ausente"} {
		if findByID(findings, id) == nil {
			t.Errorf("faltou achado %s em %+v", id, findings)
		}
	}
}

func TestCheckHeadersSemHTTPS(t *testing.T) {
	findings, _ := CheckHeaders(goodHeaders(), false, nil, "")
	f := findByID(findings, "sem-https")
	if f == nil || f.Severity != SevCritica {
		t.Errorf("sem HTTPS tinha que ser crítico, veio %+v", f)
	}
	// HSTS não é cobrado em HTTP (navegador ignora HSTS vindo de HTTP).
	if findByID(findings, "hsts-ausente") != nil {
		t.Error("não devia cobrar HSTS em resposta HTTP")
	}
}

func TestCheckHeadersHSTSFraco(t *testing.T) {
	h := goodHeaders()
	h.Set("Strict-Transport-Security", "max-age=3600")
	findings, _ := CheckHeaders(h, true, nil, "")
	if findByID(findings, "hsts-fraco") == nil {
		t.Errorf("max-age=3600 tinha que gerar hsts-fraco: %+v", findings)
	}
}

func TestCheckHeadersCSPFracaEFrameAncestors(t *testing.T) {
	h := goodHeaders()
	h.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
	findings, passed := CheckHeaders(h, true, nil, "")
	if findByID(findings, "csp-fraca") == nil {
		t.Error("unsafe-inline tinha que gerar csp-fraca")
	}
	// frame-ancestors cobre clickjacking mesmo sem X-Frame-Options.
	if findByID(findings, "clickjacking") != nil {
		t.Error("frame-ancestors devia satisfazer a checagem de clickjacking")
	}
	_ = passed
}

func TestCheckHeadersExposicao(t *testing.T) {
	h := goodHeaders()
	h.Set("X-Powered-By", "PHP/8.1.2")
	h.Set("Server", "nginx/1.24.0")
	findings, _ := CheckHeaders(h, true, nil, "")
	if findByID(findings, "x-powered-by") == nil || findByID(findings, "server-versao") == nil {
		t.Errorf("exposição de versão não detectada: %+v", findings)
	}
	// Server sem versão não é achado.
	h.Set("Server", "cloudflare")
	h.Del("X-Powered-By")
	findings, _ = CheckHeaders(h, true, nil, "")
	if findByID(findings, "server-versao") != nil {
		t.Error("Server sem número de versão não devia ser achado")
	}
}

func TestCheckCookies(t *testing.T) {
	inseguro := &http.Cookie{Name: "sessao", Value: "x"}
	findings, _ := CheckHeaders(goodHeaders(), true, []*http.Cookie{inseguro}, "")
	for _, id := range []string{"cookie-sem-secure", "cookie-sem-httponly", "cookie-sem-samesite"} {
		if findByID(findings, id) == nil {
			t.Errorf("cookie pelado: faltou %s", id)
		}
	}
	seguro := &http.Cookie{Name: "sessao", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	findings, passed := CheckHeaders(goodHeaders(), true, []*http.Cookie{seguro}, "")
	if len(findings) != 0 {
		t.Errorf("cookie seguro gerou achado: %+v", findings)
	}
	achou := false
	for _, p := range passed {
		if len(p) > 7 && p[:7] == "Cookies" {
			achou = true
		}
	}
	if !achou {
		t.Errorf("cookie seguro devia entrar nas checagens OK: %v", passed)
	}
}

func TestConteudoMisto(t *testing.T) {
	body := `<script src="http://cdn.exemplo.com/app.js"></script>`
	findings, _ := CheckHeaders(goodHeaders(), true, nil, body)
	if findByID(findings, "conteudo-misto") == nil {
		t.Error("script http dentro de página https tinha que ser conteúdo misto")
	}
	// Em página HTTP não existe "misto".
	findings, _ = CheckHeaders(goodHeaders(), false, nil, body)
	if findByID(findings, "conteudo-misto") != nil {
		t.Error("conteúdo misto só faz sentido em página HTTPS")
	}
}

func TestCheckTLS(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	base := TLSInfo{Version: "TLS 1.3", Issuer: "CA Teste", Verified: true}

	vencido := base
	vencido.NotAfter = now.Add(-24 * time.Hour)
	vencido.DaysLeft = -1
	findings, _ := CheckTLS(&vencido, now)
	if f := findByID(findings, "cert-vencido"); f == nil || f.Severity != SevCritica {
		t.Errorf("cert vencido tinha que ser crítico: %+v", findings)
	}

	vencendo := base
	vencendo.NotAfter = now.Add(10 * 24 * time.Hour)
	vencendo.DaysLeft = 10
	findings, _ = CheckTLS(&vencendo, now)
	if findByID(findings, "cert-vencendo-30") == nil {
		t.Errorf("10 dias tinha que gerar cert-vencendo-30: %+v", findings)
	}

	naoConfiavel := base
	naoConfiavel.NotAfter = now.Add(90 * 24 * time.Hour)
	naoConfiavel.DaysLeft = 90
	naoConfiavel.Verified = false
	findings, _ = CheckTLS(&naoConfiavel, now)
	if findByID(findings, "cert-nao-confiavel") == nil {
		t.Errorf("cadeia não verificada tinha que ser achado: %+v", findings)
	}

	antigo := base
	antigo.Version = "TLS 1.0"
	antigo.NotAfter = now.Add(90 * 24 * time.Hour)
	antigo.DaysLeft = 90
	findings, _ = CheckTLS(&antigo, now)
	if findByID(findings, "tls-antigo") == nil {
		t.Errorf("TLS 1.0 tinha que ser achado: %+v", findings)
	}

	bom := base
	bom.NotAfter = now.Add(90 * 24 * time.Hour)
	bom.DaysLeft = 90
	findings, passed := CheckTLS(&bom, now)
	if len(findings) != 0 || len(passed) != 2 {
		t.Errorf("cert bom: findings=%+v passed=%v", findings, passed)
	}
}

func TestCheckPorts(t *testing.T) {
	ports := []PortResult{
		{Port: 443, Service: "HTTPS", Open: true},
		{Port: 3306, Service: "MySQL", Open: true},
		{Port: 23, Service: "Telnet", Open: true},
		{Port: 22, Service: "SSH", Open: true},
		{Port: 5432, Service: "PostgreSQL", Open: false},
	}
	findings, _ := CheckPorts(ports)
	if f := findByID(findings, "porta-3306"); f == nil || f.Severity != SevAlta {
		t.Errorf("MySQL aberto tinha que ser alta: %+v", findings)
	}
	if f := findByID(findings, "porta-23"); f == nil || f.Severity != SevAlta {
		t.Errorf("Telnet aberto tinha que ser alta: %+v", findings)
	}
	if f := findByID(findings, "porta-22"); f == nil || f.Severity != SevInfo {
		t.Errorf("SSH aberto é info, não punição: %+v", findings)
	}
	if findByID(findings, "porta-443") != nil || findByID(findings, "porta-5432") != nil {
		t.Error("443 aberta é esperado; 5432 fechada não é achado")
	}
	_, passed := CheckPorts([]PortResult{{Port: 80, Open: false}})
	if len(passed) != 1 {
		t.Errorf("nenhuma porta aberta devia passar: %v", passed)
	}
}

func TestNormalizeURL(t *testing.T) {
	ok := map[string]string{
		"exemplo.com.br":         "https://exemplo.com.br",
		"  https://site.com/x  ": "https://site.com/x",
		"http://site.com":        "http://site.com",
		"localhost:8080":         "https://localhost:8080",
	}
	for in, want := range ok {
		got, err := NormalizeURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; queria %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "ftp://site.com", "https://", "://quebrado"} {
		if _, err := NormalizeURL(in); err == nil {
			t.Errorf("NormalizeURL(%q) devia dar erro", in)
		}
	}
}
