package scanner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Testes de integração usam servidor local de teste (httptest) — nenhum
// scan em site de terceiro pra rodar a suíte, tá ligado?

func TestScanServidorInseguro(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		http.SetCookie(w, &http.Cookie{Name: "sessao", Value: "abc"})
		fmt.Fprint(w, "<html>oi</html>")
	}))
	defer srv.Close()

	opts := DefaultOptions()
	opts.CheckPorts = false
	report, err := Scan(context.Background(), srv.URL, opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.StatusCode != 200 {
		t.Errorf("status = %d, queria 200", report.StatusCode)
	}
	// HTTP puro + sem cabeçalho nenhum: nota tem que ser baixa.
	if report.Score >= 65 {
		t.Errorf("servidor pelado tirou %d (%s), era pra ser nota baixa", report.Score, report.Grade)
	}
	if findByID(report.Findings, "sem-https") == nil {
		t.Error("faltou achado sem-https")
	}
	if findByID(report.Findings, "x-powered-by") == nil {
		t.Error("faltou achado x-powered-by")
	}
	// Ordenado do pior pro menos pior.
	if len(report.Findings) > 1 && report.Findings[0].Severity != SevCritica {
		t.Errorf("primeiro achado devia ser o crítico, veio %s", report.Findings[0].Severity)
	}
}

func TestScanServidorComCabecalhosBons(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, vs := range goodHeaders() {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		fmt.Fprint(w, "<html>oi</html>")
	}))
	defer srv.Close()

	opts := DefaultOptions()
	opts.CheckPorts = false
	report, err := Scan(context.Background(), srv.URL, opts)
	if err != nil {
		t.Fatal(err)
	}
	// O certificado do httptest é autoassinado: o scanner tem que
	// reportar "não confiável" em vez de abortar a análise.
	if report.TLS == nil {
		t.Fatal("TLS devia ter sido inspecionado")
	}
	if findByID(report.Findings, "cert-nao-confiavel") == nil {
		t.Errorf("cert autoassinado tinha que virar achado: %+v", report.Findings)
	}
	if findByID(report.Findings, "hsts-ausente") != nil || findByID(report.Findings, "csp-ausente") != nil {
		t.Errorf("cabeçalhos bons não deviam gerar achado: %+v", report.Findings)
	}
}

func TestScanBloqueiaRedeInternaQuandoDesligado(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	opts := DefaultOptions()
	opts.AllowPrivate = false // modo servidor web
	opts.CheckPorts = false
	if _, err := Scan(context.Background(), srv.URL, opts); err == nil {
		t.Error("loopback tinha que ser bloqueado com AllowPrivate=false")
	} else if !strings.Contains(err.Error(), "rede interna") {
		t.Errorf("erro inesperado: %v", err)
	}
}

func TestScanPortsDetectaPortaAberta(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// Pega uma porta fechada: abre e fecha um listener.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()

	results := ScanPorts(context.Background(), "127.0.0.1", []int{openPort, closedPort}, 500*time.Millisecond)
	byPort := map[int]bool{}
	for _, r := range results {
		byPort[r.Port] = r.Open
	}
	if !byPort[openPort] {
		t.Errorf("porta %d estava escutando, devia constar aberta", openPort)
	}
	if byPort[closedPort] {
		t.Errorf("porta %d estava fechada, devia constar fechada", closedPort)
	}
}

func TestHistoryAppendLoadECorte(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hist.json")
	h := &History{Path: path}

	// Arquivo inexistente = histórico vazio, sem erro.
	if got, err := h.Load(); err != nil || got != nil {
		t.Errorf("Load sem arquivo = %v, %v", got, err)
	}
	for i := 0; i < maxHistoryEntries+5; i++ {
		if err := h.Append(&Report{Host: fmt.Sprintf("site%d.com", i), Score: i}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := h.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxHistoryEntries {
		t.Errorf("histórico com %d entradas, queria corte em %d", len(got), maxHistoryEntries)
	}
	// Mais recente primeiro.
	if got[0].Host != fmt.Sprintf("site%d.com", maxHistoryEntries+4) {
		t.Errorf("topo do histórico = %s", got[0].Host)
	}
	// Permissão restrita no arquivo.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissão do histórico = %o, queria 600", perm)
	}
}

func TestRenderTextEHTML(t *testing.T) {
	report := &Report{
		URL: "https://exemplo.com", FinalURL: "https://exemplo.com", Host: "exemplo.com",
		ScannedAt: time.Now(), StatusCode: 200, Score: 72, Grade: "C",
		Findings: []Finding{{
			ID: "x", Title: "<script>alert(1)</script>", Severity: SevAlta, Category: "teste",
			Description: "desc", Evidence: "<b>evidencia</b>", Fix: "corrige assim",
		}},
		Passed: []string{"HTTPS ok"},
		Ports:  []PortResult{{Port: 443, Service: "HTTPS", Open: true}},
	}
	text := RenderText(report)
	for _, want := range []string{"NOTA: C", "72/100", "corrige assim", "443"} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderText sem %q:\n%s", want, text)
		}
	}
	html, err := RenderHTML(report)
	if err != nil {
		t.Fatal(err)
	}
	// O que veio do "site analisado" tem que sair escapado, nunca como
	// script executável no relatório.
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Error("RenderHTML não escapou o título do achado (XSS no relatório!)")
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Error("RenderHTML devia conter o título escapado")
	}
}
