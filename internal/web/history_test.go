package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scanner/internal/scanner"
)

// seedHistory grava duas análises do mesmo host (antiga nota D, nova B).
func seedHistory(t *testing.T, srv *Server) {
	t.Helper()
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	antiga := &scanner.Report{
		URL: "https://exemplo.com", FinalURL: "https://exemplo.com", Host: "exemplo.com",
		ScannedAt: base.Add(-24 * time.Hour), StatusCode: 200, Score: 57, Grade: "D",
		Findings: []scanner.Finding{{ID: "hsts-ausente", Title: "HSTS ausente",
			Severity: scanner.SevAlta, Category: "cabecalhos", Fix: "Strict-Transport-Security: max-age=31536000"}},
	}
	nova := &scanner.Report{
		URL: "https://exemplo.com", FinalURL: "https://exemplo.com", Host: "exemplo.com",
		ScannedAt: base, StatusCode: 200, Score: 85, Grade: "B",
		Passed: []string{"HSTS presente"},
	}
	if err := srv.History.Append(antiga); err != nil {
		t.Fatal(err)
	}
	if err := srv.History.Append(nova); err != nil {
		t.Fatal(err)
	}
}

func TestIndexMostraHistoricoComLinksEComparacao(t *testing.T) {
	srv, _ := newTestServer(t)
	seedHistory(t, srv)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"Histórico recente", "B (85/100)", "▲ +28",
		"/relatorio.html?i=1", "/relatorio.pdf?i=1",
		"/comparar?a=2&amp;b=1"} {
		if !strings.Contains(body, want) {
			t.Errorf("índice sem %q", want)
		}
	}
}

func TestCompararERelatoriosDoHistorico(t *testing.T) {
	srv, _ := newTestServer(t)
	seedHistory(t, srv)
	handler := srv.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/comparar?a=2&b=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /comparar = %d: %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"Comparação com a análise anterior", "&#43;28 pontos — melhorou", "HSTS ausente"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("/comparar sem %q", want)
		}
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/comparar?a=2&b=1&format=json", nil))
	if !strings.Contains(rec.Body.String(), `"nota_delta":28`) ||
		!strings.Contains(rec.Body.String(), `"veredito":"melhorou"`) {
		t.Errorf("/comparar JSON inesperado: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/relatorio.pdf?i=1", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" ||
		!strings.HasPrefix(rec.Body.String(), "%PDF-") {
		t.Errorf("/relatorio.pdf = %d, tipo %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "scanner-exemplo.com.pdf") {
		t.Errorf("Content-Disposition = %q", rec.Header().Get("Content-Disposition"))
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/relatorio.html?i=99", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("/relatorio.html?i=99 = %d, queria 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/comparar?a=x&b=1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("/comparar com seletor inválido = %d, queria 400", rec.Code)
	}
}
