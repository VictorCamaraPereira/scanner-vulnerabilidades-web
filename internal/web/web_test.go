package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"scanner/internal/scanner"
)

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	// Site-alvo local (o "site do próprio usuário" do teste).
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>meu site</html>")
	}))
	t.Cleanup(target.Close)
	srv := &Server{
		History:      &scanner.History{Path: filepath.Join(t.TempDir(), "hist.json")},
		AllowPrivate: true, // alvo é loopback de teste
	}
	return srv, target
}

func TestIndexMostraFormularioEAviso(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Scanner de Vulnerabilidades", "Uso autorizado apenas", `name="url"`} {
		if !strings.Contains(body, want) {
			t.Errorf("página inicial sem %q", want)
		}
	}
	// A ferramenta dá o exemplo nos próprios cabeçalhos.
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("faltou nosniff na própria página")
	}
}

func TestScanSemAutorizacaoBloqueia(t *testing.T) {
	srv, target := newTestServer(t)
	form := url.Values{"url": {target.URL}} // sem o checkbox
	req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST /scan sem autorização = %d, queria 400", rec.Code)
	}
}

func TestScanAutorizadoGeraRelatorioEHistorico(t *testing.T) {
	srv, target := newTestServer(t)
	form := url.Values{"url": {target.URL}, "autorizado": {"sim"}}
	req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /scan = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Resultado") {
		t.Error("resposta sem o resultado da análise")
	}
	hist, err := srv.History.Load()
	if err != nil || len(hist) != 1 {
		t.Errorf("histórico = %v entradas, err=%v; queria 1", len(hist), err)
	}
}

func TestScanJSON(t *testing.T) {
	srv, target := newTestServer(t)
	form := url.Values{"url": {target.URL}, "autorizado": {"sim"}}
	req := httptest.NewRequest(http.MethodPost, "/scan?format=json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"nota_a_f"`) {
		t.Errorf("JSON inesperado: %d %s", rec.Code, rec.Body.String())
	}
}
