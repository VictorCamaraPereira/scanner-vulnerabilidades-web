package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryGeraIDUnicoECriaDiretorio(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "pasta", "hist.json")
	h := &History{Path: path}
	at := time.Date(2026, 12, 18, 4, 3, 0, 0, time.UTC)
	ids := map[string]bool{}
	for i := 0; i < 5; i++ {
		r := &Report{Host: "exemplo.com", ScannedAt: at, Score: 50 + i}
		if err := h.Append(r); err != nil {
			t.Fatal(err)
		}
		if r.ID == "" {
			t.Fatal("Append não gerou ID")
		}
		if !strings.HasPrefix(r.ID, "20261218-040300-") {
			t.Errorf("ID %q fora do formato esperado", r.ID)
		}
		if ids[r.ID] {
			t.Errorf("ID repetido: %s", r.ID)
		}
		ids[r.ID] = true
	}
	got, err := h.Load()
	if err != nil || len(got) != 5 {
		t.Fatalf("Load = %d entradas, err %v", len(got), err)
	}
	// Gravação atômica não deixa temporário pra trás.
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("sobrou arquivo temporário: %s", e.Name())
		}
	}
}

func TestHistoryArquivoCorrompidoDaErroSemApagar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hist.json")
	if err := os.WriteFile(path, []byte("{isso nao e json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &History{Path: path}
	if _, err := h.Load(); err == nil {
		t.Fatal("Load de JSON corrompido devia dar erro")
	}
	if err := h.Append(&Report{Host: "exemplo.com"}); err == nil {
		t.Fatal("Append sobre histórico corrompido devia dar erro, não sobrescrever")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "{isso nao e json" {
		t.Errorf("arquivo corrompido foi alterado: %q", data)
	}
}

func TestHistoryAntigoSemIDCarrega(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hist.json")
	legado := `[{"url":"https://exemplo.com","url_final":"https://exemplo.com","host":"exemplo.com","analisado_em":"2026-12-17T10:00:00Z","status_http":200,"nota_0_100":70,"nota_a_f":"C","achados":[],"checagens_ok":[],"duracao_ms":5}]`
	if err := os.WriteFile(path, []byte(legado), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := (&History{Path: path}).Load()
	if err != nil || len(got) != 1 || got[0].Score != 70 {
		t.Fatalf("histórico legado não carregou: %+v, %v", got, err)
	}
}

func TestFindReportEForHostEPreviousFor(t *testing.T) {
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	reports := []Report{
		{ID: "20261218-100000-aaaa1111", Host: "Exemplo.com", ScannedAt: base, Score: 90},
		{ID: "20261218-090000-bbbb2222", Host: "outro.com", ScannedAt: base.Add(-time.Hour), Score: 40},
		{ID: "20261217-100000-cccc3333", Host: "exemplo.com", ScannedAt: base.Add(-24 * time.Hour), Score: 60},
	}
	if got := ForHost(reports, "EXEMPLO.COM"); len(got) != 2 {
		t.Errorf("ForHost = %d, queria 2", len(got))
	}
	if got := ForHost(reports, ""); len(got) != 3 {
		t.Errorf("ForHost vazio = %d, queria tudo", len(got))
	}
	byPos, err := FindReport(reports, "2")
	if err != nil || byPos.Host != "outro.com" {
		t.Errorf("FindReport posição 2 = %+v, %v", byPos, err)
	}
	byPrefix, err := FindReport(reports, "20261217")
	if err != nil || byPrefix.Score != 60 {
		t.Errorf("FindReport prefixo = %+v, %v", byPrefix, err)
	}
	if _, err := FindReport(reports, "20261218"); err == nil {
		t.Error("prefixo ambíguo devia dar erro")
	}
	if _, err := FindReport(reports, "99"); err == nil {
		t.Error("posição fora do histórico devia dar erro")
	}
	if _, err := FindReport(reports, "nao-existe"); err == nil {
		t.Error("ID inexistente devia dar erro")
	}
	// Anterior do mesmo host pula o outro.com do meio.
	prev := PreviousFor(reports, &reports[0])
	if prev == nil || prev.Score != 60 {
		t.Errorf("PreviousFor = %+v, queria a de 60", prev)
	}
	// Análise do meio/fim sem anterior do mesmo host = nil.
	if prev := PreviousFor(reports, &reports[2]); prev != nil {
		t.Errorf("PreviousFor da mais antiga = %+v, queria nil", prev)
	}
	// Relatório novo (fora do histórico) compara com a mais recente do host.
	novo := &Report{Host: "exemplo.com", ScannedAt: base.Add(time.Hour), Score: 95}
	if prev := PreviousFor(reports, novo); prev == nil || prev.Score != 90 {
		t.Errorf("PreviousFor de relatório novo = %+v, queria a de 90", prev)
	}
}
