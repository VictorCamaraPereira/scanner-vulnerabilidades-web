package scanner

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sampleReport() *Report {
	return &Report{
		ID: "20261218-040300-abcd1234", URL: "https://exemplo.com",
		FinalURL: "https://exemplo.com", Host: "exemplo.com",
		ScannedAt:  time.Date(2026, 12, 18, 4, 3, 0, 0, time.UTC),
		StatusCode: 200, Score: 72, Grade: "C", DurationMS: 123,
		Findings: []Finding{
			{ID: "csp-ausente", Title: "Content-Security-Policy (CSP) ausente",
				Severity: SevAlta, Category: "cabecalhos",
				Description: "Sem CSP, um XSS injeta script à vontade (perigoso!).",
				Evidence:    "cabeçalho não veio na resposta",
				Fix:         "Content-Security-Policy: default-src 'self'"},
			{ID: "referrer-ausente", Title: "Referrer-Policy ausente",
				Severity: SevBaixa, Category: "cabecalhos",
				Description: "Vaza a URL de origem pra terceiros.",
				Fix:         "Referrer-Policy: no-referrer"},
		},
		Passed: []string{"HTTPS ok", "HSTS presente"},
		Ports:  []PortResult{{Port: 443, Service: "HTTPS", Open: true}, {Port: 22, Service: "SSH", Open: false}},
		TLS: &TLSInfo{Version: "TLS 1.3", Issuer: "Let's Encrypt", DaysLeft: 60, Verified: true,
			NotAfter: time.Date(2027, 2, 16, 0, 0, 0, 0, time.UTC)},
	}
}

// checkPDFStructure valida o básico do formato: cabeçalho, EOF e que cada
// offset da xref aponta de verdade pro começo do objeto correspondente.
// É o que um leitor de PDF usa pra abrir o arquivo — se isso quebra, o
// PDF não abre, simples assim.
func checkPDFStructure(t *testing.T, pdf []byte) {
	t.Helper()
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) {
		t.Fatal("PDF não começa com %PDF-1.4")
	}
	if !bytes.Contains(pdf, []byte("%%EOF")) {
		t.Fatal("PDF sem marcador de fim (EOF)")
	}
	xrefIdx := bytes.LastIndex(pdf, []byte("\nxref\n"))
	if xrefIdx < 0 {
		t.Fatal("PDF sem xref")
	}
	lines := strings.Split(string(pdf[xrefIdx+1:]), "\n")
	// lines[0]="xref", lines[1]="0 N", depois N entradas de 20 bytes.
	parts := strings.Fields(lines[1])
	n, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("xref ilegível: %q", lines[1])
	}
	for i := 1; i < n; i++ {
		entry := lines[2+i]
		offset, err := strconv.Atoi(strings.Fields(entry)[0])
		if err != nil {
			t.Fatalf("entrada xref %d ilegível: %q", i, entry)
		}
		want := fmt.Sprintf("%d 0 obj", i)
		if !bytes.HasPrefix(pdf[offset:], []byte(want)) {
			t.Errorf("xref do objeto %d aponta pra %q, queria %q",
				i, pdf[offset:min(offset+12, len(pdf))], want)
		}
	}
	// startxref tem que apontar pro "xref".
	sx := bytes.LastIndex(pdf, []byte("startxref\n"))
	declared, err := strconv.Atoi(strings.Fields(string(pdf[sx+len("startxref\n"):]))[0])
	if err != nil || declared != xrefIdx+1 {
		t.Errorf("startxref = %d (err %v), xref de verdade em %d", declared, err, xrefIdx+1)
	}
}

func TestRenderPDFEstruturaEConteudo(t *testing.T) {
	r := sampleReport()
	oldR := &Report{Host: "exemplo.com", Score: 57, Grade: "D",
		ScannedAt: r.ScannedAt.Add(-24 * time.Hour),
		Findings:  []Finding{finding("hsts-ausente", "HSTS ausente", SevAlta)}}
	pdf := RenderPDF(r, CompareReports(oldR, r))
	checkPDFStructure(t, pdf)
	// O texto do PDF é WinAnsi/Latin-1, então a busca converte pra lá.
	for _, want := range []string{"NOTA: C \\(72/100\\)", "exemplo.com",
		"Severidade ALTA", "Severidade BAIXA", "Comparação com a análise anterior",
		"[resolvido] HSTS ausente", "página 1 de 1"} {
		if !bytes.Contains(pdf, latin1(want)) {
			t.Errorf("PDF sem %q", want)
		}
	}
	// Parênteses do texto têm que sair escapados, senão quebram a string.
	if !bytes.Contains(pdf, []byte(`\(CSP\)`)) {
		t.Error("PDF não escapou parênteses do título do achado")
	}
}

func TestRenderPDFVariasPaginas(t *testing.T) {
	r := sampleReport()
	for i := 0; i < 40; i++ {
		r.Findings = append(r.Findings, Finding{
			ID: fmt.Sprintf("achado-%d", i), Title: fmt.Sprintf("Achado número %d com título bem comprido pra forçar quebra de linha no relatório", i),
			Severity: SevMedia, Category: "teste",
			Description: strings.Repeat("Descrição detalhada do problema e por que ele importa. ", 4),
			Fix:         "Corrija assim, com esta configuração de exemplo bem explicada.",
		})
	}
	pdf := RenderPDF(r, nil)
	checkPDFStructure(t, pdf)
	if !bytes.Contains(pdf, latin1("página 2 de")) {
		t.Error("40 achados deviam paginar (sem 'página 2')")
	}
	// /Count das páginas bate com o número de objetos /Type /Page.
	pages := bytes.Count(pdf, []byte("/Type /Page "))
	if pages < 2 {
		t.Errorf("só %d página(s) pra 42 achados", pages)
	}
}

func TestRenderHTMLAgrupadoEImprimivel(t *testing.T) {
	r := sampleReport()
	// Bagunça a ordem de propósito: HTML tem que agrupar alta antes de baixa.
	r.Findings[0], r.Findings[1] = r.Findings[1], r.Findings[0]
	oldR := &Report{Host: "exemplo.com", Score: 57, Grade: "D",
		ScannedAt: r.ScannedAt.Add(-24 * time.Hour),
		Findings:  []Finding{finding("hsts-ausente", "HSTS ausente", SevAlta)}}
	html, err := RenderHTMLWithDiff(r, CompareReports(oldR, r))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Severidade Alta", "Severidade Baixa",
		"@media print", "@page", "window.print()",
		"Comparação com a análise anterior", "&#43;15 pontos — melhorou",
		"Resolvidos (1)", "Portas comuns sondadas", "ABERTA"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML sem %q", want)
		}
	}
	if strings.Index(html, "Severidade Alta") > strings.Index(html, "Severidade Baixa") {
		t.Error("grupo Alta devia vir antes do Baixa")
	}
	// Sem diff, a seção de comparação não aparece.
	plain, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "Comparação com a análise anterior") {
		t.Error("RenderHTML sem diff mostrou seção de comparação")
	}
}

// latin1 converte texto UTF-8 pros bytes WinAnsi que vão dentro do PDF.
func latin1(s string) []byte {
	var out []byte
	for _, r := range s {
		if r <= 0xff {
			out = append(out, byte(r))
		} else {
			out = append(out, '?')
		}
	}
	return out
}

func TestCarimboEBarraDoRelatorio(t *testing.T) {
	r := sampleReport() // nota 72 (C), 1 alta + 1 baixa
	html, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	// Nota como carimbo/selo na cor da letra, com parecer editorial.
	for _, want := range []string{`class="stamp c"`, "72 / 100", "Parecer",
		"Postura regular"} {
		if !strings.Contains(html, want) {
			t.Errorf("relatório sem %q (carimbo/parecer)", want)
		}
	}
	// Barra de distribuição: metade alta (tijolo), metade baixa (azul-tinta).
	if !strings.Contains(html, "linear-gradient(90deg,#b45a1b 0.0% 50.0%,#3d5a80 50.0% 100.0%)") {
		t.Error("barra de severidades fora do esperado")
	}
	// Sem achado: barra verde-tinta inteira.
	r.Findings = nil
	html, err = RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "linear-gradient(90deg,#1e6b4f 0 100%)") {
		t.Error("barra sem achados devia ser verde-tinta")
	}
}
