package scanner

import (
	"strings"
	"testing"
	"time"
)

func finding(id, title string, sev Severity) Finding {
	return Finding{ID: id, Title: title, Severity: sev, Category: "teste"}
}

func TestCompareReportsMelhorou(t *testing.T) {
	oldR := &Report{
		ID: "antiga", Host: "exemplo.com", Score: 57, Grade: "D",
		ScannedAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		Findings: []Finding{
			finding("csp-ausente", "CSP ausente", SevAlta),
			finding("hsts-ausente", "HSTS ausente", SevAlta),
			finding("referrer-ausente", "Referrer-Policy ausente", SevBaixa),
		},
		Passed: []string{"HTTPS ok"},
		Ports:  []PortResult{{Port: 22, Service: "SSH", Open: true}, {Port: 3306, Service: "MySQL", Open: true}},
		TLS:    &TLSInfo{DaysLeft: 40},
	}
	newR := &Report{
		ID: "nova", Host: "exemplo.com", Score: 85, Grade: "B",
		ScannedAt: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		Findings: []Finding{
			finding("referrer-ausente", "Referrer-Policy ausente", SevBaixa),
			finding("permissions-ausente", "Permissions-Policy ausente", SevBaixa),
		},
		Passed: []string{"HTTPS ok", "CSP presente", "HSTS presente"},
		Ports:  []PortResult{{Port: 22, Service: "SSH", Open: true}, {Port: 3306, Service: "MySQL", Open: false}},
		TLS:    &TLSInfo{DaysLeft: 39},
	}
	d := CompareReports(oldR, newR)
	if d.ScoreDelta != 28 || d.Verdict != "melhorou" || d.GradeFrom != "D" || d.GradeTo != "B" {
		t.Errorf("delta/veredito errados: %+v", d)
	}
	if len(d.Resolved) != 2 || len(d.NewFindings) != 1 || len(d.Persistent) != 1 {
		t.Errorf("resolvidos %d novos %d persistentes %d, queria 2/1/1",
			len(d.Resolved), len(d.NewFindings), len(d.Persistent))
	}
	if d.SeverityDelta[SevAlta] != -2 {
		t.Errorf("delta alta = %d, queria -2", d.SeverityDelta[SevAlta])
	}
	if len(d.PortsClosed) != 1 || d.PortsClosed[0].Port != 3306 || len(d.PortsOpened) != 0 {
		t.Errorf("portas: abriram %v fecharam %v", d.PortsOpened, d.PortsClosed)
	}
	if len(d.PassedGained) != 2 || len(d.PassedLost) != 0 {
		t.Errorf("checagens: ganhou %v perdeu %v", d.PassedGained, d.PassedLost)
	}
	if d.TLSDaysDelta == nil || *d.TLSDaysDelta != -1 {
		t.Errorf("TLS delta = %v, queria -1", d.TLSDaysDelta)
	}
	text := RenderDiffText(d)
	for _, want := range []string{"+28", "melhorou", "Resolvidos", "CSP ausente", "3306", "Passou a passar"} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderDiffText sem %q:\n%s", want, text)
		}
	}
}

func TestCompareReportsPiorouEIgual(t *testing.T) {
	base := &Report{Host: "exemplo.com", Score: 90, Grade: "A",
		Findings: []Finding{finding("x", "Problema X", SevBaixa)}}
	pior := &Report{Host: "exemplo.com", Score: 65, Grade: "C",
		Findings: []Finding{finding("x", "Problema X", SevBaixa),
			finding("sem-https", "Site sem HTTPS", SevCritica)}}
	if d := CompareReports(base, pior); d.Verdict != "piorou" || d.ScoreDelta != -25 ||
		len(d.NewFindings) != 1 || d.SeverityDelta[SevCritica] != 1 {
		t.Errorf("diff piorou errado: %+v", d)
	}
	igual := &Report{Host: "exemplo.com", Score: 90, Grade: "A",
		Findings: []Finding{finding("x", "Problema X", SevBaixa)}}
	d := CompareReports(base, igual)
	if d.Verdict != "igual" || len(d.NewFindings) != 0 || len(d.Resolved) != 0 ||
		len(d.Persistent) != 1 {
		t.Errorf("diff igual errado: %+v", d)
	}
	if !strings.Contains(RenderDiffText(d), "Nada mudou") {
		t.Error("diff igual devia dizer que nada mudou")
	}
}

func TestCompareReportsMulticonjuntoCookiesESeveridade(t *testing.T) {
	// Dois cookies com o mesmo problema; um corrigido. E um achado que
	// mudou de severidade entre as análises.
	oldR := &Report{Host: "exemplo.com", Score: 50, Grade: "D", Findings: []Finding{
		finding("cookie-sem-secure", `Cookie "a" sem flag Secure`, SevAlta),
		finding("cookie-sem-secure", `Cookie "b" sem flag Secure`, SevAlta),
		finding("cert-vencendo-30", "Certificado vence em menos de 30 dias", SevMedia),
	}}
	newR := &Report{Host: "exemplo.com", Score: 65, Grade: "C", Findings: []Finding{
		finding("cookie-sem-secure", `Cookie "a" sem flag Secure`, SevAlta),
		finding("cert-vencendo-30", "Certificado vence em menos de 30 dias", SevAlta),
	}}
	d := CompareReports(oldR, newR)
	if len(d.Resolved) != 1 || !strings.Contains(d.Resolved[0].Title, `"b"`) {
		t.Errorf("resolvidos = %+v, queria só o cookie b", d.Resolved)
	}
	if len(d.Persistent) != 2 || len(d.NewFindings) != 0 {
		t.Errorf("persistentes %d novos %d, queria 2/0", len(d.Persistent), len(d.NewFindings))
	}
	if len(d.SeverityChanges) != 1 || d.SeverityChanges[0].From != SevMedia ||
		d.SeverityChanges[0].To != SevAlta {
		t.Errorf("mudanças de severidade = %+v", d.SeverityChanges)
	}
}

func TestCompareReportsPortaSoSondadaNumaNaoConta(t *testing.T) {
	oldR := &Report{Host: "exemplo.com", Score: 80, Grade: "B"} // --no-ports
	newR := &Report{Host: "exemplo.com", Score: 80, Grade: "B",
		Ports: []PortResult{{Port: 22, Service: "SSH", Open: true}}}
	d := CompareReports(oldR, newR)
	if len(d.PortsOpened) != 0 || len(d.PortsClosed) != 0 {
		t.Errorf("porta não sondada na antiga não pode virar 'abriu': %+v", d)
	}
	if d.TLSDaysDelta != nil {
		t.Error("sem TLS dos dois lados, delta tem que ser nil")
	}
}
