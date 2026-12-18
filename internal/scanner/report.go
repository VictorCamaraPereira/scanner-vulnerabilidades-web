package scanner

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

// RenderText monta o relatório pro terminal: nota, achados por severidade
// com correção, o que passou, TLS e portas abertas.
func RenderText(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n=== Scanner de Vulnerabilidades Web ===\n")
	fmt.Fprintf(&b, "URL:        %s\n", r.URL)
	if r.FinalURL != r.URL {
		fmt.Fprintf(&b, "URL final:  %s\n", r.FinalURL)
	}
	fmt.Fprintf(&b, "Status:     HTTP %d\n", r.StatusCode)
	fmt.Fprintf(&b, "Analisado:  %s (%d ms)\n", r.ScannedAt.Format("02/01/2006 15:04:05"), r.DurationMS)
	if r.ID != "" {
		fmt.Fprintf(&b, "ID:         %s\n", r.ID)
	}
	fmt.Fprintf(&b, "\nNOTA: %s  (%d/100)\n", r.Grade, r.Score)

	if r.TLS != nil {
		fmt.Fprintf(&b, "\nTLS: %s | emissor: %s | válido até %s (%d dias) | cadeia confiável: %v\n",
			r.TLS.Version, r.TLS.Issuer, r.TLS.NotAfter.Format("02/01/2006"), r.TLS.DaysLeft, r.TLS.Verified)
	}

	if len(r.Findings) == 0 {
		b.WriteString("\nNenhum achado. Tá redondo, mano. 🎉\n")
	} else {
		fmt.Fprintf(&b, "\n--- Achados (%d) ---\n", len(r.Findings))
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "\n[%s] %s (%s)\n", strings.ToUpper(string(f.Severity)), f.Title, f.Category)
			fmt.Fprintf(&b, "  Por que importa: %s\n", f.Description)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "  Evidência: %s\n", f.Evidence)
			}
			fmt.Fprintf(&b, "  Como corrigir: %s\n", f.Fix)
		}
	}

	if len(r.Passed) > 0 {
		b.WriteString("\n--- Checagens OK ---\n")
		for _, p := range r.Passed {
			fmt.Fprintf(&b, "  ✓ %s\n", p)
		}
	}

	if len(r.Ports) > 0 {
		b.WriteString("\n--- Portas comuns sondadas ---\n")
		for _, p := range r.Ports {
			state := "fechada/filtrada"
			if p.Open {
				state = "ABERTA"
			}
			fmt.Fprintf(&b, "  %5d/%-18s %s\n", p.Port, p.Service, state)
		}
	}
	return b.String()
}

// severityGroup é um bloco de achados da mesma severidade no HTML.
type severityGroup struct {
	Severity Severity
	Label    string
	Findings []Finding
}

var severityLabels = map[Severity]string{
	SevCritica: "Crítica",
	SevAlta:    "Alta",
	SevMedia:   "Média",
	SevBaixa:   "Baixa",
	SevInfo:    "Informativa",
}

// groupBySeverity agrupa os achados do pior pro menos pior, pulando
// severidade sem achado. A ordem é fixa (não depende da ordem em que as
// checagens rodaram).
func groupBySeverity(findings []Finding) []severityGroup {
	var groups []severityGroup
	for _, sev := range []Severity{SevCritica, SevAlta, SevMedia, SevBaixa, SevInfo} {
		var inGroup []Finding
		for _, f := range findings {
			if f.Severity == sev {
				inGroup = append(inGroup, f)
			}
		}
		if len(inGroup) > 0 {
			groups = append(groups, severityGroup{Severity: sev, Label: severityLabels[sev], Findings: inGroup})
		}
	}
	return groups
}

// reportView é o modelo que o template HTML consome: o relatório mais os
// agrupamentos/resumos já calculados (template não faz conta).
type reportView struct {
	*Report
	Groups     []severityGroup
	Counts     map[string]int
	OpenPorts  int
	GradeClass string       // a/b/c/d/e/f pra colorir o carimbo da nota
	DistBar    template.CSS // linear-gradient da barra de distribuição
	Verdict    string       // parecer editorial correspondente à nota
	Diff       *Diff        // comparação com a análise anterior, se houver
}

func newReportView(r *Report, d *Diff) reportView {
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[string(f.Severity)]++
	}
	open := 0
	for _, p := range r.Ports {
		if p.Open {
			open++
		}
	}
	return reportView{
		Report:     r,
		Groups:     groupBySeverity(r.Findings),
		Counts:     counts,
		OpenPorts:  open,
		GradeClass: strings.ToLower(r.Grade),
		DistBar:    distBarGradient(r.Findings),
		Verdict:    gradeVerdict(r.Grade),
		Diff:       d,
	}
}

// gradeVerdict é o parecer que abre o relatório: uma frase de auditor,
// sem rodeio, correspondente à nota. O detalhe fica nos achados.
func gradeVerdict(grade string) string {
	switch strings.ToUpper(grade) {
	case "A":
		return "Postura sólida. Os controles básicos de hardening estão no lugar; o que resta é refinamento."
	case "B":
		return "Postura boa, com pontos de atenção. Nada estrutural, mas há correções recomendadas antes que virem problema."
	case "C":
		return "Postura regular. Há lacunas relevantes de hardening que merecem correção prioritária."
	case "D":
		return "Postura frágil. Várias proteções básicas estão ausentes ou mal configuradas."
	case "E":
		return "Postura fraca. O site está exposto a riscos evitáveis e pede correção imediata."
	case "F":
		return "Postura crítica. Proteções essenciais ausentes; trate a correção como prioridade máxima."
	default:
		return "Parecer indisponível para esta nota; consulte os achados abaixo."
	}
}

// distBarGradient monta o linear-gradient da barra de distribuição de
// severidades (o "quadro-resumo" do relatório): cada trecho proporcional
// à quantidade de achados daquela severidade, em cores de tinta
// editorial (nada de neon — é documento de auditoria). Sem achado, a
// barra fica verde-tinta inteira. As cores são fixas nossas — nada aqui
// vem do site analisado, por isso template.CSS é seguro.
func distBarGradient(findings []Finding) template.CSS {
	if len(findings) == 0 {
		return "linear-gradient(90deg,#1e6b4f 0 100%)"
	}
	colors := map[Severity]string{
		SevCritica: "#8c2b2b", SevAlta: "#b45a1b", SevMedia: "#a07d1c",
		SevBaixa: "#3d5a80", SevInfo: "#8a8f98",
	}
	var parts []string
	start := 0.0
	for _, sev := range []Severity{SevCritica, SevAlta, SevMedia, SevBaixa, SevInfo} {
		n := countSeverity(findings, sev)
		if n == 0 {
			continue
		}
		end := start + float64(n)*100/float64(len(findings))
		parts = append(parts, fmt.Sprintf("%s %.1f%% %.1f%%", colors[sev], start, end))
		start = end
	}
	return template.CSS("linear-gradient(90deg," + strings.Join(parts, ",") + ")")
}

// Identidade visual: relatório de auditoria premium — papel timbrado
// digital. Fundo marfim, folha clara com sombra discreta, títulos em
// serifada (Georgia/Times, fontes do sistema: arquivo único, zero
// dependência externa), filetes finos, seções numeradas, achados
// numerados como itens de ata e a nota como carimbo/selo inclinado.
// Nada de tema escuro neon: tem que parecer documento sério que dá pra
// mandar pro cliente — e imprimir igualzinho (a folha já é clara).
var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"sev":    func(s Severity) string { return string(s) },
	"signed": func(n int) string { return fmt.Sprintf("%+d", n) },
}).Parse(`<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de auditoria de segurança — {{.Host}} — nota {{.Grade}} ({{.Score}}/100)</title>
<style>
 :root{
  --paper:#f4efe4; --sheet:#fffdf7; --ink:#1b2a4a; --ink-soft:#33415e;
  --muted:#6d7280; --faint:#9a958a; --rule:#ddd5c2; --rule-dark:#1b2a4a;
  --gold:#9a7b3f; --cream:#faf5e9;
  --critica:#8c2b2b; --alta:#b45a1b; --media:#a07d1c; --baixa:#3d5a80;
  --info:#8a8f98; --ok:#1e6b4f;
  --serif:Georgia,"Times New Roman","Playfair Display",serif;
  --sans:"Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
 }
 *{box-sizing:border-box}
 html{scroll-behavior:smooth}
 body{margin:0;background:var(--paper);color:var(--ink-soft);line-height:1.6;
  font-family:var(--sans);counter-reset:secao achado}
 .sheet{max-width:920px;margin:2.5rem auto 3.5rem;background:var(--sheet);
  padding:3rem 3.4rem 2.6rem;border:1px solid var(--rule);
  box-shadow:0 1px 2px rgba(27,42,74,.06),0 18px 45px rgba(27,42,74,.13)}
 /* papel timbrado: filete grosso + filete fino, clássico */
 .letterhead{border-top:4px solid var(--rule-dark);padding-top:.45rem;
  border-bottom:1px solid var(--rule-dark);padding-bottom:1.1rem;
  position:relative}
 .letterhead::before{content:"";position:absolute;top:.28rem;left:0;right:0;
  border-top:1px solid var(--rule-dark)}
 .masthead{display:flex;align-items:center;justify-content:space-between;
  gap:1.2rem;flex-wrap:wrap;margin-top:.7rem}
 .brand{display:flex;align-items:center;gap:.9rem}
 .monogram{width:52px;height:52px;flex:0 0 auto;border:2px solid var(--ink);
  border-radius:50%;display:grid;place-items:center;position:relative;
  font-family:var(--serif);font-weight:700;font-size:1.05rem;color:var(--ink);
  letter-spacing:.04em}
 .monogram::after{content:"";position:absolute;inset:3px;border:1px solid var(--gold);
  border-radius:50%}
 .brand .name{font-family:var(--serif);font-size:1.28rem;font-weight:700;
  color:var(--ink);line-height:1.2}
 .brand .tagline{text-transform:uppercase;letter-spacing:.18em;font-size:.66rem;
  color:var(--gold);font-weight:700;margin-top:.2rem}
 .docmeta{text-align:right;font-size:.8rem;color:var(--muted);line-height:1.5}
 .docmeta .doc-kind{text-transform:uppercase;letter-spacing:.16em;font-size:.66rem;
  font-weight:700;color:var(--ink)}
 .docmeta code{font-family:var(--mono);font-size:.78rem}
 button.print{font:inherit;font-size:.78rem;font-weight:700;letter-spacing:.12em;
  text-transform:uppercase;color:var(--ink);background:transparent;
  border:1px solid var(--ink);border-radius:2px;padding:.55rem 1.1rem;
  cursor:pointer;transition:background .15s ease,color .15s ease}
 button.print:hover{background:var(--ink);color:var(--sheet)}
 /* título + carimbo */
 .titleblock{display:flex;justify-content:space-between;align-items:flex-start;
  gap:2rem;margin:2.2rem 0 0}
 .eyebrow{text-transform:uppercase;letter-spacing:.22em;font-size:.7rem;
  font-weight:700;color:var(--gold)}
 h1{font-family:var(--serif);font-size:2.5rem;line-height:1.12;color:var(--ink);
  margin:.45rem 0 .4rem;font-weight:700;word-break:break-all}
 .url{font-family:var(--mono);font-size:.92rem;color:var(--muted);word-break:break-all}
 .stamp{flex:0 0 auto;transform:rotate(-6deg);text-align:center;
  border:3px double currentColor;border-radius:6px;padding:.8rem 1.5rem .7rem;
  outline:1px dashed currentColor;outline-offset:-9px;opacity:.92;
  margin:.4rem .6rem 0 0;background:rgba(255,253,247,.55)}
 .stamp .stamp-kind{text-transform:uppercase;letter-spacing:.3em;font-size:.62rem;
  font-weight:700}
 .stamp .letter{font-family:var(--serif);font-size:3.4rem;font-weight:700;
  line-height:1.05}
 .stamp .score{font-size:.85rem;font-weight:700;letter-spacing:.14em}
 .stamp.a,.stamp.b{color:var(--ok)}
 .stamp.c{color:var(--media)}
 .stamp.d{color:var(--alta)}
 .stamp.e,.stamp.f{color:var(--critica)}
 .parecer{font-family:var(--serif);font-style:italic;font-size:1.14rem;
  color:var(--ink);border-left:3px solid var(--gold);padding:.15rem 0 .15rem 1.1rem;
  margin:1.7rem 0 0;max-width:44rem}
 .parecer .rotulo{display:block;font-family:var(--sans);font-style:normal;
  text-transform:uppercase;letter-spacing:.2em;font-size:.66rem;font-weight:700;
  color:var(--gold);margin-bottom:.3rem}
 /* ficha técnica */
 .ficha{display:grid;grid-template-columns:1fr 1fr;gap:0 2.6rem;margin:1.9rem 0 0;
  border-top:1px solid var(--rule)}
 .ficha .row{display:flex;justify-content:space-between;align-items:baseline;
  gap:1rem;padding:.55rem 0;border-bottom:1px solid var(--rule);font-size:.92rem}
 .ficha dt{text-transform:uppercase;letter-spacing:.13em;font-size:.68rem;
  font-weight:700;color:var(--muted);flex:0 0 auto}
 .ficha dd{margin:0;text-align:right;color:var(--ink);font-weight:600;
  word-break:break-all}
 .ficha dd code{font-family:var(--mono);font-weight:400;font-size:.85rem}
 /* seções numeradas */
 section.sec{counter-increment:secao;margin-top:2.7rem}
 h2{font-family:var(--serif);font-size:1.45rem;color:var(--ink);margin:0 0 1.1rem;
  padding-bottom:.55rem;border-bottom:2px solid var(--rule-dark);
  display:flex;align-items:baseline;gap:.8rem}
 h2 .num{font-family:var(--sans);font-size:.8rem;font-weight:700;color:var(--gold);
  letter-spacing:.1em}
 h2 .num::before{content:counter(secao,decimal-leading-zero)}
 h2 .count{margin-left:auto;font-family:var(--sans);font-size:.8rem;
  color:var(--muted);font-weight:600;letter-spacing:.06em}
 /* quadro-resumo */
 .distbar{height:14px;border:1px solid var(--rule);background:var(--cream)}
 .distbar-caption{font-size:.8rem;color:var(--muted);margin:.45rem 0 1.2rem}
 .ledger{border-top:1px solid var(--rule)}
 .ledger .row{display:flex;align-items:baseline;gap:.7rem;padding:.55rem 0;
  border-bottom:1px solid var(--rule);font-size:.95rem}
 .ledger .swatch{width:.72rem;height:.72rem;flex:0 0 auto;align-self:center}
 .swatch.critica{background:var(--critica)}.swatch.alta{background:var(--alta)}
 .swatch.media{background:var(--media)}.swatch.baixa{background:var(--baixa)}
 .swatch.info{background:var(--info)}.swatch.ok{background:var(--ok)}
 .ledger .leader{flex:1;border-bottom:1px dotted var(--faint);
  transform:translateY(-3px)}
 .ledger .n{font-family:var(--serif);font-size:1.15rem;font-weight:700;color:var(--ink)}
 .ledger .row.zero{color:var(--faint)}
 .ledger .row.zero .n{color:var(--faint)}
 /* comparação */
 .diff-versus{display:flex;align-items:center;justify-content:center;gap:2rem;
  flex-wrap:wrap;text-align:center;padding:.6rem 0 1.2rem}
 .diff-side .mini-stamp{display:inline-grid;place-items:center;width:64px;height:64px;
  border:3px double var(--ink);border-radius:5px;transform:rotate(-4deg);
  font-family:var(--serif);font-size:1.9rem;font-weight:700;color:var(--ink)}
 .diff-side .pts{font-weight:700;color:var(--ink);margin-top:.55rem}
 .diff-side .when{font-size:.82rem;color:var(--muted)}
 .diff-arrow{font-family:var(--serif);font-size:1.7rem;color:var(--gold)}
 .delta{display:inline-block;margin-top:.5rem;padding:.3rem .95rem;border-radius:2px;
  font-size:.85rem;font-weight:700;letter-spacing:.04em;border:1px solid}
 .delta.melhorou{color:var(--ok);border-color:var(--ok);background:rgba(30,107,79,.06)}
 .delta.piorou{color:var(--critica);border-color:var(--critica);background:rgba(140,43,43,.05)}
 .delta.igual{color:var(--muted);border-color:var(--rule);background:var(--cream)}
 .diff-cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
  gap:0 2.4rem;border-top:1px solid var(--rule)}
 .diff-col{padding:.9rem 0 .3rem;border-bottom:1px solid var(--rule)}
 .diff-col h3{margin:0 0 .5rem;font-size:.78rem;text-transform:uppercase;
  letter-spacing:.14em;color:var(--ink)}
 .diff-col ul{margin:0;padding-left:1.1rem;color:var(--ink-soft);font-size:.93rem}
 .diff-col li{margin:.25rem 0}
 .diff-note{font-size:.92rem;margin:.7rem 0 0}
 /* achados */
 .group-head{display:flex;align-items:center;gap:.75rem;margin:2rem 0 .4rem}
 .group-head .rule{flex:1;border-top:1px solid var(--rule)}
 .group-head h3{margin:0;font-size:.8rem;text-transform:uppercase;
  letter-spacing:.18em;font-weight:700}
 .group-head .qtd{font-size:.8rem;color:var(--muted)}
 .group-head.critica h3{color:var(--critica)}.group-head.alta h3{color:var(--alta)}
 .group-head.media h3{color:var(--media)}.group-head.baixa h3{color:var(--baixa)}
 .group-head.info h3{color:var(--info)}
 article.finding{counter-increment:achado;padding:1.15rem 0 1.25rem;
  border-bottom:1px solid var(--rule)}
 .finding .kicker{display:flex;align-items:baseline;gap:.8rem;flex-wrap:wrap;
  font-size:.72rem;text-transform:uppercase;letter-spacing:.16em;font-weight:700}
 .finding .no{color:var(--gold)}
 .finding .no::before{content:"Achado nº " counter(achado,decimal-leading-zero)}
 .finding .sev{border:1px solid currentColor;border-radius:2px;padding:.08rem .5rem}
 .finding .sev.critica{color:var(--critica)}.finding .sev.alta{color:var(--alta)}
 .finding .sev.media{color:var(--media)}.finding .sev.baixa{color:var(--baixa)}
 .finding .sev.info{color:var(--info)}
 .finding .cat{color:var(--muted);font-weight:600}
 .finding h4{font-family:var(--serif);font-size:1.22rem;color:var(--ink);
  margin:.5rem 0 .35rem;line-height:1.3}
 .finding p{margin:.35rem 0;max-width:46rem}
 .finding .evidence{font-size:.9rem;color:var(--muted)}
 code{font-family:var(--mono);font-size:.88em;background:var(--cream);
  border:1px solid var(--rule);border-radius:2px;padding:.1rem .38rem;
  word-break:break-all;color:var(--ink)}
 .fix{background:var(--cream);border-left:3px solid var(--gold);
  padding:.75rem 1rem;margin-top:.8rem;font-size:.94rem}
 .fix .rotulo{display:block;text-transform:uppercase;letter-spacing:.16em;
  font-size:.66rem;font-weight:700;color:var(--gold);margin-bottom:.3rem}
 .fix code{background:transparent;border:0;padding:0}
 .empty{font-family:var(--serif);font-style:italic;font-size:1.08rem;color:var(--ok);
  border:1px solid var(--rule);background:var(--cream);padding:1.3rem 1.5rem;
  text-align:center}
 /* checagens ok + portas */
 .oklist{columns:2;column-gap:2.6rem;border-top:1px solid var(--rule)}
 .oklist .item{break-inside:avoid;display:flex;gap:.6rem;padding:.5rem 0;
  border-bottom:1px solid var(--rule);font-size:.94rem}
 .oklist .check{color:var(--ok);font-weight:700}
 table{width:100%;border-collapse:collapse;font-size:.95rem}
 th{text-align:left;text-transform:uppercase;letter-spacing:.14em;font-size:.68rem;
  color:var(--muted);padding:.5rem .6rem;border-bottom:2px solid var(--rule-dark)}
 td{padding:.6rem;border-bottom:1px solid var(--rule);color:var(--ink-soft)}
 td code{background:transparent;border:0;padding:0}
 .aberta{color:var(--critica);font-weight:800;letter-spacing:.06em}
 .fechada{color:var(--faint)}
 footer{margin-top:3.2rem;border-top:4px solid var(--rule-dark);padding-top:.4rem;
  position:relative;font-size:.82rem;color:var(--muted);line-height:1.6}
 footer::before{content:"";position:absolute;top:.24rem;left:0;right:0;
  border-top:1px solid var(--rule-dark)}
 footer p{margin:.7rem 0 0}
 footer .assinatura{font-family:var(--serif);font-style:italic;color:var(--ink);
  font-size:.95rem}
 @media (max-width:720px){
  .sheet{margin:0;padding:1.8rem 1.25rem 2rem;border:0;box-shadow:none}
  .titleblock{flex-direction:column;gap:1.4rem}
  h1{font-size:1.85rem}
  .ficha{grid-template-columns:1fr}
  .oklist{columns:1}
  .docmeta{text-align:left}
  button.print{width:100%}
 }
 @page{size:A4;margin:14mm}
 @media print{
  body{background:#fff}
  .sheet{max-width:none;margin:0;padding:0;border:0;box-shadow:none}
  button.print{display:none}
  article.finding,.diff-col,.ledger .row{break-inside:avoid}
  h2,.group-head{break-after:avoid}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 }
</style></head><body>
<main class="sheet">
<div class="letterhead">
 <div class="masthead">
  <div class="brand"><span class="monogram">SV</span>
   <span><span class="name">Scanner de Vulnerabilidades Web</span>
   <span class="tagline" style="display:block">Auditoria de hardening · nota A–F</span></span></div>
  <div class="docmeta">
   <span class="doc-kind">Relatório de auditoria</span><br>
   {{if .ID}}Documento nº <code>{{.ID}}</code><br>{{end}}
   Emitido em {{.ScannedAt.Format "02/01/2006"}} às {{.ScannedAt.Format "15:04"}}<br>
   <button class="print" onclick="window.print()" style="margin-top:.55rem">Imprimir / salvar em PDF</button>
  </div>
 </div>
</div>

<header class="titleblock">
 <div>
  <span class="eyebrow">Relatório de auditoria de segurança web</span>
  <h1>{{.Host}}</h1>
  <p class="url">{{.FinalURL}}</p>
  {{if and .URL (ne .URL .FinalURL)}}<p class="url">URL informada: {{.URL}}</p>{{end}}
 </div>
 <div class="stamp {{.GradeClass}}" role="img" aria-label="Nota {{.Grade}}, {{.Score}} de 100">
  <div class="stamp-kind">Nota</div>
  <div class="letter">{{.Grade}}</div>
  <div class="score">{{.Score}} / 100</div>
 </div>
</header>

<p class="parecer"><span class="rotulo">Parecer</span>{{.Verdict}}</p>

<dl class="ficha">
 <div class="row"><dt>Status HTTP</dt><dd>{{.StatusCode}}</dd></div>
 <div class="row"><dt>Data da análise</dt><dd>{{.ScannedAt.Format "02/01/2006 15:04"}}</dd></div>
 <div class="row"><dt>Duração</dt><dd>{{.DurationMS}} ms</dd></div>
 {{if .Ports}}<div class="row"><dt>Portas abertas</dt><dd>{{.OpenPorts}} de {{len .Ports}} sondadas</dd></div>{{end}}
 {{if .TLS}}<div class="row"><dt>TLS</dt><dd>{{.TLS.Version}}</dd></div>
 <div class="row"><dt>Emissor do certificado</dt><dd>{{.TLS.Issuer}}</dd></div>
 <div class="row"><dt>Certificado válido até</dt><dd>{{.TLS.NotAfter.Format "02/01/2006"}} ({{.TLS.DaysLeft}} dias)</dd></div>
 <div class="row"><dt>Cadeia confiável</dt><dd>{{if .TLS.Verified}}sim{{else}}não{{end}}</dd></div>{{end}}
</dl>

{{if .Diff}}<section class="sec">
<h2><span class="num"></span>Comparação com a análise anterior</h2>
 <div class="diff-versus">
  <div class="diff-side"><span class="mini-stamp">{{.Diff.GradeFrom}}</span>
   <div class="pts">{{.Diff.ScoreFrom}}/100</div>
   <div class="when">{{.Diff.FromAt.Format "02/01/2006 15:04"}}</div></div>
  <div><div class="diff-arrow">⟶</div>
   <span class="delta {{.Diff.Verdict}}">{{signed .Diff.ScoreDelta}} pontos — {{.Diff.Verdict}}</span></div>
  <div class="diff-side"><span class="mini-stamp">{{.Diff.GradeTo}}</span>
   <div class="pts">{{.Diff.ScoreTo}}/100</div>
   <div class="when">{{.Diff.ToAt.Format "02/01/2006 15:04"}}</div></div>
 </div>
 <div class="diff-cols">
  {{if .Diff.Resolved}}<div class="diff-col"><h3>Resolvidos ({{len .Diff.Resolved}})</h3>
   <ul>{{range .Diff.Resolved}}<li>{{.Title}}</li>{{end}}</ul></div>{{end}}
  {{if .Diff.NewFindings}}<div class="diff-col"><h3>Novos ({{len .Diff.NewFindings}})</h3>
   <ul>{{range .Diff.NewFindings}}<li>{{.Title}}</li>{{end}}</ul></div>{{end}}
  {{if .Diff.Persistent}}<div class="diff-col"><h3>Persistentes ({{len .Diff.Persistent}})</h3>
   <ul>{{range .Diff.Persistent}}<li>{{.Title}}</li>{{end}}</ul></div>{{end}}
 </div>
 {{range .Diff.PortsOpened}}<p class="diff-note">Porta {{.Port}} ({{.Service}}) <strong>abriu</strong> desde a última análise.</p>{{end}}
 {{range .Diff.PortsClosed}}<p class="diff-note">Porta {{.Port}} ({{.Service}}) fechou desde a última análise.</p>{{end}}
</section>{{end}}

<section class="sec">
<h2><span class="num"></span>Resumo dos achados<span class="count">{{len .Findings}} no total</span></h2>
 <div class="distbar" style="background:{{.DistBar}}" role="img"
  aria-label="Distribuição de severidades dos {{len .Findings}} achados"></div>
 <p class="distbar-caption">Distribuição dos achados por severidade, da crítica (à esquerda) à informativa.</p>
 <div class="ledger">
  <div class="row{{if not (index .Counts "critica")}} zero{{end}}"><span class="swatch critica"></span>Crítica<span class="leader"></span><span class="n">{{index .Counts "critica"}}</span></div>
  <div class="row{{if not (index .Counts "alta")}} zero{{end}}"><span class="swatch alta"></span>Alta<span class="leader"></span><span class="n">{{index .Counts "alta"}}</span></div>
  <div class="row{{if not (index .Counts "media")}} zero{{end}}"><span class="swatch media"></span>Média<span class="leader"></span><span class="n">{{index .Counts "media"}}</span></div>
  <div class="row{{if not (index .Counts "baixa")}} zero{{end}}"><span class="swatch baixa"></span>Baixa<span class="leader"></span><span class="n">{{index .Counts "baixa"}}</span></div>
  <div class="row{{if not (index .Counts "info")}} zero{{end}}"><span class="swatch info"></span>Informativa<span class="leader"></span><span class="n">{{index .Counts "info"}}</span></div>
  <div class="row"><span class="swatch ok"></span>Checagens aprovadas<span class="leader"></span><span class="n">{{len .Passed}}</span></div>
 </div>
</section>

<section class="sec">
<h2><span class="num"></span>Achados e recomendações<span class="count">{{len .Findings}}</span></h2>
{{if .Findings}}{{range .Groups}}
<div class="group-head {{sev .Severity}}"><h3>Severidade {{.Label}}</h3>
 <span class="rule"></span><span class="qtd">{{len .Findings}} {{if eq (len .Findings) 1}}achado{{else}}achados{{end}}</span></div>
{{range .Findings}}<article class="finding">
 <div class="kicker"><span class="no"></span>
  <span class="sev {{sev .Severity}}">{{sev .Severity}}</span>
  <span class="cat">{{.Category}}</span></div>
 <h4>{{.Title}}</h4>
 <p>{{.Description}}</p>
 {{if .Evidence}}<p class="evidence">Evidência: <code>{{.Evidence}}</code></p>{{end}}
 <div class="fix"><span class="rotulo">Recomendação</span><code>{{.Fix}}</code></div>
</article>{{end}}
{{end}}{{else}}<div class="empty">Nenhum achado registrado nesta análise. Postura exemplar — mantenha assim.</div>{{end}}
</section>

{{if .Passed}}<section class="sec">
<h2><span class="num"></span>Checagens aprovadas<span class="count">{{len .Passed}}</span></h2>
<div class="oklist">{{range .Passed}}<div class="item"><span class="check">✓</span><span>{{.}}</span></div>{{end}}</div>
</section>{{end}}

{{if .Ports}}<section class="sec">
<h2><span class="num"></span>Portas comuns sondadas<span class="count">{{.OpenPorts}} aberta(s)</span></h2>
<table><thead><tr><th>Porta</th><th>Serviço</th><th>Estado</th></tr></thead><tbody>
{{range .Ports}}<tr><td><code>{{.Port}}</code></td><td>{{.Service}}</td>
<td>{{if .Open}}<span class="aberta">ABERTA</span>{{else}}<span class="fechada">fechada/filtrada</span>{{end}}</td></tr>{{end}}
</tbody></table>
</section>{{end}}

<footer>
 <p class="assinatura">Scanner de Vulnerabilidades Web — ferramenta de defesa, não de ataque.</p>
 <p>Relatório de hardening de superfície gerado automaticamente (Go, só biblioteca padrão).
 Não substitui um teste de invasão (pentest) conduzido por profissional. Análise realizada
 sobre o alvo indicado acima; utilize a ferramenta apenas em site próprio ou com autorização
 expressa do responsável.</p>
</footer>
</main>
</body></html>`))

// RenderHTML gera o relatório exportável/compartilhável (arquivo único,
// sem dependência externa, imprimível — o botão/Ctrl+P salva em PDF com o
// CSS de impressão). html/template escapa tudo que veio do site analisado:
// relatório de segurança que aceita XSS do alvo seria ironia demais.
func RenderHTML(r *Report) (string, error) {
	return RenderHTMLWithDiff(r, nil)
}

// RenderHTMLWithDiff é o RenderHTML com a seção de comparação com a
// análise anterior (diff pode ser nil).
func RenderHTMLWithDiff(r *Report, d *Diff) (string, error) {
	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, newReportView(r, d)); err != nil {
		return "", err
	}
	return buf.String(), nil
}
