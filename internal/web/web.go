// Package web é a cara web do scanner: HTML puro servido pelo próprio Go,
// sem build de frontend. É só uma camada fina sobre internal/scanner.
package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"scanner/internal/scanner"
)

// Server guarda as dependências dos handlers.
type Server struct {
	History      *scanner.History
	AllowPrivate bool // ver scanner.Options.AllowPrivate
}

// Handler monta as rotas.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.index)
	mux.HandleFunc("/scan", s.scan)
	mux.HandleFunc("/historico.json", s.historyJSON)
	mux.HandleFunc("/comparar", s.compare)
	mux.HandleFunc("/relatorio.html", s.reportFile)
	mux.HandleFunc("/relatorio.pdf", s.reportFile)
	return mux
}

// historyEntry é uma linha do histórico na tela, já com os links prontos:
// relatório HTML/PDF daquela análise e, quando existe análise anterior do
// mesmo host, o link de comparação.
type historyEntry struct {
	Report      scanner.Report
	Selector    string // posição 1-based no histórico (endereça a entrada)
	CompareWith string // seletor da anterior do mesmo host; "" se não há
	ScoreDelta  int
	HasPrev     bool
}

// Identidade visual: a mesma do relatório — papel timbrado digital de
// auditoria. Folha clara sobre fundo marfim, serifada nos títulos,
// filetes finos, seções numeradas e nota como mini-carimbo no histórico.
// A tela é a "requisição de auditoria"; o resultado é o documento.
var pageTemplate = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scanner de Vulnerabilidades Web — auditoria de hardening</title>
<style>
 :root{
  --paper:#f4efe4; --sheet:#fffdf7; --ink:#1b2a4a; --ink-soft:#33415e;
  --muted:#6d7280; --faint:#9a958a; --rule:#ddd5c2; --rule-dark:#1b2a4a;
  --gold:#9a7b3f; --cream:#faf5e9;
  --ok:#1e6b4f; --warn:#a07d1c; --bad:#8c2b2b;
  --serif:Georgia,"Times New Roman","Playfair Display",serif;
  --sans:"Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
 }
 *{box-sizing:border-box}
 body{margin:0;background:var(--paper);color:var(--ink-soft);line-height:1.6;
  font-family:var(--sans);counter-reset:secao}
 .sheet{max-width:920px;margin:2.5rem auto 3.5rem;background:var(--sheet);
  padding:3rem 3.4rem 2.6rem;border:1px solid var(--rule);
  box-shadow:0 1px 2px rgba(27,42,74,.06),0 18px 45px rgba(27,42,74,.13)}
 .letterhead{border-top:4px solid var(--rule-dark);padding-top:.45rem;
  border-bottom:1px solid var(--rule-dark);padding-bottom:1.1rem;position:relative}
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
 .brand .tagline{display:block;text-transform:uppercase;letter-spacing:.18em;
  font-size:.66rem;color:var(--gold);font-weight:700;margin-top:.2rem}
 .docmeta{text-align:right;font-size:.8rem;color:var(--muted);line-height:1.5}
 .docmeta .doc-kind{text-transform:uppercase;letter-spacing:.16em;font-size:.66rem;
  font-weight:700;color:var(--ink)}
 .eyebrow{display:block;text-transform:uppercase;letter-spacing:.22em;font-size:.7rem;
  font-weight:700;color:var(--gold);margin-top:2.2rem}
 h1{font-family:var(--serif);font-size:2.35rem;line-height:1.15;color:var(--ink);
  margin:.45rem 0 .5rem;font-weight:700}
 .sub{max-width:44rem;margin:0;font-size:1.02rem}
 .sub strong{color:var(--ink)}
 section.sec{counter-increment:secao;margin-top:2.7rem}
 h2{font-family:var(--serif);font-size:1.45rem;color:var(--ink);margin:0 0 1.1rem;
  padding-bottom:.55rem;border-bottom:2px solid var(--rule-dark);
  display:flex;align-items:baseline;gap:.8rem}
 h2 .num{font-family:var(--sans);font-size:.8rem;font-weight:700;color:var(--gold);
  letter-spacing:.1em}
 h2 .num::before{content:counter(secao,decimal-leading-zero)}
 .requisicao{border:1px solid var(--rule);background:var(--cream);
  padding:1.6rem 1.8rem}
 .aviso{border-left:3px solid var(--warn);padding:.15rem 0 .15rem 1rem;
  margin:0 0 1.4rem;font-size:.94rem}
 .aviso .rotulo{display:block;text-transform:uppercase;letter-spacing:.16em;
  font-size:.66rem;font-weight:700;color:var(--warn);margin-bottom:.3rem}
 .erro{border-left:3px solid var(--bad);background:rgba(140,43,43,.05);
  padding:.8rem 1rem;margin:0 0 1.4rem;color:var(--bad);font-size:.95rem}
 label.url-label{display:block;text-transform:uppercase;letter-spacing:.16em;
  font-size:.7rem;font-weight:700;color:var(--ink);margin-bottom:.5rem}
 input[type=url]{width:100%;padding:.85rem 1rem;font:inherit;font-size:1.05rem;
  font-family:var(--mono);color:var(--ink);background:#fff;
  border:1px solid var(--faint);border-radius:2px;outline:none;
  transition:border-color .15s ease,box-shadow .15s ease}
 input[type=url]:focus{border-color:var(--ink);
  box-shadow:0 0 0 3px rgba(154,123,63,.25)}
 input[type=url]::placeholder{color:var(--faint)}
 .confirm{display:flex;gap:.65rem;align-items:flex-start;color:var(--ink-soft);
  margin:1.1rem 0 1.3rem;cursor:pointer;font-size:.95rem}
 .confirm input{width:1.1rem;height:1.1rem;margin-top:.25rem;
  accent-color:var(--ink);cursor:pointer}
 button{font:inherit;font-weight:700;font-size:.85rem;letter-spacing:.14em;
  text-transform:uppercase;color:var(--sheet);background:var(--ink);
  border:1px solid var(--ink);border-radius:2px;width:100%;
  padding:.95rem 1.4rem;cursor:pointer;
  transition:background .15s ease,color .15s ease}
 button:hover{background:var(--gold);border-color:var(--gold)}
 .escopo{margin-top:1.4rem;border-top:1px solid var(--rule);padding-top:1rem}
 .escopo .rotulo{text-transform:uppercase;letter-spacing:.16em;font-size:.66rem;
  font-weight:700;color:var(--muted)}
 .escopo ul{list-style:none;margin:.6rem 0 0;padding:0;display:flex;
  flex-wrap:wrap;gap:.35rem 0;font-size:.92rem;color:var(--ink-soft)}
 .escopo li:not(:last-child)::after{content:"·";margin:0 .65rem;color:var(--gold);
  font-weight:700}
 iframe{width:100%;height:78vh;border:1px solid var(--rule);border-radius:2px;
  background:var(--paper)}
 table{width:100%;border-collapse:collapse;font-size:.95rem}
 th{text-align:left;text-transform:uppercase;letter-spacing:.14em;font-size:.68rem;
  color:var(--muted);padding:.5rem .6rem;border-bottom:2px solid var(--rule-dark)}
 td{padding:.65rem .6rem;border-bottom:1px solid var(--rule);color:var(--ink-soft);
  vertical-align:middle}
 tbody tr{transition:background .12s ease}
 tbody tr:hover{background:var(--cream)}
 .grade-badge{display:inline-grid;place-items:center;width:2rem;height:2rem;
  border:2px double var(--ink);border-radius:3px;transform:rotate(-4deg);
  font-family:var(--serif);font-weight:700;color:var(--ink);
  margin-right:.55rem;vertical-align:middle}
 .up{color:var(--ok);font-weight:800}.down{color:var(--bad);font-weight:800}
 .site{word-break:break-all;font-family:var(--mono);font-size:.88rem}
 .site small{color:var(--faint);font-family:var(--mono)}
 .actions{white-space:nowrap;font-size:.9rem}
 .actions a{color:var(--ink);font-weight:700;text-decoration:none;
  border-bottom:1px solid var(--gold)}
 .actions a:hover{color:var(--gold)}
 .download{margin-top:1rem;font-size:.92rem}
 .download a{color:var(--ink);font-weight:700;text-decoration:none;
  border-bottom:1px solid var(--gold)}
 .download a:hover{color:var(--gold)}
 footer{margin-top:3.2rem;border-top:4px solid var(--rule-dark);padding-top:.4rem;
  position:relative;font-size:.82rem;color:var(--muted)}
 footer::before{content:"";position:absolute;top:.24rem;left:0;right:0;
  border-top:1px solid var(--rule-dark)}
 footer p{margin:.7rem 0 0}
 footer .assinatura{font-family:var(--serif);font-style:italic;color:var(--ink);
  font-size:.95rem}
 @media (max-width:720px){
  .sheet{margin:0;padding:1.8rem 1.25rem 2rem;border:0;box-shadow:none}
  h1{font-size:1.8rem}
  .requisicao{padding:1.2rem}
  .docmeta{text-align:left}
  table,thead,tbody,tr,th,td{display:block}
  thead{display:none}
  tr{padding:.6rem 0;border-bottom:1px solid var(--rule)}
  td{border-bottom:none;padding:.3rem .2rem}
  .actions{white-space:normal}
 }
</style></head><body>
<main class="sheet">
<div class="letterhead">
 <div class="masthead">
  <div class="brand"><span class="monogram">SV</span>
   <span><span class="name">Scanner de Vulnerabilidades Web</span>
   <span class="tagline">Auditoria de hardening · nota A–F</span></span></div>
  <div class="docmeta"><span class="doc-kind">Requisição de auditoria</span><br>
   ferramenta local · Go, só biblioteca padrão</div>
 </div>
</div>

<span class="eyebrow">Auditoria de segurança web</span>
<h1>Seu site, auditado<br>como documento sério.</h1>
<p class="sub">Aponta pra um site e recebe <strong>nota (A–F)</strong> em carimbo, parecer,
achados numerados por severidade e a recomendação de correção de cada um.
Cada análise fica no histórico local e é comparada com a anterior do mesmo host.</p>

<section class="sec">
<h2><span class="num"></span>Nova análise</h2>
 <div class="requisicao">
  <p class="aviso"><span class="rotulo">Uso autorizado apenas</span>
  Analise só site seu ou de quem te autorizou por escrito.
  Escanear site de terceiro sem autorização pode ser ilegal e é falta de ética profissional.</p>
  {{if .Error}}<p class="erro">{{.Error}}</p>{{end}}
  <form method="post" action="/scan">
   <label class="url-label" for="url">URL do site</label>
   <input type="url" id="url" name="url" placeholder="https://meusite.com.br" value="{{.URL}}" required>
   <label class="confirm"><input type="checkbox" name="autorizado" value="sim" required>
   <span>Confirmo que o site é meu ou tenho autorização pra analisar</span></label>
   <button type="submit">Emitir relatório de auditoria</button>
  </form>
  <div class="escopo"><span class="rotulo">Escopo da análise</span>
   <ul>
    <li>Cabeçalhos de segurança</li><li>Certificado TLS</li><li>Cookies</li>
    <li>Redirect HTTP→HTTPS</li><li>Conteúdo misto</li><li>Portas comuns</li>
   </ul>
  </div>
 </div>
</section>

{{if .ReportHTML}}<section class="sec"><h2><span class="num"></span>Resultado</h2>
<iframe sandbox srcdoc="{{.ReportHTML}}"></iframe></section>{{end}}

{{if .History}}<section class="sec">
<h2><span class="num"></span>Histórico recente</h2>
 <table><thead><tr><th>Quando</th><th>Nota</th><th>Site</th><th>Ações</th></tr></thead><tbody>
 {{range .History}}<tr>
  <td>{{.Report.ScannedAt.Format "02/01/2006 15:04"}}</td>
  <td><span class="grade-badge">{{.Report.Grade}}</span><strong>{{.Report.Grade}} ({{.Report.Score}}/100)</strong>
  {{if .HasPrev}}{{if gt .ScoreDelta 0}}<span class="up">▲ +{{.ScoreDelta}}</span>{{else if lt .ScoreDelta 0}}<span class="down">▼ {{.ScoreDelta}}</span>{{else}}<small>=</small>{{end}}{{end}}</td>
  <td class="site">{{.Report.FinalURL}}{{if .Report.ID}}<br><small>{{.Report.ID}}</small>{{end}}</td>
  <td class="actions"><a href="/relatorio.html?i={{.Selector}}">HTML</a> ·
      <a href="/relatorio.pdf?i={{.Selector}}">PDF</a>{{if .CompareWith}} ·
      <a href="/comparar?a={{.CompareWith}}&amp;b={{.Selector}}">comparar com anterior</a>{{end}}</td>
 </tr>{{end}}</tbody></table>
 <p class="download"><a href="/historico.json">Baixar histórico em JSON</a></p>
</section>{{end}}

<footer>
 <p class="assinatura">Scanner de Vulnerabilidades Web — ferramenta de defesa, não de ataque.</p>
 <p>Binário único, sem dependência externa. Relatório de hardening de superfície;
 não substitui um teste de invasão (pentest).</p>
</footer>
</main>
</body></html>`))

type pageData struct {
	URL        string
	Error      string
	ReportHTML string // vai dentro de srcdoc; o html/template escapa no contexto de atributo
	History    []historyEntry
}

func (s *Server) render(w http.ResponseWriter, data pageData) { s.renderStatus(w, http.StatusOK, data) }

func (s *Server) renderStatus(w http.ResponseWriter, status int, data pageData) {
	if s.History != nil {
		if hist, err := s.History.Load(); err == nil {
			data.History = historyEntries(hist, 10)
		}
	}
	securityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, data)
}

// securityHeaders: a própria ferramenta tem que dar o exemplo, né?
func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// historyEntries monta as linhas da tabela (no máximo limit), achando pra
// cada análise a anterior do mesmo host pra linkar a comparação e mostrar
// a variação da nota.
func historyEntries(reports []scanner.Report, limit int) []historyEntry {
	var entries []historyEntry
	for i, r := range reports {
		if len(entries) >= limit {
			break
		}
		entry := historyEntry{Report: r, Selector: fmt.Sprint(i + 1)}
		// Anterior do mesmo host = próxima ocorrência mais abaixo na
		// lista (histórico é mais recente primeiro).
		for j := i + 1; j < len(reports); j++ {
			if strings.EqualFold(reports[j].Host, r.Host) {
				entry.CompareWith = fmt.Sprint(j + 1)
				entry.ScoreDelta = r.Score - reports[j].Score
				entry.HasPrev = true
				break
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.render(w, pageData{})
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	rawURL := strings.TrimSpace(r.FormValue("url"))
	if r.FormValue("autorizado") != "sim" {
		s.renderStatus(w, http.StatusBadRequest, pageData{URL: rawURL, Error: "Confirma lá que o site é seu ou autorizado, mano. Sem isso, sem análise."})
		return
	}
	opts := scanner.DefaultOptions()
	opts.AllowPrivate = s.AllowPrivate
	report, err := scanner.Scan(r.Context(), rawURL, opts)
	if err != nil {
		s.renderStatus(w, http.StatusBadGateway, pageData{URL: rawURL, Error: "Não consegui analisar: " + err.Error()})
		return
	}
	// Comparação com a anterior do mesmo host, antes de gravar a nova.
	var diff *scanner.Diff
	if s.History != nil {
		if previous, err := s.History.Load(); err == nil {
			if prev := scanner.PreviousFor(previous, report); prev != nil {
				diff = scanner.CompareReports(prev, report)
			}
		}
		_ = s.History.Append(report) // histórico é bônus; falhar aqui não invalida a análise
		if diff != nil {
			diff.ToID = report.ID
		}
	}
	if r.URL.Query().Get("format") == "json" {
		securityHeaders(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if diff != nil && r.URL.Query().Get("compare") == "1" {
			_ = json.NewEncoder(w).Encode(map[string]any{"relatorio": report, "comparacao": diff})
		} else {
			_ = json.NewEncoder(w).Encode(report)
		}
		return
	}
	reportHTML, err := scanner.RenderHTMLWithDiff(report, diff)
	if err != nil {
		http.Error(w, fmt.Sprintf("erro ao gerar relatório: %v", err), http.StatusInternalServerError)
		return
	}
	s.render(w, pageData{URL: rawURL, ReportHTML: reportHTML})
}

// loadHistoryOr404 carrega o histórico pros handlers de leitura.
func (s *Server) loadHistoryOr404(w http.ResponseWriter) ([]scanner.Report, bool) {
	if s.History == nil {
		http.Error(w, "histórico desligado", http.StatusNotFound)
		return nil, false
	}
	hist, err := s.History.Load()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return hist, true
}

func (s *Server) historyJSON(w http.ResponseWriter, r *http.Request) {
	hist, ok := s.loadHistoryOr404(w)
	if !ok {
		return
	}
	securityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="scanner-historico.json"`)
	_ = json.NewEncoder(w).Encode(hist)
}

// compare mostra o diff entre duas análises do histórico:
// /comparar?a=<antiga>&b=<nova> (seletor = posição ou ID).
// format=json devolve o diff em JSON.
func (s *Server) compare(w http.ResponseWriter, r *http.Request) {
	hist, ok := s.loadHistoryOr404(w)
	if !ok {
		return
	}
	oldR, err := scanner.FindReport(hist, r.URL.Query().Get("a"))
	if err != nil {
		http.Error(w, "análise antiga: "+err.Error(), http.StatusBadRequest)
		return
	}
	newR, err := scanner.FindReport(hist, r.URL.Query().Get("b"))
	if err != nil {
		http.Error(w, "análise nova: "+err.Error(), http.StatusBadRequest)
		return
	}
	if newR.ScannedAt.Before(oldR.ScannedAt) {
		oldR, newR = newR, oldR
	}
	diff := scanner.CompareReports(oldR, newR)
	securityHeaders(w)
	if r.URL.Query().Get("format") == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(diff)
		return
	}
	html, err := scanner.RenderHTMLWithDiff(newR, diff)
	if err != nil {
		http.Error(w, fmt.Sprintf("erro ao gerar relatório: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

// reportFile entrega o relatório de uma análise do histórico em HTML ou
// PDF, conforme a rota: /relatorio.html?i=<seletor> ou .pdf.
func (s *Server) reportFile(w http.ResponseWriter, r *http.Request) {
	hist, ok := s.loadHistoryOr404(w)
	if !ok {
		return
	}
	report, err := scanner.FindReport(hist, r.URL.Query().Get("i"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Inclui a comparação com a anterior do mesmo host, se houver.
	var diff *scanner.Diff
	if prev := scanner.PreviousFor(hist, report); prev != nil &&
		prev.ScannedAt.Before(report.ScannedAt) {
		diff = scanner.CompareReports(prev, report)
	}
	securityHeaders(w)
	if strings.HasSuffix(r.URL.Path, ".pdf") {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="scanner-%s.pdf"`, report.Host))
		_, _ = w.Write(scanner.RenderPDF(report, diff))
		return
	}
	html, err := scanner.RenderHTMLWithDiff(report, diff)
	if err != nil {
		http.Error(w, fmt.Sprintf("erro ao gerar relatório: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}
