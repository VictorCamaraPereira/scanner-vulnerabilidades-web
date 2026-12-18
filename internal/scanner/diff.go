package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Diff é a comparação entre duas análises (antiga -> nova): a nota subiu ou
// caiu, quais achados apareceram, quais sumiram (corrigidos!), quais
// continuam lá, portas que abriram/fecharam e checagens que passaram a
// passar (ou pararam de passar). É a resposta pra "melhorou ou piorou
// desde a última vez, mano?".
type Diff struct {
	Host       string    `json:"host"`
	FromID     string    `json:"de_id,omitempty"`
	ToID       string    `json:"para_id,omitempty"`
	FromAt     time.Time `json:"de_em"`
	ToAt       time.Time `json:"para_em"`
	ScoreFrom  int       `json:"nota_de"`
	ScoreTo    int       `json:"nota_para"`
	ScoreDelta int       `json:"nota_delta"` // positivo = melhorou
	GradeFrom  string    `json:"letra_de"`
	GradeTo    string    `json:"letra_para"`
	Verdict    string    `json:"veredito"` // "melhorou", "piorou" ou "igual"
	// SeverityDelta conta achados por severidade (nova - antiga):
	// negativo é bom (menos problema daquela severidade).
	SeverityDelta map[Severity]int `json:"delta_por_severidade"`
	NewFindings   []Finding        `json:"achados_novos"`
	Resolved      []Finding        `json:"achados_resolvidos"`
	Persistent    []Finding        `json:"achados_persistentes"`
	// SeverityChanges: mesmo achado nas duas, mas a severidade mudou
	// (ex.: cert "vence em <30 dias" virou "vence em <7 dias" — na
	// prática são IDs diferentes, mas regra que muda de peso cai aqui).
	SeverityChanges []SeverityChange `json:"mudancas_de_severidade,omitempty"`
	PortsOpened     []PortResult     `json:"portas_que_abriram,omitempty"`
	PortsClosed     []PortResult     `json:"portas_que_fecharam,omitempty"`
	PassedGained    []string         `json:"checagens_que_passaram_a_passar,omitempty"`
	PassedLost      []string         `json:"checagens_que_pararam_de_passar,omitempty"`
	// TLSDaysDelta é a variação dos dias restantes do certificado
	// (nil se alguma das análises não tem TLS).
	TLSDaysDelta *int `json:"tls_dias_delta,omitempty"`
}

// SeverityChange registra um achado presente nas duas análises cuja
// severidade mudou.
type SeverityChange struct {
	Title string   `json:"titulo"`
	From  Severity `json:"de"`
	To    Severity `json:"para"`
}

// findingKey identifica "o mesmo achado" entre duas análises. ID sozinho
// não basta: cookie sem Secure gera um achado por cookie (o nome vai no
// título) e porta aberta tem o número no ID. ID+título cobre os dois.
// Evidência fica de fora de propósito: se só a evidência mudou, o achado
// continua sendo o mesmo problema.
func findingKey(f Finding) string { return f.ID + "\x00" + f.Title }

// CompareReports monta o diff antiga -> nova. A comparação de achados é
// por multiconjunto (contagem por chave), então dois cookies com o mesmo
// problema contam certo mesmo se um deles for corrigido.
func CompareReports(oldR, newR *Report) *Diff {
	d := &Diff{
		Host:          newR.Host,
		FromID:        oldR.ID,
		ToID:          newR.ID,
		FromAt:        oldR.ScannedAt,
		ToAt:          newR.ScannedAt,
		ScoreFrom:     oldR.Score,
		ScoreTo:       newR.Score,
		ScoreDelta:    newR.Score - oldR.Score,
		GradeFrom:     oldR.Grade,
		GradeTo:       newR.Grade,
		SeverityDelta: map[Severity]int{},
		NewFindings:   []Finding{},
		Resolved:      []Finding{},
		Persistent:    []Finding{},
	}
	switch {
	case d.ScoreDelta > 0:
		d.Verdict = "melhorou"
	case d.ScoreDelta < 0:
		d.Verdict = "piorou"
	default:
		d.Verdict = "igual"
	}
	for _, sev := range []Severity{SevCritica, SevAlta, SevMedia, SevBaixa, SevInfo} {
		delta := countSeverity(newR.Findings, sev) - countSeverity(oldR.Findings, sev)
		if delta != 0 {
			d.SeverityDelta[sev] = delta
		}
	}

	oldByKey := groupFindings(oldR.Findings)
	newByKey := groupFindings(newR.Findings)
	for key, news := range newByKey {
		olds := oldByKey[key]
		common := min(len(olds), len(news))
		for i := 0; i < common; i++ {
			d.Persistent = append(d.Persistent, news[i])
			if olds[i].Severity != news[i].Severity {
				d.SeverityChanges = append(d.SeverityChanges, SeverityChange{
					Title: news[i].Title, From: olds[i].Severity, To: news[i].Severity,
				})
			}
		}
		d.NewFindings = append(d.NewFindings, news[common:]...)
	}
	for key, olds := range oldByKey {
		common := min(len(olds), len(newByKey[key]))
		d.Resolved = append(d.Resolved, olds[common:]...)
	}
	sortFindings(d.NewFindings)
	sortFindings(d.Resolved)
	sortFindings(d.Persistent)
	sort.Slice(d.SeverityChanges, func(i, j int) bool {
		return d.SeverityChanges[i].Title < d.SeverityChanges[j].Title
	})

	d.PortsOpened, d.PortsClosed = diffPorts(oldR.Ports, newR.Ports)
	d.PassedGained = missingFrom(newR.Passed, oldR.Passed)
	d.PassedLost = missingFrom(oldR.Passed, newR.Passed)
	if oldR.TLS != nil && newR.TLS != nil {
		delta := newR.TLS.DaysLeft - oldR.TLS.DaysLeft
		d.TLSDaysDelta = &delta
	}
	return d
}

func countSeverity(findings []Finding, sev Severity) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

func groupFindings(findings []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range findings {
		k := findingKey(f)
		out[k] = append(out[k], f)
	}
	return out
}

// diffPorts compara só portas sondadas nas duas análises: porta que só foi
// sondada numa delas (ex.: --no-ports numa rodada) não vira "abriu/fechou".
func diffPorts(oldPorts, newPorts []PortResult) (opened, closed []PortResult) {
	oldOpen := map[int]PortResult{}
	for _, p := range oldPorts {
		oldOpen[p.Port] = p
	}
	for _, p := range newPorts {
		old, seen := oldOpen[p.Port]
		if !seen {
			continue
		}
		switch {
		case p.Open && !old.Open:
			opened = append(opened, p)
		case !p.Open && old.Open:
			closed = append(closed, p)
		}
	}
	sort.Slice(opened, func(i, j int) bool { return opened[i].Port < opened[j].Port })
	sort.Slice(closed, func(i, j int) bool { return closed[i].Port < closed[j].Port })
	return opened, closed
}

// missingFrom devolve os itens de a que não estão em b (sem repetir).
func missingFrom(a, b []string) []string {
	inB := map[string]bool{}
	for _, s := range b {
		inB[s] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range a {
		if !inB[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RenderDiffText monta a comparação pro terminal.
func RenderDiffText(d *Diff) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n--- Comparação com a análise anterior ---\n")
	fmt.Fprintf(&b, "%s: %s (%d/100) em %s  ->  %s (%d/100) em %s  [%+d, %s]\n",
		d.Host, d.GradeFrom, d.ScoreFrom, d.FromAt.Format("02/01/2006 15:04"),
		d.GradeTo, d.ScoreTo, d.ToAt.Format("02/01/2006 15:04"), d.ScoreDelta, d.Verdict)
	if len(d.SeverityDelta) > 0 {
		var parts []string
		for _, sev := range []Severity{SevCritica, SevAlta, SevMedia, SevBaixa, SevInfo} {
			if delta, ok := d.SeverityDelta[sev]; ok {
				parts = append(parts, fmt.Sprintf("%s %+d", sev, delta))
			}
		}
		fmt.Fprintf(&b, "Achados por severidade: %s\n", strings.Join(parts, " · "))
	}
	writeFindingList(&b, "✅ Resolvidos (sumiram)", d.Resolved)
	writeFindingList(&b, "🆕 Novos (apareceram)", d.NewFindings)
	for _, c := range d.SeverityChanges {
		fmt.Fprintf(&b, "  ⚠️  %s: severidade %s -> %s\n", c.Title, c.From, c.To)
	}
	if len(d.Persistent) > 0 {
		fmt.Fprintf(&b, "Persistentes (continuam lá): %d\n", len(d.Persistent))
		for _, f := range d.Persistent {
			fmt.Fprintf(&b, "  [%s] %s\n", strings.ToUpper(string(f.Severity)), f.Title)
		}
	}
	for _, p := range d.PortsOpened {
		fmt.Fprintf(&b, "  🔓 Porta %d (%s) ABRIU desde a última análise\n", p.Port, p.Service)
	}
	for _, p := range d.PortsClosed {
		fmt.Fprintf(&b, "  🔒 Porta %d (%s) fechou desde a última análise\n", p.Port, p.Service)
	}
	for _, p := range d.PassedGained {
		fmt.Fprintf(&b, "  ✓ Passou a passar: %s\n", p)
	}
	for _, p := range d.PassedLost {
		fmt.Fprintf(&b, "  ✗ Parou de passar: %s\n", p)
	}
	if d.TLSDaysDelta != nil && *d.TLSDaysDelta != 0 {
		fmt.Fprintf(&b, "Certificado TLS: %+d dias restantes em relação à análise anterior\n", *d.TLSDaysDelta)
	}
	if len(d.NewFindings) == 0 && len(d.Resolved) == 0 && d.ScoreDelta == 0 {
		b.WriteString("Nada mudou desde a última análise.\n")
	}
	return b.String()
}

func writeFindingList(b *strings.Builder, title string, findings []Finding) {
	if len(findings) == 0 {
		return
	}
	fmt.Fprintf(b, "%s: %d\n", title, len(findings))
	for _, f := range findings {
		fmt.Fprintf(b, "  [%s] %s\n", strings.ToUpper(string(f.Severity)), f.Title)
	}
}
