package scanner

import (
	"bytes"
	"fmt"
	"strings"
)

// RenderPDF gera o relatório em PDF binário usando SÓ a biblioteca padrão.
//
// Por que na mão, mano? Porque a promessa do projeto é zero dependência
// externa e binário único — puxar uma lib de PDF quebraria isso. PDF é um
// formato de texto com tabela de offsets (xref): dá pra montar um
// documento válido com fonte base Helvetica (que todo leitor já tem, sem
// embutir fonte), paginação simples e quebra de linha por contagem de
// caracteres. Não é um motor de layout: é relatório legível, imprimível e
// compartilhável. Quem quiser o visual completo usa o HTML (que também
// imprime/salva em PDF pelo navegador).
//
// Texto sai em WinAnsi (Latin-1): cobre acento do PT-BR; caractere fora
// disso (emoji, ✓) vira substituto ASCII.
func RenderPDF(r *Report, d *Diff) []byte {
	doc := &pdfDoc{}
	doc.line("Relatório de segurança - "+r.Host, 17, true, 12)
	doc.line(r.FinalURL, 11, false, 4)
	meta := fmt.Sprintf("HTTP %d | analisado em %s | %d ms", r.StatusCode,
		r.ScannedAt.Format("02/01/2006 15:04"), r.DurationMS)
	if r.ID != "" {
		meta += " | ID " + r.ID
	}
	doc.line(meta, 10, false, 16)
	doc.line(fmt.Sprintf("NOTA: %s (%d/100)", r.Grade, r.Score), 20, true, 8)
	if r.TLS != nil {
		doc.line(fmt.Sprintf("TLS %s | emissor: %s | válido até %s (%d dias) | cadeia confiável: %v",
			r.TLS.Version, r.TLS.Issuer, r.TLS.NotAfter.Format("02/01/2006"),
			r.TLS.DaysLeft, r.TLS.Verified), 10, false, 8)
	}

	if d != nil {
		doc.line("Comparação com a análise anterior", 13, true, 4)
		doc.line(fmt.Sprintf("%s (%d/100) em %s -> %s (%d/100) em %s [%+d, %s]",
			d.GradeFrom, d.ScoreFrom, d.FromAt.Format("02/01/2006 15:04"),
			d.GradeTo, d.ScoreTo, d.ToAt.Format("02/01/2006 15:04"),
			d.ScoreDelta, d.Verdict), 10, false, 2)
		for _, f := range d.Resolved {
			doc.line("[resolvido] "+f.Title, 10, false, 0)
		}
		for _, f := range d.NewFindings {
			doc.line("[novo] "+f.Title, 10, false, 0)
		}
		if len(d.Persistent) > 0 {
			doc.line(fmt.Sprintf("Persistentes: %d achado(s) continuam lá.", len(d.Persistent)), 10, false, 2)
		}
		for _, p := range d.PortsOpened {
			doc.line(fmt.Sprintf("Porta %d (%s) ABRIU desde a última análise.", p.Port, p.Service), 10, false, 0)
		}
		for _, p := range d.PortsClosed {
			doc.line(fmt.Sprintf("Porta %d (%s) fechou desde a última análise.", p.Port, p.Service), 10, false, 0)
		}
		doc.blank(6)
	}

	counts := map[Severity]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	doc.line(fmt.Sprintf("Resumo: crítica %d | alta %d | média %d | baixa %d | info %d | checagens OK %d",
		counts[SevCritica], counts[SevAlta], counts[SevMedia], counts[SevBaixa],
		counts[SevInfo], len(r.Passed)), 10, true, 8)

	if len(r.Findings) == 0 {
		doc.line("Nenhum achado. Tá redondo, mano.", 11, false, 6)
	}
	for _, g := range groupBySeverity(r.Findings) {
		doc.line(fmt.Sprintf("Severidade %s (%d)", strings.ToUpper(g.Label), len(g.Findings)), 13, true, 4)
		for _, f := range g.Findings {
			doc.line(f.Title+" ("+f.Category+")", 11, true, 1)
			doc.wrap(f.Description, 10)
			if f.Evidence != "" {
				doc.wrap("Evidência: "+f.Evidence, 10)
			}
			doc.wrap("Como corrigir: "+f.Fix, 10)
			doc.blank(6)
		}
	}

	if len(r.Passed) > 0 {
		doc.line("Checagens OK", 13, true, 4)
		for _, p := range r.Passed {
			doc.wrap("- "+p, 10)
		}
		doc.blank(6)
	}
	if len(r.Ports) > 0 {
		doc.line("Portas comuns sondadas", 13, true, 4)
		for _, p := range r.Ports {
			state := "fechada/filtrada"
			if p.Open {
				state = "ABERTA"
			}
			doc.line(fmt.Sprintf("%d/%s - %s", p.Port, p.Service, state), 10, false, 0)
		}
		doc.blank(6)
	}
	doc.line("Gerado pelo scanner-vulnerabilidades-web (Go, só biblioteca padrão).", 9, false, 0)
	doc.line("Hardening de superfície — não substitui pentest. Use só em site próprio ou autorizado.", 9, false, 0)
	return doc.build()
}

// pdfDoc acumula linhas de texto já paginadas (A4) e monta o arquivo.
// Geometria: página 595x842pt, margem 48pt, área útil de 499pt.
type pdfDoc struct {
	pages [][]pdfLine
	y     float64 // posição vertical atual (de cima pra baixo)
}

type pdfLine struct {
	text string
	size int
	bold bool
	y    float64 // baseline, em coordenadas PDF (origem embaixo)
}

const (
	pdfPageW   = 595.0
	pdfPageH   = 842.0
	pdfMargin  = 48.0
	pdfTop     = 56.0 // distância do topo até a primeira baseline
	pdfBottom  = 56.0 // distância da base; abaixo disso, página nova
	pdfLeading = 1.35 // altura da linha = tamanho da fonte * isso
)

func (d *pdfDoc) ensurePage() {
	if len(d.pages) == 0 {
		d.pages = append(d.pages, nil)
		d.y = pdfTop
	}
}

// line adiciona uma linha (quebrando se for longa demais pra página) e
// avança gap pontos extras depois.
func (d *pdfDoc) line(text string, size int, bold bool, gap float64) {
	for _, chunk := range wrapText(text, maxChars(size)) {
		d.ensurePage()
		if d.y > pdfPageH-pdfBottom {
			d.pages = append(d.pages, nil)
			d.y = pdfTop
		}
		d.pages[len(d.pages)-1] = append(d.pages[len(d.pages)-1],
			pdfLine{text: chunk, size: size, bold: bold, y: pdfPageH - d.y})
		d.y += float64(size) * pdfLeading
	}
	d.y += gap
}

func (d *pdfDoc) wrap(text string, size int) { d.line(text, size, false, 0) }
func (d *pdfDoc) blank(gap float64)          { d.ensurePage(); d.y += gap }

// maxChars estima quantos caracteres cabem na largura útil. Helvetica tem
// largura média ~0,52em; usar 0,55 dá folga pra não vazar da margem.
func maxChars(size int) int {
	return int((pdfPageW - 2*pdfMargin) / (float64(size) * 0.55))
}

// wrapText quebra por palavra; palavra gigante (URL, evidência) é cortada
// na marra pra não estourar a página.
func wrapText(text string, max int) []string {
	if max < 10 {
		max = 10
	}
	var lines []string
	for _, paragraph := range strings.Split(text, "\n") {
		words := strings.Fields(paragraph)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		cur := ""
		for _, w := range words {
			for len([]rune(w)) > max {
				if cur != "" {
					lines = append(lines, cur)
					cur = ""
				}
				r := []rune(w)
				lines = append(lines, string(r[:max]))
				w = string(r[max:])
			}
			switch {
			case cur == "":
				cur = w
			case len([]rune(cur))+1+len([]rune(w)) <= max:
				cur += " " + w
			default:
				lines = append(lines, cur)
				cur = w
			}
		}
		if cur != "" {
			lines = append(lines, cur)
		}
	}
	return lines
}

// pdfEscape converte o texto pra WinAnsi e escapa o que a sintaxe de
// string do PDF exige: parênteses e barra invertida.
func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r >= 0xa0 && r <= 0xff:
			// Latin-1 == WinAnsi nessa faixa (á, ç, ã, é...).
			b.WriteByte(byte(r))
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// build serializa o PDF: catálogo, páginas, fontes base e um stream de
// conteúdo por página, com a xref calculada a partir dos offsets reais.
func (d *pdfDoc) build() []byte {
	d.ensurePage()
	// Objetos: 1=catálogo, 2=páginas, 3=Helvetica, 4=Helvetica-Bold,
	// depois pares (página, conteúdo) a partir do 5.
	var objects []string
	kids := make([]string, len(d.pages))
	for i := range d.pages {
		kids[i] = fmt.Sprintf("%d 0 R", 5+2*i)
	}
	objects = append(objects,
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(d.pages)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
	)
	for i, page := range d.pages {
		contentObj := 6 + 2*i
		objects = append(objects, fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] "+
				"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			pdfPageW, pdfPageH, contentObj))
		var stream strings.Builder
		for _, ln := range page {
			font := "F1"
			if ln.bold {
				font = "F2"
			}
			fmt.Fprintf(&stream, "BT /%s %d Tf %.0f %.1f Td (%s) Tj ET\n",
				font, ln.size, pdfMargin, ln.y, pdfEscape(ln.text))
		}
		// Rodapé com número da página.
		fmt.Fprintf(&stream, "BT /F1 9 Tf %.0f 32 Td (%s) Tj ET\n",
			pdfPageW/2-30, pdfEscape(fmt.Sprintf("página %d de %d", i+1, len(d.pages))))
		s := stream.String()
		objects = append(objects, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(s), s))
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		offsets[i+1] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xrefPos := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(objects)+1, xrefPos)
	return buf.Bytes()
}
