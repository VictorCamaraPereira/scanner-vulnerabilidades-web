// Scanner de Vulnerabilidades Web — ferramenta de portfólio do Victor.
//
// Uso:
//
//	scanner https://meusite.com.br          analisa e mostra o relatório
//	scanner https://meusite.com.br --json   relatório em JSON (pra script/CI)
//	scanner https://meusite.com.br --html relatorio.html --pdf relatorio.pdf
//	scanner historico                       lista as análises salvas
//	scanner comparar                        última vs. anterior do mesmo host
//	scanner comparar 3 1                    análise 3 (antiga) vs. 1 (nova)
//	scanner serve                           sobe a interface web local
//
// Regra ética fixa: só site próprio ou com autorização.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"scanner/internal/scanner"
	"scanner/internal/web"
)

const defaultHistoryPath = "scanner-history.json"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			if err := runServe(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "erro:", err)
				os.Exit(1)
			}
			return
		case "historico", "histórico":
			os.Exit(runHistory(os.Args[2:]))
		case "comparar":
			os.Exit(runCompare(os.Args[2:]))
		}
	}
	os.Exit(runScan(os.Args[1:]))
}

// splitPositional separa o primeiro argumento posicional das flags, porque
// o pacote flag para no primeiro não-flag e a gente quer aceitar flag
// antes ou depois da URL/seletor.
// valueFlags são as flags que consomem o argumento seguinte como valor;
// sem saber disso, "comparar --pdf relatorio.pdf" comeria o nome do
// arquivo como se fosse um seletor de análise.
func splitPositional(args []string, maxPositional int, valueFlags ...string) (positional, rest []string) {
	needsValue := map[string]bool{}
	for _, f := range valueFlags {
		needsValue["-"+f] = true
		needsValue["--"+f] = true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if needsValue[a] && i+1 < len(args) {
			rest = append(rest, a, args[i+1])
			i++
			continue
		}
		if len(positional) < maxPositional && len(a) > 0 && a[0] != '-' {
			positional = append(positional, a)
		} else {
			rest = append(rest, a)
		}
	}
	return positional, rest
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scanner", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "imprime o relatório em JSON")
	htmlOut := fs.String("html", "", "grava o relatório exportável neste arquivo HTML (imprimível)")
	pdfOut := fs.String("pdf", "", "grava o relatório neste arquivo PDF")
	noPorts := fs.Bool("no-ports", false, "não sonda portas comuns")
	noHistory := fs.Bool("no-history", false, "não grava no histórico local")
	compareFlag := fs.Bool("compare", false, "inclui a comparação com a análise anterior também no JSON")
	noCompare := fs.Bool("no-compare", false, "não compara com a análise anterior do mesmo host")
	historyPath := fs.String("history", defaultHistoryPath, "arquivo do histórico")
	failUnder := fs.Int("fail-under", 0, "sai com código 1 se a nota ficar abaixo disso (útil em CI)")
	timeout := fs.Duration("timeout", 10*time.Second, "timeout da requisição principal")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Uso: scanner <url> [flags] | scanner historico | scanner comparar [antiga nova] | scanner serve [flags]\n\n")
		fmt.Fprintf(os.Stderr, "Analise só site seu ou com autorização, tá ligado?\n\nFlags:\n")
		fs.PrintDefaults()
	}
	positional, rest := splitPositional(args, 1, "html", "pdf", "history", "fail-under", "timeout")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	positional = append(positional, fs.Args()...)
	if len(positional) != 1 {
		fs.Usage()
		return 2
	}

	opts := scanner.DefaultOptions()
	opts.Timeout = *timeout
	opts.CheckPorts = !*noPorts

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	report, err := scanner.Scan(ctx, positional[0], opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		return 1
	}

	// Comparação: pega a análise anterior do mesmo host ANTES de gravar a
	// nova no histórico (senão ela compararia consigo mesma).
	hist := &scanner.History{Path: *historyPath}
	var diff *scanner.Diff
	if !*noCompare {
		if previous, err := hist.Load(); err == nil {
			if prev := scanner.PreviousFor(previous, report); prev != nil {
				diff = scanner.CompareReports(prev, report)
			}
		}
	}
	if !*noHistory {
		if err := hist.Append(report); err != nil {
			fmt.Fprintln(os.Stderr, "aviso: não gravei o histórico:", err)
		} else if diff != nil {
			diff.ToID = report.ID
		}
	}
	if *htmlOut != "" {
		html, err := scanner.RenderHTMLWithDiff(report, diff)
		if err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gerar HTML:", err)
			return 1
		}
		if err := os.WriteFile(*htmlOut, []byte(html), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gravar HTML:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "relatório HTML gravado em", *htmlOut)
	}
	if *pdfOut != "" {
		if err := os.WriteFile(*pdfOut, scanner.RenderPDF(report, diff), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gravar PDF:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "relatório PDF gravado em", *pdfOut)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if *compareFlag && diff != nil {
			// Com --compare o JSON vira {relatorio, comparacao}; sem ele,
			// continua sendo só o relatório (não quebra script existente).
			_ = enc.Encode(map[string]any{"relatorio": report, "comparacao": diff})
		} else {
			_ = enc.Encode(report)
		}
	} else {
		fmt.Print(scanner.RenderText(report))
		if diff != nil {
			fmt.Print(scanner.RenderDiffText(diff))
		}
	}

	if *failUnder > 0 && report.Score < *failUnder {
		fmt.Fprintf(os.Stderr, "\nnota %d abaixo do mínimo %d (--fail-under)\n", report.Score, *failUnder)
		return 1
	}
	return 0
}

// runHistory lista o histórico salvo (mais recente primeiro), com posição
// e ID pra usar no "comparar".
func runHistory(args []string) int {
	fs := flag.NewFlagSet("historico", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "imprime o histórico em JSON")
	host := fs.String("host", "", "filtra por host")
	historyPath := fs.String("history", defaultHistoryPath, "arquivo do histórico")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	hist := &scanner.History{Path: *historyPath}
	reports, err := hist.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		return 1
	}
	reports = scanner.ForHost(reports, *host)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
		return 0
	}
	if len(reports) == 0 {
		fmt.Println("Histórico vazio, mano. Roda uma análise primeiro: scanner https://seusite.com.br")
		return 0
	}
	fmt.Printf("%-4s %-19s %-6s %-28s %s\n", "#", "QUANDO", "NOTA", "HOST", "ID")
	for i, r := range reports {
		fmt.Printf("%-4d %-19s %-6s %-28s %s\n", i+1,
			r.ScannedAt.Format("02/01/2006 15:04"),
			fmt.Sprintf("%s/%d", r.Grade, r.Score), truncate(r.Host, 28), r.ID)
	}
	fmt.Println("\nComparar: scanner comparar <antiga> <nova>  (posição ou ID; sem argumento = última vs. anterior do mesmo host)")
	return 0
}

// runCompare compara duas análises do histórico. Sem seletores: a mais
// recente contra a anterior do mesmo host. Com seletores: antiga nova,
// cada um posição (1 = mais recente) ou ID/prefixo.
func runCompare(args []string) int {
	fs := flag.NewFlagSet("comparar", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "imprime a comparação em JSON")
	host := fs.String("host", "", "host a considerar (padrão: o da análise mais recente)")
	htmlOut := fs.String("html", "", "grava o relatório da análise mais nova (com a comparação) neste HTML")
	pdfOut := fs.String("pdf", "", "grava o relatório da análise mais nova (com a comparação) neste PDF")
	historyPath := fs.String("history", defaultHistoryPath, "arquivo do histórico")
	positional, rest := splitPositional(args, 2, "host", "html", "pdf", "history")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	positional = append(positional, fs.Args()...)
	if len(positional) != 0 && len(positional) != 2 {
		fmt.Fprintln(os.Stderr, "Uso: scanner comparar [antiga nova] [flags]  (seletor = posição ou ID; veja: scanner historico)")
		return 2
	}

	hist := &scanner.History{Path: *historyPath}
	reports, err := hist.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		return 1
	}
	if len(reports) < 2 {
		fmt.Fprintln(os.Stderr, "erro: histórico tem menos de 2 análises — roda o scanner mais uma vez pra ter o que comparar")
		return 1
	}

	var oldR, newR *scanner.Report
	if len(positional) == 2 {
		if oldR, err = scanner.FindReport(reports, positional[0]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			return 1
		}
		if newR, err = scanner.FindReport(reports, positional[1]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			return 1
		}
		// Se a pessoa passou na ordem invertida, arruma pela data: diff é
		// sempre antiga -> nova.
		if newR.ScannedAt.Before(oldR.ScannedAt) {
			oldR, newR = newR, oldR
		}
	} else {
		filtered := scanner.ForHost(reports, *host)
		if len(filtered) == 0 {
			fmt.Fprintf(os.Stderr, "erro: nenhuma análise de %q no histórico\n", *host)
			return 1
		}
		newR = &filtered[0]
		oldR = scanner.PreviousFor(reports, newR)
		if oldR == nil {
			fmt.Fprintf(os.Stderr, "erro: só tem uma análise de %s no histórico — roda de novo depois de corrigir algo pra comparar\n", newR.Host)
			return 1
		}
	}

	diff := scanner.CompareReports(oldR, newR)
	if *htmlOut != "" {
		html, err := scanner.RenderHTMLWithDiff(newR, diff)
		if err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gerar HTML:", err)
			return 1
		}
		if err := os.WriteFile(*htmlOut, []byte(html), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gravar HTML:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "relatório HTML gravado em", *htmlOut)
	}
	if *pdfOut != "" {
		if err := os.WriteFile(*pdfOut, scanner.RenderPDF(newR, diff), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gravar PDF:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "relatório PDF gravado em", *pdfOut)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(diff)
	} else {
		fmt.Print(scanner.RenderDiffText(diff))
	}
	return 0
}

func truncate(s string, max int) string {
	if len([]rune(s)) <= max {
		return s
	}
	return string([]rune(s)[:max-1]) + "…"
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	// Localhost por padrão: ferramenta de scan não nasce exposta pra rede.
	addr := fs.String("addr", "127.0.0.1:8080", "endereço pra escutar")
	allowPrivate := fs.Bool("allow-private", false, "permite analisar IP privado/loopback (só se for testar seu site local)")
	historyPath := fs.String("history", defaultHistoryPath, "arquivo do histórico")
	if err := fs.Parse(args); err != nil {
		return err
	}
	srv := &web.Server{
		History:      &scanner.History{Path: *historyPath},
		AllowPrivate: *allowPrivate,
	}
	fmt.Printf("Scanner web em http://%s  (Ctrl+C pra parar)\n", *addr)
	fmt.Println("Lembra: só site próprio ou autorizado.")
	server := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return server.ListenAndServe()
}
