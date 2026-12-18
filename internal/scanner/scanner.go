package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// NormalizeURL aceita "exemplo.com.br", "http://..." ou "https://..." e
// devolve a URL completa. Sem esquema, assume HTTPS (o padrão seguro).
func NormalizeURL(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("URL vazia")
	}
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil {
		return "", fmt.Errorf("URL inválida: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("só analiso http/https, não %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("URL sem host: %q", input)
	}
	return u.String(), nil
}

// isPrivateIP diz se o IP é loopback/privado/link-local — ou seja, rede
// interna de alguém, não internet pública.
func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// checkHostAllowed bloqueia host que resolve pra rede interna quando
// AllowPrivate está desligado (modo servidor web). Limitação honesta:
// existe uma janela de DNS rebinding entre essa checagem e a requisição
// (o nome pode resolver de novo, diferente) — fechar isso de vez exige
// discar direto no IP validado, que fica como evolução documentada.
func checkHostAllowed(ctx context.Context, host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if isPrivateIP(ip) {
			return fmt.Errorf("host %s é IP de rede interna/loopback; análise bloqueada neste modo (use -allow-private se o site é seu)", host)
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("não consegui resolver %s: %w", host, err)
	}
	for _, ip := range ips {
		if isPrivateIP(ip) {
			return fmt.Errorf("host %s resolve pra IP de rede interna (%s); análise bloqueada neste modo", host, ip)
		}
	}
	return nil
}

type fetchResult struct {
	finalURL  string
	status    int
	header    http.Header
	cookies   []*http.Cookie
	body      string
	redirects []string
	err       error
}

// fetch faz o GET principal seguindo até 5 redirecionamentos e registrando
// a cadeia. O TLS aqui usa InsecureSkipVerify de propósito: scanner não
// pode abortar justamente no site com certificado quebrado — ele precisa
// entrar, coletar o certificado e REPORTAR o problema (a verificação de
// verdade acontece em inspectTLS, com x509.Verify). Isso é o oposto do
// que um cliente normal deve fazer, e é exatamente o que ferramenta de
// análise faz.
func fetch(ctx context.Context, rawURL string, timeout time.Duration) fetchResult {
	var redirects []string
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// Respeita HTTP(S)_PROXY do ambiente: em rede corporativa
			// (ou atrás de proxy) sem isso a análise nem sai do lugar.
			// A inspeção TLS e as portas, que discam direto, continuam
			// precisando de saída direta — limitação no README.
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // ver comentário acima
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("redirecionamentos demais (>5)")
			}
			redirects = append(redirects, via[len(via)-1].URL.String()+" -> "+req.URL.String())
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fetchResult{err: err}
	}
	req.Header.Set("User-Agent", "scanner-vulnerabilidades-web/1.0 (ferramenta de portfolio; analise autorizada)")
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{err: err, redirects: redirects}
	}
	defer resp.Body.Close()
	// Só um trecho do corpo: serve pra detectar conteúdo misto, não pra
	// baixar o site inteiro.
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return fetchResult{
		finalURL: resp.Request.URL.String(), status: resp.StatusCode,
		header: resp.Header, cookies: resp.Cookies(), body: string(bodyBytes),
		redirects: redirects,
	}
}

// probeHTTPRedirect testa se http://host redireciona pra https://.
// Devolve (redirecionaPraHTTPS, respondeuSemRedirecionar).
func probeHTTPRedirect(ctx context.Context, host string, timeout time.Duration) (bool, bool) {
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // quero ver o primeiro salto, não seguir
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("User-Agent", "scanner-vulnerabilidades-web/1.0 (ferramenta de portfolio; analise autorizada)")
	resp, err := client.Do(req)
	if err != nil {
		return false, false // porta 80 fechada/filtrada: nada a reportar aqui
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
		return true, false
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, true
	}
	return false, false
}

// Scan roda a análise completa de uma URL.
//
// As checagens de rede rodam em paralelo com goroutines (fetch principal,
// inspeção TLS, sonda de redirect HTTP e portas) porque são independentes
// e cada uma espera rede — em série, o relatório demoraria a soma de
// todos os timeouts; em paralelo, demora mais ou menos o maior deles.
// É o uso clássico de goroutine: trabalho travado em I/O, não em CPU.
func Scan(ctx context.Context, rawInput string, opts Options) (*Report, error) {
	start := time.Now()
	normalized, err := NormalizeURL(rawInput)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(normalized)
	host := u.Hostname()
	if !opts.AllowPrivate {
		if err := checkHostAllowed(ctx, host); err != nil {
			return nil, err
		}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.PortTimeout <= 0 {
		opts.PortTimeout = 700 * time.Millisecond
	}

	isHTTPS := u.Scheme == "https"
	tlsPort := u.Port()
	if tlsPort == "" {
		tlsPort = "443"
	}

	var wg sync.WaitGroup
	fetchCh := make(chan fetchResult, 1)
	tlsCh := make(chan *TLSInfo, 1)
	redirectCh := make(chan [2]bool, 1)
	portsCh := make(chan []PortResult, 1)

	wg.Add(1)
	go func() { defer wg.Done(); fetchCh <- fetch(ctx, normalized, opts.Timeout) }()

	if isHTTPS {
		wg.Add(1)
		go func() { defer wg.Done(); tlsCh <- inspectTLS(ctx, host, tlsPort, opts.Timeout) }()

		// Sonda de redirect só faz sentido no host padrão (sem porta
		// exótica): http://host/ tem que cair em https://host/.
		if u.Port() == "" || u.Port() == "443" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, semRedirect := probeHTTPRedirect(ctx, host, opts.Timeout)
				redirectCh <- [2]bool{ok, semRedirect}
			}()
		} else {
			redirectCh <- [2]bool{}
		}
	} else {
		tlsCh <- nil
		redirectCh <- [2]bool{}
	}

	if opts.CheckPorts {
		wg.Add(1)
		go func() { defer wg.Done(); portsCh <- ScanPorts(ctx, host, opts.Ports, opts.PortTimeout) }()
	} else {
		portsCh <- nil
	}
	wg.Wait()

	fr := <-fetchCh
	if fr.err != nil {
		return nil, fmt.Errorf("não consegui acessar %s: %w", normalized, fr.err)
	}
	tlsInfo := <-tlsCh
	redirect := <-redirectCh
	ports := <-portsCh

	finalURL, _ := url.Parse(fr.finalURL)
	finalHTTPS := finalURL.Scheme == "https"

	findings, passed := CheckHeaders(fr.header, finalHTTPS, fr.cookies, fr.body)

	// Downgrade na cadeia de redirect: começou HTTPS e caiu pra HTTP.
	for _, r := range fr.redirects {
		if strings.HasPrefix(r, "https://") && strings.Contains(r, " -> http://") {
			findings = append(findings, Finding{
				ID: "redirect-downgrade", Title: "Redirecionamento de HTTPS pra HTTP (downgrade)", Severity: SevAlta, Category: "transporte",
				Description: "A cadeia de redirecionamento sai do HTTPS e volta pro HTTP puro, jogando fora a proteção no meio do caminho.",
				Evidence:    r,
				Fix:         "Todos os redirecionamentos devem permanecer em https://.",
			})
			break
		}
	}

	if isHTTPS {
		tlsFindings, tlsPassed := CheckTLS(tlsInfo, time.Now())
		findings = append(findings, tlsFindings...)
		passed = append(passed, tlsPassed...)
		if tlsInfo == nil {
			findings = append(findings, Finding{
				ID: "tls-nao-inspecionado", Title: "Não consegui inspecionar o certificado TLS", Severity: SevInfo, Category: "tls",
				Description: "A conexão TLS direta falhou (firewall, SNI ou porta diferente), então validade/emissor não foram conferidos nesta análise.",
				Fix:         "Confira manualmente com: openssl s_client -connect " + host + ":443 -servername " + host,
			})
		}
		switch {
		case redirect[0]:
			passed = append(passed, "HTTP redireciona pra HTTPS")
		case redirect[1]:
			findings = append(findings, Finding{
				ID: "http-sem-redirect", Title: "HTTP responde sem redirecionar pra HTTPS", Severity: SevMedia, Category: "transporte",
				Description: "Quem digita o endereço sem https (ou clica num link antigo) fica no HTTP puro, sem criptografia, mesmo o site tendo certificado.",
				Evidence:    "http://" + host + "/ respondeu 2xx direto",
				Fix:         "Redirecione todo http:// pra https:// com 301 (e ligue o HSTS).",
			})
		}
	}

	portFindings, portPassed := CheckPorts(ports)
	findings = append(findings, portFindings...)
	passed = append(passed, portPassed...)

	sortFindings(findings)
	score, grade := Score(findings)

	return &Report{
		URL: normalized, FinalURL: fr.finalURL, Host: host,
		ScannedAt: time.Now(), StatusCode: fr.status,
		Score: score, Grade: grade,
		Findings: findings, Passed: passed,
		Ports: ports, TLS: tlsInfo, Redirects: fr.redirects,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}
