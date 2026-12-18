package scanner

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

// commonPorts é a lista padrão: serviços que, abertos pra internet,
// contam uma história (site, e-mail, banco, acesso remoto). Não é scan
// de faixa inteira — é sondagem pontual, só no host que o usuário informou.
var commonPorts = []struct {
	port    int
	service string
}{
	{21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"},
	{80, "HTTP"}, {443, "HTTPS"}, {3306, "MySQL"}, {3389, "RDP"},
	{5432, "PostgreSQL"}, {6379, "Redis"}, {8080, "HTTP alternativo"},
	{8443, "HTTPS alternativo"}, {27017, "MongoDB"},
}

// ServiceName devolve o nome conhecido da porta (ou "desconhecido").
func ServiceName(port int) string {
	for _, p := range commonPorts {
		if p.port == port {
			return p.service
		}
	}
	return "desconhecido"
}

// DefaultPorts devolve só os números das portas padrão.
func DefaultPorts() []int {
	ports := make([]int, len(commonPorts))
	for i, p := range commonPorts {
		ports[i] = p.port
	}
	return ports
}

// ScanPorts tenta conectar (TCP connect) em cada porta, todas em paralelo
// com goroutines e timeout curto. Porta que aceita conexão = aberta.
// Porta que recusa ou não responde dentro do timeout = fechada/filtrada
// (pra esse relatório, os dois casos são "não exposta", então não
// diferencio — limitação documentada no README).
func ScanPorts(ctx context.Context, host string, ports []int, timeout time.Duration) []PortResult {
	if len(ports) == 0 {
		ports = DefaultPorts()
	}
	results := make([]PortResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			dialer := net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			open := err == nil
			if open {
				conn.Close()
			}
			results[i] = PortResult{Port: port, Service: ServiceName(port), Open: open}
		}(i, port)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results
}
