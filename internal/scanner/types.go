// Package scanner é o motor de checagens: cabeçalhos HTTP, TLS, cookies,
// redirecionamento e portas comuns. Ele não sabe nada de CLI nem de web —
// quem chama (main.go ou internal/web) só entrega uma URL e recebe um
// Report. Essa separação é de propósito: o mesmo motor serve pros dois
// jeitos de usar, sem duplicar regra nenhuma.
package scanner

import "time"

// Severity classifica um achado. Os valores são em PT-BR porque vão direto
// pro relatório que o usuário lê.
type Severity string

const (
	SevCritica Severity = "critica"
	SevAlta    Severity = "alta"
	SevMedia   Severity = "media"
	SevBaixa   Severity = "baixa"
	SevInfo    Severity = "info"
)

// severityWeight é quanto cada severidade tira da nota (que começa em 100).
// Os pesos são uma escolha nossa, documentada no README: um problema crítico
// (ex.: site sem HTTPS) pesa mais que três cabeçalhos menores faltando.
var severityWeight = map[Severity]int{
	SevCritica: 25,
	SevAlta:    15,
	SevMedia:   8,
	SevBaixa:   3,
	SevInfo:    0,
}

// severityOrder serve pra ordenar os achados do pior pro menos pior.
var severityOrder = map[Severity]int{
	SevCritica: 0,
	SevAlta:    1,
	SevMedia:   2,
	SevBaixa:   3,
	SevInfo:    4,
}

// Finding é um achado: o que é, por que importa, a evidência encontrada e
// como corrigir (com exemplo de configuração quando dá).
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"titulo"`
	Severity    Severity `json:"severidade"`
	Category    string   `json:"categoria"`
	Description string   `json:"por_que_importa"`
	Evidence    string   `json:"evidencia,omitempty"`
	Fix         string   `json:"como_corrigir"`
}

// PortResult é o resultado de sondar uma porta TCP do host informado.
type PortResult struct {
	Port    int    `json:"porta"`
	Service string `json:"servico"`
	Open    bool   `json:"aberta"`
}

// TLSInfo resume o certificado apresentado pelo servidor.
type TLSInfo struct {
	Version   string    `json:"versao_tls"`
	Issuer    string    `json:"emissor"`
	Subject   string    `json:"titular"`
	DNSNames  []string  `json:"nomes_dns,omitempty"`
	NotBefore time.Time `json:"valido_desde"`
	NotAfter  time.Time `json:"valido_ate"`
	DaysLeft  int       `json:"dias_restantes"`
	Verified  bool      `json:"cadeia_confiavel"`
}

// Report é o relatório completo de uma análise.
type Report struct {
	// ID identifica a análise no histórico (gerado ao gravar; vazio num
	// relatório recém-escaneado que ainda não foi persistido).
	ID         string       `json:"id,omitempty"`
	URL        string       `json:"url"`
	FinalURL   string       `json:"url_final"`
	Host       string       `json:"host"`
	ScannedAt  time.Time    `json:"analisado_em"`
	StatusCode int          `json:"status_http"`
	Score      int          `json:"nota_0_100"`
	Grade      string       `json:"nota_a_f"`
	Findings   []Finding    `json:"achados"`
	Passed     []string     `json:"checagens_ok"`
	Ports      []PortResult `json:"portas,omitempty"`
	TLS        *TLSInfo     `json:"tls,omitempty"`
	Redirects  []string     `json:"redirecionamentos,omitempty"`
	DurationMS int64        `json:"duracao_ms"`
}

// Options controla uma análise. O zero value já é utilizável via
// DefaultOptions; os campos existem pra CLI/web/testes ajustarem.
type Options struct {
	// Timeout é o teto da requisição HTTP principal.
	Timeout time.Duration
	// PortTimeout é o teto de cada tentativa de conexão TCP numa porta.
	// Curto de propósito: porta filtrada não pode travar o relatório.
	PortTimeout time.Duration
	// CheckPorts liga/desliga a sondagem de portas comuns.
	CheckPorts bool
	// Ports sobrescreve a lista padrão de portas (usado nos testes).
	Ports []int
	// AllowPrivate permite analisar host que resolve pra IP privado,
	// loopback ou link-local. Na CLI (terminal do próprio usuário) vem
	// ligado; no servidor web vem desligado por padrão, pra ninguém usar
	// a ferramenta como ponte pra rede interna de quem hospeda (SSRF).
	AllowPrivate bool
}

// DefaultOptions devolve as opções padrão da CLI.
func DefaultOptions() Options {
	return Options{
		Timeout:      10 * time.Second,
		PortTimeout:  700 * time.Millisecond,
		CheckPorts:   true,
		AllowPrivate: true,
	}
}
