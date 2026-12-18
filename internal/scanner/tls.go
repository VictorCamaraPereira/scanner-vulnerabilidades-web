package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// inspectTLS abre uma conexão TLS direta com o host pra coletar o
// certificado apresentado (emissor, validade, nomes) e a versão negociada.
//
// A conexão usa InsecureSkipVerify porque o objetivo é INSPECIONAR o
// certificado — inclusive o vencido/autoassinado, que uma conexão normal
// recusaria antes de mostrar qualquer dado. A confiança é avaliada logo
// depois, de forma explícita, com cert.Verify contra as raízes do sistema
// e o nome do host. Ou seja: nada é aceito "no escuro"; a verificação só
// muda de lugar pra poder virar achado no relatório em vez de erro seco.
func inspectTLS(ctx context.Context, host, port string, timeout time.Duration) *TLSInfo {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // inspeção; verificação explícita abaixo
			ServerName:         host,
			MinVersion:         tls.VersionTLS10, // aceita antigo pra conseguir reportar que é antigo
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]

	// Verificação de verdade: cadeia até raiz confiável + nome bate.
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	_, verifyErr := cert.Verify(x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
	})

	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}
	subject := cert.Subject.CommonName
	if subject == "" && len(cert.DNSNames) > 0 {
		subject = cert.DNSNames[0]
	}

	return &TLSInfo{
		Version:   tls.VersionName(state.Version),
		Issuer:    issuer,
		Subject:   subject,
		DNSNames:  cert.DNSNames,
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		DaysLeft:  int(time.Until(cert.NotAfter).Hours() / 24),
		Verified:  verifyErr == nil,
	}
}
