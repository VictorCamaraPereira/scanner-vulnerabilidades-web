// Package handler é o ponto de entrada na Vercel: uma função Go só,
// com o vercel.json reescrevendo todas as rotas pra cá (o caminho
// original chega preservado em r.URL.Path, então o mux interno roteia
// /login, /scan, /relatorio.pdf etc. igualzinho ao modo local).
//
// Online é admin único: a senha vem da variável de ambiente
// SCANNER_ADMIN_PASSWORD configurada no projeto da Vercel — nunca do
// código. Sem ela (ou curta demais), o login fica desligado e nada
// escaneia. Host privado continua bloqueado (AllowPrivate desligado)
// e o limite de uso do modo admin vale aqui.
//
// Os pacotes moram em pkg/ (não internal/) porque a ponte Go da
// Vercel compila este handler fora da árvore do módulo, e aí o Go
// barra import de pacote internal.
//
// Histórico: com um Vercel Blob PRIVADO conectado ao projeto (a Vercel
// injeta BLOB_READ_WRITE_TOKEN), ele persiste de verdade entre cold
// starts/redeploys — relatório de vulnerabilidade não fica público,
// continua atrás do login admin. Sem o token, cai no /tmp da instância
// (efêmero: some no cold start) como fallback honesto.
package handler

import (
	"net/http"
	"os"
	"path/filepath"

	"scanner/pkg/scanner"
	"scanner/pkg/web"
)

var handler = (&web.Server{
	History: &scanner.History{
		Path:      filepath.Join(os.TempDir(), "scanner-history.json"),
		BlobToken: os.Getenv("BLOB_READ_WRITE_TOKEN"),
		BlobPath:  "scanner/historico.json",
	},
	AdminOnly:     true,
	AdminPassword: os.Getenv("SCANNER_ADMIN_PASSWORD"),
	AllowPrivate:  false,
}).Handler()

// Handler é a função que a Vercel chama a cada requisição.
func Handler(w http.ResponseWriter, r *http.Request) {
	// Acesso direto à função (sem rewrite) cai na home, que já barra
	// quem não está logado mandando pro /login.
	if r.URL.Path == "/api" || r.URL.Path == "/api/index" {
		r.URL.Path = "/"
	}
	handler.ServeHTTP(w, r)
}
