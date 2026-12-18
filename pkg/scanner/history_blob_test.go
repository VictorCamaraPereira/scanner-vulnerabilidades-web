package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// blobFalso imita a REST do Vercel Blob o suficiente: list, download e
// put condicional por ETag — e registra se a gravação foi privada.
type blobFalso struct {
	mu          sync.Mutex
	dados       []byte
	etag        string
	versao      int
	privado     bool
	autorizado  bool
	conflitos   int // próximos puts respondem 412 (outra instância gravou)
	downloadURL string
}

func (b *blobFalso) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if r.Header.Get("Authorization") == "Bearer token-de-teste" {
			b.autorizado = true
		} else {
			http.Error(w, "sem token", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/download":
			_, _ = w.Write(b.dados)
		case r.Method == http.MethodGet: // list
			blobs := []map[string]string{}
			if b.dados != nil {
				blobs = append(blobs, map[string]string{
					"pathname":    "scanner/historico.json",
					"downloadUrl": b.downloadURL,
					"etag":        b.etag,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"blobs": blobs})
		case r.Method == http.MethodPut:
			if r.Header.Get("x-vercel-blob-access") == "private" {
				b.privado = true
			}
			if b.conflitos > 0 {
				b.conflitos--
				// outra instância gravou uma análise no meio
				var reps []Report
				_ = json.Unmarshal(b.dados, &reps)
				reps = append([]Report{{ID: "de-outra-instancia", Host: "outro.example.com", UsuarioID: "admin"}}, reps...)
				b.dados, _ = json.Marshal(reps)
				b.versao++
				b.etag = fmt.Sprintf("etag-%d", b.versao)
				http.Error(w, "conflito", http.StatusPreconditionFailed)
				return
			}
			if ifMatch := r.Header.Get("x-if-match"); ifMatch != "" && ifMatch != b.etag {
				http.Error(w, "conflito", http.StatusPreconditionFailed)
				return
			}
			dados, _ := io.ReadAll(r.Body)
			b.dados = dados
			b.versao++
			b.etag = fmt.Sprintf("etag-%d", b.versao)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "?", http.StatusMethodNotAllowed)
		}
	})
}

func novoHistoryBlob(t *testing.T, falso *blobFalso) *History {
	t.Helper()
	srv := httptest.NewServer(falso.handler())
	t.Cleanup(srv.Close)
	falso.downloadURL = srv.URL + "/download"
	return &History{BlobToken: "token-de-teste", BlobBaseURL: srv.URL}
}

func TestHistoryBlobPersisteEntreInstancias(t *testing.T) {
	falso := &blobFalso{}
	h1 := novoHistoryBlob(t, falso)
	rep := &Report{Host: "meusite.com.br", UsuarioID: "admin", ScannedAt: time.Now()}
	if err := h1.Append(rep); err != nil {
		t.Fatal(err)
	}
	if rep.ID == "" {
		t.Fatal("Append tinha que gerar ID")
	}
	if !falso.privado {
		t.Fatal("gravação no Blob tinha que ser access=private")
	}
	if !falso.autorizado {
		t.Fatal("requisições tinham que levar o token")
	}
	// "Cold start": instância nova, mesmo Blob — histórico continua lá.
	h2 := &History{BlobToken: "token-de-teste", BlobBaseURL: strings.TrimSuffix(falso.downloadURL, "/download")}
	reps, err := h2.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 || reps[0].Host != "meusite.com.br" || reps[0].UsuarioID != "admin" {
		t.Fatalf("histórico não sobreviveu à troca de instância: %+v", reps)
	}
}

func TestHistoryBlobConflitoRecarregaEReaplica(t *testing.T) {
	falso := &blobFalso{conflitos: 1}
	h := novoHistoryBlob(t, falso)
	rep := &Report{Host: "meusite.com.br", UsuarioID: "admin", ScannedAt: time.Now()}
	if err := h.Append(rep); err != nil {
		t.Fatal(err)
	}
	reps, err := h.Load()
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, r := range reps {
		hosts[r.Host] = true
	}
	if !hosts["meusite.com.br"] || !hosts["outro.example.com"] {
		t.Fatalf("conflito tinha que manter as duas análises: %+v", reps)
	}
}

func TestHistorySemTokenContinuaArquivoLocal(t *testing.T) {
	h := &History{Path: t.TempDir() + "/historico.json"}
	if err := h.Append(&Report{Host: "local.example.com", ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	reps, err := h.Load()
	if err != nil || len(reps) != 1 {
		t.Fatalf("arquivo local quebrou: %v %+v", err, reps)
	}
}
