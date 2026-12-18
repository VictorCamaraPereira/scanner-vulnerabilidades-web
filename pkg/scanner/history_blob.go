package scanner

// Histórico online no Vercel Blob PRIVADO (modo admin na Vercel).
//
// Por quê: o filesystem da função serverless é efêmero — o histórico em
// /tmp sumia a cada cold start/redeploy, e comparação "semana passada
// era C, agora é A" não sobrevivia. Aqui o mesmo JSON do arquivo local
// mora num blob privado (access=private, leitura só com o token que a
// Vercel injeta ao conectar o store: BLOB_READ_WRITE_TOKEN). Relatório
// de vulnerabilidade NÃO fica público: sem token, a URL do blob não
// entrega nada, e o histórico continua atrás do login admin.
//
// Mesmo padrão REST (só stdlib) já usado no monitor-uptime e no
// mini-SIEM: list + download com cache=0 (banco não pode ler stale do
// CDN) e put condicional por ETag (x-if-match) pra duas instâncias não
// se atropelarem — em conflito, o Append recarrega e reaplica.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const blobAPIPadrao = "https://blob.vercel-storage.com"
const blobPathPadrao = "scanner/historico.json"

var errBlobConflito = errors.New("histórico mudou em outra instância")

type blobHTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

func (h *History) blobPath() string {
	if h.BlobPath != "" {
		return h.BlobPath
	}
	return blobPathPadrao
}

func (h *History) blobBase() string {
	if h.BlobBaseURL != "" {
		return strings.TrimRight(h.BlobBaseURL, "/")
	}
	return blobAPIPadrao
}

func (h *History) blobHTTP() blobHTTPClient {
	if h.BlobClient != nil {
		return h.BlobClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (h *History) blobRequest(metodo, endereco string, corpo io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(metodo, endereco, corpo)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.BlobToken)
	req.Header.Set("x-api-version", "13")
	return req, nil
}

// blobLoad devolve (dados, etag). Blob ainda inexistente = (nil, "", nil):
// histórico vazio, não erro.
func (h *History) blobLoad() ([]byte, string, error) {
	cliente := h.blobHTTP()
	listaURL := h.blobBase() + "/?limit=100&prefix=" + url.QueryEscape(h.blobPath())
	req, err := h.blobRequest(http.MethodGet, listaURL, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := cliente.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		corpo, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, "", fmt.Errorf("blob list HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(corpo)))
	}
	var lista struct {
		Blobs []struct {
			URL         string `json:"url"`
			DownloadURL string `json:"downloadUrl"`
			ETag        string `json:"etag"`
			Pathname    string `json:"pathname"`
		} `json:"blobs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&lista); err != nil {
		return nil, "", err
	}
	for _, blob := range lista.Blobs {
		if blob.Pathname != h.blobPath() {
			continue
		}
		endereco := blob.DownloadURL
		if endereco == "" {
			endereco = blob.URL
		}
		// cache=0 fura o CDN e lê da origem: sem isso a leitura pode vir
		// velha e a análise recém-gravada "some" na requisição seguinte.
		if strings.Contains(endereco, "?") {
			endereco += "&cache=0"
		} else {
			endereco += "?cache=0"
		}
		reqGet, err := h.blobRequest(http.MethodGet, endereco, nil)
		if err != nil {
			return nil, "", err
		}
		reqGet.Header.Set("Cache-Control", "no-cache")
		respGet, err := cliente.Do(reqGet)
		if err != nil {
			return nil, "", err
		}
		defer respGet.Body.Close()
		if respGet.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("blob get HTTP %d", respGet.StatusCode)
		}
		dados, err := io.ReadAll(io.LimitReader(respGet.Body, 16<<20))
		return dados, blob.ETag, err
	}
	return nil, "", nil
}

// blobSave grava o JSON como blob privado, condicional ao ETag lido
// (se outra instância gravou no meio, devolve errBlobConflito).
func (h *History) blobSave(dados []byte, etag string) error {
	putURL := h.blobBase() + "/?pathname=" + url.QueryEscape(h.blobPath())
	req, err := h.blobRequest(http.MethodPut, putURL, bytes.NewReader(dados))
	if err != nil {
		return err
	}
	req.Header.Set("x-vercel-blob-access", "private")
	req.Header.Set("x-allow-overwrite", "1")
	req.Header.Set("x-add-random-suffix", "0")
	req.Header.Set("x-content-type", "application/json")
	req.Header.Set("x-cache-control-max-age", "0")
	if etag != "" {
		req.Header.Set("x-if-match", etag)
	}
	req.ContentLength = int64(len(dados))
	resp, err := h.blobHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict {
		return errBlobConflito
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		corpo, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("blob put HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(corpo)))
	}
	return nil
}
