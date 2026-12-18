package scanner

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// History guarda as últimas análises pra comparar a evolução do mesmo
// domínio ("semana passada era C, agora é A"). Local/CLI: arquivo JSON
// junto do binário ("compila e roda em qualquer lugar"). Online (Vercel,
// modo admin): com BlobToken preenchido, o mesmo JSON mora num Vercel
// Blob PRIVADO (history_blob.go) — o /tmp serverless é efêmero e o
// histórico sumia a cada cold start. Sem token, cai no arquivo (Path),
// que na Vercel é o /tmp: funciona, mas efêmero (fallback honesto).
//
// Cada entrada ganha um ID estável ao ser gravada (ex.:
// "20261218-040300-a1b2c3d4"), pra CLI/web poderem apontar pra uma análise
// específica na comparação. Histórico antigo, sem ID, continua carregando
// normal — a entrada é endereçável pela posição (1 = mais recente).
type History struct {
	Path string
	// BlobToken/BlobPath: persistência online no Vercel Blob privado.
	// BlobToken vazio = arquivo local em Path (CLI e testes).
	BlobToken string
	BlobPath  string
	// BlobBaseURL/BlobClient: só pra teste apontar pra um servidor falso.
	BlobBaseURL string
	BlobClient  blobHTTPClient
	mu          sync.Mutex
}

const maxHistoryEntries = 50

// Load lê o histórico (mais recente primeiro). Arquivo inexistente não é
// erro: é só histórico vazio.
func (h *History) Load() ([]Report, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.loadLocked()
}

func (h *History) loadLocked() ([]Report, error) {
	reports, _, err := h.loadComETagLocked()
	return reports, err
}

// loadComETagLocked devolve também o ETag do Blob ("" no arquivo local),
// pra gravação condicional detectar escrita de outra instância.
func (h *History) loadComETagLocked() ([]Report, string, error) {
	if h.BlobToken != "" {
		data, etag, err := h.blobLoad()
		if err != nil || len(data) == 0 {
			return nil, etag, err
		}
		reports, err := parseReports(data, "blob:"+h.blobPath())
		return reports, etag, err
	}
	data, err := os.ReadFile(h.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	reports, err := parseReports(data, h.Path)
	return reports, "", err
}

func parseReports(data []byte, origem string) ([]Report, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var reports []Report
	if err := json.Unmarshal(data, &reports); err != nil {
		// Não apaga nem sobrescreve histórico corrompido em silêncio:
		// devolve o erro com a origem pra pessoa decidir o que fazer.
		return nil, fmt.Errorf("histórico %s está corrompido (JSON inválido): %w", origem, err)
	}
	return reports, nil
}

// Append adiciona uma análise no topo e corta pras últimas 50 **do mesmo
// dono** (UsuarioID): uma conta rodando scan sem parar não expulsa o
// histórico da outra. Entrada sem dono (CLI/legado) é o próprio balde.
// Se o relatório ainda não tem ID, gera um (e deixa no próprio Report, pra
// quem chamou poder mostrar/referenciar).
//
// A gravação local é atômica (temporário + rename, 0600); no Blob é
// condicional por ETag com retry. Relatório de segurança não fica
// legível pra todo mundo em nenhum dos dois: arquivo 0600, Blob privado.
func (h *History) Append(r *Report) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	// No Blob, outra instância pode gravar no meio: a escrita é
	// condicional (x-if-match) e, em conflito, recarrega e reaplica —
	// sem perder a análise da outra instância nem a nossa.
	for tentativa := 0; ; tentativa++ {
		reports, etag, err := h.loadComETagLocked()
		if err != nil {
			return err
		}
		if r.ID == "" {
			r.ID = newReportID(r.ScannedAt, reports)
		}
		// Já está lá (retry depois de conflito reaplicando): não duplica.
		jaEsta := false
		for _, rep := range reports {
			if rep.ID == r.ID {
				jaEsta = true
				break
			}
		}
		if !jaEsta {
			reports = append([]Report{*r}, reports...)
		}
		kept := reports[:0]
		porDono := map[string]int{}
		for _, rep := range reports {
			porDono[rep.UsuarioID]++
			if porDono[rep.UsuarioID] <= maxHistoryEntries {
				kept = append(kept, rep)
			}
		}
		data, err := json.MarshalIndent(kept, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if h.BlobToken != "" {
			err = h.blobSave(data, etag)
			if errors.Is(err, errBlobConflito) && tentativa < 2 {
				continue
			}
			return err
		}
		return h.saveFileLocked(data)
	}
}

// saveFileLocked grava no arquivo local de forma atômica (temporário no
// mesmo diretório + rename, permissão 0600).
func (h *History) saveFileLocked(data []byte) error {
	dir := filepath.Dir(h.Path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".scanner-history-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // se o rename der certo, isso vira no-op
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, h.Path)
}

// newReportID monta "AAAAMMDD-HHMMSS-xxxxxxxx" com sufixo aleatório,
// garantindo que não colide com nenhum ID já no histórico.
func newReportID(at time.Time, existing []Report) string {
	if at.IsZero() {
		at = time.Now()
	}
	taken := make(map[string]bool, len(existing))
	for _, r := range existing {
		taken[r.ID] = true
	}
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			// crypto/rand falhando é raríssimo; cai pro nanossegundo.
			b = [4]byte{byte(at.Nanosecond()), byte(at.Nanosecond() >> 8),
				byte(at.Nanosecond() >> 16), byte(at.Nanosecond() >> 24)}
		}
		id := at.Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
		if !taken[id] {
			return id
		}
	}
}

// ForHost filtra o histórico por host (comparação sem diferenciar
// maiúsculas), mantendo o mais recente primeiro. Host vazio devolve tudo.
func ForHost(reports []Report, host string) []Report {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return reports
	}
	var out []Report
	for _, r := range reports {
		if strings.ToLower(r.Host) == host {
			out = append(out, r)
		}
	}
	return out
}

// ForUser filtra o histórico pelas análises de um dono (conta da web),
// mantendo o mais recente primeiro. Dono vazio devolve lista vazia de
// propósito: análise sem dono (CLI/legado) não é de conta nenhuma, e
// mostrar pra todo mundo quebraria o isolamento.
func ForUser(reports []Report, usuarioID string) []Report {
	if usuarioID == "" {
		return nil
	}
	var out []Report
	for _, r := range reports {
		if r.UsuarioID == usuarioID {
			out = append(out, r)
		}
	}
	return out
}

// FindReport localiza uma análise pelo seletor que a CLI/web aceitam:
// posição 1-based ("1" = mais recente, "2" = anterior...) ou ID (inteiro
// ou prefixo único, tipo um hash curto do git).
func FindReport(reports []Report, selector string) (*Report, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return nil, errors.New("seletor vazio: usa a posição (1 = mais recente) ou o ID da análise")
	}
	if n, err := strconv.Atoi(selector); err == nil && n >= 1 && n <= len(reports) {
		return &reports[n-1], nil
	}
	// Número fora da faixa de posições pode ser prefixo de ID (o ID começa
	// com a data, ex.: "20261218"), então cai pra busca por ID abaixo.
	var match *Report
	for i := range reports {
		if reports[i].ID == selector {
			return &reports[i], nil
		}
		if reports[i].ID != "" && strings.HasPrefix(reports[i].ID, selector) {
			if match != nil {
				return nil, fmt.Errorf("prefixo %q é ambíguo, casa com mais de uma análise — usa o ID inteiro", selector)
			}
			match = &reports[i]
		}
	}
	if match == nil {
		return nil, fmt.Errorf("nenhuma análise com ID %q no histórico", selector)
	}
	return match, nil
}

// PreviousFor devolve a análise anterior do mesmo host, ou nil se não
// houver. É o que alimenta o "comparado com a última vez" automático
// depois de um scan. Se o relatório já está no histórico (tem ID e está
// na lista), a busca começa depois dele — assim uma análise do meio do
// histórico compara com a anterior a ela, não com a mais nova de todas.
func PreviousFor(reports []Report, current *Report) *Report {
	start := 0
	if current.ID != "" {
		for i := range reports {
			if reports[i].ID == current.ID {
				start = i + 1
				break
			}
		}
	}
	for i := start; i < len(reports); i++ {
		r := &reports[i]
		if current.ID != "" && r.ID == current.ID {
			continue
		}
		if !current.ScannedAt.IsZero() && r.ScannedAt.After(current.ScannedAt) {
			continue
		}
		if strings.EqualFold(r.Host, current.Host) {
			return r
		}
	}
	return nil
}
