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

// History guarda as últimas análises num arquivo JSON local, pra comparar
// a evolução do mesmo domínio ("semana passada era C, agora é A").
// Sem banco de propósito: um arquivo só, junto do binário, mantém a
// promessa de "compila e roda em qualquer lugar". Se um dia virar serviço
// multiusuário, aí sim entra Postgres/Supabase.
//
// Cada entrada ganha um ID estável ao ser gravada (ex.:
// "20261218-040300-a1b2c3d4"), pra CLI/web poderem apontar pra uma análise
// específica na comparação. Histórico antigo, sem ID, continua carregando
// normal — a entrada é endereçável pela posição (1 = mais recente).
type History struct {
	Path string
	mu   sync.Mutex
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
	data, err := os.ReadFile(h.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var reports []Report
	if err := json.Unmarshal(data, &reports); err != nil {
		// Não apaga nem sobrescreve arquivo corrompido em silêncio:
		// devolve o erro com o caminho pra pessoa decidir o que fazer.
		return nil, fmt.Errorf("histórico %s está corrompido (JSON inválido): %w", h.Path, err)
	}
	return reports, nil
}

// Append adiciona uma análise no topo e corta pras últimas 50. Se o
// relatório ainda não tem ID, gera um (e deixa no próprio Report, pra quem
// chamou poder mostrar/referenciar).
//
// A gravação é atômica: escreve num temporário no mesmo diretório e faz
// rename por cima. Se o processo morrer no meio, o histórico antigo fica
// intacto em vez de virar JSON pela metade. Permissão 0600: relatório de
// segurança do próprio site não precisa ficar legível pra todo mundo.
func (h *History) Append(r *Report) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	reports, err := h.loadLocked()
	if err != nil {
		return err
	}
	if r.ID == "" {
		r.ID = newReportID(r.ScannedAt, reports)
	}
	reports = append([]Report{*r}, reports...)
	if len(reports) > maxHistoryEntries {
		reports = reports[:maxHistoryEntries]
	}
	data, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		return err
	}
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
	if _, err := tmp.Write(append(data, '\n')); err != nil {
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
