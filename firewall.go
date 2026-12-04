package main

// Détection de scans de ports (v1.5) à partir du journal du pare-feu Windows
// (pfirewall.log, paquets bloqués). Un scan bloqué par le pare-feu ne laisse
// aucune trace dans les journaux d'événements : ce journal comble cet angle mort.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type fwState struct {
	path    string
	offset  int64
	started bool
	lines   int64
	last    time.Time
	err     string
	fields  []string
	hits    map[string][]fwHit // source IP -> paquets bloqués récents
}

type fwHit struct {
	t     time.Time
	port  int
	proto string
	dst   string
}

var defaultFwFields = []string{"date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path", "pid"}

var reWinVar = regexp.MustCompile(`%([A-Za-z0-9_]+)%`)

// expandWinPath remplace %SystemRoot% et consorts par leur valeur.
func expandWinPath(p string) string {
	return reWinVar.ReplaceAllStringFunc(p, func(m string) string {
		if v := os.Getenv(strings.Trim(m, "%")); v != "" {
			return v
		}
		return m
	})
}

// parseFwLine analyse une ligne du journal ; ok=false pour les commentaires et lignes invalides.
func (f *fwState) parseFwLine(line string) (map[string]string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, false
	}
	if strings.HasPrefix(line, "#Fields:") {
		f.fields = strings.Fields(strings.TrimPrefix(line, "#Fields:"))
		return nil, false
	}
	if strings.HasPrefix(line, "#") {
		return nil, false
	}
	cols := strings.Fields(line)
	fields := f.fields
	if len(fields) == 0 {
		fields = defaultFwFields
	}
	if len(cols) < 8 {
		return nil, false
	}
	m := map[string]string{}
	for i, c := range cols {
		if i < len(fields) {
			m[fields[i]] = c
		}
	}
	return m, true
}

// scanFirewall lit les nouvelles lignes du journal et applique la règle SCAN-01 (verrou NON tenu).
func (a *App) scanFirewall() {
	a.mu.Lock()
	f := a.fw
	path := f.path
	a.mu.Unlock()
	if path == "" {
		return
	}
	fh, err := os.Open(path)
	if err != nil {
		a.mu.Lock()
		if os.IsNotExist(err) {
			f.err = "journal pas encore créé (aucun paquet bloqué depuis l'activation)"
		} else {
			f.err = err.Error()
		}
		a.mu.Unlock()
		return
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f.err = ""
	if !f.started {
		// Au démarrage, on ne relit pas l'historique : on part de la fin.
		f.offset, f.started = st.Size(), true
		return
	}
	if st.Size() < f.offset {
		f.offset = 0 // journal tourné (pfirewall.log.old)
	}
	if st.Size() == f.offset {
		return
	}
	if _, err := fh.Seek(f.offset, io.SeekStart); err != nil {
		return
	}
	rd := bufio.NewReaderSize(io.LimitReader(fh, 8<<20), 64<<10)
	var read int64
	pending := map[string]map[string]string{}
	pendingT := map[string]time.Time{}
	for {
		line, err := rd.ReadString('\n')
		if err != nil { // ligne incomplète : on la relira au prochain passage
			break
		}
		read += int64(len(line))
		f.lines++
		m, ok := f.parseFwLine(line)
		if !ok || !strings.EqualFold(m["action"], "DROP") || (m["path"] != "" && !strings.EqualFold(m["path"], "RECEIVE")) {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", m["date"]+" "+m["time"], time.Local)
		if err != nil {
			t = time.Now()
		}
		port, _ := strconv.Atoi(m["dst-port"])
		src := m["src-ip"]
		if port <= 0 || isLocalIP(src) || strings.EqualFold(m["protocol"], "ICMP") {
			continue
		}
		f.last = t
		if det := a.fwHit(src, fwHit{t: t, port: port, proto: strings.ToUpper(m["protocol"]), dst: m["dst-ip"]}); det != nil {
			pending[src], pendingT[src] = det, t
		}
	}
	f.offset += read
	// Une seule alerte (ou mise à jour) par source et par lecture du journal.
	for src, det := range pending {
		a.raise("SCAN-01", src, pendingT[src], det, "", false, "")
	}
}

// fwHit enregistre un paquet bloqué et renvoie les détails d'un scan si la source
// a touché trop de ports différents dans la fenêtre (verrou tenu).
func (a *App) fwHit(src string, h fwHit) map[string]string {
	f := a.fw
	win := time.Duration(a.p.Settings.ScanWindowSec) * time.Second
	list := append(f.hits[src], h)
	cut := 0
	for cut < len(list) && h.t.Sub(list[cut].t) > win {
		cut++
	}
	list = list[cut:]
	if len(list) > 5000 {
		list = list[len(list)-5000:]
	}
	f.hits[src] = list
	ports := map[int]bool{}
	protos := map[string]bool{}
	for _, x := range list {
		ports[x.port] = true
		protos[x.proto] = true
	}
	if len(ports) < a.p.Settings.ScanPorts {
		return nil
	}
	pl := make([]int, 0, len(ports))
	for p := range ports {
		pl = append(pl, p)
	}
	sort.Ints(pl)
	sample := make([]string, 0, 12)
	for i, p := range pl {
		if i == 12 {
			sample = append(sample, "…")
			break
		}
		sample = append(sample, strconv.Itoa(p))
	}
	pr := make([]string, 0, len(protos))
	for p := range protos {
		pr = append(pr, p)
	}
	sort.Strings(pr)
	return map[string]string{
		"Source":          src,
		"Ports touchés":   fmt.Sprintf("%d ports différents en %d s", len(ports), a.p.Settings.ScanWindowSec),
		"Exemples":        strings.Join(sample, ", "),
		"Protocole":       strings.Join(pr, ", "),
		"Cible":           h.dst,
		"Paquets bloqués": strconv.Itoa(len(list)),
	}
}
