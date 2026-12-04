package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Event struct {
	Key      string            `json:"key"`
	Channel  string            `json:"channel"`
	EventID  int               `json:"eventId"`
	RecordID uint64            `json:"recordId"`
	Time     time.Time         `json:"time"`
	Computer string            `json:"computer"`
	Provider string            `json:"provider"`
	Data     map[string]string `json:"data"`
	Summary  string            `json:"summary"`
	Test     bool              `json:"test"`
	Alerted  bool              `json:"alerted"`
}

type Note struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

type Alert struct {
	ID             int               `json:"id"`
	RuleID         string            `json:"ruleId"`
	Title          string            `json:"title"`
	Severity       string            `json:"severity"`
	Mitre          string            `json:"mitre"`
	MitreName      string            `json:"mitreName"`
	MitreURL       string            `json:"mitreUrl"`
	Tactic         string            `json:"tactic"`
	FirstSeen      time.Time         `json:"firstSeen"`
	LastSeen       time.Time         `json:"lastSeen"`
	Count          int               `json:"count"`
	Description    string            `json:"description"`
	Details        map[string]string `json:"details"`
	Recommendation string            `json:"recommendation"`
	Status         string            `json:"status"`
	Notes          []Note            `json:"notes"`
	History        []Note            `json:"history"`
	DedupKey       string            `json:"dedupKey"`
	Test           bool              `json:"test"`
	EventKeys      []string          `json:"eventKeys"`
}

type Settings struct {
	BruteThreshold  int    `json:"bruteThreshold"`
	BruteWindowMin  int    `json:"bruteWindowMin"`
	ScanIntervalSec int    `json:"scanIntervalSec"`
	SuspiciousPorts []int  `json:"suspiciousPorts"`
	UpdateRepo      string `json:"updateRepo"`
	WSLDistro       string `json:"wslDistro"`
	ScanPorts       int    `json:"scanPorts"`
	ScanWindowSec   int    `json:"scanWindowSec"`
}

func defaultSettings() Settings {
	return Settings{BruteThreshold: 5, BruteWindowMin: 5, ScanIntervalSec: 15, ScanPorts: 15, ScanWindowSec: 60,
		SuspiciousPorts: []int{4444, 4445, 1337, 31337, 6666, 6667, 6697, 12345, 54321, 9001, 9030, 5554, 1080, 3333}}
}

type persisted struct {
	Version     int               `json:"version"`
	NextID      int               `json:"nextId"`
	Alerts      []*Alert          `json:"alerts"`
	Events      []*Event          `json:"events"`
	Bookmarks   map[string]uint64 `json:"bookmarks"`
	RuleEnabled map[string]bool   `json:"ruleEnabled"`
	Settings    Settings          `json:"settings"`
	KnownListen map[string]bool   `json:"knownListen"`
	EventsTotal int64             `json:"eventsTotal"`
	FirstRun    time.Time         `json:"firstRun"`
	NetBaseline bool              `json:"netBaseline"`
	Suppress    []Suppression     `json:"suppressions"`
}

// Suppression : une activité connue et légitime que l'analyste a choisi d'ignorer.
type Suppression struct {
	RuleID  string    `json:"ruleId"`
	Key     string    `json:"key"`
	Label   string    `json:"label"`
	Created time.Time `json:"created"`
}

type failure struct {
	t    time.Time
	user string
}

type ChannelState struct {
	Name   string    `json:"name"`
	Label  string    `json:"label"`
	State  string    `json:"state"` // ok, absent, refuse, erreur, attente
	Detail string    `json:"detail"`
	Count  int64     `json:"count"`
	Last   time.Time `json:"last"`
}

type FwProfile struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	LogBlocked bool   `json:"logBlocked"`
	LogFile    string `json:"logFile"`
}

type SysStatus struct {
	Checked     time.Time   `json:"checked"`
	DefenderOK  bool        `json:"defenderKnown"`
	DefenderRT  bool        `json:"defenderRT"`
	DefenderAV  bool        `json:"defenderAV"`
	DefenderSig string      `json:"defenderSig"`
	Firewall    []FwProfile `json:"firewall"`
	Err         string      `json:"err"`
	BLKnown     bool        `json:"bitlockerKnown"`
	BLProt      string      `json:"bitlockerProtection"`
	BLVolume    string      `json:"bitlockerVolume"`
	BLPercent   float64     `json:"bitlockerPercent"`
	BLMount     string      `json:"bitlockerMount"`
}

// bitlockerState résume l'état BitLocker : "on", "pause" (chiffré mais protection suspendue), "off" ou "".
func (s SysStatus) bitlockerState() string {
	if !s.BLKnown {
		return ""
	}
	if strings.EqualFold(s.BLProt, "On") || s.BLProt == "1" {
		return "on"
	}
	if s.BLPercent >= 99.9 || strings.Contains(strings.ToLower(s.BLVolume), "fullyencrypted") {
		return "pause"
	}
	return "off"
}

type Conn struct {
	Proto      string `json:"proto"`
	LocalAddr  string `json:"localAddr"`
	LocalPort  int    `json:"localPort"`
	RemoteAddr string `json:"remoteAddr"`
	RemotePort int    `json:"remotePort"`
	State      string `json:"state"`
	Listening  bool   `json:"listening"`
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	Suspicious bool   `json:"suspicious"`
	Reason     string `json:"reason"`
}

type App struct {
	mu       sync.Mutex
	p        persisted
	dataDir  string
	dirty    bool
	failures map[string][]failure
	bruteIPs map[string]time.Time
	chans    map[string]*ChannelState
	sys      SysStatus
	conns    []Conn
	netErr   string
	lastScan time.Time
	started  time.Time
	admin    bool
	demo     bool
	scanReq  chan struct{}
	upd      UpdateInfo
	fw       *fwState
}

const maxEvents = 3000
const dataVersion = 4
const maxAlerts = 5000

var (
	errChannelMissing = errors.New("journal absent sur cette machine")
	errAccessDenied   = errors.New("accès refusé (droits administrateur nécessaires)")
)

type chanCfg struct {
	Name  string
	Label string
	IDs   []int
	Extra func(cond string) []string
	Noisy map[int]bool
}

var channels = []chanCfg{
	{Name: "Security", Label: "Sécurité Windows", IDs: []int{4625, 4688, 4697, 4698, 4720, 4723, 4724, 4726, 4728, 4732, 4740, 4756, 1102},
		Extra: func(cond string) []string {
			return []string{"*[System[EventID=4624" + cond + "] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]"}
		}, Noisy: map[int]bool{4688: true, 4624: true}},
	{Name: "System", Label: "Système", IDs: []int{104, 7045}},
	{Name: "Microsoft-Windows-Windows Defender/Operational", Label: "Microsoft Defender", IDs: []int{1116, 1117, 5001}},
	{Name: "Microsoft-Windows-PowerShell/Operational", Label: "PowerShell", IDs: []int{4104}, Noisy: map[int]bool{4104: true}},
	{Name: "Microsoft-Windows-Sysmon/Operational", Label: "Sysmon", IDs: []int{1, 3}, Noisy: map[int]bool{1: true, 3: true}},
}

func (c chanCfg) queries(bookmark uint64, has bool) []string {
	cond := " and TimeCreated[timediff(@SystemTime) <= 86400000]"
	if has {
		cond = fmt.Sprintf(" and EventRecordID > %d", bookmark)
	}
	ids := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		ids[i] = fmt.Sprintf("EventID=%d", id)
	}
	q := []string{"*[System[(" + strings.Join(ids, " or ") + ")" + cond + "]]"}
	if c.Extra != nil {
		q = append(q, c.Extra(cond)...)
	}
	return q
}

func newApp(dataDir string) *App {
	a := &App{dataDir: dataDir, failures: map[string][]failure{}, bruteIPs: map[string]time.Time{},
		chans: map[string]*ChannelState{}, started: time.Now(), scanReq: make(chan struct{}, 1),
		fw: &fwState{hits: map[string][]fwHit{}}}
	a.p = persisted{Version: dataVersion, NextID: 1, Bookmarks: map[string]uint64{}, RuleEnabled: map[string]bool{},
		Settings: defaultSettings(), KnownListen: map[string]bool{}, FirstRun: time.Now()}
	for _, c := range channels {
		a.chans[c.Name] = &ChannelState{Name: c.Name, Label: c.Label, State: "attente"}
	}
	a.load()
	return a
}

func (a *App) dataFile() string { return filepath.Join(a.dataDir, "minisoc-data.json") }

func (a *App) load() {
	b, err := os.ReadFile(a.dataFile())
	if err != nil {
		return
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		log.Printf("données illisibles, sauvegarde en .bak : %v", err)
		_ = os.Rename(a.dataFile(), a.dataFile()+".bak")
		return
	}
	if p.Bookmarks == nil {
		p.Bookmarks = map[string]uint64{}
	}
	if p.RuleEnabled == nil {
		p.RuleEnabled = map[string]bool{}
	}
	if p.KnownListen == nil {
		p.KnownListen = map[string]bool{}
	}
	def := defaultSettings()
	if p.Settings.BruteThreshold < 2 {
		p.Settings.BruteThreshold = def.BruteThreshold
	}
	if p.Settings.BruteWindowMin < 1 {
		p.Settings.BruteWindowMin = def.BruteWindowMin
	}
	if p.Settings.ScanIntervalSec < 5 {
		p.Settings.ScanIntervalSec = def.ScanIntervalSec
	}
	if p.Settings.ScanPorts < 3 {
		p.Settings.ScanPorts = def.ScanPorts
	}
	if p.Settings.ScanWindowSec < 5 {
		p.Settings.ScanWindowSec = def.ScanWindowSec
	}
	if p.Settings.SuspiciousPorts == nil {
		p.Settings.SuspiciousPorts = def.SuspiciousPorts
	}
	if p.NextID < 1 {
		p.NextID = 1
	}
	for _, al := range p.Alerts {
		if al.ID >= p.NextID {
			p.NextID = al.ID + 1
		}
	}
	if p.Version < 2 {
		// Mise à jour 1.1 : nouvelle clé des ports en écoute et reclassement du bruit Windows connu.
		p.KnownListen = map[string]bool{}
		p.NetBaseline = false
		n := 0
		for _, al := range p.Alerts {
			if (al.Status == "nouvelle" || al.Status == "en_cours") && isNoiseAlert(al) {
				al.Status = "faux_positif"
				al.History = append(al.History, Note{time.Now(), "Reclassée automatiquement en faux positif par la mise à jour 1.1 (activité Windows normale)"})
				n++
			}
		}
		log.Printf("mise à jour des données v%d → v2 : %d alertes reclassées", p.Version, n)
		p.Version = 2
		a.dirty = true
	}
	if p.Version < 3 {
		// Mise à jour 1.3 : les règles PowerShell ignorent les liens d'aide Microsoft.
		for _, al := range p.Alerts {
			if (al.Status == "nouvelle" || al.Status == "en_cours") && al.RuleID == "PS-01" && isNoiseAlert(al) {
				al.Status = "faux_positif"
				al.History = append(al.History, Note{time.Now(), "Reclassée automatiquement en faux positif par la mise à jour 1.3 (module PowerShell de Windows)"})
			}
		}
		p.Version = 3
		a.dirty = true
	}
	if p.Version < 4 {
		// Mise à jour 1.5 : Wazuh, WSL, OneDrive et Office sont reconnus comme légitimes.
		for _, al := range p.Alerts {
			if (al.Status == "nouvelle" || al.Status == "en_cours") && !al.Test && isKnownLegitAlert(al) {
				al.Status = "faux_positif"
				al.History = append(al.History, Note{time.Now(), "Reclassée automatiquement par la mise à jour 1.5 : " + knownLegitReason(al)})
			}
		}
		p.Version = 4
		a.dirty = true
	}
	a.p = p
}

// save écrit les données sur disque (verrou tenu).
func (a *App) save() {
	if !a.dirty {
		return
	}
	b, err := json.Marshal(a.p)
	if err != nil {
		log.Printf("sauvegarde : %v", err)
		return
	}
	tmp := a.dataFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		log.Printf("sauvegarde : %v", err)
		return
	}
	if err := os.Rename(tmp, a.dataFile()); err != nil {
		log.Printf("sauvegarde : %v", err)
		return
	}
	a.dirty = false
}

func (a *App) ruleEnabled(id string) bool {
	v, ok := a.p.RuleEnabled[id]
	return !ok || v
}

// raise crée ou met à jour une alerte (verrou tenu).
func (a *App) raise(ruleID, key string, t time.Time, details map[string]string, sevOverride string, test bool, evKey string) bool {
	r := ruleByID[ruleID]
	if r == nil || !a.ruleEnabled(ruleID) {
		return false
	}
	for _, sp := range a.p.Suppress {
		if sp.RuleID == ruleID && sp.Key == key {
			return false
		}
	}
	force := strings.HasSuffix(sevOverride, "!")
	sevOverride = strings.TrimSuffix(sevOverride, "!")
	if t.IsZero() {
		t = time.Now()
	}
	for k, v := range details {
		if strings.TrimSpace(v) == "" {
			delete(details, k)
		}
	}
	for i := len(a.p.Alerts) - 1; i >= 0; i-- {
		al := a.p.Alerts[i]
		if al.RuleID == ruleID && al.DedupKey == key && al.Test == test && (al.Status == "nouvelle" || al.Status == "en_cours") && t.Sub(al.LastSeen) < 24*time.Hour {
			al.Count++
			if t.After(al.LastSeen) {
				al.LastSeen = t
			}
			for k, v := range details {
				al.Details[k] = v
			}
			if sevRank[sevOverride] > sevRank[al.Severity] {
				al.Severity = sevOverride
			}
			if evKey != "" && len(al.EventKeys) < 50 {
				al.EventKeys = append(al.EventKeys, evKey)
			}
			a.dirty = true
			return true
		}
	}
	sev := r.Severity
	if sevRank[sevOverride] > sevRank[sev] || (force && sevOverride != "") {
		sev = sevOverride
	}
	al := &Alert{ID: a.p.NextID, RuleID: ruleID, Title: r.Name, Severity: sev, Mitre: r.Mitre, MitreName: r.MitreName,
		MitreURL: mitreURL(r.Mitre), Tactic: r.Tactic, FirstSeen: t, LastSeen: t, Count: 1, Description: r.Description,
		Details: details, Recommendation: r.Recommendation, Status: "nouvelle", DedupKey: key, Test: test,
		Notes: []Note{}, History: []Note{{Time: time.Now(), Text: "Alerte créée"}}}
	if evKey != "" {
		al.EventKeys = []string{evKey}
	}
	a.p.NextID++
	a.p.Alerts = append(a.p.Alerts, al)
	if len(a.p.Alerts) > maxAlerts {
		a.p.Alerts = a.p.Alerts[len(a.p.Alerts)-maxAlerts:]
	}
	a.dirty = true
	return true
}

func (a *App) addEvent(e *Event) {
	a.p.Events = append(a.p.Events, e)
	if len(a.p.Events) > maxEvents {
		a.p.Events = a.p.Events[len(a.p.Events)-maxEvents:]
	}
	a.dirty = true
}

// ---------- Analyse XML ----------

func parseEventXML(s string) (*Event, error) {
	dec := xml.NewDecoder(strings.NewReader(s))
	e := &Event{Data: map[string]string{}}
	var stack []string
	var dataName string
	var text strings.Builder
	unnamed := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
			parent := ""
			if len(stack) >= 2 {
				parent = stack[len(stack)-2]
			}
			switch {
			case t.Name.Local == "Provider" && parent == "System":
				for _, at := range t.Attr {
					if at.Name.Local == "Name" {
						e.Provider = at.Value
					}
				}
			case t.Name.Local == "TimeCreated" && parent == "System":
				for _, at := range t.Attr {
					if at.Name.Local == "SystemTime" {
						if tm, err := time.Parse(time.RFC3339Nano, at.Value); err == nil {
							e.Time = tm
						}
					}
				}
			case t.Name.Local == "Data" && parent == "EventData":
				dataName = ""
				for _, at := range t.Attr {
					if at.Name.Local == "Name" {
						dataName = at.Value
					}
				}
				if dataName == "" {
					unnamed++
					dataName = fmt.Sprintf("Data%d", unnamed)
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			name := t.Name.Local
			parent := ""
			if len(stack) >= 2 {
				parent = stack[len(stack)-2]
			}
			inUserData := false
			for _, s := range stack {
				if s == "UserData" {
					inUserData = true
				}
			}
			v := strings.TrimSpace(text.String())
			switch {
			case parent == "System" && name == "EventID":
				e.EventID, _ = strconv.Atoi(v)
			case parent == "System" && name == "EventRecordID":
				e.RecordID, _ = strconv.ParseUint(v, 10, 64)
			case parent == "System" && name == "Channel":
				e.Channel = v
			case parent == "System" && name == "Computer":
				e.Computer = v
			case parent == "EventData" && name == "Data":
				e.Data[dataName] = v
			case inUserData && name != "UserData" && v != "":
				e.Data[name] = v
			}
			text.Reset()
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if e.EventID == 0 && e.Channel == "" {
		return nil, errors.New("événement vide")
	}
	e.Key = fmt.Sprintf("%s#%d", e.Channel, e.RecordID)
	return e, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// ---------- Collecte ----------

func (a *App) scanEvents() {
	for _, c := range channels {
		a.mu.Lock()
		bm, has := a.p.Bookmarks[c.Name]
		a.mu.Unlock()
		if has && bm > 0 {
			if xs, err := queryChannel(c.Name, "*", true, 1); err == nil && len(xs) == 1 {
				if ev, err := parseEventXML(xs[0]); err == nil && ev.RecordID < bm {
					has, bm = false, 0 // journal vidé : on repart de zéro
				}
			}
		}
		var evs []*Event
		var lastErr error
		ok := false
		for _, q := range c.queries(bm, has) {
			xs, err := queryChannel(c.Name, q, false, 3000)
			if err != nil {
				lastErr = err
				continue
			}
			ok = true
			for _, x := range xs {
				if ev, err := parseEventXML(x); err == nil {
					evs = append(evs, ev)
				}
			}
		}
		sort.Slice(evs, func(i, j int) bool { return evs[i].RecordID < evs[j].RecordID })
		a.mu.Lock()
		st := a.chans[c.Name]
		if ok {
			st.State, st.Detail = "ok", ""
		} else if lastErr != nil {
			switch {
			case errors.Is(lastErr, errChannelMissing):
				st.State, st.Detail = "absent", "Non installé / journal absent"
			case errors.Is(lastErr, errAccessDenied):
				st.State, st.Detail = "refuse", "Accès refusé : lance Mini SOC en administrateur"
			default:
				st.State, st.Detail = "erreur", lastErr.Error()
			}
		}
		maxRec := bm
		seen := map[uint64]bool{}
		for _, ev := range evs {
			if (has && ev.RecordID <= bm) || seen[ev.RecordID] {
				continue
			}
			seen[ev.RecordID] = true
			ev.Summary = summarize(ev)
			ev.Alerted = a.processEvent(ev)
			if !c.Noisy[ev.EventID] || ev.Alerted {
				if !(ev.EventID == 4624 && isLocalIP(ev.Data["IpAddress"]) && ev.Data["LogonType"] != "10") || ev.Alerted {
					a.addEvent(ev)
				}
			}
			a.p.EventsTotal++
			st.Count++
			st.Last = ev.Time
			if ev.RecordID > maxRec {
				maxRec = ev.RecordID
			}
		}
		if ok && (maxRec > 0) {
			a.p.Bookmarks[c.Name] = maxRec
			a.dirty = true
		}
		a.mu.Unlock()
	}
}

func (a *App) scanNetwork() {
	conns, err := netConnections()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.netErr = err.Error()
		return
	}
	a.netErr = ""
	now := time.Now()
	baseline := !a.p.NetBaseline
	for i := range conns {
		c := &conns[i]
		if c.Listening {
			if c.Proto == "TCP" && c.LocalPort > 0 && c.LocalPort < 49152 && c.PID != os.Getpid() {
				k := fmt.Sprintf("TCP/%d", c.LocalPort)
				if !a.p.KnownListen[k] {
					a.p.KnownListen[k] = true
					a.dirty = true
					if !baseline && knownLegitListener(c.Process) == "" {
						a.raise("NET-02", k, now, map[string]string{"Port": strconv.Itoa(c.LocalPort), "Adresse": c.LocalAddr, "Processus": firstNonEmpty(c.Process, "inconnu"), "PID": strconv.Itoa(c.PID)}, "", false, "")
					}
				}
			}
			continue
		}
		if a.suspiciousPort(c.RemotePort) && !isLocalIP(c.RemoteAddr) {
			c.Suspicious = true
			c.Reason = "Port distant suspect"
			a.raise("NET-01", fmt.Sprintf("%s:%d|%s", c.RemoteAddr, c.RemotePort, strings.ToLower(c.Process)), now,
				map[string]string{"Processus": orDash(c.Process), "PID": strconv.Itoa(c.PID), "Destination": fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort), "Local": fmt.Sprintf("%s:%d", c.LocalAddr, c.LocalPort), "État": c.State, "Source": "Analyse réseau"}, "", false, "")
		}
		if a.suspiciousPort(c.LocalPort) && c.RemotePort != 0 && !isLocalIP(c.RemoteAddr) {
			c.Suspicious = true
			c.Reason = "Port local suspect"
		}
	}
	if baseline {
		a.p.NetBaseline = true
		a.dirty = true
	}
	a.conns = conns
}

func (a *App) scanStatus() {
	st, err := systemStatus()
	a.mu.Lock()
	defer a.mu.Unlock()
	st.Checked = time.Now()
	if err != nil {
		st.Err = err.Error()
	}
	a.sys = st
	if st.DefenderOK && !st.DefenderRT {
		a.raise("AV-02", "status", time.Now(), map[string]string{"Détail": "La vérification de l'état montre que la protection en temps réel est désactivée"}, "", false, "")
	}
	switch st.bitlockerState() {
	case "pause":
		a.raise("BL-01", "pause|"+st.BLMount, time.Now(), map[string]string{"Disque": orDash(st.BLMount), "État": "Disque chiffré mais protection EN PAUSE", "Chiffré": fmt.Sprintf("%.0f %%", st.BLPercent), "Statut du volume": st.BLVolume}, "", false, "")
	case "off":
		a.raise("BL-01", "off|"+st.BLMount, time.Now(), map[string]string{"Disque": orDash(st.BLMount), "État": "Disque NON protégé par BitLocker", "Chiffré": fmt.Sprintf("%.0f %%", st.BLPercent), "Statut du volume": st.BLVolume}, "elevee", false, "")
	}
	fwPath := ""
	for _, fw := range st.Firewall {
		if fw.LogBlocked && fw.LogFile != "" {
			fwPath = expandWinPath(fw.LogFile)
			break
		}
	}
	if fwPath != a.fw.path {
		a.fw.path, a.fw.offset, a.fw.started, a.fw.err = fwPath, 0, false, ""
	}
	for _, fw := range st.Firewall {
		if !fw.Enabled {
			a.raise("SYS-01", fw.Name, time.Now(), map[string]string{"Profil": fw.Name}, "", false, "")
		}
	}
}

func (a *App) loop() {
	statusTick := time.Time{}
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("erreur pendant l'analyse : %v", r)
				}
			}()
			a.scanEvents()
			a.scanNetwork()
			if time.Since(statusTick) > 2*time.Minute {
				a.scanStatus()
				statusTick = time.Now()
			}
			a.scanFirewall()
			a.mu.Lock()
			a.lastScan = time.Now()
			a.save()
			a.mu.Unlock()
		}()
		a.mu.Lock()
		iv := time.Duration(a.p.Settings.ScanIntervalSec) * time.Second
		a.mu.Unlock()
		select {
		case <-time.After(iv):
		case <-a.scanReq:
			statusTick = time.Time{}
		}
	}
}
