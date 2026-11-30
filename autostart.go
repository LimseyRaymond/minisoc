package main

// Démarrage automatique (v1.4) :
//   - Mini SOC se lance à l'ouverture de session Windows via une tâche planifiée
//     (droits élevés, sans fenêtre de confirmation, y compris sur batterie) ;
//   - Mini SOC garde la distribution WSL du serveur Wazuh allumée, pour que
//     Wazuh tourne même quand aucune fenêtre Ubuntu n'est ouverte.

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const taskName = "MiniSOC"

var reDistro = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type wslKeeper struct {
	mu      sync.Mutex
	distro  string
	cmd     *exec.Cmd
	running bool
	since   time.Time
	err     string
	stop    chan struct{}
}

var keeper = &wslKeeper{}

// set démarre (ou arrête si distro == "") le maintien en vie de la distribution.
func (k *wslKeeper) set(distro string) {
	k.mu.Lock()
	if k.distro == distro && (distro == "" || k.stop != nil) {
		k.mu.Unlock()
		return
	}
	if k.stop != nil {
		close(k.stop)
		k.stop = nil
	}
	if k.cmd != nil && k.cmd.Process != nil {
		_ = k.cmd.Process.Kill()
	}
	k.distro, k.cmd, k.running, k.err = distro, nil, false, ""
	if distro == "" {
		k.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	k.stop = stop
	k.mu.Unlock()
	go k.run(distro, stop)
}

func (k *wslKeeper) run(distro string, stop chan struct{}) {
	backoff := 5 * time.Second
	for {
		cmd, err := startWSLKeepAlive(distro)
		k.mu.Lock()
		if k.stop != stop { // remplacé entre-temps
			k.mu.Unlock()
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return
		}
		if err != nil {
			k.running, k.err = false, err.Error()
		} else {
			k.cmd, k.running, k.err, k.since = cmd, true, "", time.Now()
		}
		k.mu.Unlock()
		if err == nil {
			log.Printf("WSL : distribution %s maintenue allumée", distro)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-stop:
				_ = cmd.Process.Kill()
				return
			case err := <-done:
				k.mu.Lock()
				k.running = false
				if err != nil {
					k.err = "WSL s'est arrêté : " + err.Error()
				}
				k.mu.Unlock()
				if time.Since(k.since) > time.Minute {
					backoff = 5 * time.Second
				}
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}

func (k *wslKeeper) status() map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	return map[string]any{"distro": k.distro, "running": k.running, "since": k.since, "err": k.err}
}

func (a *App) hAutostart(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req struct {
			Task *bool   `json:"task"`
			WSL  *string `json:"wsl"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&req); err != nil {
			http.Error(w, "requête invalide", http.StatusBadRequest)
			return
		}
		if req.Task != nil {
			if !isAdmin() {
				http.Error(w, "Droits administrateur nécessaires : relance Mini SOC en administrateur.", http.StatusForbidden)
				return
			}
			if err := setAutostart(*req.Task, selfPath); err != nil {
				http.Error(w, "Impossible de modifier le démarrage automatique : "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if req.WSL != nil {
			d := strings.TrimSpace(*req.WSL)
			if d != "" && !reDistro.MatchString(d) {
				http.Error(w, "nom de distribution invalide", http.StatusBadRequest)
				return
			}
			a.mu.Lock()
			a.p.Settings.WSLDistro = d
			a.dirty = true
			a.save()
			a.mu.Unlock()
			keeper.set(d)
		}
	}
	task, taskErr := autostartEnabled()
	distros, derr := listWSLDistros()
	out := map[string]any{"task": task, "distros": distros, "wsl": keeper.status(), "admin": isAdmin()}
	if taskErr != nil {
		out["taskErr"] = taskErr.Error()
	}
	if derr != nil {
		out["distrosErr"] = derr.Error()
	}
	writeJSON(w, out)
}
