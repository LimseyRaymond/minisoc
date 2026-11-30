package main

// Mise à jour en un clic depuis les « Releases » d'un dépôt GitHub.
//
// Sécurité :
//   - la source est fixée par l'utilisateur (propriétaire/dépôt) et seules les URL
//     https://github.com/<dépôt>/releases/download/... sont acceptées ;
//   - le fichier MiniSOC.exe est vérifié avec l'empreinte SHA-256 publiée dans la même
//     release (MiniSOC.exe.sha256) avant de remplacer quoi que ce soit ;
//   - rien n'est installé sans un clic de l'utilisateur.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const exeAsset = "MiniSOC.exe"
const shaAsset = "MiniSOC.exe.sha256"

var reRepo = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)
var githubAPI = "https://api.github.com"
var githubDL = "https://github.com/"

type UpdateInfo struct {
	Repo      string    `json:"repo"`
	Checked   time.Time `json:"checked"`
	Latest    string    `json:"latest"`
	Available bool      `json:"available"`
	Notes     string    `json:"notes"`
	Err       string    `json:"err"`
	Busy      bool      `json:"busy"`
	Status    string    `json:"status"`
	exeURL    string
	shaURL    string
}

// newerVersion compare deux versions « 1.2.0 » / « v1.10.3 ».
func newerVersion(latest, current string) bool {
	parse := func(v string) [3]int {
		var out [3]int
		parts := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".", 3)
		for i := 0; i < len(parts) && i < 3; i++ {
			num := strings.TrimLeft(parts[i], "0123456789")
			n, _ := strconv.Atoi(strings.TrimSuffix(parts[i], num))
			out[i] = n
		}
		return out
	}
	l, c := parse(latest), parse(current)
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

var httpClient = &http.Client{Timeout: 60 * time.Second}

// checkUpdate interroge GitHub (sans verrou tenu).
func checkUpdate(repo string) (UpdateInfo, error) {
	info := UpdateInfo{Repo: repo, Checked: time.Now()}
	if repo == "" {
		return info, errors.New("aucun dépôt GitHub configuré")
	}
	if !reRepo.MatchString(repo) {
		return info, errors.New("dépôt invalide (format attendu : utilisateur/depot)")
	}
	req, _ := http.NewRequest("GET", githubAPI+"/repos/"+repo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MiniSOC/"+appVersion)
	resp, err := httpClient.Do(req)
	if err != nil {
		return info, fmt.Errorf("GitHub injoignable : %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return info, errors.New("aucune version publiée sur ce dépôt (ou dépôt privé/introuvable)")
	}
	if resp.StatusCode != 200 {
		return info, fmt.Errorf("réponse GitHub inattendue : %s", resp.Status)
	}
	var rel struct {
		Tag    string `json:"tag_name"`
		Body   string `json:"body"`
		Draft  bool   `json:"draft"`
		Pre    bool   `json:"prerelease"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return info, fmt.Errorf("réponse GitHub illisible : %v", err)
	}
	info.Latest = strings.TrimPrefix(rel.Tag, "v")
	info.Notes = truncate(rel.Body, 2000)
	prefix := githubDL + repo + "/releases/download/"
	for _, as := range rel.Assets {
		if !strings.HasPrefix(as.URL, prefix) {
			continue
		}
		switch as.Name {
		case exeAsset:
			info.exeURL = as.URL
		case shaAsset:
			info.shaURL = as.URL
		}
	}
	if newerVersion(info.Latest, appVersion) && !rel.Draft && !rel.Pre {
		if info.exeURL == "" || info.shaURL == "" {
			return info, fmt.Errorf("la version %s est en cours de préparation sur GitHub (compilation automatique) : réessaie dans quelques minutes", info.Latest)
		}
		info.Available = true
	}
	return info, nil
}

// downloadClient n'impose pas de durée totale (connexions lentes) : le
// téléchargement est interrompu seulement s'il ne reçoit plus rien pendant 90 s.
var downloadClient = &http.Client{Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	TLSHandshakeTimeout:   30 * time.Second,
	ResponseHeaderTimeout: 60 * time.Second,
	IdleConnTimeout:       90 * time.Second,
}}

const stallTimeout = 90 * time.Second

func download(url string, max int64, progress func(done, total int64)) ([]byte, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "MiniSOC/"+appVersion)
	resp, err := downloadClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("téléchargement refusé : %s", resp.Status)
	}
	if resp.ContentLength > max {
		return nil, errors.New("fichier trop volumineux")
	}
	var buf []byte
	chunk := make([]byte, 64<<10)
	timer := time.AfterFunc(stallTimeout, func() { resp.Body.Close() })
	defer timer.Stop()
	for {
		n, err := resp.Body.Read(chunk)
		if n > 0 {
			timer.Reset(stallTimeout)
			buf = append(buf, chunk[:n]...)
			if int64(len(buf)) > max {
				return nil, errors.New("fichier trop volumineux")
			}
			if progress != nil {
				progress(int64(len(buf)), resp.ContentLength)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("connexion interrompue (aucune donnée reçue pendant %d s ou réseau coupé) : réessaie", int(stallTimeout.Seconds()))
		}
	}
	if resp.ContentLength > 0 && int64(len(buf)) != resp.ContentLength {
		return nil, errors.New("téléchargement incomplet : réessaie")
	}
	return buf, nil
}

// installUpdate télécharge, vérifie et remplace l'exécutable, puis relance Mini SOC.
func installUpdate(info UpdateInfo, self string, status func(string)) error {
	status("Téléchargement de l'empreinte SHA-256…")
	shaFile, err := download(info.shaURL, 4096, nil)
	if err != nil {
		return fmt.Errorf("empreinte : %v", err)
	}
	fields := strings.Fields(string(shaFile))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return errors.New("fichier d'empreinte invalide")
	}
	want := strings.ToLower(fields[0])
	status("Téléchargement de MiniSOC " + info.Latest + "…")
	last := time.Time{}
	exe, err := download(info.exeURL, 200<<20, func(done, total int64) {
		if time.Since(last) < 500*time.Millisecond {
			return
		}
		last = time.Now()
		if total > 0 {
			status(fmt.Sprintf("Téléchargement de MiniSOC %s… %d %% (%.1f / %.1f Mo)", info.Latest, done*100/total, float64(done)/1e6, float64(total)/1e6))
		} else {
			status(fmt.Sprintf("Téléchargement de MiniSOC %s… %.1f Mo", info.Latest, float64(done)/1e6))
		}
	})
	if err != nil {
		return fmt.Errorf("programme : %v", err)
	}
	sum := sha256.Sum256(exe)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return fmt.Errorf("empreinte SHA-256 différente : fichier corrompu ou modifié, mise à jour annulée (attendu %s…, obtenu %s…)", want[:12], got[:12])
	}
	status("Empreinte vérifiée ✓ Installation…")
	if p, err := filepath.EvalSymlinks(self); err == nil {
		self = p
	}
	dir := filepath.Dir(self)
	newPath := filepath.Join(dir, "MiniSOC.new.exe")
	oldPath := oldExePath(self)
	if err := os.WriteFile(newPath, exe, 0755); err != nil {
		return fmt.Errorf("écriture impossible dans %s : %v", dir, err)
	}
	_ = os.Remove(oldPath)
	// Windows autorise à renommer un programme en cours d'exécution, pas à l'écraser.
	if err := os.Rename(self, oldPath); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("remplacement impossible : %v", err)
	}
	if err := os.Rename(newPath, self); err != nil {
		_ = os.Rename(oldPath, self)
		return fmt.Errorf("remplacement impossible : %v", err)
	}
	log.Printf("mise à jour %s → %s installée, redémarrage", appVersion, info.Latest)
	status("Redémarrage de Mini SOC…")
	return nil
}

// selfPath est le chemin du programme, mémorisé au démarrage : après le renommage de
// l'ancienne version, os.Executable() peut pointer vers MiniSOC.old.exe.
var selfPath = func() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}()

// restartSelf lance la nouvelle version (qui attend que l'ancienne libère le port) puis quitte.
func restartSelf() {
	self := selfPath
	args := append([]string{"-no-elevate", "-no-browser", "-after-update"}, filteredArgs()...)
	cmd := exec.Command(self, args...)
	if err := cmd.Start(); err != nil {
		log.Printf("relance impossible : %v", err)
		return
	}
	time.Sleep(300 * time.Millisecond)
	os.Exit(0)
}

func filteredArgs() []string {
	var out []string
	for _, a := range os.Args[1:] {
		switch strings.TrimLeft(a, "-") {
		case "no-elevate", "no-browser", "after-update", "demo":
			continue
		}
		out = append(out, a)
	}
	return out
}

// cleanupOldExe supprime l'ancienne version laissée après une mise à jour.
func cleanupOldExe() {
	if selfPath == "" {
		return
	}
	old := oldExePath(selfPath)
	for i := 0; i < 20; i++ {
		if err := os.Remove(old); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func oldExePath(self string) string { return filepath.Join(filepath.Dir(self), "MiniSOC.old.exe") }
