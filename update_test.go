package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNewerVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"1.3.0", "1.2.0", true}, {"v1.10.0", "1.9.9", true}, {"1.2.0", "1.2.0", false}, {"1.1.9", "1.2.0", false}, {"2.0", "1.9.9", true}}
	for _, c := range cases {
		if newerVersion(c.a, c.b) != c.want {
			t.Errorf("newerVersion(%s,%s) != %v", c.a, c.b, c.want)
		}
	}
}

func fakeGitHub(t *testing.T, exe []byte, sha string) *httptest.Server {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/repos/limsey/minisoc/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v9.0.0","body":"Nouveautés","assets":[
		 {"name":"MiniSOC.exe","browser_download_url":"%[1]s/limsey/minisoc/releases/download/v9.0.0/MiniSOC.exe"},
		 {"name":"MiniSOC.exe.sha256","browser_download_url":"%[1]s/limsey/minisoc/releases/download/v9.0.0/MiniSOC.exe.sha256"},
		 {"name":"autre.exe","browser_download_url":"https://evil.example/autre.exe"}]}`, srv.URL)
	})
	mux.HandleFunc("/limsey/minisoc/releases/download/v9.0.0/MiniSOC.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(exe) })
	mux.HandleFunc("/limsey/minisoc/releases/download/v9.0.0/MiniSOC.exe.sha256", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s  MiniSOC.exe\n", sha) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	githubAPI, githubDL = srv.URL, srv.URL+"/"
	return srv
}

func TestUpdateFlow(t *testing.T) {
	newExe := []byte("NOUVELLE VERSION")
	sum := sha256.Sum256(newExe)
	fakeGitHub(t, newExe, hex.EncodeToString(sum[:]))
	if _, err := checkUpdate("pas un depot"); err == nil {
		t.Fatal("dépôt invalide accepté")
	}
	info, err := checkUpdate("limsey/minisoc")
	if err != nil || !info.Available || info.Latest != "9.0.0" {
		t.Fatalf("check : %+v %v", info, err)
	}
	dir := t.TempDir()
	self := filepath.Join(dir, "MiniSOC.exe")
	os.WriteFile(self, []byte("ANCIENNE"), 0755)
	if err := installUpdate(info, self, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(self); string(b) != "NOUVELLE VERSION" {
		t.Fatalf("exe non remplacé : %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "MiniSOC.old.exe")); string(b) != "ANCIENNE" {
		t.Fatal("ancienne version non conservée")
	}
}

func TestUpdateRejectsBadHash(t *testing.T) {
	fakeGitHub(t, []byte("FICHIER PIÉGÉ"), "0000000000000000000000000000000000000000000000000000000000000000")
	info, err := checkUpdate("limsey/minisoc")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	self := filepath.Join(dir, "MiniSOC.exe")
	os.WriteFile(self, []byte("ANCIENNE"), 0755)
	if err := installUpdate(info, self, func(string) {}); err == nil {
		t.Fatal("empreinte fausse acceptée !")
	}
	if b, _ := os.ReadFile(self); string(b) != "ANCIENNE" {
		t.Fatal("l'exe a été modifié malgré l'échec")
	}
}

func TestSlowDownloadNotCut(t *testing.T) {
	// Un serveur lent (données envoyées par petits morceaux) ne doit pas être coupé.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "50")
		for i := 0; i < 5; i++ {
			w.Write([]byte("0123456789"))
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
	}))
	defer srv.Close()
	calls := 0
	b, err := download(srv.URL, 1000, func(done, total int64) { calls++ })
	if err != nil || len(b) != 50 || calls == 0 {
		t.Fatalf("téléchargement lent : %d octets, %d appels, %v", len(b), calls, err)
	}
}
