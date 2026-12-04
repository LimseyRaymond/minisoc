package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fwHeader = `#Version: 1.5
#Software: Microsoft Windows Firewall
#Time Format: Local
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid

`

func TestPortScanDetected(t *testing.T) {
	a := testApp(t)
	log := filepath.Join(t.TempDir(), "pfirewall.log")
	os.WriteFile(log, []byte(fwHeader), 0644)
	a.fw.path = log
	a.scanFirewall() // première lecture : se place en fin de fichier
	var b strings.Builder
	now := time.Now()
	// Bruit normal : broadcast NetBIOS et mDNS depuis la box
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "%s ALLOW UDP 192.168.1.1 192.168.1.175 5353 5353 0 - - - - - - - RECEIVE 0\n", now.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(&b, "%s DROP UDP 192.168.1.20 192.168.1.255 137 137 78 - - - - - - - RECEIVE 0\n", now.Format("2006-01-02 15:04:05"))
	}
	// Scan nmap depuis Kali (WSL) : 99 ports TCP bloqués
	for p := 1; p <= 99; p++ {
		fmt.Fprintf(&b, "%s DROP TCP 172.18.200.5 172.18.192.1 54321 %d 44 S 1234 0 1024 - - - RECEIVE 0\n", now.Format("2006-01-02 15:04:05"), p*7)
	}
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0644)
	f.WriteString(b.String())
	f.WriteString("2026-12-04 12:00:00 DROP TCP 172.18.200.5 172.18.192.1 54321 9999 44 S") // ligne incomplète
	f.Close()
	a.scanFirewall()
	var scan *Alert
	for _, al := range a.p.Alerts {
		if al.RuleID == "SCAN-01" {
			if scan != nil {
				t.Fatal("plusieurs alertes SCAN-01 pour la même source")
			}
			scan = al
		}
		if al.Details["Source"] == "192.168.1.20" {
			t.Error("le broadcast NetBIOS ne doit pas être pris pour un scan")
		}
	}
	if scan == nil || scan.Details["Source"] != "172.18.200.5" || scan.Severity != "elevee" || scan.Mitre != "T1046" {
		t.Fatalf("scan non détecté : %+v", scan)
	}
	t.Log(scan.Details)
	if scan.Count != 1 {
		t.Errorf("une seule occurrence attendue pour un scan lu d'un coup, obtenu %d", scan.Count)
	}
	if a.fw.lines != 119 {
		t.Errorf("lignes lues : %d (la ligne incomplète doit attendre)", a.fw.lines)
	}
}

func TestPasswordChangeAndLegit(t *testing.T) {
	a := testApp(t)
	a.processEvent(&Event{Channel: "Security", EventID: 4723, Time: time.Now(), Data: map[string]string{"TargetUserName": "IT WOMAN", "TargetDomainName": "IT-WOMAN", "SubjectUserName": "IT WOMAN", "SubjectDomainName": "IT-WOMAN"}})
	a.processEvent(&Event{Channel: "Security", EventID: 4724, Time: time.Now(), Data: map[string]string{"TargetUserName": "IT WOMAN", "SubjectUserName": "pirate"}})
	sev := map[string]string{}
	for _, al := range a.p.Alerts {
		sev[al.Details["Type"]] = al.Severity
	}
	if sev["Changement par l'utilisateur lui-même (4723)"] != "faible" || sev["Réinitialisation par un autre compte (4724)"] != "moyenne" {
		t.Errorf("gravités : %v", sev)
	}
	n := len(a.p.Alerts)
	a.processEvent(svcEvent("WazuhSvc", `"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe"`))
	a.processEvent(svcEvent("VMSMP", `\SystemRoot\System32\drivers\vmswitch.sys`))
	a.processEvent(&Event{Channel: "Security", EventID: 4698, Time: time.Now(), Data: map[string]string{"TaskName": `\OneDrive Per-Machine Standalone Update Task`, "TaskContent": "<Task><RegistrationInfo><Author>Microsoft Corporation</Author></RegistrationInfo></Task>"}})
	if len(a.p.Alerts) != n {
		t.Errorf("composants légitimes signalés : %d nouvelles alertes", len(a.p.Alerts)-n)
	}
	// Une fausse tâche OneDrive sans auteur Microsoft reste signalée
	a.processEvent(&Event{Channel: "Security", EventID: 4698, Time: time.Now(), Data: map[string]string{"TaskName": `\OneDrive Update`, "TaskContent": "<Command>C:\\Users\\Public\\x.exe</Command>"}})
	if len(a.p.Alerts) != n+1 {
		t.Error("une fausse tâche OneDrive doit être signalée")
	}
}

func TestMigrationV4(t *testing.T) {
	a := testApp(t)
	old := `{"version":3,"nextId":4,"alerts":[
 {"id":1,"ruleId":"NET-02","severity":"faible","status":"nouvelle","details":{"Port":"1514","Processus":"wslrelay.exe"}},
 {"id":2,"ruleId":"SVC-01","severity":"moyenne","status":"nouvelle","details":{"Service":"VMSMP","Exécutable":"\\SystemRoot\\System32\\drivers\\vmswitch.sys"}},
 {"id":3,"ruleId":"BF-01","severity":"elevee","status":"nouvelle","details":{"Source":"Locale"}}]}`
	os.WriteFile(a.dataDir+"/minisoc-data.json", []byte(old), 0600)
	b := newApp(a.dataDir)
	st := map[int]string{}
	for _, al := range b.p.Alerts {
		st[al.ID] = al.Status
	}
	if st[1] != "faux_positif" || st[2] != "faux_positif" || st[3] != "nouvelle" || b.p.Version != 4 {
		t.Errorf("migration v4 : %v v=%d", st, b.p.Version)
	}
}
