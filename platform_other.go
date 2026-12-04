//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

// Version de développement (hors Windows) : sert à tester l'interface avec des données fictives.

func queryChannel(channel, query string, reverse bool, max int) ([]string, error) {
	if channel == "Microsoft-Windows-Sysmon/Operational" {
		return nil, errChannelMissing
	}
	return nil, nil
}

// Hors Windows (développement) : points d'accès GitHub remplaçables pour tester la mise à jour.
func init() {
	if v := os.Getenv("MINISOC_UPDATE_API"); v != "" {
		githubAPI = v
	}
	if v := os.Getenv("MINISOC_UPDATE_DL"); v != "" {
		githubDL = v
	}
}

func isAdmin() bool          { return true }
func relaunchElevated() bool { return false }
func openBrowser(url string) { fmt.Println("Ouvrir :", url) }
func fatal(msg string)       { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }

func netConnections() ([]Conn, error) {
	return []Conn{
		{Proto: "TCP", LocalAddr: "0.0.0.0", LocalPort: 135, State: "ÉCOUTE", Listening: true, PID: 1100, Process: "svchost.exe"},
		{Proto: "TCP", LocalAddr: "0.0.0.0", LocalPort: 445, State: "ÉCOUTE", Listening: true, PID: 4, Process: "System"},
		{Proto: "TCP", LocalAddr: "192.168.1.20", LocalPort: 52344, RemoteAddr: "140.82.112.4", RemotePort: 443, State: "ESTABLISHED", PID: 8812, Process: "chrome.exe"},
		{Proto: "TCP", LocalAddr: "192.168.1.20", LocalPort: 52388, RemoteAddr: "13.107.42.14", RemotePort: 443, State: "ESTABLISHED", PID: 6120, Process: "OneDrive.exe"},
		{Proto: "TCP", LocalAddr: "192.168.1.20", LocalPort: 52401, RemoteAddr: "20.190.160.20", RemotePort: 443, State: "ESTABLISHED", PID: 3304, Process: "svchost.exe"},
	}, nil
}

func systemStatus() (SysStatus, error) {
	return SysStatus{DefenderOK: true, DefenderRT: true, DefenderAV: true, DefenderSig: "25/11/2026 08:12:40",
		Firewall: []FwProfile{{Name: "Domain", Enabled: true, LogBlocked: os.Getenv("SOC_FWLOG") != "", LogFile: os.Getenv("SOC_FWLOG")},
			{Name: "Private", Enabled: true}, {Name: "Public", Enabled: true}},
		BLKnown: true, BLProt: os.Getenv("SOC_BL_PROT"), BLVolume: "FullyEncrypted", BLPercent: 100, BLMount: "C:"}, nil
}

func enableAudit() []CmdResult {
	return []CmdResult{{Label: "Simulation (hors Windows)", OK: true, Output: "ok"}}
}

// Démarrage automatique : simulé hors Windows (développement).
var devAutostart bool

func setAutostart(enable bool, exe string) error { devAutostart = enable; return nil }
func autostartEnabled() (bool, error)            { return devAutostart, nil }
func listWSLDistros() ([]string, error)          { return []string{"Ubuntu-24.04"}, nil }
func startWSLKeepAlive(distro string) (*exec.Cmd, error) {
	c := exec.Command("sleep", "100000")
	return c, c.Start()
}

func enableFirewallLog() CmdResult {
	return CmdResult{Label: "Simulation (hors Windows)", OK: true, Output: "ok"}
}
