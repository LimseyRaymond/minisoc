//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	wevtapi       = syscall.NewLazyDLL("wevtapi.dll")
	pEvtQuery     = wevtapi.NewProc("EvtQuery")
	pEvtNext      = wevtapi.NewProc("EvtNext")
	pEvtRender    = wevtapi.NewProc("EvtRender")
	pEvtClose     = wevtapi.NewProc("EvtClose")
	shell32       = syscall.NewLazyDLL("shell32.dll")
	pIsUserAdmin  = shell32.NewProc("IsUserAnAdmin")
	pShellExecute = shell32.NewProc("ShellExecuteW")
	user32        = syscall.NewLazyDLL("user32.dll")
	pMessageBox   = user32.NewProc("MessageBoxW")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtQueryTolerateErrors   = 0x1000
	evtRenderEventXml        = 1
	errNoMoreItems           = syscall.Errno(259)
	errInsufficientBuffer    = syscall.Errno(122)
	errEvtChannelNotFound    = syscall.Errno(15007)
	errAccess                = syscall.Errno(5)
)

func mapErr(err error) error {
	if en, ok := err.(syscall.Errno); ok {
		switch en {
		case errEvtChannelNotFound:
			return errChannelMissing
		case errAccess:
			return errAccessDenied
		}
	}
	return err
}

func queryChannel(channel, query string, reverse bool, max int) ([]string, error) {
	ch, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	q, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		return nil, err
	}
	flags := uintptr(evtQueryChannelPath | evtQueryTolerateErrors)
	if reverse {
		flags |= evtQueryReverseDirection
	}
	h, _, callErr := pEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), flags)
	if h == 0 {
		return nil, mapErr(callErr)
	}
	defer pEvtClose.Call(h)
	var out []string
	handles := make([]uintptr, 64)
	for len(out) < max {
		var returned uint32
		r, _, callErr := pEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0xFFFFFFFF, 0, uintptr(unsafe.Pointer(&returned)))
		if r == 0 {
			if callErr == errNoMoreItems {
				break
			}
			return out, mapErr(callErr)
		}
		for i := 0; i < int(returned); i++ {
			if s, err := renderEvent(handles[i]); err == nil {
				out = append(out, s)
			}
			pEvtClose.Call(handles[i])
		}
	}
	return out, nil
}

func renderEvent(h uintptr) (string, error) {
	var used, props uint32
	r, _, callErr := pEvtRender.Call(0, h, evtRenderEventXml, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 && callErr != errInsufficientBuffer {
		return "", callErr
	}
	if used == 0 {
		return "", fmt.Errorf("rendu vide")
	}
	buf := make([]uint16, used/2+1)
	r, _, callErr = pEvtRender.Call(0, h, evtRenderEventXml, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 {
		return "", callErr
	}
	return syscall.UTF16ToString(buf), nil
}

func isAdmin() bool {
	r, _, _ := pIsUserAdmin.Call()
	return r != 0
}

func relaunchElevated() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	args := append([]string{"-no-elevate", "-no-browser"}, os.Args[1:]...)
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			args[i] = `"` + a + `"`
		}
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	r, _, _ := pShellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, 1)
	return r > 32
}

func fatal(msg string) {
	t, _ := syscall.UTF16PtrFromString("Mini SOC")
	m, _ := syscall.UTF16PtrFromString(msg)
	pMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
	os.Exit(1)
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func runTimeout(c *exec.Cmd, d time.Duration) ([]byte, error) {
	var out bytes.Buffer
	c.Stdout = &out
	c.Stderr = &out
	if err := c.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		return out.Bytes(), err
	case <-time.After(d):
		_ = c.Process.Kill()
		return out.Bytes(), fmt.Errorf("délai dépassé")
	}
}

func openBrowser(url string) {
	_ = hidden("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func splitHostPort(s string) (string, int) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	h := strings.Trim(s[:i], "[]")
	if strings.HasPrefix(s[i+1:], "*") {
		return h, 0
	}
	p, _ := strconv.Atoi(s[i+1:])
	return h, p
}

// processNames liste les processus via l'API Windows (rapide, indépendant de la langue du système).
func processNames() map[int]string {
	names := map[int]string{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return names
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err != nil {
		return names
	}
	for {
		names[int(pe.ProcessID)] = syscall.UTF16ToString(pe.ExeFile[:])
		if err := syscall.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return names
}

func netConnections() ([]Conn, error) {
	out, err := runTimeout(hidden("netstat", "-ano"), 20*time.Second)
	if err != nil {
		return nil, fmt.Errorf("netstat : %v", err)
	}
	names := processNames()
	var conns []Conn
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		proto := strings.ToUpper(f[0])
		if proto != "TCP" && proto != "UDP" {
			continue
		}
		c := Conn{Proto: proto}
		c.LocalAddr, c.LocalPort = splitHostPort(f[1])
		c.RemoteAddr, c.RemotePort = splitHostPort(f[2])
		if proto == "TCP" && len(f) >= 5 {
			c.State = f[3]
			c.PID, _ = strconv.Atoi(f[4])
		} else {
			c.PID, _ = strconv.Atoi(f[len(f)-1])
		}
		c.Listening = c.RemotePort == 0
		if c.Listening && proto == "TCP" {
			c.State = "ÉCOUTE"
		}
		c.Process = names[c.PID]
		if c.PID == 4 && c.Process == "" {
			c.Process = "System"
		}
		conns = append(conns, c)
	}
	return conns, nil
}

const statusScript = `$ErrorActionPreference='SilentlyContinue';try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};$o=@{};` +
	`$m=Get-MpComputerStatus;if($m){$o.defender=@{rt=[bool]$m.RealTimeProtectionEnabled;av=[bool]$m.AntivirusEnabled;sig=[string]$m.AntivirusSignatureLastUpdated}};` +
	`$f=Get-NetFirewallProfile;if($f){$o.firewall=@($f|ForEach-Object{@{name=[string]$_.Name;enabled=($_.Enabled.ToString() -eq 'True');logBlocked=($_.LogBlocked.ToString() -eq 'True');logFile=[string]$_.LogFileName}})};` +
	`$b=Get-BitLockerVolume -MountPoint $env:SystemDrive;if($b){$o.bitlocker=@{prot=[string]$b.ProtectionStatus;vol=[string]$b.VolumeStatus;pct=[double]$b.EncryptionPercentage;mount=[string]$b.MountPoint}};` +
	`$o|ConvertTo-Json -Depth 4 -Compress`

func systemStatus() (SysStatus, error) {
	var st SysStatus
	out, err := runTimeout(hidden("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", statusScript), 60*time.Second)
	if err != nil && len(out) == 0 {
		return st, fmt.Errorf("PowerShell : %v", err)
	}
	var r struct {
		Defender *struct {
			RT  bool   `json:"rt"`
			AV  bool   `json:"av"`
			Sig string `json:"sig"`
		} `json:"defender"`
		Firewall  []FwProfile `json:"firewall"`
		BitLocker *struct {
			Prot  string  `json:"prot"`
			Vol   string  `json:"vol"`
			Pct   float64 `json:"pct"`
			Mount string  `json:"mount"`
		} `json:"bitlocker"`
	}
	s := strings.TrimSpace(string(out))
	if i := strings.Index(s, "{"); i > 0 {
		s = s[i:]
	}
	if err := json.NewDecoder(strings.NewReader(s)).Decode(&r); err != nil {
		return st, fmt.Errorf("état système illisible")
	}
	if r.Defender != nil {
		st.DefenderOK, st.DefenderRT, st.DefenderAV, st.DefenderSig = true, r.Defender.RT, r.Defender.AV, r.Defender.Sig
	}
	st.Firewall = r.Firewall
	if b := r.BitLocker; b != nil {
		st.BLKnown, st.BLProt, st.BLVolume, st.BLPercent, st.BLMount = true, b.Prot, b.Vol, b.Pct, b.Mount
	}
	return st, nil
}

func enableAudit() []CmdResult {
	type c struct {
		label string
		args  []string
	}
	cmds := []c{
		{"Audit des connexions (succès + échecs)", []string{"auditpol", "/set", "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable"}},
		{"Audit du verrouillage de compte", []string{"auditpol", "/set", "/subcategory:{0CCE9217-69AE-11D9-BED3-505054503030}", "/failure:enable"}},
		{"Audit de la gestion des comptes", []string{"auditpol", "/set", "/subcategory:{0CCE9235-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable"}},
		{"Audit de la gestion des groupes", []string{"auditpol", "/set", "/subcategory:{0CCE9237-69AE-11D9-BED3-505054503030}", "/success:enable"}},
		{"Audit de la création de processus (4688)", []string{"auditpol", "/set", "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}", "/success:enable"}},
		{"Audit des tâches planifiées (4698)", []string{"auditpol", "/set", "/subcategory:{0CCE9227-69AE-11D9-BED3-505054503030}", "/success:enable"}},
		{"Audit de l'installation de services (4697)", []string{"auditpol", "/set", "/subcategory:{0CCE9211-69AE-11D9-BED3-505054503030}", "/success:enable"}},
		{"Journal du pare-feu : paquets bloqués (détection de scans)", []string{"netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"}},
		{"Taille du journal du pare-feu : 16 Mo", []string{"netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "16384"}},
		{"Ligne de commande dans les événements 4688", []string{"reg", "add", `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f"}},
		{"Journalisation des scripts PowerShell (4104)", []string{"reg", "add", `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "/v", "EnableScriptBlockLogging", "/t", "REG_DWORD", "/d", "1", "/f"}},
	}
	var res []CmdResult
	for _, x := range cmds {
		out, err := runTimeout(hidden(x.args[0], x.args[1:]...), 30*time.Second)
		r := CmdResult{Label: x.label, OK: err == nil, Output: strings.TrimSpace(string(out))}
		if err != nil && r.Output == "" {
			r.Output = err.Error()
		}
		res = append(res, r)
	}
	return res
}

// ---------- Démarrage automatique (v1.4) ----------

const autostartScript = `$ErrorActionPreference='Stop';` +
	`$u="$env:USERDOMAIN\$env:USERNAME";` +
	`$a=New-ScheduledTaskAction -Execute $env:MINISOC_EXE -Argument '-no-elevate -no-browser';` +
	`$t=New-ScheduledTaskTrigger -AtLogOn -User $u;$t.Delay='PT20S';` +
	`$p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest;` +
	`$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable;` +
	`Register-ScheduledTask -TaskName 'MiniSOC' -Action $a -Trigger $t -Principal $p -Settings $s -Description 'Mini SOC - surveillance de la securite' -Force | Out-Null`

func setAutostart(enable bool, exe string) error {
	script := `$ErrorActionPreference='Stop';Unregister-ScheduledTask -TaskName 'MiniSOC' -Confirm:$false`
	if enable {
		if exe == "" {
			return fmt.Errorf("chemin du programme introuvable")
		}
		script = autostartScript
	} else if ok, _ := autostartEnabled(); !ok {
		return nil
	}
	c := hidden("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	c.Env = append(os.Environ(), "MINISOC_EXE="+exe)
	out, err := runTimeout(c, 60*time.Second)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", truncate(msg, 300))
	}
	return nil
}

func autostartEnabled() (bool, error) {
	_, err := runTimeout(hidden("schtasks", "/Query", "/TN", taskName), 20*time.Second)
	return err == nil, nil
}

// decodeConsole décode la sortie de wsl.exe, qui écrit en UTF-16.
func decodeConsole(b []byte) string {
	if len(b) >= 2 && (bytes.Count(b, []byte{0}) > len(b)/4) {
		if b[0] == 0xFF && b[1] == 0xFE {
			b = b[2:]
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

func listWSLDistros() ([]string, error) {
	out, err := runTimeout(hidden("wsl.exe", "-l", "-q"), 20*time.Second)
	if err != nil {
		return []string{}, fmt.Errorf("WSL non installé ou indisponible")
	}
	list := []string{}
	for _, l := range strings.Split(decodeConsole(out), "\n") {
		l = strings.TrimSpace(strings.Trim(l, "\r\x00\ufeff"))
		if l != "" && !strings.HasPrefix(strings.ToLower(l), "docker-desktop") && reDistro.MatchString(l) {
			list = append(list, l)
		}
	}
	return list, nil
}

func startWSLKeepAlive(distro string) (*exec.Cmd, error) {
	c := hidden("wsl.exe", "-d", distro, "--exec", "sleep", "infinity")
	if err := c.Start(); err != nil {
		return nil, fmt.Errorf("lancement de WSL impossible : %v", err)
	}
	return c, nil
}

// enableFirewallLog active la journalisation des paquets bloqués par le pare-feu Windows.
func enableFirewallLog() CmdResult {
	out, err := runTimeout(hidden("netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"), 30*time.Second)
	if err == nil {
		_, _ = runTimeout(hidden("netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "16384"), 30*time.Second)
	}
	r := CmdResult{Label: "Journal du pare-feu (paquets bloqués)", OK: err == nil, Output: strings.TrimSpace(string(out))}
	if err != nil && r.Output == "" {
		r.Output = err.Error()
	}
	return r
}
