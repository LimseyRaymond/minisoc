package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RuleInfo décrit une règle de détection.
type RuleInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Severity       string `json:"severity"`
	Mitre          string `json:"mitre"`
	MitreName      string `json:"mitreName"`
	Tactic         string `json:"tactic"`
	Source         string `json:"source"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
	Enabled        bool   `json:"enabled"`
}

var ruleList = []RuleInfo{
	{ID: "BF-01", Name: "Brute force sur un compte", Severity: "elevee", Mitre: "T1110", MitreName: "Brute Force", Tactic: "Accès aux identifiants", Source: "Security 4625",
		Description:    "De nombreux échecs de connexion ont eu lieu en peu de temps depuis la même source ou sur le même compte.",
		Recommendation: "Vérifie si la source est légitime. Si non : bloque l'IP dans le pare-feu, change le mot de passe du compte ciblé et active le verrouillage de compte (stratégie de mots de passe)."},
	{ID: "BF-02", Name: "Connexion réussie après un brute force", Severity: "critique", Mitre: "T1110", MitreName: "Brute Force", Tactic: "Accès aux identifiants", Source: "Security 4624",
		Description:    "Une connexion a réussi depuis une source qui venait de faire une attaque par force brute : le mot de passe a probablement été trouvé.",
		Recommendation: "Considère le compte comme compromis : désactive-le ou change son mot de passe immédiatement, ferme ses sessions, bloque l'IP source et vérifie ce qui a été fait depuis la connexion."},
	{ID: "LK-01", Name: "Compte verrouillé", Severity: "moyenne", Mitre: "T1110", MitreName: "Brute Force", Tactic: "Accès aux identifiants", Source: "Security 4740",
		Description:    "Un compte a été verrouillé après trop d'échecs de mot de passe.",
		Recommendation: "Contacte l'utilisateur : si ce n'est pas lui, cherche la source des tentatives (alertes BF-01)."},
	{ID: "RDP-01", Name: "Connexion à distance (RDP) réussie", Severity: "faible", Mitre: "T1021.001", MitreName: "Remote Desktop Protocol", Tactic: "Mouvement latéral", Source: "Security 4624",
		Description:    "Une session Bureau à distance a été ouverte sur cette machine.",
		Recommendation: "Vérifie que l'utilisateur et l'adresse IP sont attendus. Désactive RDP s'il n'est pas utilisé."},
	{ID: "ACC-01", Name: "Création d'un compte utilisateur", Severity: "moyenne", Mitre: "T1136.001", MitreName: "Create Account: Local Account", Tactic: "Persistance", Source: "Security 4720",
		Description:    "Un nouveau compte local a été créé. Les attaquants créent souvent un compte pour garder l'accès.",
		Recommendation: "Confirme que la création était prévue. Sinon : désactive le compte et cherche qui l'a créé (champ « Créé par »)."},
	{ID: "ACC-03", Name: "Mot de passe d'un compte modifié", Severity: "faible", Mitre: "T1098", MitreName: "Account Manipulation", Tactic: "Persistance", Source: "Security 4723/4724",
		Description:    "Le mot de passe d'un compte a été changé par son propriétaire (4723) ou réinitialisé par un autre compte (4724). Une réinitialisation par un tiers peut servir à prendre le contrôle d'un compte.",
		Recommendation: "Vérifie que le changement était voulu. Si le mot de passe a été réinitialisé par un autre compte sans raison connue, considère le compte comme compromis."},
	{ID: "ACC-02", Name: "Suppression d'un compte utilisateur", Severity: "faible", Mitre: "T1531", MitreName: "Account Access Removal", Tactic: "Impact", Source: "Security 4726",
		Description:    "Un compte local a été supprimé.",
		Recommendation: "Confirme que la suppression était prévue."},
	{ID: "ADM-01", Name: "Ajout au groupe Administrateurs", Severity: "elevee", Mitre: "T1098", MitreName: "Account Manipulation", Tactic: "Élévation de privilèges", Source: "Security 4732/4728/4756",
		Description:    "Un compte a été ajouté à un groupe d'administrateurs : il obtient le contrôle total de la machine.",
		Recommendation: "Si ce n'est pas prévu : retire le compte du groupe immédiatement et enquête sur l'auteur du changement."},
	{ID: "GRP-01", Name: "Ajout à un groupe de sécurité", Severity: "faible", Mitre: "T1098", MitreName: "Account Manipulation", Tactic: "Persistance", Source: "Security 4732/4728/4756",
		Description:    "Un compte a été ajouté à un groupe de sécurité local.",
		Recommendation: "Vérifie que ce changement de droits est prévu."},
	{ID: "LOG-01", Name: "Journal d'événements effacé", Severity: "critique", Mitre: "T1070.001", MitreName: "Clear Windows Event Logs", Tactic: "Évasion des défenses", Source: "Security 1102 / System 104",
		Description:    "Un journal Windows a été vidé. C'est un geste typique d'un attaquant qui efface ses traces.",
		Recommendation: "Identifie le compte responsable. Si ce n'est pas une action d'administration connue, traite la machine comme compromise."},
	{ID: "SVC-01", Name: "Nouveau service installé", Severity: "moyenne", Mitre: "T1543.003", MitreName: "Windows Service", Tactic: "Persistance", Source: "System 7045 / Security 4697",
		Description:    "Un nouveau service Windows a été installé. Les malwares s'installent souvent comme service pour redémarrer avec Windows.",
		Recommendation: "Vérifie le chemin de l'exécutable. Un service lancé depuis Temp, AppData ou via PowerShell/cmd est très suspect."},
	{ID: "TSK-01", Name: "Nouvelle tâche planifiée", Severity: "moyenne", Mitre: "T1053.005", MitreName: "Scheduled Task", Tactic: "Persistance", Source: "Security 4698",
		Description:    "Une tâche planifiée a été créée.",
		Recommendation: "Ouvre le Planificateur de tâches et vérifie ce que la tâche exécute."},
	{ID: "AV-01", Name: "Malware détecté par Defender", Severity: "elevee", Mitre: "T1204", MitreName: "User Execution", Tactic: "Exécution", Source: "Defender 1116/1117",
		Description:    "Microsoft Defender a détecté une menace.",
		Recommendation: "Vérifie que Defender a bien supprimé ou mis en quarantaine le fichier, puis lance une analyse complète. Cherche d'où vient le fichier."},
	{ID: "AV-02", Name: "Protection en temps réel de Defender désactivée", Severity: "critique", Mitre: "T1562.001", MitreName: "Disable or Modify Tools", Tactic: "Évasion des défenses", Source: "Defender 5001 / état système",
		Description:    "La protection en temps réel de l'antivirus est désactivée : la machine n'est plus protégée.",
		Recommendation: "Réactive-la (Sécurité Windows > Protection contre les virus). Si tu ne l'as pas désactivée toi-même, enquête."},
	{ID: "BL-01", Name: "Chiffrement BitLocker en pause ou désactivé", Severity: "moyenne", Mitre: "T1562", MitreName: "Impair Defenses", Tactic: "Évasion des défenses", Source: "état système (BitLocker)",
		Description:    "Le disque système n'est pas protégé par BitLocker : en cas de vol du PC, ses données peuvent être lues. Windows met parfois la protection en pause pendant une mise à jour (reprise automatique au redémarrage suivant).",
		Recommendation: "Note d'abord ta clé de récupération (manage-bde -protectors -get C:), puis réactive la protection : « Gérer BitLocker » > « Reprendre la protection », ou manage-bde -protectors -enable C: en administrateur. Si le disque n'est pas chiffré du tout, active BitLocker ou le chiffrement de l'appareil."},
	{ID: "SYS-01", Name: "Pare-feu Windows désactivé", Severity: "elevee", Mitre: "T1562.004", MitreName: "Disable or Modify System Firewall", Tactic: "Évasion des défenses", Source: "état système",
		Description:    "Un profil du pare-feu Windows est désactivé.",
		Recommendation: "Réactive le pare-feu (Sécurité Windows > Pare-feu et protection du réseau)."},
	{ID: "PS-01", Name: "Script PowerShell suspect", Severity: "elevee", Mitre: "T1059.001", MitreName: "PowerShell", Tactic: "Exécution", Source: "PowerShell 4104",
		Description:    "Un script PowerShell contient des éléments typiques des attaques (téléchargement, décodage Base64, contournement AMSI, Mimikatz...).",
		Recommendation: "Lis le script dans les détails. Identifie qui l'a lancé et d'où il vient. Isole la machine si c'est malveillant."},
	{ID: "PROC-01", Name: "Outil d'attaque connu exécuté", Severity: "critique", Mitre: "T1588.002", MitreName: "Obtain Capabilities: Tool", Tactic: "Développement de ressources", Source: "Security 4688 / Sysmon 1",
		Description:    "Un outil offensif connu (Mimikatz, PsExec, Rubeus, netcat...) a été lancé.",
		Recommendation: "Sauf test de ta part : isole la machine du réseau, identifie le compte utilisé et change ses mots de passe."},
	{ID: "PROC-02", Name: "Commande PowerShell encodée", Severity: "elevee", Mitre: "T1027", MitreName: "Obfuscated Files or Information", Tactic: "Évasion des défenses", Source: "Security 4688 / Sysmon 1",
		Description:    "PowerShell a été lancé avec une commande encodée en Base64, une technique pour cacher ce qui est exécuté.",
		Recommendation: "Décode la commande (Base64 UTF-16LE) pour voir ce qu'elle fait, puis remonte au processus parent."},
	{ID: "PROC-03", Name: "Suppression des sauvegardes (ransomware)", Severity: "critique", Mitre: "T1490", MitreName: "Inhibit System Recovery", Tactic: "Impact", Source: "Security 4688 / Sysmon 1",
		Description:    "Une commande supprime les clichés instantanés ou désactive la récupération. C'est presque toujours le signe d'un ransomware.",
		Recommendation: "URGENT : débranche la machine du réseau, ne l'éteins pas, et préviens le responsable sécurité."},
	{ID: "PROC-04", Name: "Téléchargement via un outil système (LOLBin)", Severity: "elevee", Mitre: "T1105", MitreName: "Ingress Tool Transfer", Tactic: "Commande et contrôle", Source: "Security 4688 / Sysmon 1",
		Description:    "Un outil Windows légitime (certutil, bitsadmin, mshta, regsvr32...) a été utilisé pour télécharger ou exécuter du contenu distant.",
		Recommendation: "Vérifie l'URL et le fichier téléchargé. Analyse le fichier (VirusTotal) et bloque le domaine si malveillant."},
	{ID: "PROC-05", Name: "Vol d'identifiants (SAM / LSASS)", Severity: "critique", Mitre: "T1003", MitreName: "OS Credential Dumping", Tactic: "Accès aux identifiants", Source: "Security 4688 / Sysmon 1",
		Description:    "Une commande tente d'extraire les mots de passe de Windows (base SAM, mémoire LSASS ou NTDS).",
		Recommendation: "Considère tous les mots de passe de la machine comme compromis : isole-la et change les mots de passe des comptes qui s'y sont connectés."},
	{ID: "PROC-06", Name: "Commande de reconnaissance", Severity: "faible", Mitre: "T1087", MitreName: "Account Discovery", Tactic: "Découverte", Source: "Security 4688 / Sysmon 1",
		Description:    "Une commande d'exploration du système a été lancée (whoami, net user, nltest...). Normal pour un admin, suspect sinon.",
		Recommendation: "Vérifie qui a lancé la commande. Plusieurs alertes de ce type à la suite indiquent souvent un attaquant qui explore."},
	{ID: "SCAN-01", Name: "Scan de ports détecté", Severity: "elevee", Mitre: "T1046", MitreName: "Network Service Discovery", Tactic: "Découverte", Source: "Journal du pare-feu (paquets bloqués)",
		Description:    "Une même adresse a tenté de joindre de nombreux ports différents en peu de temps : c'est la signature d'un scan de reconnaissance (nmap, masscan…), souvent la première étape d'une attaque.",
		Recommendation: "Identifie la machine source (IP, nom, propriétaire). Si ce n'est pas un test de ta part : bloque l'IP dans le pare-feu, vérifie les services exposés (ports ouverts) et surveille les tentatives de connexion qui suivent."},
	{ID: "NET-01", Name: "Connexion vers un port suspect", Severity: "elevee", Mitre: "T1571", MitreName: "Non-Standard Port", Tactic: "Commande et contrôle", Source: "Réseau / Sysmon 3",
		Description:    "Un programme communique avec un port souvent utilisé par les outils de contrôle à distance (ex. 4444 Metasploit, 6667 IRC, 9001 Tor).",
		Recommendation: "Identifie le processus et l'IP distante. Si inconnu : coupe la connexion (pare-feu) et analyse le programme."},
	{ID: "NET-02", Name: "Nouveau port en écoute", Severity: "faible", Mitre: "T1205", MitreName: "Traffic Signaling", Tactic: "Persistance", Source: "Réseau",
		Description:    "Un programme a ouvert un nouveau port TCP en écoute. Une porte dérobée ouvre souvent un port pour recevoir des connexions.",
		Recommendation: "Vérifie que le programme est légitime (nom du processus, éditeur)."},
}

var ruleByID = func() map[string]*RuleInfo {
	m := map[string]*RuleInfo{}
	for i := range ruleList {
		m[ruleList[i].ID] = &ruleList[i]
	}
	return m
}()

var sevRank = map[string]int{"critique": 4, "elevee": 3, "moyenne": 2, "faible": 1}

func mitreURL(id string) string {
	if id == "" {
		return ""
	}
	return "https://attack.mitre.org/techniques/" + strings.Replace(id, ".", "/", 1) + "/"
}

// ---------- Aides ----------

var logonTypes = map[string]string{
	"2": "Interactive (au clavier)", "3": "Réseau", "4": "Batch", "5": "Service", "7": "Déverrouillage",
	"8": "Réseau (texte clair)", "9": "Nouvelles informations d'identification", "10": "Bureau à distance (RDP)", "11": "Interactive (cache)",
}

var failureReasons = map[string]string{
	"0xc000006a": "Mot de passe incorrect", "0xc0000064": "Compte inexistant", "0xc0000234": "Compte verrouillé",
	"0xc0000072": "Compte désactivé", "0xc000006f": "Hors des heures autorisées", "0xc0000070": "Poste non autorisé",
	"0xc0000071": "Mot de passe expiré", "0xc0000193": "Compte expiré", "0xc0000133": "Horloge désynchronisée",
	"0xc000015b": "Type de connexion non accordé", "0xc000006d": "Nom d'utilisateur ou mot de passe incorrect",
	"0xc000006e": "Restriction de compte (mot de passe vide, PIN/Windows Hello ou stratégie)", "0xc0000224": "Changement de mot de passe obligatoire",
	"0xc000005e": "Aucun serveur d'authentification disponible", "0xc0000413": "Bloqué par le pare-feu d'authentification",
	"0xc0000371": "Compte non autorisé sur ce poste (magasin local)", "0xc00000dc": "Serveur dans un état invalide",
	"0xc000018c": "Relation d'approbation de domaine rompue", "0xc0000192": "Service NetLogon non démarré",
}

func logonTypeText(t string) string {
	if v, ok := logonTypes[t]; ok {
		return t + " – " + v
	}
	return t
}

func failureText(status, sub string) string {
	s := strings.ToLower(sub)
	if v, ok := failureReasons[s]; ok {
		return v
	}
	s = strings.ToLower(status)
	if v, ok := failureReasons[s]; ok {
		return v
	}
	if sub != "" && sub != "0x0" {
		return sub
	}
	return status
}

func isLocalIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	return ip == "" || ip == "-" || ip == "127.0.0.1" || ip == "::1" || ip == "::ffff:127.0.0.1"
}

func userOf(d map[string]string, nameKey, domainKey string) string {
	u := d[nameKey]
	if dom := d[domainKey]; dom != "" && dom != "-" && u != "" && u != "-" {
		return dom + "\\" + u
	}
	return u
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// summarize produit une phrase lisible pour l'onglet Événements.
func summarize(e *Event) string {
	d := e.Data
	switch {
	case e.Channel == "Security" && e.EventID == 4625:
		return fmt.Sprintf("Échec de connexion pour %s depuis %s (%s)", userOf(d, "TargetUserName", "TargetDomainName"), orDash(d["IpAddress"]), failureText(d["Status"], d["SubStatus"]))
	case e.Channel == "Security" && e.EventID == 4624:
		return fmt.Sprintf("Connexion réussie de %s depuis %s (type %s)", userOf(d, "TargetUserName", "TargetDomainName"), orDash(d["IpAddress"]), logonTypeText(d["LogonType"]))
	case e.EventID == 4720:
		return fmt.Sprintf("Compte créé : %s (par %s)", d["TargetUserName"], d["SubjectUserName"])
	case e.EventID == 4726:
		return fmt.Sprintf("Compte supprimé : %s (par %s)", d["TargetUserName"], d["SubjectUserName"])
	case e.EventID == 4732 || e.EventID == 4728 || e.EventID == 4756:
		return fmt.Sprintf("%s ajouté au groupe %s (par %s)", memberOf(d), d["TargetUserName"], d["SubjectUserName"])
	case e.EventID == 4740:
		return fmt.Sprintf("Compte verrouillé : %s", d["TargetUserName"])
	case e.EventID == 1102 || (e.Channel == "System" && e.EventID == 104):
		return fmt.Sprintf("Journal effacé par %s", orDash(d["SubjectUserName"]))
	case e.EventID == 7045:
		return fmt.Sprintf("Service installé : %s (%s)", d["ServiceName"], d["ImagePath"])
	case e.EventID == 4697:
		return fmt.Sprintf("Service installé : %s (%s)", d["ServiceName"], d["ServiceFileName"])
	case e.EventID == 4698:
		return fmt.Sprintf("Tâche planifiée créée : %s (par %s)", d["TaskName"], d["SubjectUserName"])
	case e.EventID == 4688:
		return fmt.Sprintf("Processus : %s", truncate(firstNonEmpty(d["CommandLine"], d["NewProcessName"]), 160))
	case strings.Contains(e.Channel, "Sysmon") && e.EventID == 1:
		return fmt.Sprintf("Processus : %s", truncate(firstNonEmpty(d["CommandLine"], d["Image"]), 160))
	case strings.Contains(e.Channel, "Sysmon") && e.EventID == 3:
		return fmt.Sprintf("Connexion réseau : %s → %s:%s", filepath.Base(winPath(d["Image"])), d["DestinationIp"], d["DestinationPort"])
	case strings.Contains(e.Channel, "Defender") && (e.EventID == 1116 || e.EventID == 1117):
		return fmt.Sprintf("Menace détectée : %s (%s)", d["Threat Name"], truncate(d["Path"], 100))
	case strings.Contains(e.Channel, "Defender") && e.EventID == 5001:
		return "Protection en temps réel désactivée"
	case strings.Contains(e.Channel, "PowerShell") && e.EventID == 4104:
		return "Script PowerShell : " + truncate(strings.Join(strings.Fields(d["ScriptBlockText"]), " "), 140)
	}
	return fmt.Sprintf("Événement %d", e.EventID)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" && s != "-" {
			return s
		}
	}
	return ""
}

func winPath(p string) string { return strings.ReplaceAll(p, "\\", "/") }

func memberOf(d map[string]string) string {
	if m := d["MemberName"]; m != "" && m != "-" {
		if strings.HasPrefix(strings.ToUpper(m), "CN=") {
			if i := strings.Index(m, ","); i > 3 {
				return m[3:i]
			}
		}
		return m
	}
	return d["MemberSid"]
}

// ---------- Moteur de détection ----------

var (
	reEncoded   = regexp.MustCompile(`(?i)(powershell|pwsh)[^\n]*\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+[a-z0-9+/=]{20,}`)
	attackTools = []string{"mimikatz", "psexec", "rubeus", "sharphound", "bloodhound", "lazagne", "pwdump", "kerberoast", "cobaltstrike", "meterpreter", "winpeas", "seatbelt", "hashcat", "responder.py"}
	attackExe   = []string{"nc.exe", "nc64.exe", "ncat.exe", "wce.exe", "plink.exe", "chisel.exe", "ngrok.exe"}
	recoveryCmd = []string{"vssadmin delete shadows", "vssadmin.exe delete shadows", "shadowcopy delete", "wbadmin delete catalog", "recoveryenabled no", "bootstatuspolicy ignoreallfailures", "resize shadowstorage"}
	credDump    = []string{"reg save hklm\\sam", "reg.exe save hklm\\sam", "reg save hklm\\security", "reg.exe save hklm\\security", "comsvcs.dll, minidump", "comsvcs.dll,minidump", "comsvcs.dll minidump", "ntdsutil", "sekurlsa", "lsass.dmp"}
	lolbinDL    = []string{"certutil -urlcache", "certutil.exe -urlcache", "certutil -decode", "certutil.exe -decode", "bitsadmin /transfer", "bitsadmin.exe /transfer", "mshta http", "mshta.exe http", "regsvr32 /i:http", "/i:http", "downloadstring(", "downloadfile(", "invoke-webrequest", "iwr http", "start-bitstransfer"}
	reconCmd    = []string{"whoami /all", "whoami /priv", "whoami /groups", "net user", "net1 user", "net localgroup", "net group", "nltest", "systeminfo", "query user", "quser", "cmdkey /list", "net view", "arp -a"}
	// Indicateurs forts : suffisent seuls.
	psStrong = []string{"invoke-mimikatz", "mimikatz", "downloadstring(", "downloadfile(", "amsiutils", "amsiinitfailed", "invoke-shellcode", "-bxor", "add-mppreference -exclusionpath", "set-mppreference -disablerealtimemonitoring", "invoke-kerberoast", "get-gpppassword", "powersploit", "nishang", "sekurlsa"}
	// Indicateurs faibles : une exécution dynamique (IEX) n'est suspecte qu'avec une charge téléchargée ou décodée.
	psExec    = []string{"invoke-expression", "iex(", "iex (", "| iex", "|iex"}
	psPayload = []string{"frombase64string", "net.webclient", "reflection.assembly]::load", "virtualalloc", "invoke-webrequest", "http://", "https://", "start-bitstransfer"}
	reUserSvc = regexp.MustCompile(`_[0-9a-f]{4,8}$`)
	// Liens d'aide Microsoft présents dans les modules PowerShell de Windows (HelpUri) : pas une charge téléchargée.
	reMsHelpURL = regexp.MustCompile(`https?://(go\.microsoft\.com|aka\.ms|docs\.microsoft\.com|learn\.microsoft\.com|technet\.microsoft\.com)[^\s'"]*`)
)

func containsAny(s string, list []string) string {
	for _, k := range list {
		if strings.Contains(s, k) {
			return k
		}
	}
	return ""
}

// processEvent applique toutes les règles à un événement. Le verrou doit être tenu.
// Retourne vrai si au moins une alerte a été levée.
func (a *App) processEvent(e *Event) bool {
	d := e.Data
	hit := false
	raise := func(rule, key string, details map[string]string, extra string) {
		if a.raise(rule, key, e.Time, details, extra, e.Test, e.Key) {
			hit = true
		}
	}
	ch := e.Channel
	switch {
	case ch == "Security" && e.EventID == 4625:
		ip := d["IpAddress"]
		user := userOf(d, "TargetUserName", "TargetDomainName")
		key := "ip:" + ip
		if isLocalIP(ip) {
			key = "user:" + strings.ToLower(user)
		}
		win := time.Duration(a.p.Settings.BruteWindowMin) * time.Minute
		list := append(a.failures[key], failure{t: e.Time, user: user})
		cut := 0
		for cut < len(list) && e.Time.Sub(list[cut].t) > win {
			cut++
		}
		list = list[cut:]
		a.failures[key] = list
		if len(list) >= a.p.Settings.BruteThreshold {
			users := map[string]bool{}
			for _, f := range list {
				users[f.user] = true
			}
			ul := make([]string, 0, len(users))
			for u := range users {
				ul = append(ul, u)
			}
			sort.Strings(ul)
			src := ip
			if isLocalIP(ip) {
				src = "Locale (" + orDash(d["WorkstationName"]) + ")"
			} else {
				a.bruteIPs[ip] = e.Time
			}
			raise("BF-01", key, map[string]string{
				"Source": src, "Comptes ciblés": strings.Join(ul, ", "),
				"Tentatives (fenêtre)": fmt.Sprintf("%d en %d min", len(list), a.p.Settings.BruteWindowMin),
				"Type de connexion":    logonTypeText(d["LogonType"]), "Raison": failureText(d["Status"], d["SubStatus"]),
				"Poste source": orDash(d["WorkstationName"]),
			}, "")
		}
	case ch == "Security" && e.EventID == 4624:
		ip := d["IpAddress"]
		lt := d["LogonType"]
		user := userOf(d, "TargetUserName", "TargetDomainName")
		if t, ok := a.bruteIPs[ip]; ok && !isLocalIP(ip) && e.Time.Sub(t) < 30*time.Minute && e.Time.Sub(t) > -time.Minute {
			raise("BF-02", ip+"|"+strings.ToLower(user), map[string]string{
				"IP source": ip, "Compte": user, "Type de connexion": logonTypeText(lt), "Poste source": orDash(d["WorkstationName"]),
			}, "")
		}
		if lt == "10" {
			raise("RDP-01", strings.ToLower(user)+"|"+ip, map[string]string{"Compte": user, "IP source": orDash(ip), "Poste source": orDash(d["WorkstationName"])}, "")
		}
	case ch == "Security" && e.EventID == 4740:
		raise("LK-01", strings.ToLower(d["TargetUserName"]), map[string]string{"Compte": d["TargetUserName"], "Poste appelant": orDash(d["TargetDomainName"])}, "")
	case ch == "Security" && e.EventID == 4720:
		raise("ACC-01", strings.ToLower(d["TargetUserName"]), map[string]string{"Nouveau compte": userOf(d, "TargetUserName", "TargetDomainName"), "Créé par": userOf(d, "SubjectUserName", "SubjectDomainName"), "SID": d["TargetSid"]}, "")
	case ch == "Security" && (e.EventID == 4723 || e.EventID == 4724):
		target := userOf(d, "TargetUserName", "TargetDomainName")
		by := userOf(d, "SubjectUserName", "SubjectDomainName")
		det := map[string]string{"Compte": target, "Par": by}
		sev := ""
		if e.EventID == 4723 {
			det["Type"] = "Changement par l'utilisateur lui-même (4723)"
		} else {
			det["Type"] = "Réinitialisation par un autre compte (4724)"
			if !strings.EqualFold(d["TargetUserName"], d["SubjectUserName"]) {
				sev = "moyenne"
			}
		}
		raise("ACC-03", strings.ToLower(target)+"|"+strconv.Itoa(e.EventID), det, sev)
	case ch == "Security" && e.EventID == 4726:
		raise("ACC-02", strings.ToLower(d["TargetUserName"]), map[string]string{"Compte supprimé": d["TargetUserName"], "Supprimé par": userOf(d, "SubjectUserName", "SubjectDomainName")}, "")
	case ch == "Security" && (e.EventID == 4732 || e.EventID == 4728 || e.EventID == 4756):
		group := d["TargetUserName"]
		lg := strings.ToLower(group)
		admin := d["TargetSid"] == "S-1-5-32-544" || strings.Contains(lg, "admin") || strings.HasSuffix(d["TargetSid"], "-512") || strings.HasSuffix(d["TargetSid"], "-519")
		det := map[string]string{"Membre ajouté": memberOf(d), "Groupe": group, "Modifié par": userOf(d, "SubjectUserName", "SubjectDomainName")}
		if admin {
			raise("ADM-01", memberOf(d)+"|"+lg, det, "")
		} else {
			raise("GRP-01", memberOf(d)+"|"+lg, det, "")
		}
	case (ch == "Security" && e.EventID == 1102) || (ch == "System" && e.EventID == 104):
		journal := "Security"
		if ch == "System" {
			journal = firstNonEmpty(d["Channel"], "System")
		}
		raise("LOG-01", journal, map[string]string{"Journal effacé": journal, "Par": userOf(d, "SubjectUserName", "SubjectDomainName")}, "")
	case (ch == "System" && e.EventID == 7045) || (ch == "Security" && e.EventID == 4697):
		path := firstNonEmpty(d["ImagePath"], d["ServiceFileName"])
		name := d["ServiceName"]
		if isPerUserService(name, path) || knownLegitService(name, path) != "" {
			return false // service par utilisateur de Windows, ou composant connu (Wazuh, WSL, Hyper-V)
		}
		det := map[string]string{"Service": name, "Exécutable": path, "Compte": firstNonEmpty(d["AccountName"], d["ServiceAccount"]), "Démarrage": firstNonEmpty(d["StartType"], d["ServiceStartType"])}
		raise("SVC-01", strings.ToLower(name), det, serviceSeverity(path, det))
	case ch == "Security" && e.EventID == 4698:
		if isNoiseTask(d["TaskName"]) || isOwnTask(d["TaskName"], d["TaskContent"]) || knownLegitTask(d["TaskName"], d["TaskContent"]) != "" {
			return false
		}
		det := map[string]string{"Tâche": d["TaskName"], "Créée par": userOf(d, "SubjectUserName", "SubjectDomainName"), "Contenu": truncate(d["TaskContent"], 600)}
		raise("TSK-01", strings.ToLower(d["TaskName"]), det, taskSeverity(d["TaskName"], d["TaskContent"], det))
	case strings.Contains(ch, "Defender") && (e.EventID == 1116 || e.EventID == 1117):
		raise("AV-01", strings.ToLower(d["Threat Name"]+"|"+d["Path"]), map[string]string{"Menace": d["Threat Name"], "Gravité": d["Severity Name"], "Fichier": d["Path"], "Action": d["Action Name"], "Utilisateur": d["Detection User"], "Processus": d["Process Name"]}, "")
	case strings.Contains(ch, "Defender") && e.EventID == 5001:
		raise("AV-02", "event", map[string]string{"Détail": "Événement Defender 5001 : la protection en temps réel a été désactivée"}, "")
	case strings.Contains(ch, "PowerShell") && e.EventID == 4104:
		txt := d["ScriptBlockText"]
		if k := psIndicator(txt, d["Path"]); k != "" {
			raise("PS-01", strings.ToLower(k)+"|"+d["Path"], map[string]string{"Indicateur": k, "Script": truncate(txt, 1500), "Fichier": orDash(d["Path"])}, "")
		}
	case (ch == "Security" && e.EventID == 4688) || (strings.Contains(ch, "Sysmon") && e.EventID == 1):
		img := firstNonEmpty(d["NewProcessName"], d["Image"])
		cmd := firstNonEmpty(d["CommandLine"], img)
		parent := firstNonEmpty(d["ParentProcessName"], d["ParentImage"])
		user := firstNonEmpty(userOf(d, "SubjectUserName", "SubjectDomainName"), d["User"])
		if strings.HasSuffix(strings.ToLower(parent), "minisoc.exe") {
			return false
		}
		a.processRules(e, img, cmd, parent, user, raise)
	case strings.Contains(ch, "Sysmon") && e.EventID == 3:
		port := atoi(d["DestinationPort"])
		if a.suspiciousPort(port) && !isLocalIP(d["DestinationIp"]) {
			raise("NET-01", d["DestinationIp"]+":"+d["DestinationPort"], map[string]string{"Processus": d["Image"], "Destination": d["DestinationIp"] + ":" + d["DestinationPort"], "Utilisateur": d["User"], "Source": "Sysmon"}, "")
		}
	}
	return hit
}

func (a *App) processRules(e *Event, img, cmd, parent, user string, raise func(string, string, map[string]string, string)) {
	lc := strings.ToLower(strings.Join(strings.Fields(cmd), " "))
	limg := strings.ToLower(img)
	base := strings.ToLower(filepath.Base(winPath(img)))
	det := map[string]string{"Processus": img, "Ligne de commande": truncate(cmd, 1500), "Parent": orDash(parent), "Utilisateur": orDash(user)}
	if k := containsAny(lc, recoveryCmd); k != "" {
		det["Indicateur"] = k
		raise("PROC-03", k, det, "")
		return
	}
	if strings.Contains(lc, "wevtutil") && (strings.Contains(lc, " cl ") || strings.Contains(lc, " clear-log")) || strings.Contains(lc, "clear-eventlog") {
		det["Indicateur"] = "Effacement de journal en ligne de commande"
		raise("LOG-01", "cmd|"+lc, det, "")
		return
	}
	if k := containsAny(lc, credDump); k != "" || (strings.Contains(lc, "procdump") && strings.Contains(lc, "lsass")) {
		if k == "" {
			k = "procdump lsass"
		}
		det["Indicateur"] = k
		raise("PROC-05", k, det, "")
		return
	}
	for _, t := range attackExe {
		if base == t {
			det["Outil"] = t
			raise("PROC-01", t, det, "")
			return
		}
	}
	for _, t := range attackTools {
		if strings.Contains(lc, t) || strings.Contains(base, t) {
			det["Outil"] = t
			raise("PROC-01", t, det, "")
			return
		}
	}
	if reEncoded.MatchString(lc) {
		raise("PROC-02", base+"|"+strings.ToLower(user), det, "")
		return
	}
	if k := containsAny(lc, lolbinDL); k != "" {
		det["Indicateur"] = k
		raise("PROC-04", k+"|"+base, det, "")
		return
	}
	if strings.Contains(limg, "\\system32\\") || strings.Contains(limg, "\\syswow64\\") || limg == "" || base == "cmd.exe" || base == "powershell.exe" || base == "net.exe" || base == "net1.exe" {
		if k := containsAny(lc, reconCmd); k != "" && !strings.Contains(lc, "/add") && !strings.Contains(lc, "/delete") {
			det["Commande"] = k
			raise("PROC-06", k+"|"+strings.ToLower(user), det, "")
		}
	}
}

func (a *App) suspiciousPort(p int) bool {
	for _, x := range a.p.Settings.SuspiciousPorts {
		if x == p {
			return true
		}
	}
	return false
}

// ---------- Réduction du bruit (v1.1) ----------

// isPerUserService reconnaît les services « par utilisateur » que Windows recrée à chaque
// ouverture de session (ex. CDPUserSvc_75525) : ils ne sont pas une menace.
func isPerUserService(name, path string) bool {
	lp := strings.ToLower(path)
	return reUserSvc.MatchString(strings.ToLower(name)) && strings.Contains(lp, "\\system32\\") && !strings.Contains(lp, "\\drivers\\")
}

func isTrustedPath(lp string) bool {
	lp = strings.TrimLeft(lp, "\" ")
	for _, p := range []string{"c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\", "systemroot\\", "%systemroot%\\", "system32\\"} {
		if strings.HasPrefix(lp, p) {
			return true
		}
	}
	return false
}

// serviceSeverity : élevée si chemin suspect, faible si programme installé dans un dossier système,
// moyenne pour les pilotes noyau (.sys) et le reste.
func serviceSeverity(path string, det map[string]string) string {
	lp := strings.ToLower(path)
	if k := containsAny(lp, []string{"\\temp\\", "\\appdata\\", "\\users\\public\\", "powershell", "cmd.exe /c", "cmd /c", "\\programdata\\", "rundll32", "mshta", "\\downloads\\"}); k != "" {
		det["Indicateur"] = "Chemin ou commande suspect : " + k
		return "elevee"
	}
	if strings.HasSuffix(strings.Trim(lp, "\" "), ".sys") {
		det["Type"] = "Pilote du noyau (vérifie l'éditeur)"
		return ""
	}
	if isTrustedPath(lp) {
		return "faible!"
	}
	return ""
}

func isNoiseTask(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "\\softlanding\\")
}

func taskSeverity(name, content string, det map[string]string) string {
	lc := strings.ToLower(content)
	if k := containsAny(lc, []string{"-encodedcommand", " -enc ", " -e ", "\\appdata\\local\\temp", "\\temp\\", "\\users\\public\\", "mshta", "rundll32", "regsvr32", "certutil", "wscript", "cscript", "bitsadmin", "downloadstring"}); k != "" {
		det["Indicateur"] = "Commande suspecte dans la tâche : " + strings.TrimSpace(k)
		return "elevee"
	}
	if strings.HasPrefix(strings.ToLower(name), "\\microsoft\\") {
		return "faible!"
	}
	return ""
}

// psIndicator renvoie l'indicateur trouvé dans un script PowerShell, ou "" s'il n'est pas suspect.
func psIndicator(script, path string) string {
	ls := strings.ToLower(script)
	if k := containsAny(ls, psStrong); k != "" {
		return k
	}
	lp := strings.ToLower(path)
	if strings.Contains(lp, "\\windows\\system32\\windowspowershell\\") || strings.Contains(lp, "\\program files\\") {
		return ""
	}
	if e := containsAny(ls, psExec); e != "" {
		if p := containsAny(reMsHelpURL.ReplaceAllString(ls, ""), psPayload); p != "" {
			return strings.TrimSpace(e) + " + " + p
		}
	}
	return ""
}

// isNoiseAlert reclasse les anciennes alertes que la v1.1 n'aurait pas levées.
func isNoiseAlert(al *Alert) bool {
	d := al.Details
	switch al.RuleID {
	case "SVC-01":
		return isPerUserService(d["Service"], d["Exécutable"])
	case "TSK-01":
		return isNoiseTask(d["Tâche"])
	case "PS-01":
		return !al.Test && psIndicator(d["Script"], d["Fichier"]) == ""
	case "NET-02":
		return d["Processus"] == "-" || d["Processus"] == ""
	}
	return false
}

// isOwnTask reconnaît la tâche de démarrage automatique créée par Mini SOC lui-même.
func isOwnTask(name, content string) bool {
	return strings.EqualFold(name, "\\MiniSOC") && selfPath != "" && strings.Contains(strings.ToLower(content), strings.ToLower(selfPath))
}

// ---------- Logiciels connus et légitimes (v1.5) ----------

// knownLegitService renvoie la raison si le service est un composant connu du labo ou de Windows.
func knownLegitService(name, path string) string {
	ln, lp := strings.ToLower(name), strings.ToLower(path)
	switch {
	case strings.Contains(lp, "\\ossec-agent\\") || ln == "wazuh" || ln == "wazuhsvc":
		return "agent Wazuh"
	case strings.Contains(lp, "\\program files\\wsl\\") || ln == "wslservice" || ln == "lxssmanager":
		return "Sous-système Windows pour Linux (WSL)"
	case ln == "vmsmp" || ln == "vmsp" || ln == "vmsvsf" || ln == "vmsvsp" || strings.HasSuffix(lp, "\\drivers\\vmswitch.sys"):
		return "commutateur réseau virtuel Hyper-V (WSL)"
	}
	return ""
}

// knownLegitTask reconnaît les tâches de mise à jour OneDrive, Office et Edge.
func knownLegitTask(name, content string) string {
	ln, lc := strings.ToLower(name), strings.ToLower(content)
	microsoft := strings.Contains(lc, "<author>microsoft") || strings.Contains(lc, "$(@%systemroot%")
	switch {
	case strings.HasPrefix(ln, "\\onedrive ") && microsoft:
		return "mise à jour OneDrive"
	case strings.HasPrefix(ln, "\\microsoft\\office\\") && microsoft:
		return "maintenance Microsoft Office"
	case strings.HasPrefix(ln, "\\microsoftedgeupdatetask") && microsoft:
		return "mise à jour Microsoft Edge"
	}
	return ""
}

// knownLegitListener : programmes dont les ports en écoute sont attendus.
func knownLegitListener(process string) string {
	switch strings.ToLower(process) {
	case "wslrelay.exe":
		return "port d'un service WSL (Wazuh)"
	case "wazuh-agent.exe":
		return "agent Wazuh"
	}
	return ""
}

func knownLegitReason(al *Alert) string {
	d := al.Details
	switch al.RuleID {
	case "SVC-01":
		return knownLegitService(d["Service"], d["Exécutable"])
	case "TSK-01":
		// le contenu complet n'est plus disponible : on se fie au nom
		ln := strings.ToLower(d["Tâche"])
		if strings.HasPrefix(ln, "\\onedrive ") {
			return "mise à jour OneDrive"
		}
		if strings.HasPrefix(ln, "\\microsoft\\office\\") {
			return "maintenance Microsoft Office"
		}
	case "NET-02":
		if r := knownLegitListener(d["Processus"]); r != "" {
			return r
		}
		switch d["Port"] {
		case "1514", "1515", "55000":
			return "port du serveur Wazuh"
		}
	}
	return ""
}

func isKnownLegitAlert(al *Alert) bool { return knownLegitReason(al) != "" }
