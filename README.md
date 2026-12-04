# Mini SOC

**Mini SOC** est un petit centre de supervision de la sécurité (SOC) pour Windows : un seul exécutable qui collecte les journaux de sécurité, détecte les attaques avec des règles reliées à **MITRE ATT&CK** et affiche les alertes dans un tableau de bord web local en français.

Projet personnel de **Limsey Raymond**, réseau et cybersécurité.

## Fonctionnalités

| Fonction SOC | Dans Mini SOC |
| --- | --- |
| Collecte | Journaux Windows Sécurité, Système, Microsoft Defender, PowerShell, Sysmon ; journal du pare-feu (paquets bloqués) ; connexions réseau ; état de Defender, du pare-feu et de BitLocker |
| Détection | 26 règles reliées à MITRE ATT&CK (brute force, scans de ports, comptes admin, changements de mot de passe, effacement de journaux, Mimikatz, PowerShell encodé, ransomware, ports de contrôle à distance…) |
| Enquête | Fiche par alerte : détails, événements liés, recommandation, notes d'enquête, historique |
| Réponse | Statuts Nouvelle / En cours / Résolue / Faux positif, liste blanche des activités légitimes |
| Reporting | Rapport d'activité imprimable en PDF |
| Mises à jour | Vérification quotidienne des releases GitHub, installation en un clic après vérification SHA-256 |
| Démarrage | Lancement automatique à l'ouverture de session (tâche planifiée), maintien du serveur Wazuh (WSL2) allumé |

## Utilisation

1. Télécharge `MiniSOC.exe` dans la dernière [release](https://github.com/LimseyRaymond/minisoc/releases/latest).
2. Double-clique dessus et accepte la demande de droits administrateur (nécessaire pour lire le journal Sécurité).
3. Le tableau de bord s'ouvre sur `http://127.0.0.1:8765`. Il n'est accessible que depuis la machine locale.

Le programme n'étant pas signé numériquement, SmartScreen ou Smart App Control peuvent le bloquer.

## Sécurité de l'application

- Serveur web lié à `127.0.0.1` uniquement, contrôle de l'en-tête `Host` (anti DNS-rebinding), jeton anti-CSRF sur toutes les actions, Content-Security-Policy.
- Toutes les données issues des journaux sont échappées dans l'interface (pas d'injection HTML via un nom d'utilisateur ou une ligne de commande).
- Mises à jour : source GitHub fixée, URL de téléchargement vérifiées, empreinte SHA-256 contrôlée avant tout remplacement, installation uniquement sur action de l'utilisateur.
- Aucune donnée n'est envoyée sur Internet ; tout est stocké dans `%LOCALAPPDATA%\MiniSOC`.

## Compiler

Go 1.22 ou plus récent, sans dépendance externe :

```
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o MiniSOC.exe .
go test ./...
```

## Publier une nouvelle version

1. Le nouveau code est envoyé sur `main`.
2. Le propriétaire du dépôt publie une release sur GitHub (Releases → Draft a new release → tag `vX.Y.Z` → Publish). C'est la validation humaine.
3. GitHub Actions (`.github/workflows/release.yml`) lance les tests, compile `MiniSOC.exe` à partir du code de cette version, calcule `MiniSOC.exe.sha256` et les ajoute à la release.
4. Les Mini SOC installés proposent la mise à jour dans leur tableau de bord.
