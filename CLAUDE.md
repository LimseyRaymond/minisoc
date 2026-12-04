# CLAUDE.md

Mini SOC: a single-binary Windows security monitor written in Go. It reads Windows event logs and the firewall log, runs detection rules mapped to MITRE ATT&CK, and serves a local French-language dashboard on `http://127.0.0.1:8765`. It is a personal network/cybersecurity project by Limsey Raymond.

## Commands

Go 1.24 (see `go.mod`). The standard library only: **do not add external dependencies**.

```bash
go vet ./...
GOOS=windows go vet ./...      # Windows-only code lives behind build tags; vet both
go test ./...
gofmt -l .                     # must print nothing
```

Build the Windows executable (same flags as CI):

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H windowsgui -X main.appVersion=X.Y.Z" -o MiniSOC.exe .
```

Run the dashboard locally on Linux/macOS (uses fake data from `platform_other.go`):

```bash
go run . -no-browser -demo -data ./devdata
```

Flags: `-no-elevate`, `-no-browser`, `-demo` (inject demo alerts), `-data DIR`, `-after-update` (internal, used by the updater). `MINISOC_UPDATE_API` / `MINISOC_UPDATE_DL` override the GitHub endpoints on non-Windows builds, for testing updates.

Before calling a change done, run all four checks above and confirm the Windows build compiles.

## Layout

All code is in `package main` at the repo root.

- `server.go`: `main`, flags, HTTP routes and handlers, security middleware, `appVersion`, demo data (`injectDemo`), PDF report template.
- `app.go`: core types (`Event`, `Alert`, `Settings`), persistence to `minisoc-data.json`, **data migrations** (`dataVersion`), event-log channels and XPath queries, scan loop.
- `rules.go`: `ruleList` (all detection rules), `processEvent`/`processRules` detection logic, noise filtering and the whitelist of known-legitimate activity (`knownLegit*`, `isNoise*`).
- `firewall.go`: Windows firewall log parsing and port-scan detection (SCAN-01).
- `update.go`: daily GitHub release check and SHA-256-verified self-update.
- `autostart.go`: scheduled-task autostart and the WSL2 keep-alive for the Wazuh server.
- `platform_windows.go` (`//go:build windows`): wevtapi, PowerShell, netstat, elevation. `platform_other.go` (`//go:build !windows`): stubs and fake data for development. **Any function added to one must be added to the other** with the same signature.
- `web/index.html`: the whole dashboard (HTML/CSS/vanilla JS), embedded with `//go:embed`.
- Tests: `minisoc_test.go`, `firewall_test.go`, `update_test.go`. They build an app with `testApp(t)` and feed it event XML through `parseEventXML` and `processEvent`.

## Conventions

- **Language: French.** UI text, rule names, descriptions, recommendations, log messages, error messages, code comments and commit messages are written in French. Recommendations address the user as « tu ». Identifiers stay in English or short French, consistent with the surrounding code.
- Severity values: `critique`, `elevee`, `moyenne`, `faible`. Alert statuses: `nouvelle`, `en_cours`, `resolue`, `faux_positif`.
- Rule IDs follow `PREFIX-NN` (BF, ACC, ADM, PROC, NET, SCAN…). Each rule has a MITRE technique ID, name and tactic (tactic names in French).
- Code formatted with `gofmt`. Shared state is guarded by `a.mu`; functions that expect the lock held say so in their comment (e.g. `save`).
- Keep it a single dependency-free executable.

## Adding or changing a detection rule

1. Add a `RuleInfo` entry to `ruleList` in `rules.go`.
2. If it needs a new Windows event ID, add it to the right channel in `channels` (`app.go`).
3. Implement detection in `processEvent`/`processRules` (or `firewall.go` / `scanNetwork` for non-event sources) and call `a.raise(...)`.
4. Add a test with realistic event XML, including a no-false-positive case.
5. Consider adding it to `injectDemo` so the demo scenario shows it.
6. Update the rule count and the feature table in `README.md` (currently 26 rules).

## Data migrations

Persisted data has a schema version (`dataVersion` in `app.go`, currently 4). When a change needs to fix up existing users' data (for example reclassifying old alerts as false positives after a whitelist change), bump `dataVersion`, add an `if p.Version < N { ... }` block in `load()` with a French history note on each changed alert, and add a `TestMigrationVN` test.

## Security requirements (do not weaken)

- The server binds only to `127.0.0.1`, checks the `Host` header (DNS rebinding), and requires the `X-SOC-Token` header on every POST (CSRF). New POST endpoints get this automatically through `routes`; new state-changing actions must be POST.
- All data coming from logs is untrusted: in `web/index.html` always render it through `esc(...)`; never insert it as raw HTML. Keep the Content-Security-Policy (set in `hIndex`, `server.go`) at least as strict as it is: no external script, style or connect sources.
- Updates: the GitHub source is fixed, download URLs are validated, the SHA-256 is checked before replacing the exe, and installation only happens on user action.
- Nothing is sent to the internet except the GitHub update check. Data stays in `%LOCALAPPDATA%\MiniSOC`.
- Values passed to PowerShell or other commands (like the WSL distro name) must be validated with a strict regex first (see `reDistro`).

## Versioning and releases

- Bump `appVersion` in `server.go` for each release (CI also injects it from the tag with `-X main.appVersion`).
- Work is committed to `main`. Commit messages are in French, starting with the version when it is a release, e.g. `Mini SOC 1.5.0 : …`, followed by a bulleted list of changes.
- Releases are published **by the owner only**: they create the `vX.Y.Z` GitHub release, and `.github/workflows/release.yml` runs vet/tests, builds `MiniSOC.exe` and its `.sha256` and attaches them. Never create tags or releases yourself.
- `*.exe`, `*.sha256` and `dist/` are git-ignored; never commit build output.

## Testing environment notes

- The real target is Windows with admin rights (Security log), optionally Sysmon, and a Wazuh server in WSL2. Linux/macOS builds use fake data, so behaviour that depends on real Windows APIs can only be checked by compiling for Windows; say so when a change can't be verified here.
