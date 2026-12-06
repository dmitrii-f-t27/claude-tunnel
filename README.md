# Claude Tunnel

Claude Tunnel sends Claude traffic of a laptop through a Mac at home, over a private
[Tailscale](https://tailscale.com) network, so Claude sees the home connection. It builds
from one Go codebase into a macOS server (`TernaraTunnel Server.app`), a macOS menu-bar
client (`TernaraTunnel.app`), and a native Windows 10/11 x64 tray client (`TernaraTunnel-<version>.exe`,
archived as `TernaraTunnel-<version>-windows-x64.zip`):

- **TernaraTunnel Server** runs on the home Mac under launchd. It joins the tailnet as the
  node `claude-tunnel-server` (Tailscale is embedded through `tsnet`) and runs an HTTP
  CONNECT proxy on tailnet port 8443. The proxy accepts only CONNECT to port 443 and dials
  only public addresses (never loopback, private, link-local, CGNAT or multicast), by IP,
  never by name, so a peer cannot reach the LAN behind it.
- **Claude Tunnel** (the client) runs on macOS or Windows 10/11 x64. It joins the tailnet
  as `claude-tunnel-client`, forwards `127.0.0.1:17890` to the server, serves a PAC file on
  `127.0.0.1:17891`, and sets the system up once (macOS admin prompt or one Windows UAC prompt).

## Fail-closed design

- Claude Code gets `HTTPS_PROXY=http://127.0.0.1:17890` in `~/.claude/settings.json`. When `~/.codex` or `~/.gemini` already exist, Codex CLI gets `respect_system_proxy = true` in `~/.codex/config.toml` (`[features]`) and Gemini CLI gets `HTTPS_PROXY=http://127.0.0.1:17890` in `~/.gemini/.env` according to their menu checkboxes. For Antigravity / Orca (`agy` and its helper processes), when `Antigravity` is enabled the client also manages reversible user-level `HTTPS_PROXY` and `NO_PROXY` (`~/.zshenv` fenced block + `launchctl setenv` on macOS, `HKCU\Environment` on Windows) alongside Antigravity `User/settings.json` (when present); «Выключить» / `-uninstall` restores all modified configs and environment variables.
- Every network service gets the PAC file. Claude hosts (`claude.ai`, `claude.com`,
  `anthropic.com`) and Orca hosts (`orca.dev`, `onorca.dev`, including subdomains) get only
  `PROXY 127.0.0.1:17890`, with no `DIRECT` fallback: when the tunnel is down they fail
  instead of going direct. Non-HTTPS/WSS schemes,
  local hostnames (`.localhost`, `.local`, `.ts.net`, `localhost`, plain hostnames), and
  loopback/private/CGNAT/link-local IP literals go `DIRECT` without calling `dnsResolve()`.
  Other public HTTPS/WSS hosts get `PROXY 127.0.0.1:17890; DIRECT`, and the local forwarder
  decides per connection whether to send traffic through the tunnel (strictly fail-closed) or
  dial directly (validating targets against private/SSRF ranges).
- On macOS, a pf anchor loaded at boot by a LaunchDaemon blocks direct connections to the
  Anthropic address ranges. On Windows, two outbound Windows Defender Firewall rules
  (`Claude Tunnel Block Direct IPv4` / `IPv6`) block direct traffic to those same ranges,
  and WinINet `AutoConfigURL` points browsers at `http://127.0.0.1:17891/proxy.pac`.
- The client refuses to change the system on the server Mac, and a client bundle that
  carries a host-guard list refuses to start on the Macs named in it.
- The client shows a minimalist `T` tray/menu-bar icon (tooltip `"T"` / `"T — …"`): green whenever
  the tunnel works, yellow when the tunnel is down but public internet is reachable, and
  gray when neither the tunnel nor public internet is reachable. Direct access status is
  still shown in the menu (`Прямой доступ к Claude: закрыт / ОТКРЫТ`), and missing pf/firewall
  protection surfaces «Установить защиту» (`sysconf.Reapply`). On launch, an updated client
  seamlessly replaces an older running client instance (`acquireLockWithTakeover`), syncs
  autostart without elevated privileges (`sysconf.SyncAutostart`), and removes legacy
  `/Applications/Claude Tunnel.app` when running from `/Applications/TernaraTunnel.app`.

**A seeded client bundle is a credential, never publish it.** `scripts/build.sh` can put a
Tailscale node state into the client bundle (`build/seed/`), so the laptop joins without a
login. That state is a node key. `build/` is ignored by git.

## Decisions on t27, I/O in Go

The decisions of the app are written in t27 specs in `specs/`:

| Spec | Decides |
|---|---|
| `proxy_rules.t27` | CONNECT verdicts (method, host, port 443, after resolve, after dial) and the address classes: which IPv4 and IPv6 addresses may be dialed; the listen port 8443 |
| `pac_rules.t27` | the Claude domain list the PAC file is built from; a reference host rule that the tests use |
| `client_rules.t27` | host guard, start gate and exit codes, when the system may be changed, mode and server-address precedence, PAC state of a service, client tray icon (`cl_client_icon`: green/yellow/gray), line codes, alerts and login offer, check cadence, auto-apply, what «Выключить» does, the bad place (translocated or on a read-only volume such as the mounted image), the server choice (with the default address: dial the server peer found by its hostname, an online one first), per-app bitmask and `cl_should_tunnel` routing decision, bridge fallback verdicts (`cl_should_probe_tunnel`, `cl_try_ts_first`), embedded seed replacement (`cl_seed_replace`); the local ports 17890 and 17891 |
| `server_rules.t27` | the on/off/quit machine of the server menu, title and status codes, login offer, when the launchd job is written and unloaded, the start plan (serve, hand over to launchd, refuse a bad place), when a busy lock is a calm notice, the hand-over steps and when the hand-over is done, plus per-client ACL verdicts (`sv_peer_allowed`, `sv_client_state`, `sv_show_unblock_all`) and bridge copy button visibility (`sv_show_copy_bridges`) |

`t27c gen-c` compiles each spec to C. `scripts/gen-rules.sh` writes the result to
`internal/rules/<spec>.h` and `internal/rules/SPECS.sha256`, and runs every spec's own
tests. The generated C is committed, so macOS builds verify C headers directly through cgo;
for `!cgo` cross-builds (such as the standalone Windows `CGO_ENABLED=0` client),
`internal/rules/pure.go` and `rules_nocgo.go` mirror every spec verbatim and
`parity_test.go` exhaustively proves 1:1 parity against C. `specs/T27C_PIN` names the `t27c`
the C was generated with.

What stays in Go:

- I/O and its ordering: tsnet, sockets, HTTP, the accept-retry backoff.
- Platform I/O & UI: `networksetup`, `ioreg`, `netstat`/`ps` (macOS) vs WinINet registry + `InternetSetOptionW`, `MachineGuid`, `GetExtendedTcpTable`/`QueryFullProcessImageNameW`/`NtQueryInformationProcess`, `netsh advfirewall` via `ShellExecuteExW`, HKCU `Run` autostart, 32-bit DIB `.ico` tray icons, `MessageBoxW`, and UTF-16 `CF_UNICODETEXT` clipboard (`RtlMoveMemory`) (Windows). App icons (`AppIcon.icns` via `iconutil` on macOS, `.rsrc` COFF `.syso` via `BuildWindowsIconSYSO` for `TernaraTunnel`) are generated analytically at build time (`cmd/gen-app-icon`, `internal/ui/appicon.go`) with no binary assets committed.
- Peer lookup (`findServer`, `defaultServerPeer`), launchctl hand-over on macOS, plists/shell scripts, report formatting & redaction, JSON/TOML/dotenv app configs (`apps.json`), per-client ACL/labels (`clients.json`, `internal/clientacl`), async GeoIP & DERP fallback (`internal/geoip`), HTTPS/WebSocket multi-bridge relay (`internal/bridge`, `cmd/claude-tunnel-bridge`, `deploy/bridge/`, `bridges.json`, in-tunnel `bridges.ternara.internal` auto-sync, `scripts/deploy-yandex-bridge.sh`), and `osascript` input prompt (`internal/ui`).
- The Russian texts of the menus and dialogs.
- The PAC JavaScript text, with its host rule, built from the t27 domain list.
- The address strings with the port numbers (`internal/config`): the program listens and
  connects with these strings, and the test `TestRulesAgree` checks their ports against the
  numbers in the specs. Only port 443 of the proxy is used from t27 at run time.

So the claim is "the decisions are on t27; Go is I/O and text", not "everything is t27".

## Build and test

Requirements: macOS 13 or later, Go (see `go.mod`), the Xcode command-line tools.

```
go vet ./...
go test -p 1 -count=1 -race ./...
go build -p 1 ./...
```

The tests also compile every committed header with `cc` and run the spec tests, and check
`internal/rules/SPECS.sha256` against the specs and headers. After a change to `specs/`,
regenerate the C (this needs `t27c`):

```
T27C=/path/to/t27c bash scripts/gen-rules.sh           # write internal/rules
T27C=/path/to/t27c bash scripts/gen-rules.sh --check   # compare only
```

Bundles and the client zip (`build/`):

```
VERSION=0.14.2 bash scripts/build.sh
bash scripts/verify-bundle.sh --unseeded --zip
NO_SEED=1 VERSION=0.14.2 bash scripts/build-windows.sh
```

The disk image with both programs (`build/TernaraTunnel-<version>.dmg`) comes only from an
unseeded build: `NO_SEED=1` skips every file of `build/seed/`, and `make-dmg.sh` refuses a
bundle that holds a node state, a server address, bridge config or a host list.

```
NO_SEED=1 VERSION=0.14.2 bash scripts/build.sh
bash scripts/verify-bundle.sh --unseeded --zip
bash scripts/make-dmg.sh
bash scripts/make-dmg.sh --verify build/TernaraTunnel-0.14.2.dmg
```

Cross-compile check for Windows (no CGO required):

```
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -p 1 -ldflags "-H=windowsgui" ./...
```

The client is universal (arm64 and x86_64), the server arm64; both are signed ad hoc.

## Menus

Client (three-color `T` icon — tooltip `"T — Туннель работает"` / `"T — Туннель не работает"` / `"T — Нет интернета"`):

- «Через туннель:» checkboxes — per-app routing persisted in `apps.json` (`Antigravity`, `Orca`, `Claude`, `Codex`, `ChatGPT`, `Gemini` enabled by default; `Google Chrome`, `Comet`, `BrowserClaw`, `BrowserOS`, `BrowserOS neo`, `Firefox` opt-in off by default, sending only enabled AI/Orca domains when off and all HTTPS/WSS browser traffic when on). Self-checks always tunnel.
- «Переподключить» — restart the tailnet node.
- «Проверить» — run every check now.
- «Обновить мосты РФ» — pull `ctbridge://...` automatically from `CTS` through the tunnel (`bridges.ternara.internal`) or fall back to clipboard `ctbridge://...` / `https://...#secret` into `bridges.json` for automatic fallback when direct Tailscale UDP/DERP paths fail (`cl_try_ts_first` / `cl_should_probe_tunnel`).
- «Скопировать отчёт» — copy a report without keys or passwords.
- «Установить защиту» — shown only when the protection is missing.
- «Выключить» — restore the system settings and quit.
- «Выход» — quit; the protection stays, so Claude does not work without the tunnel.

Server (`CTS` with checkmark icon / `CTS ✗` / `CTS выкл`). The checkmark icon lights up green
on active tunnel traffic (and stays green for 75 s after the last activity), and the menu
shows the server exit IP/country, active connections, traffic totals, target hosts, and
per-IP tailnet client items with hover submenus. Each client submenu displays status, identity,
GeoIP/DERP country & city, public IP/ASN & link mode, per-peer traffic & sites, and offers
instant dual-stack block/unblock (`clients.json`, closing open sockets immediately), active
connection disconnect, custom label prompt, and card copy. Opening
the program (Finder, an alias, `open`) hands it to launchd: it writes its LaunchAgent for its
current path, loads it and exits, and the launchd job serves. Opened again while it runs, it
only shows a notice. It refuses to run from the mounted image or a translocated path.

- «Разрешить всех отключённых» — shown when at least one client is blocked; unblocks all while keeping labels.
- «Подключить мост РФ (Yandex / VK)…» — configure an HTTPS/WebSocket relay (`cmd/claude-tunnel-bridge`, `deploy/bridge/`) and copy `BRIDGE_SECRET` + client `ctbridge://...` link to clipboard.
- «Скопировать ключ мостов для клиента» — shown when at least one bridge is active (`sv_show_copy_bridges`); copies `ctbridge://...` share link.
- «Выключить» — stop serving: open connections are closed and new ones refused; the node
  and the icon stay. «Включить» serves again; a restart of the program also does.
- «Выход» — unload the server's launchd job and quit, so launchd does not start it again
  until the next login. After a crash launchd restarts it.

## По-русски

Claude Tunnel пускает трафик Claude с ноутбука через Mac дома по частной сети Tailscale.
Две программы: сервер на домашнем Mac и клиент на ноутбуке. Без туннеля Claude не работает:
PAC-файл не даёт Claude прямого пути, а pf закрывает прямой доступ к адресам Anthropic.
Решения программы написаны на t27 (`specs/`), Go отвечает за ввод-вывод и тексты.
Как установить macOS-клиент — `packaging/INSTALL-ru.txt`, Windows-клиент — `packaging/INSTALL-windows-ru.txt`, как работает сервер — `packaging/SERVER-ru.txt`.
Обе программы есть и в одном образе `.dmg` без ключей: каждая входит в Tailscale из своего меню (`packaging/DMG-ru.txt`).
Сборка клиента с ключом узла — это пароль: никогда её не публикуйте.

## License

License: not specified yet. Third-party modules and their licenses: `docs/THIRD-PARTY.md`.
