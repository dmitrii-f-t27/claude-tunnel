# RULES.md — Правила разработки и инварианты Claude Tunnel

Этот файл задаёт рабочий цикл и инженерные ограничения проекта. Он входит в публичный экспорт (`scripts/export-public.sh`), поэтому должен оставаться строго обезличенным.

---

## 1. Протокол Karpathy-Loop-Graph

1. **Check-first**: до любых правок запускай исполняемую проверку, которая реально может упасть для целевого юнита:
   - правила t27: `T27C=/path/to/t27c bash scripts/gen-rules.sh --check`
   - Go-код и тесты: `go test -p 1 -count=1 -race ./<package>`
   - публичная гигиена: `bash scripts/scrub-check.sh --self-test && bash scripts/export-public.sh --check`
2. **Split & Parallel**: дели задачи на независимые юниты и выполняй несвязанные проверки параллельно:
   - `specs/*.t27` и `internal/rules`
   - Go-логика прокси, сервера и клиента (`internal/proxy`, `internal/forward`, `internal/pac`, `internal/sysconf`, `cmd/claude-tunnel`)
   - macOS tray/UI (`internal/ui`)
   - `scrub-check` и публичный экспорт (`scripts/scrub-check.sh`, `scripts/export-public.sh`)
   - Тяжёлые сборки `.app` и `.dmg` (`scripts/build.sh`, `scripts/verify-bundle.sh`, `scripts/make-dmg.sh`) выполняй **строго последовательно (по одной)** и на **локальном APFS** (см. ниже).
3. **Targeted retry**: при сбое чини и перепрогоняй только упавший юнит (`go test -p 1 -count=1 -race ./<pkg>` или `scripts/gen-rules.sh --check`), и только после его прохождения запускай полный локальный `Check`.
4. **Автообновление `RULES.md`**: каждую новую реальную граблю (macOS, `launchd`, `.dmg`, `pf`, `systray`, утечку в `scrub-check`) фиксируй коротким правилом в этом файле в том же изменении (строго в обезличенном виде).
5. **Irreversible gates (`needs you`)**: любые необратимые, системные на хосте или внешние действия выполняй только после явного подтверждения владельца (см. раздел 4).

---

## 2. Инварианты проекта и зафиксированные грабли

### Решения на t27, ввод-вывод в Go
- Вся логика решений живёт в `specs/*.t27` (строго ASCII) → компилируется через `scripts/gen-rules.sh` в `internal/rules/*.h` и `internal/rules/SPECS.sha256`.
- `TestManifest` и `TestSpecSelfTests` (в `internal/rules/rules_test.go`) проверяют соответствие хэшей в `SPECS.sha256` и прогоняют встроенные C-тесты каждой спеки через `cc`.
- `internal/rules/rules.go` (`//go:build cgo`) — **единственный** пакет с cgo для t27-правил (в `internal/ui/footer_darwin.go` cgo/AppKit используется только для стилизации шрифта футера меню); руками файлы `internal/rules/*.h` и `internal/rules/SPECS.sha256` не править.
- Для `!cgo`-сборок (в т.ч. нативного Windows-клиента с `CGO_ENABLED=0`) `internal/rules/pure.go` и `internal/rules/rules_nocgo.go` зеркалят каждую спеку 1:1; `internal/rules/parity_test.go` исчерпывающе сверяет чистое Go-зеркало с C-кодом на каждом `go test`. При изменении любой спеки в `specs/*.t27` обязательно обновлять `pure.go` синхронно с регенерацией заголовков.

### Fail-closed дизайн клиента и выбор приложений
- `pf`-якорь (`com.apple/claude-tunnel`) блокирует прямой исходящий трафик к диапазонам Anthropic: IPv4 `160.79.104.0/23` и IPv6 `2607:6bc0::/48`.
- PAC-файл отдаёт для доменов Claude (`claude.ai`, `claude.com`, `anthropic.com`) и Orca (`orca.dev`, `onorca.dev`) только `PROXY 127.0.0.1:17890` **без fallback на `DIRECT`**; не-HTTPS/WSS схемы, локальные имена (`.localhost`, `.local`, `.ts.net`, `localhost`, короткие имена) и приватные/loopback IP-литералы идут `DIRECT` без вызова `dnsResolve()`. Прочие публичные HTTPS/WSS хосты получают `PROXY 127.0.0.1:17890; DIRECT`.
- Поприложенческая маршрутизация (`cl_should_tunnel` в `specs/client_rules.t27`, `internal/appcfg`, `internal/procid`, `internal/forward`): состояние чекбоксов «Через туннель:» сохраняется в `apps.json` (`Antigravity`, `Orca`, `Claude`, `Codex`, `ChatGPT`, `Gemini` включены по умолчанию = `CL_APP_DEFAULT`; опциональные браузеры `Google Chrome`, `Comet`, `BrowserClaw`, `BrowserOS`, `BrowserOS neo`, `Firefox` по умолчанию выключены). Выбранный трафик идёт строго fail-closed через туннель (без fallback на `DIRECT`); невыбранный в `forward` идёт напрямую с проверкой `AllowDirectAddr` против SSRF. Собственные проверки клиента (`CL_PROC_SELF`) всегда идут через туннель. Домены `orca.dev`/`onorca.dev` в `DomainAppMask` сопоставляются отдельно с `CL_APP_ORCA` (не смешивать с `CL_APP_CLAUDE` через `PACHostMatches`).
- Классификация браузеров (`internal/procid`): `Tor Browser` и `Mullvad Browser` явно исключаются до `Firefox` (возвращают `CL_PROC_OTHER`), чтобы их бинарник `firefox` не попадал под чекбокс `Firefox`. Гибридный запуск `BrowserClaw` + `BrowserOS neo` (`CL_PROC_BROWSERCLAW_NEO`) туннелируется, если включён `BrowserClaw` **или** `BrowserOS neo` (и не срабатывает от `BrowserOS`).
- Обратимые CLI-конфиги (`~/.claude/settings.json`, `~/.codex/config.toml` с учётом произвольных `[table]`-заголовков, `~/.gemini/.env`): клиент никогда не создаёт отсутствующие каталоги `~/.codex` и `~/.gemini`, хранит `.orig` и state-запись, и при «Выключить» / `-uninstall` или снятии ручной галочки не затирает ручные правки пользователя.
- Распознавание процесса на macOS (`internal/procid`): в `netstat -anv -p tcp` имена процессов содержат пробелы и обрезаются до 16 символов, а также присутствуют парные серверные сокеты (`local` с портом прокси). Парсер берёт только клиентские `ESTABLISHED`-сокеты (`foreign` = порт прокси) и уточняет путь через `ps -p <pid> -o args=`; `cmdline` никогда не пишется в лог.
- Клиент не меняет системные настройки при флаге `-no-system`, переменной окружения `CLAUDE_TUNNEL_NO_SYSTEM`, наличии серверного state-каталога (`ClaudeTunnelServer`) или запуске из App Translocation / read-only тома.
- Клиентский значок `T` (решение `cl_client_icon` в `specs/client_rules.t27`, рендер `renderTImage` 32×32 PNG / 32-bpp DIB `.ico` с микро-ореолом у жёлтой `T`, подсказка `"T — ..."`): зелёная `T` (`IconTGreen`) включается всегда, когда работает туннель (`tunnel_ok == true`, независимо от `v4_blocked`/`v6_blocked` — те остаются в подписи и в пункте «Прямой доступ к Claude: закрыт / ОТКРЫТ»); жёлтая `T` (`IconTYellow`), когда туннель не работает, но есть публичный интернет (`internet_ok`); серая `T` (`IconTGray`), когда нет ни туннеля, ни публичного интернета. При отсутствии `pf` / правил брандмауэра (или открытом прямом доступе при работающем туннеле) `collect` поднимает `ProtectionMissing`, показывая «Установить защиту» (`sysconf.Reapply`, без затирания `backup/proxies.json`).
- Бесшовная миграция клиента (`acquireLockWithTakeover` при `lock.ErrBusy` и `!o.uninstall`, `sysconf.SyncAutostart` без root/UAC при запуске установленного клиента, удаление устаревшего `/Applications/Claude Tunnel.app` из `TernaraTunnel.app`): при обновлении поверх запущенного клиента сначала выполняется мягкое вытеснение (`SIGTERM` на macOS и `bootout` устаревшего `LaunchAgent`, затем `SIGKILL` после 2.5 с при сохранении блокировки, на Windows — `CreateToolhelp32Snapshot` + проверка слушателя `127.0.0.1:17890`), сокеты `17890`/`17891` дожидаются освобождения до 2 с, а матчер строго отклоняет `claude-tunnel-server` и `claude-tunnel-bridge`. На macOS клиент задаёт `Title: ""` + `Icon` (`NSImageOnly` в `systray_darwin.m`).

### Сервер, `launchd` и отказ от плохого пути
- Сервер отказывается запускаться со смонтированного `.dmg` (read-only том) или из App Translocation (`sv_bad_place`).
- **Никогда не устанавливай и не запускай `.app`-бандлы с внешних USB-дисков или сетевых томов**: отмонтирование такого тома отзывает backing vnode VM-пейджера у Mach-O бинарника, из-за чего процесс превращается в неубиваемого зомби с мёртвым меню-баром, а `launchd` `KeepAlive` не перезапускает его. Это принудительно запрещено через `sv_bad_place`/`cl_bad_place` + `externalVolume` и сторожевой проверкой `exeStale`.
- **GUI `LaunchAgent` должен запускаться в сессии Aqua**: в plist агента обязательны `LimitLoadToSessionType = Aqua` и `ProcessType = Interactive`, а загрузка (`launchctl bootstrap`) должна происходить из Aqua-сессии (например, открытием `.app` через `Finder`, чтобы `handOver` выполнялся внутри Aqua). Выполнение `launchctl bootstrap` из non-Aqua SSH-сессии теряет WindowServer `cgsConnection` и даёт невидимый значок нулевой высоты в меню-баре.
- При обычном открытии `.app` (Finder, `open`) сервер записывает свой `LaunchAgent` с `KeepAlive` (`PathState`), передаёт управление в `launchd` и завершает процесс-инициатор; повторный запуск при уже работающем сервере показывает спокойное уведомление.
- «Выключить» останавливает приём и закрывает активные прокси-соединения, оставляя узел tailnet и пункт меню со статусом `CTS выкл`; «Выход» выгружает `launchd`-задачу (`launchctl bootout`) и завершает сервер.
- Окно удержания активного статуса прокси и зелёной иконки: `SV_ACTIVE_GRACE_SEC = 75` сек (больше 60-секундного цикла `WatchEvery = 12` по 5 сек у клиента, чтобы индикатор не мигал раз в минуту при подключённом клиенте).
- Поклиентская блокировка и метки (`specs/server_rules.t27`, `internal/clientacl`, `internal/geoip`, `internal/proxy`): `clients.json` хранит блокировки по IPv4/IPv6 (`ExtraIPs`) и пользовательские метки; `AllowPeer` отказывает с `403` до DNS-резолва и **не** обновляет `LastActivity`/`lastSeenNano` (заблокированные попытки не зажигают зелёный значок). `ClosePeer`, `Prompt` и `pbcopy` вызываются строго вне `serverCtl.mu`. Асинхронный `geoip.Resolver` не блокирует `pollStatus` и использует DERP-справочник как fallback.
- Мульти-мост РФ (`internal/bridge`, `cmd/claude-tunnel-bridge`, `deploy/bridge/`, `scripts/deploy-yandex-bridge.sh`, `specs/client_rules.t27`, `specs/server_rules.t27`): stateless HTTPS:443 / RFC 6455 WebSocket-реле (Yandex Cloud Serverless Containers, VK Cloud, Caddy/Nginx) без зависимостей сверх stdlib (`CGO_ENABLED=0`). Сервер `CTS` держит по `4` тёплых исходящих `/v1/provider`-соединения (`DefaultStandbyPerBridge`) на каждый активный мост, передаёт реальный `client_ip` (`X-Forwarded-For`) в `proxy.Server.ServeConn`, автоматически находит мост из буфера (`isAutoBridgeClipboard`) или `yc` CLI, и раздаёт `ctbridge://...` авторизованным клиентам через внутренний CONNECT-эндпоинт `bridges.ternara.internal` (не засоряя `Stats.Hosts` и логи). Клиент гоняет все активные мосты параллельно (`ClientDialer.Dial`, 6 сек на мост) с приоритетом Tailscale (`cl_try_ts_first`, 4 сек таймаут при наличии мостов) или прямым выбором моста, строго fail-closed при отказе всех маршрутов; ключи `bridges.json` не попадают в логи, отчёты (`report.Redact`) и `NO_SEED=1`-образы (`make-dmg.sh`, `scrub-check.sh`).

### macOS `fyne.io/systray` и `codesign`
- `fyne.io/systray` (`v1.12.2`, `systray_darwin.go`) паникует при `SetIcon(nil)` или `SetIcon([]byte{})` из-за обращения к `&iconBytes[0]` — для снятия иконки трея передавать `[]byte{0}`.
- **Порядок создания подменю в `fyne.io/systray`**: `p.AddSubMenuItem(...)` **обязательно** вызывать **до** `p.AddSeparator()` (`systray_darwin.m`: `AddSeparator` обращается к `parentItem.submenu`, который остаётся `nil` до добавления первого дочернего пункта). Предвыделенные слоты прячутся через `Hide()` и обновляются только при изменении текста/состояния.
- **Текстовый ввод (`ui.Prompt`)**: вызывать чистый `/usr/bin/osascript -e 'text returned of (display dialog ...)'` без `System Events` (чтобы не требовать прав Accessibility) и безопасно экранировать `\`, `"`, `\r`, `\n`.
- **Мелкий футер меню (`internal/ui/footer_darwin.go`)**: стилизация `11pt` (`[NSFont smallSystemFontSize]`) делается через KVC `[delegate valueForKey:@"menu"]` в `@try/@catch` и `dispatch_async(dispatch_get_main_queue(), ...)` (никогда не `dispatch_sync`, чтобы не блокироваться без `CFRunLoop` в `go test`).
- Иконки трея (клиент и сервер) генерируются в чистом Go (`internal/ui/icons.go`, 32×32 PNG / `.ico`, `@2x` для `16×16 pt`) как чистый 3-составной знак Ternara «T» без телеметрической точки (`#35D475` / `#F5B841` с микро-ореолом / `#7D8797`) поверх `internal/appicon.SDTernaraMark`, без новых внешних зависимостей и без cgo.
- Иконки приложений («Artefakt Night»: 3-составной голографический знак Ternara «T» в обсидиановом сквиркле `#0D1015`→`#08090C` с координатной сеткой, угловыми скобками при `size >= 48`, телеметрической точкой `#4CD972` и платиновой окантовкой) рендерятся аналитически (`internal/appicon/appicon.go`, `internal/ui/appicon.go`, `cmd/gen-app-icon`) без бинарных ассетов в git: `scripts/build.sh` создаёт `AppIcon.icns` через `iconutil` и укладывает его в оба `.app` (`TernaraTunnel.app`, `TernaraTunnel Server.app`) до `codesign`; `scripts/build-windows.sh` временно генерирует `rsrc_windows_amd64.syso` (`.rsrc` COFF для `TernaraTunnel-<version>.exe` с `256` PNG + `48/32/16` DIB и удаляет `.syso` сразу после линковки; `*.syso` в `.gitignore`). `verify-bundle.sh`, `make-dmg.sh` и `build-windows.sh` проверяют наличие иконок (`CFBundleIconFile=AppIcon`, `AppIcon.icns`, непустую секцию `.rsrc` и `DataDirectory[2]`).
- **Никогда не запускай `xattr -cr` и `codesign` на SMB-шаре**: расширенные атрибуты (`com.apple.provenance`, AppleDouble, `FinderInfo`) на SMB приводят к сбою `codesign` (`resource fork, Finder information, or similar detritus not allowed`). Сборку и подпись `.app`/`.dmg` выполняй на **локальном APFS** (например, во временной папке на локальном диске через `ditto --norsrc`).

### Нативный Windows 10/11 x64 клиент (`CGO_ENABLED=0`, `TernaraTunnel-<version>.exe`)
- Иконки трея на Windows генерируются в `internal/ui/icons.go` как 32×32 uncompressed 32-bpp BGRA DIB `.ico` с 1-bpp AND-маской (`encodeICO`): 3-составной знак `T` (зелёный `#35D475`, жёлтый `#F5B841` с микро-ореолом, серый `#7D8797`). `SetTitle` на Windows не перезаписывает tooltip, статусы задаются через `SetTooltip("T — ...")`, заголовки диалогов `MessageBoxW` — `"T"`.
- Системная настройка (`internal/sysconf/apply_windows.go`, `internal/status/pac_windows.go`): PAC (`HKCU\...\Internet Settings\AutoConfigURL`) обновляется с вызовом WinINet `InternetSetOptionW` (`39`/`37`), автозапуск пишется в `HKCU\...\Run`, а правила Защитника Windows (`Claude Tunnel Block Direct IPv4` / `IPv6` на `160.79.104.0/23` и `2607:6bc0::/48`) ставятся/снимаются единым UAC-запросом через `ShellExecuteExW` (`runas`, `cmd.exe /d /c ...`, скрытое окно); проверка `FirewallRulesExist` выполняется через `netsh advfirewall firewall show rule` без прав администратора.
- Идентификация локальных процессов (`internal/procid/procid_windows.go`): чтение IPv4/IPv6-таблиц через `GetExtendedTcpTable` и пути `.exe` через `QueryFullProcessImageNameW` (для `node.exe`/`bun.exe` — командная строка через `NtQueryInformationProcess` `ProcessCommandLineInformation = 60` с проверкой границ буфера), учёт путей с пробелами без кавычек и распознавание `TernaraTunnel.exe` / `TernaraTunnel-<version>.exe` / `T.exe` / `T-<version>.exe` / `Claude Tunnel.exe` как `CL_PROC_SELF`.
- Буфер обмена (`pbcopy`/`pbpaste` в `cmd/claude-tunnel/platform_windows.go`): UTF-16 `CF_UNICODETEXT` с `CRLF` через `RtlMoveMemory` (чтение через `IsClipboardFormatAvailable`/`GetClipboardData`/`GlobalSize` до 1 MiB + `defer GlobalUnlock`, без `GlobalFree`; запись без `clip.exe`, чтобы не портить кириллицу в отчётах).

### Публичный экспорт и гигиена секретов
- `build/seed/` (`tailscaled.state`, `forbidden-hosts`, `server-addr`, `bridges.json`) и seeded-сборки содержат учётные данные (`embeddedSeed` / `seed.sha256` и `embeddedForbiddenHosts` в standalone `TernaraTunnel-<version>.exe`): их **нельзя** коммитить в git и **нельзя** включать в `.dmg` (`scripts/make-dmg.sh` и `scripts/scrub-check.sh` проверяют отсутствие этих файлов).
- `scripts/export-public.sh` копирует все отслеживаемые/неигнорируемые файлы репозитория (включая `RULES.md`), кроме `docs/*` (кроме `docs/THIRD-PARTY.md`) и самого `scripts/export-public.sh`.
- Любой экспортируемый файл должен проходить `scripts/scrub-check.sh` без исключений: никаких личных домашних каталогов, имён личных томов, реальных tailnet-имён (`*.ts.net`, кроме `example.ts.net`), реальных tailnet-адресов вне allowlist в `scripts/scrub-check.sh`, e-mail, 64-символьных hex-ключей или личных имён хостов.

---

## 3. Команды локального `Check`

Базовый прогон (после правок в `.t27`, Go-коде, UI или `RULES.md`):

```bash
T27C=/path/to/t27c bash scripts/gen-rules.sh --check
go vet ./...
go test -p 1 -count=1 -race ./...
go build -p 1 ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -p 1 -ldflags "-H=windowsgui" ./...
bash scripts/scrub-check.sh --self-test
bash scripts/export-public.sh --check
```

Если менялись `specs/*.t27` — сначала перегенерировать C-заголовки и `SPECS.sha256`:

```bash
T27C=/path/to/t27c bash scripts/gen-rules.sh
```

Опциональная последовательная сборка и проверка `.app`/`.zip`/`.dmg` (на локальном APFS, например через копию во временный каталог без ресурсных вилок):

```bash
NO_SEED=1 VERSION=0.14.1 bash scripts/build.sh
bash scripts/verify-bundle.sh --unseeded --zip
bash scripts/make-dmg.sh
bash scripts/make-dmg.sh --verify build/TernaraTunnel-0.14.1.dmg
NO_SEED=1 VERSION=0.14.1 bash scripts/build-windows.sh
```

---

## 4. Irreversible Gates (`needs you`)

Следующие действия требуют явного подтверждения владельца перед выполнением:
- Переустановка или перезапуск `TernaraTunnel Server.app` / `launchd`-задачи на домашнем Mac-сервере.
- Боевой публичный экспорт (`SCRUB_PRIVATE_PATTERNS=... bash scripts/export-public.sh <dir>`), `git push`, создание тегов и GitHub-релизов.
- Отправка собранных артефактов (`.app`, `.zip`, `.dmg`) во внешние каналы доставки.
