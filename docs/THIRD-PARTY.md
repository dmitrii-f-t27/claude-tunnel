# Third-party modules (2026-11-17, updated for the universal client)

Source: `go version -m` of both slices of the client binary (go1.27.4, darwin/arm64 and
darwin/amd64, CGO_ENABLED=1); both slices link the same 34 modules. The license of each
module was read from its license file in the module cache
(`$GOPATH/pkg/mod/<module>@<version>/`).

Every linked module has a permissive license (BSD-2/BSD-3, MIT, ISC, Apache-2.0).
None is copyleft (no GPL, LGPL, MPL or AGPL). No Apache-2.0 module ships a `NOTICE` file.

| Module | Version | License file | License |
|---|---|---|---|
| filippo.io/edwards25519 | v1.2.0 | LICENSE | BSD-3-Clause |
| fyne.io/systray | v1.12.2 | LICENSE | Apache-2.0 |
| github.com/coder/websocket | v1.8.15 | LICENSE.txt | ISC |
| github.com/creachadair/msync | v0.10.1 | LICENSE | BSD-3-Clause |
| github.com/fxamacker/cbor/v2 | v2.9.3 | LICENSE | MIT |
| github.com/gaissmai/bart | v0.29.0 | LICENSE | MIT |
| github.com/go-json-experiment/json | v0.0.0-20260820222146-c27c302e5fc3 | LICENSE | BSD-3-Clause |
| github.com/godbus/dbus/v5 | v5.2.2 | LICENSE | BSD-2-Clause |
| github.com/golang/groupcache | v0.0.0-20241129210726-2c02b8208cf8 | LICENSE | Apache-2.0 |
| github.com/google/btree | v1.1.3 | LICENSE | Apache-2.0 |
| github.com/hdevalence/ed25519consensus | v0.2.0 | LICENSE | BSD-3-Clause |
| github.com/huin/goupnp | v1.3.0 | LICENSE | BSD-2-Clause |
| github.com/klauspost/compress | v1.20.0 | LICENSE | Apache-2.0 |
| github.com/mitchellh/go-ps | v1.0.0 | LICENSE.md | MIT |
| github.com/pires/go-proxyproto | v0.15.0 | LICENSE | Apache-2.0 |
| github.com/tailscale/certstore | v0.1.1-0.20260409135935-3638fb84b77d | LICENSE.md | MIT |
| github.com/tailscale/hujson | v0.0.0-20260727124030-b80ff77dac4f | LICENSE | BSD-3-Clause |
| github.com/tailscale/peercred | v0.0.0-20250107143737-35a0c7bd7edc | LICENSE | BSD-3-Clause |
| github.com/tailscale/web-client-prebuilt | v0.0.0-20260917222731-e0ed2d0d0fea | LICENSE | BSD-3-Clause |
| github.com/tailscale/wireguard-go | v0.0.0-20261106233718-9e0ab45c16ca | LICENSE | MIT |
| github.com/x448/float16 | v0.8.4 | LICENSE | MIT |
| go4.org/mem | v0.0.0-20240501181205-ae6ca9944745 | LICENSE | Apache-2.0 |
| go4.org/netipx | v0.0.0-20260823151212-3075585bcbeb | LICENSE | BSD-3-Clause |
| golang.org/x/crypto | v0.58.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/exp | v0.0.0-20260908205506-85c1c2202aba | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/net | v0.60.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/oauth2 | v0.37.0 | LICENSE | BSD-3-Clause |
| golang.org/x/sync | v0.24.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/sys | v0.49.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/term | v0.47.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/text | v0.43.0 | LICENSE, PATENTS | BSD-3-Clause |
| golang.org/x/time | v0.16.0 | LICENSE, PATENTS | BSD-3-Clause |
| gvisor.dev/gvisor | v0.0.0-20260915211658-a6f909f08a72 | LICENSE | Apache-2.0 |
| tailscale.com | v1.104.7 | LICENSE, PATENTS | BSD-3-Clause |

The Go standard library and runtime (go1.27.4) are BSD-3-Clause. The binary also
links the macOS Cocoa framework through cgo; that framework is part of macOS and is
not shipped in the bundles.
The binary also contains C generated from `specs/*.t27` by `t27c` (`internal/rules/*.h`); that is this project's own code.

## Notes

- The client zip goes to other people. `scripts/build.sh` puts this
  file and the license files of Go and of every linked module (copied from the module
  cache) into `Claude Tunnel/Лицензии/` in the zip, outside the signed bundle.
  `scripts/verify-bundle.sh --zip` checks that every linked module has a license file there.
- `PATENTS` (golang.org/x/*, tailscale.com, Go) is an additional patent grant, not a restriction.
