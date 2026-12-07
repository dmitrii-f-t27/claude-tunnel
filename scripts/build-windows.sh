#!/bin/bash
# Cross-compile the native Windows 10/11 x64 GUI client and assemble in build/:
#   TernaraTunnel-<version>.exe              standalone Windows GUI binary (CGO_ENABLED=0)
#   dist-win/TernaraTunnel/                  executable + КАК УСТАНОВИТЬ.txt + Лицензии/ (+ seed if present)
#   TernaraTunnel-<version>-windows-x64.zip  delivery archive (UTF-8, no AppleDouble metadata)
# A seeded folder/zip holds a Tailscale node state: never commit or publish build/.
# NO_SEED=1 skips build/seed/ (node state, server-addr, forbidden-hosts).
# VERSION must match CFBundleShortVersionString in packaging plists.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-/opt/homebrew/bin/go}"
BUILD="$ROOT/build"
SEED="$BUILD/seed"
VERSION="${VERSION:-0.14.3}"
OUT_EXE="$BUILD/TernaraTunnel-$VERSION.exe"
EXE_NAME="TernaraTunnel-$VERSION.exe"
DIST="$BUILD/dist-win/TernaraTunnel"
ZIP="$BUILD/TernaraTunnel-$VERSION-windows-x64.zip"
NO_SEED="${NO_SEED:-}"
SEED_STATE_FILE="${SEED_STATE_FILE:-$SEED/tailscaled.state}"
FORBIDDEN_HOSTS_FILE="${FORBIDDEN_HOSTS_FILE:-$SEED/forbidden-hosts}"
EMBED_SERVER_ADDR="${EMBED_SERVER_ADDR:-}"
BRIDGES_FILE="${BRIDGES_FILE:-}"
EMBED_BRIDGES="${EMBED_BRIDGES:-}"
EMBED_SEED=""
EMBED_FORBIDDEN_HOSTS=""
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%MZ)"
SYSO="$ROOT/cmd/claude-tunnel/rsrc_windows_amd64.syso"
PE_TMP=""
BR_TMP=""
cleanup_win_build() {
	rm -f "$SYSO"
	if [ -n "$PE_TMP" ]; then rm -rf "$PE_TMP"; fi
	if [ -n "$BR_TMP" ]; then rm -rf "$BR_TMP"; fi
}
trap cleanup_win_build EXIT

die() {
	echo "build-windows.sh: $*" >&2
	exit 1
}

cd "$ROOT"
for plist in Info-client.plist Info-server.plist; do
	v="$(plutil -extract CFBundleShortVersionString raw -o - "$ROOT/packaging/$plist")" ||
		die "cannot read CFBundleShortVersionString of packaging/$plist"
	[ "$v" = "$VERSION" ] || die "VERSION is $VERSION, but packaging/$plist says $v"
done
mkdir -p "$BUILD"

# ids FILE: the host IDs in FILE, one per line, without blanks and comments.
ids() {
	sed -e 's/#.*//' -e 's/[[:space:]]//g' "$1" | grep -v '^$' || true
}

seeded=no
if [ "$NO_SEED" = 1 ]; then
	EMBED_SERVER_ADDR=""
	EMBED_BRIDGES=""
	EMBED_SEED=""
	EMBED_FORBIDDEN_HOSTS=""
	echo "seed: skipped (NO_SEED=1)"
elif [ -f "$SEED_STATE_FILE" ]; then
	# The seed is a node key: never ship it without the host guard list.
	fh="$FORBIDDEN_HOSTS_FILE"
	[ -f "$fh" ] || die "refusing to add the seed: $fh is missing"
	n="$(ids "$fh" | wc -l | tr -d ' ')"
	[ "$n" -ge 2 ] || die "refusing to add the seed: $fh has $n IDs, need at least 2 (the build machine and the server machine)"
	EMBED_SEED="$(base64 < "$SEED_STATE_FILE" | tr -d '\r\n')"
	EMBED_FORBIDDEN_HOSTS="$(base64 < "$fh" | tr -d '\r\n')"
	seeded=yes
	echo "seed: embedded into $EXE_NAME ($n forbidden host IDs)"
fi

if [ "$NO_SEED" != 1 ] && [ -z "$EMBED_SERVER_ADDR" ] && [ -f "$SEED/server-addr" ]; then
	EMBED_SERVER_ADDR="$(tr -d '[:space:]' < "$SEED/server-addr")"
fi
if [ "$NO_SEED" != 1 ] && [ -z "$EMBED_BRIDGES" ]; then
	BR_SRC="$BRIDGES_FILE"
	if [ -z "$BR_SRC" ] && [ -f "$SEED/bridges.json" ]; then
		BR_SRC="$SEED/bridges.json"
	fi
	if [ -n "$BR_SRC" ] && [ -f "$BR_SRC" ]; then
		BR_TMP="$(mktemp -d)"
		cat >"$BR_TMP/encode_bridges.go" <<'EOF'
package main

import (
	"fmt"
	"os"

	"claude-tunnel/internal/bridge"
)

func main() {
	list, err := bridge.LoadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, b := range list {
		if b.Enabled {
			link, err := bridge.EncodeShareLink(list)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Print(link)
			return
		}
	}
}
EOF
		EMBED_BRIDGES="$(GOOS= GOARCH= CGO_ENABLED=0 "$GO" run "$BR_TMP/encode_bridges.go" "$BR_SRC")"
		rm -rf "$BR_TMP"
		BR_TMP=""
		if [ -n "$EMBED_BRIDGES" ]; then
			echo "    bridges: encoded $(basename "$BR_SRC") into embeddedBridges"
		fi
	fi
fi

LDFLAGS="-s -w -H=windowsgui -X main.version=$VERSION -X main.buildDate=$BUILD_DATE"
if [ -n "$EMBED_SERVER_ADDR" ]; then
	LDFLAGS="$LDFLAGS -X main.embeddedServerAddr=$EMBED_SERVER_ADDR"
fi
if [ -n "$EMBED_BRIDGES" ]; then
	LDFLAGS="$LDFLAGS -X main.embeddedBridges=$EMBED_BRIDGES"
fi
if [ -n "$EMBED_SEED" ]; then
	LDFLAGS="$LDFLAGS -X main.embeddedSeed=$EMBED_SEED"
fi
if [ -n "$EMBED_FORBIDDEN_HOSTS" ]; then
	LDFLAGS="$LDFLAGS -X main.embeddedForbiddenHosts=$EMBED_FORBIDDEN_HOSTS"
fi

echo "==> generate Windows icon resource (.syso)"
GOOS= GOARCH= CGO_ENABLED=0 "$GO" run ./cmd/gen-app-icon -win-syso "$SYSO"

echo "==> go build windows/amd64 (CGO_ENABLED=0)"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO" build -p 1 -trimpath -ldflags "$LDFLAGS" -o "$OUT_EXE" ./cmd/claude-tunnel
rm -f "$SYSO"

echo "==> verify PE binary"
"$GO" version -m "$OUT_EXE" | grep -q "GOOS=windows" || die "unexpected Go build metadata in $OUT_EXE"
[ "$(head -c 2 "$OUT_EXE" | od -An -tx1 | tr -d ' \n')" = "4d5a" ] || die "$OUT_EXE is missing MZ PE header"
PE_TMP="$(mktemp -d)"
cat >"$PE_TMP/check_pe.go" <<'EOF'
package main

import (
	"debug/pe"
	"fmt"
	"os"
)

func main() {
	f, err := pe.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		fmt.Fprintln(os.Stderr, "expected OptionalHeader64")
		os.Exit(1)
	}
	dd := oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	sec := f.Section(".rsrc")
	if sec == nil || sec.Size == 0 || dd.VirtualAddress == 0 || dd.Size == 0 {
		fmt.Fprintln(os.Stderr, "missing .rsrc section or resource DataDirectory[2]")
		os.Exit(1)
	}
}
EOF
GOOS= GOARCH= CGO_ENABLED=0 "$GO" run "$PE_TMP/check_pe.go" "$OUT_EXE" || die "PE .rsrc verification failed for $OUT_EXE"
rm -rf "$PE_TMP"
PE_TMP=""
if [ "$NO_SEED" = 1 ] && [ -f "$SEED/server-addr" ]; then
	sa="$(tr -d '[:space:]' < "$SEED/server-addr")"
	if [ -n "$sa" ] && grep -aFq "$sa" "$OUT_EXE"; then
		die "NO_SEED=1 build unexpectedly contains $SEED/server-addr"
	fi
fi
if [ "$NO_SEED" = 1 ] && [ -f "$SEED_STATE_FILE" ]; then
	seed_prefix="$(base64 < "$SEED_STATE_FILE" | tr -d '\r\n' | head -c 48)"
	if [ -n "$seed_prefix" ] && grep -aFq "$seed_prefix" "$OUT_EXE"; then
		die "NO_SEED=1 build unexpectedly contains embedded seed from $SEED_STATE_FILE"
	fi
fi

echo "==> assemble dist-win"
rm -rf "$BUILD/dist-win" "$ZIP" "$BUILD/T.exe" "$BUILD"/T-*.exe "$BUILD"/T-*windows-x64.zip "$BUILD/T-Windows-x64.zip" "$BUILD/TernaraTunnel.exe" "$BUILD/TernaraTunnel-Windows-x64.zip" "$BUILD/Claude Tunnel.exe" "$BUILD/Claude-Tunnel-Windows-x64.zip"
mkdir -p "$DIST/Лицензии"
cp "$OUT_EXE" "$DIST/$EXE_NAME"
cp "$ROOT/packaging/INSTALL-windows-ru.txt" "$DIST/КАК УСТАНОВИТЬ.txt"
cp "$ROOT/docs/THIRD-PARTY.md" "$DIST/Лицензии/THIRD-PARTY.md"

if [ "$NO_SEED" != 1 ]; then
	if [ "$seeded" = yes ]; then
		mkdir -p "$DIST/seed"
		install -m 600 "$SEED_STATE_FILE" "$DIST/seed/tailscaled.state"
	fi
	if [ -f "$FORBIDDEN_HOSTS_FILE" ]; then
		install -m 644 "$FORBIDDEN_HOSTS_FILE" "$DIST/forbidden-hosts"
		echo "    forbidden-hosts: $(ids "$FORBIDDEN_HOSTS_FILE" | wc -l | tr -d ' ') IDs"
	fi
	if [ -f "$SEED/server-addr" ]; then
		install -m 644 "$SEED/server-addr" "$DIST/server-addr"
		echo "    server-addr: $(cat "$DIST/server-addr")"
	fi
fi

# Go itself (Homebrew keeps LICENSE one level above GOROOT).
GOROOT_DIR="$("$GO" env GOROOT)"
mkdir -p "$DIST/Лицензии/go"
golic=""
for f in "$GOROOT_DIR/LICENSE" "$GOROOT_DIR/../LICENSE"; do
	if [ -f "$f" ]; then golic="$f"; break; fi
done
[ -n "$golic" ] || die "Go LICENSE not found near $GOROOT_DIR"
cp "$golic" "$DIST/Лицензии/go/LICENSE"
[ -f "$GOROOT_DIR/PATENTS" ] && cp "$GOROOT_DIR/PATENTS" "$DIST/Лицензии/go/PATENTS"

mods="$("$GO" version -m "$OUT_EXE" | awk '$1=="dep"{print $2"@"$3}' | sort -u)"
nmods=0
for mv in $mods; do
	dir="$(GOPROXY=off GOFLAGS=-mod=mod "$GO" mod download -json "$mv" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')"
	[ -d "$dir" ] || die "module dir not found for $mv"
	dest="$DIST/Лицензии/${mv%@*}"
	mkdir -p "$dest"
	found=0
	for f in "$dir"/*; do
		case "$(basename "$f")" in
		LICENSE* | LICENCE* | COPYING* | NOTICE* | PATENTS*)
			[ -f "$f" ] && cp "$f" "$dest/" && found=1
			;;
		esac
	done
	[ "$found" = 1 ] || die "no license file for $mv in $dir"
	nmods=$((nmods + 1))
done
echo "    licenses: $nmods modules + Go"

ditto -c -k --norsrc --keepParent "$DIST" "$ZIP"
echo "    $ZIP ($(du -h "$ZIP" | cut -f1))"

echo
if [ "$seeded" = yes ]; then
	echo "Windows bundle: seeded (seed/tailscaled.state)"
elif [ "$NO_SEED" = 1 ]; then
	echo "Windows bundle: not seeded, no server-addr, no forbidden-hosts (NO_SEED=1)"
else
	echo "Windows bundle: not seeded (no build/seed/tailscaled.state)"
fi
echo "Built: $OUT_EXE"
echo "Built: $ZIP"
