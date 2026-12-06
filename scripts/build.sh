#!/bin/bash
# Build TernaraTunnel and assemble, in build/:
#   claude-tunnel                    universal binary (bare; -print-host-id, dev runs)
#   TernaraTunnel.app                client, universal (arm64 + x86_64), macOS 13+
#   TernaraTunnel Server.app         server, arm64
#   СЕРВЕР.txt                       server notes (copy of packaging/SERVER-ru.txt)
#   dist/TernaraTunnel/              client app + КАК УСТАНОВИТЬ.txt + Лицензии/
#   TernaraTunnel-<version>-macOS.zip  the dist folder, for delivery
# A seeded client bundle and the zip hold a node key: never commit them
# and never share them.
# NO_SEED=1 skips every file of build/seed/ (node state, server-addr,
# forbidden-hosts): an unseeded build, the input of scripts/make-dmg.sh,
# which makes build/TernaraTunnel-<version>.dmg with both apps.
# VERSION must equal CFBundleShortVersionString of both packaging plists.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-/opt/homebrew/bin/go}"
BUILD="$ROOT/build"
SEED="$BUILD/seed"
ARM="$BUILD/claude-tunnel-arm64"
AMD="$BUILD/claude-tunnel-amd64"
UNI="$BUILD/claude-tunnel"
VERSION="${VERSION:-0.14.0}"
CLIENT="$BUILD/TernaraTunnel.app"
SERVER="$BUILD/TernaraTunnel Server.app"
DIST="$BUILD/dist/TernaraTunnel"
ZIP="$BUILD/TernaraTunnel-$VERSION-macOS.zip"
NO_SEED="${NO_SEED:-}"
BRIDGES_FILE="${BRIDGES_FILE:-}"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%MZ)"

die() {
	echo "build.sh: $*" >&2
	exit 1
}

cd "$ROOT"
for plist in Info-client.plist Info-server.plist; do
	v="$(plutil -extract CFBundleShortVersionString raw -o - "$ROOT/packaging/$plist")" ||
		die "cannot read CFBundleShortVersionString of packaging/$plist"
	[ "$v" = "$VERSION" ] || die "VERSION is $VERSION, but packaging/$plist says $v"
done
mkdir -p "$BUILD"

# cgo objects take the build machine's macOS as their minimum unless told.
export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=13.0
export CGO_CFLAGS=-mmacosx-version-min=13.0 CGO_LDFLAGS=-mmacosx-version-min=13.0
LDFLAGS="-X main.version=$VERSION -X main.buildDate=$BUILD_DATE"

echo "==> go build arm64"
GOARCH=arm64 "$GO" build -p 1 -trimpath -ldflags "$LDFLAGS" -o "$ARM" ./cmd/claude-tunnel
echo "==> go build amd64"
GOARCH=amd64 "$GO" build -p 1 -trimpath -ldflags "$LDFLAGS" -o "$AMD" ./cmd/claude-tunnel
echo "==> lipo"
lipo -create "$ARM" "$AMD" -output "$UNI"
echo "    $(lipo -archs "$UNI")"

# ids FILE: the host IDs in FILE, one per line, without blanks and comments.
ids() {
	sed -e 's/#.*//' -e 's/[[:space:]]//g' "$1" | grep -v '^$' || true
}

seeded=no
if [ "$NO_SEED" = 1 ]; then
	echo "seed: skipped (NO_SEED=1)"
elif [ -f "$SEED/tailscaled.state" ]; then
	# The seed is a node key: never ship it without the host guard list.
	fh="$SEED/forbidden-hosts"
	[ -f "$fh" ] || die "refusing to add the seed: build/seed/forbidden-hosts is missing"
	n="$(ids "$fh" | wc -l | tr -d ' ')"
	[ "$n" -ge 2 ] || die "refusing to add the seed: build/seed/forbidden-hosts has $n IDs, need at least 2 (the build machine and the server machine)"
	own="$("$ARM" -print-host-id)" || die "cannot read this Mac's host ID"
	ids "$fh" | grep -qixF "$own" || die "refusing to add the seed: forbidden-hosts lacks this build machine's host ID"
	seeded=yes
fi

assemble() { # <app dir> <binary> <executable name> <Info.plist>
	local app="$1" bin="$2" exe="$3" plist="$4"
	rm -rf "$app"
	mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
	cp "$bin" "$app/Contents/MacOS/$exe"
	chmod 755 "$app/Contents/MacOS/$exe"
	cp "$BUILD/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
	cp "$ROOT/packaging/$plist" "$app/Contents/Info.plist"
	printf 'APPL????' >"$app/Contents/PkgInfo"
}

echo "==> generate AppIcon.icns"
ICONSET_DIR="$BUILD/AppIcon.iconset"
rm -rf "$ICONSET_DIR" "$BUILD/AppIcon.icns"
GOOS= GOARCH= CGO_ENABLED=0 "$GO" run ./cmd/gen-app-icon -iconset "$ICONSET_DIR"
/usr/bin/iconutil -c icns -o "$BUILD/AppIcon.icns" "$ICONSET_DIR"
rm -rf "$ICONSET_DIR"

echo "==> assemble bundles"
assemble "$CLIENT" "$UNI" claude-tunnel Info-client.plist
assemble "$SERVER" "$ARM" claude-tunnel-server Info-server.plist
cp "$ROOT/packaging/SERVER-ru.txt" "$BUILD/СЕРВЕР.txt"

RES="$CLIENT/Contents/Resources"
if [ "$NO_SEED" != 1 ]; then
	if [ "$seeded" = yes ]; then
		mkdir -p "$RES/seed"
		install -m 600 "$SEED/tailscaled.state" "$RES/seed/tailscaled.state"
	fi
	if [ -f "$SEED/forbidden-hosts" ]; then
		install -m 644 "$SEED/forbidden-hosts" "$RES/forbidden-hosts"
		echo "    forbidden-hosts: $(ids "$SEED/forbidden-hosts" | wc -l | tr -d ' ') IDs"
	fi
	if [ -f "$SEED/server-addr" ]; then
		install -m 644 "$SEED/server-addr" "$RES/server-addr"
		echo "    server-addr: $(cat "$RES/server-addr")"
	fi
	BR_SRC="$BRIDGES_FILE"
	if [ -z "$BR_SRC" ] && [ -f "$SEED/bridges.json" ]; then
		BR_SRC="$SEED/bridges.json"
	fi
	if [ -n "$BR_SRC" ] && [ -f "$BR_SRC" ]; then
		install -m 600 "$BR_SRC" "$RES/bridges.json"
		echo "    bridges: $(basename "$BR_SRC") installed (0600)"
	fi
fi

echo "==> codesign (ad-hoc)"
for app in "$CLIENT" "$SERVER"; do
	# Do not run "xattr -cr" here: on the SMB share it makes the next
	# codesign fail with "resource fork, Finder information, or similar
	# detritus not allowed" (seen 2026-11-17).
	codesign --force --deep -s - "$app"
	codesign --verify --deep --strict "$app"
done

echo "==> dist"
rm -rf "$BUILD/dist" "$ZIP" "$BUILD/Claude Tunnel.app" "$BUILD/Claude Tunnel Server.app" "$BUILD/Claude-Tunnel.zip"
mkdir -p "$DIST/Лицензии"
ditto "$CLIENT" "$DIST/TernaraTunnel.app"
cp "$ROOT/packaging/INSTALL-ru.txt" "$DIST/КАК УСТАНОВИТЬ.txt"
cp "$ROOT/docs/THIRD-PARTY.md" "$DIST/Лицензии/THIRD-PARTY.md"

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

# Every module linked into either slice, with its license files.
mods="$({ "$GO" version -m "$ARM"; "$GO" version -m "$AMD"; } | awk '$1=="dep"{print $2"@"$3}' | sort -u)"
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

# --norsrc: no ._ AppleDouble entries. They would carry this Mac's extended
# attributes, and a non-Apple unzip would drop them as files into the signed
# bundle. The signature itself lives in the files.
ditto -c -k --norsrc --keepParent "$DIST" "$ZIP"
echo "    $ZIP ($(du -h "$ZIP" | cut -f1))"

echo
if [ "$seeded" = yes ]; then
	echo "Client bundle: seeded (Contents/Resources/seed/tailscaled.state)"
elif [ "$NO_SEED" = 1 ]; then
	echo "Client bundle: not seeded, no server-addr, no forbidden-hosts (NO_SEED=1)"
else
	echo "Client bundle: not seeded (no build/seed/tailscaled.state)"
fi
echo "Built: $CLIENT"
echo "Built: $SERVER"
echo "Built: $ZIP"
