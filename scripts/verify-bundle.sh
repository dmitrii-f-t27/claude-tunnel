#!/bin/bash
# Check the built bundles without changing them.
#   verify-bundle.sh              seeded client and server bundles in build/
#   verify-bundle.sh --unseeded   skip the seed, server-addr and forbidden-hosts checks
#   verify-bundle.sh --zip        also unpack build/TernaraTunnel-<version>-macOS.zip into a temp
#                                 dir in build/ (removed on exit) and check it too
# Exit status 0 only when every check passes.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
GO="${GO:-/opt/homebrew/bin/go}"
unseeded=no
zip=no
for a in "$@"; do
	case "$a" in
	--unseeded) unseeded=yes ;;
	--zip) zip=yes ;;
	*)
		echo "usage: $0 [--unseeded] [--zip]" >&2
		exit 2
		;;
	esac
done

failed=0
ok() { echo "ok    $*"; }
bad() {
	echo "FAIL  $*"
	failed=1
}

ids() {
	sed -e 's/#.*//' -e 's/[[:space:]]//g' "$1" | grep -v '^$' || true
}

minos() { # <binary> <arch>
	vtool -arch "$2" -show-build "$1" 2>/dev/null | awk '$1=="minos"{print $2; exit}'
}

check_plist() { # <app> <name>
	local plist="$1/Contents/Info.plist" k v
	for k in LSUIElement LSMinimumSystemVersion; do
		if v="$(plutil -extract "$k" raw -o - "$plist" 2>/dev/null)"; then
			ok "$2: $k = $v"
		else
			bad "$2: Info.plist lacks $k"
		fi
	done
	v="$(plutil -extract LSMinimumSystemVersion raw -o - "$plist" 2>/dev/null)"
	[ "$v" = "13.0" ] || bad "$2: LSMinimumSystemVersion is '$v', want 13.0"
	v="$(plutil -extract CFBundleIconFile raw -o - "$plist" 2>/dev/null || true)"
	if [ "$v" = "AppIcon" ]; then ok "$2: CFBundleIconFile = $v"; else bad "$2: CFBundleIconFile is '$v', want AppIcon"; fi
	local icns="$1/Contents/Resources/AppIcon.icns" magic=""
	if [ -s "$icns" ]; then magic="$(head -c 4 "$icns" | od -An -tx1 | tr -d ' \n')"; fi
	if [ "$magic" = "69636e73" ]; then
		ok "$2: Contents/Resources/AppIcon.icns valid"
	else
		bad "$2: Contents/Resources/AppIcon.icns missing or invalid"
	fi
}

check_sign() { # <app> <name>
	if codesign --verify --deep --strict "$1" 2>/dev/null; then
		ok "$2: codesign --verify --deep --strict"
	else
		bad "$2: codesign --verify --deep --strict failed"
	fi
}

check_client() { # <app> <name>
	local app="$1" name="$2" exe="$1/Contents/MacOS/claude-tunnel" archs a m f
	if [ ! -f "$exe" ]; then
		bad "$name: $exe missing"
		return
	fi
	archs="$(lipo -archs "$exe" 2>/dev/null)"
	if [ "$archs" = "x86_64 arm64" ]; then ok "$name: archs $archs"; else bad "$name: archs '$archs', want 'x86_64 arm64'"; fi
	for a in x86_64 arm64; do
		m="$(minos "$exe" "$a")"
		if [ "$m" = "13.0" ]; then ok "$name: $a minos $m"; else bad "$name: $a minos '$m', want 13.0"; fi
	done
	check_sign "$app" "$name"
	check_plist "$app" "$name"
	if [ "$unseeded" = no ]; then
		for f in seed/tailscaled.state server-addr forbidden-hosts; do
			if [ -s "$app/Contents/Resources/$f" ]; then ok "$name: Resources/$f present"; else bad "$name: Resources/$f missing"; fi
		done
		if [ -f "$app/Contents/Resources/forbidden-hosts" ]; then
			n="$(ids "$app/Contents/Resources/forbidden-hosts" | wc -l | tr -d ' ')"
			if [ "$n" -ge 2 ]; then ok "$name: forbidden-hosts has $n IDs"; else bad "$name: forbidden-hosts has $n IDs, need at least 2"; fi
		fi
	fi
}

check_server() { # <app> <name>
	local app="$1" name="$2" exe="$1/Contents/MacOS/claude-tunnel-server" archs m
	if [ ! -f "$exe" ]; then
		bad "$name: $exe missing"
		return
	fi
	archs="$(lipo -archs "$exe" 2>/dev/null)"
	if [ "$archs" = "arm64" ]; then ok "$name: archs $archs"; else bad "$name: archs '$archs', want 'arm64'"; fi
	m="$(minos "$exe" arm64)"
	if [ "$m" = "13.0" ]; then ok "$name: arm64 minos $m"; else bad "$name: arm64 minos '$m', want 13.0"; fi
	check_sign "$app" "$name"
	check_plist "$app" "$name"
}

check_client "$BUILD/TernaraTunnel.app" "client"
check_server "$BUILD/Claude Tunnel Server.app" "server"

if [ "$zip" = yes ]; then
	ver="$(plutil -extract CFBundleShortVersionString raw -o - "$BUILD/TernaraTunnel.app/Contents/Info.plist" 2>/dev/null || true)"
	zip_path="$BUILD/TernaraTunnel-$ver-macOS.zip"
	if [ -z "$ver" ] || [ ! -f "$zip_path" ]; then
		bad "zip: $zip_path missing"
	else
		tmp="$(mktemp -d "$BUILD/verify-zip.XXXXXX")"
		trap 'rm -rf "$tmp"' EXIT
		if ditto -x -k "$zip_path" "$tmp"; then
			d="$tmp/TernaraTunnel"
			check_client "$d/TernaraTunnel.app" "zip client"
			note="$d/КАК УСТАНОВИТЬ.txt"
			if [ -f "$note" ] && grep -q "Запускайте только на одном ноутбуке" "$note"; then
				ok "zip: КАК УСТАНОВИТЬ.txt with the one-laptop rule"
			else
				bad "zip: КАК УСТАНОВИТЬ.txt missing or without the one-laptop rule"
			fi
			if [ -f "$d/Лицензии/THIRD-PARTY.md" ] && [ -f "$d/Лицензии/go/LICENSE" ]; then
				ok "zip: Лицензии/THIRD-PARTY.md and Go LICENSE"
			else
				bad "zip: Лицензии/THIRD-PARTY.md or Go LICENSE missing"
			fi
			# Every module linked into the shipped binary has a license file.
			exe="$d/TernaraTunnel.app/Contents/MacOS/claude-tunnel"
			nlic=0
			for a in arm64 x86_64; do
				lipo -thin "$a" "$exe" -output "$tmp/slice-$a" 2>/dev/null || bad "zip: cannot read the $a slice"
			done
			for mv in $({ "$GO" version -m "$tmp/slice-arm64"; "$GO" version -m "$tmp/slice-x86_64"; } 2>/dev/null | awk '$1=="dep"{print $2}' | sort -u); do
				if ls "$d/Лицензии/$mv/" 2>/dev/null | grep -qE '^(LICEN[CS]E|COPYING)'; then
					nlic=$((nlic + 1))
				else
					bad "zip: no license file for $mv"
				fi
			done
			if [ "$nlic" -gt 0 ]; then ok "zip: license files for $nlic modules"; else bad "zip: no module licenses checked"; fi
			extra="$(find "$d/TernaraTunnel.app" -name '*.txt' -o -name 'Лицензии' | head -1)"
			if [ -z "$extra" ]; then ok "zip: notes and licenses are outside the signed bundle"; else bad "zip: unexpected file inside the bundle: $extra"; fi
		else
			bad "zip: ditto -x -k failed"
		fi
	fi
fi

echo
if [ "$failed" = 0 ]; then
	echo "verify-bundle: all checks passed"
else
	echo "verify-bundle: FAILED"
fi
exit "$failed"
