#!/bin/bash
# Make the TernaraTunnel disk image from an unseeded build, and check it.
#   make-dmg.sh                  make build/TernaraTunnel-<version>.dmg from build/TernaraTunnel.app,
#                                build/Claude Tunnel Server.app, packaging/DMG-ru.txt and
#                                build/dist/TernaraTunnel/Лицензии, then check the image
#                                (run after NO_SEED=1 bash scripts/build.sh)
#   make-dmg.sh --verify <dmg>   check an existing image only
# The image holds both apps, a link Applications -> /Applications, КАК УСТАНОВИТЬ.txt and Лицензии/. It never
# holds a node key or a host list: a file or directory named tailscaled.state, seed.sha256, server-addr,
# forbidden-hosts, seed, bridges.json or *.state in a bundle stops the script before the image is made,
# and fails the check of the image.
# The version is the server bundle's CFBundleShortVersionString; the client must report the same.
# On recent macOS hdiutil prints a deprecation warning on stderr and still works: only exit codes count.
# The staging folder is a temp dir in build/, the mount point a temp dir in $TMPDIR; both are removed on exit.
# Exit status 0 only when every check passes.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
CLIENT="$BUILD/TernaraTunnel.app"
SERVER="$BUILD/Claude Tunnel Server.app"
NOTE="$ROOT/packaging/DMG-ru.txt"
LICENSES="$BUILD/dist/TernaraTunnel/Лицензии"
VOLNAME="TernaraTunnel"
PHRASE="Не запускайте программы прямо с образа"

usage() {
	echo "usage: $0 [--verify <dmg>]" >&2
	exit 2
}

failed=0
ok() { echo "ok    $*"; }
bad() {
	echo "FAIL  $*"
	failed=1
}
die() {
	echo "make-dmg.sh: $*" >&2
	exit 1
}

STAGE=""
MNT=""
ATTACHED=no
cleanup() {
	if [ "$ATTACHED" = yes ]; then
		hdiutil detach "$MNT" -quiet >/dev/null 2>&1 || hdiutil detach "$MNT" -force -quiet >/dev/null 2>&1 ||
			echo "make-dmg.sh: could not detach $MNT" >&2
		ATTACHED=no
	fi
	if [ -n "$MNT" ]; then rmdir "$MNT" 2>/dev/null || true; fi
	if [ -n "$STAGE" ]; then rm -rf "$STAGE"; fi
}
trap cleanup EXIT

# bundle_version <app>: CFBundleShortVersionString of the bundle, or nothing.
bundle_version() {
	plutil -extract CFBundleShortVersionString raw -o - "$1/Contents/Info.plist" 2>/dev/null || true
}

# check_forbidden <dir> <name>: no file or directory under dir may have a name that must never ship. A search
# that cannot read everything fails too.
check_forbidden() {
	local hits
	if ! hits="$(find "$1" \( -name tailscaled.state -o -name seed.sha256 -o -name server-addr -o -name forbidden-hosts -o -name seed \
		-o -name bridges.json -o -name '*.state' \) -print 2>&1)"; then
		bad "$2: the search for node keys and host lists failed"
		return
	fi
	if [ -z "$hits" ]; then
		ok "$2: no tailscaled.state, seed.sha256, server-addr, forbidden-hosts, seed, bridges.json or *.state"
	else
		bad "$2: forbidden names: $(printf '%s' "$hits" | tr '\n' ' ')"
	fi
}

# check_app <app> <name> [<version>]: present, signed, no forbidden names, and the version when one is given.
check_app() {
	local app="$1" name="$2" want="${3:-}" v
	if [ ! -d "$app" ]; then
		bad "$name: $app missing"
		return
	fi
	if codesign --verify --deep --strict "$app" 2>/dev/null; then
		ok "$name: codesign --verify --deep --strict"
	else
		bad "$name: codesign --verify --deep --strict failed"
	fi
	check_forbidden "$app" "$name"
	local icon_key icns magic=""
	icon_key="$(plutil -extract CFBundleIconFile raw -o - "$app/Contents/Info.plist" 2>/dev/null || true)"
	if [ "$icon_key" = "AppIcon" ]; then
		ok "$name: CFBundleIconFile = AppIcon"
	else
		bad "$name: CFBundleIconFile is '$icon_key', want AppIcon"
	fi
	icns="$app/Contents/Resources/AppIcon.icns"
	if [ -s "$icns" ]; then magic="$(head -c 4 "$icns" | od -An -tx1 | tr -d ' \n')"; fi
	if [ "$magic" = "69636e73" ]; then
		ok "$name: Contents/Resources/AppIcon.icns valid"
	else
		bad "$name: Contents/Resources/AppIcon.icns missing or invalid"
	fi
	if [ $# -ge 3 ]; then
		v="$(bundle_version "$app")"
		if [ -n "$want" ] && [ "$v" = "$want" ]; then
			ok "$name: version $v"
		else
			bad "$name: version '$v', want '$want'"
		fi
	fi
}

# verify <dmg>: attach the image read-only and check everything in it, then detach.
verify() {
	local dmg="$1" base want real line
	if [ ! -f "$dmg" ]; then
		bad "image: $dmg missing"
		return
	fi
	base="$(basename "$dmg")"
	want="${base#TernaraTunnel-}"
	want="${want%.dmg}"
	if [ -z "$want" ] || [ "TernaraTunnel-$want.dmg" != "$base" ]; then
		bad "image: the file name $base is not TernaraTunnel-<version>.dmg"
		want=""
	fi
	MNT="$(mktemp -d -t claude-tunnel-dmg)"
	if ! hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$MNT" "$dmg" >/dev/null; then
		bad "image: hdiutil attach failed"
		return
	fi
	ATTACHED=yes
	real="$(cd "$MNT" && pwd -P)"
	line="$(mount | grep -F " on $real (" || true)"
	case "$line" in
	*read-only*) ok "image: attached read-only" ;;
	*) bad "image: not mounted read-only" ;;
	esac
	check_app "$MNT/TernaraTunnel.app" "image client" "$want"
	check_app "$MNT/Claude Tunnel Server.app" "image server" "$want"
	check_forbidden "$MNT" "image"
	if [ -L "$MNT/Applications" ] && [ "$(readlink "$MNT/Applications")" = /Applications ]; then
		ok "image: Applications -> /Applications"
	else
		bad "image: the link Applications -> /Applications is missing"
	fi
	if [ -f "$MNT/КАК УСТАНОВИТЬ.txt" ] && grep -qF "$PHRASE" "$MNT/КАК УСТАНОВИТЬ.txt"; then
		ok "image: КАК УСТАНОВИТЬ.txt with «$PHRASE»"
	else
		bad "image: КАК УСТАНОВИТЬ.txt missing or without «$PHRASE»"
	fi
	if [ -f "$MNT/Лицензии/THIRD-PARTY.md" ]; then
		ok "image: Лицензии/THIRD-PARTY.md"
	else
		bad "image: Лицензии/THIRD-PARTY.md missing"
	fi
	if hdiutil detach "$MNT" -quiet >/dev/null; then
		ATTACHED=no
		ok "image: detached"
	else
		bad "image: hdiutil detach failed"
	fi
}

# make_image: check the bundles, stage them, and create the image at $DMG.
make_image() {
	local sv cv
	check_app "$CLIENT" "client"
	check_app "$SERVER" "server"
	sv="$(bundle_version "$SERVER")"
	cv="$(bundle_version "$CLIENT")"
	if [ -n "$sv" ] && [ "$sv" = "$cv" ]; then
		ok "bundles: both version $sv"
	else
		bad "bundles: server version '$sv', client version '$cv'"
	fi
	if [ -d "$LICENSES" ]; then ok "licenses: build/dist/TernaraTunnel/Лицензии"; else bad "licenses: build/dist/TernaraTunnel/Лицензии missing"; fi
	if [ -f "$NOTE" ]; then ok "note: packaging/DMG-ru.txt"; else bad "note: packaging/DMG-ru.txt missing"; fi
	if [ "$failed" != 0 ]; then
		echo
		echo "make-dmg: FAILED, no image made"
		exit 1
	fi

	DMG="$BUILD/TernaraTunnel-$sv.dmg"
	STAGE="$(mktemp -d "$BUILD/dmg-stage.XXXXXX")"
	ditto "$CLIENT" "$STAGE/TernaraTunnel.app"
	ditto "$SERVER" "$STAGE/Claude Tunnel Server.app"
	ln -s /Applications "$STAGE/Applications"
	cp "$NOTE" "$STAGE/КАК УСТАНОВИТЬ.txt"
	ditto "$LICENSES" "$STAGE/Лицензии"
	echo "==> hdiutil create $DMG"
	hdiutil create -volname "$VOLNAME" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG" >/dev/null ||
		die "hdiutil create failed"
	rm -rf "$STAGE"
	STAGE=""
}

DMG=""
case "${1:-}" in
"")
	[ $# -eq 0 ] || usage
	make_image
	;;
--verify)
	[ $# -eq 2 ] || usage
	DMG="$2"
	;;
*) usage ;;
esac

verify "$DMG"

echo
if [ -f "$DMG" ]; then
	echo "size:   $(du -h "$DMG" | cut -f1)"
	echo "sha256: $(shasum -a 256 "$DMG")"
fi
if [ "$failed" = 0 ]; then
	echo "make-dmg: all checks passed"
else
	echo "make-dmg: FAILED"
fi
exit "$failed"
