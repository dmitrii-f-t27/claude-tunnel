#!/bin/bash
# Check a directory tree for personal identifiers before it is published.
#   scrub-check.sh <dir>          print "file:line: class" for every hit; exit 1 on any hit, 0 when clean
#   scrub-check.sh --self-test    plant one hit of every class in a temp tree and require the check to find it
# Every regular file is read (and its path, from <dir>), except inside .git directories.
# The generic patterns below need no secret. Exact identifiers are kept in a file outside every repository:
# when SCRUB_PRIVATE_PATTERNS names it, each non-empty line is one more pattern:
#   TEXT      an extended regular expression
#   w:TEXT    an extended regular expression matched as a whole word; go.sum is skipped (its base64 hashes
#             hold short tokens)
#   f:TEXT    a fixed string (no regular-expression characters)
#   fw:TEXT   a fixed string matched as a whole word; go.sum is skipped
# A line that grep rejects is reported as an invalid private pattern, never skipped silently, and a grep
# error of any scan (status 2, for example an unreadable file) is reported as a hit.
# A 64-hex word is allowed (hex key class only) when it is the sha256 of a regular file in the tree, such as a
# checksum manifest; a host ID or a node key is never the hash of a file in the tree.
# A hit is reported by class only: no matched text, and never the text of a private pattern.
set -uo pipefail
export LC_ALL=C

# The two fake keys of internal/report/report_test.go (the redaction test).
FAKE_KEY_1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
FAKE_KEY_2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210

usage() {
	echo "usage: $0 <dir> | --self-test" >&2
	exit 2
}

# paths <dir>: every regular file under dir, relative to it, outside .git.
paths() {
	(cd "$1" && find . -name .git -prune -o -type f -print) | sed 's|^\./||'
}

# grep_flags <word> <fixed>: the grep flags of one scan.
grep_flags() {
	local -a f=(-oa)
	if [ "$2" = yes ]; then f+=(-F); else f+=(-E); fi
	[ "$1" = yes ] && f+=(-w)
	printf '%s\n' "${f[@]}"
}

# scan <dir> <class> <word> <skip go.sum> <fixed> <pattern> [exception ...]: one line per file line (or file
# path) where the pattern matches something that is not an exception. word=yes matches whole words only;
# fixed=yes reads the pattern as a fixed string. A grep error (status 2) is a hit, never "no match".
scan() {
	local dir="$1" class="$2" word="$3" skipsum="$4" fixed="$5" re="$6"
	shift 6
	local -a flags=() excl=(--exclude-dir=.git)
	local f p m found rc failed=no
	while IFS= read -r f; do flags+=("$f"); done < <(grep_flags "$word" "$fixed")
	[ "$skipsum" = yes ] && excl+=(--exclude=go.sum)
	grep "${flags[@]}" -e "$re" </dev/null >/dev/null 2>&1
	if [ $? -ge 2 ]; then
		echo "scan-error:0: $class: grep failed"
		return 0
	fi
	found="$(cd "$dir" && grep -rn "${flags[@]}" "${excl[@]}" -e "$re" . 2>/dev/null)"
	rc=$?
	[ "$rc" -ge 2 ] && failed=yes
	{
		[ -n "$found" ] && printf '%s\n' "$found" | sed 's|^\./||'
		while IFS= read -r p; do
			m="$(printf '%s\n' "$p" | grep "${flags[@]}" -e "$re" 2>/dev/null)"
			rc=$?
			[ "$rc" -ge 2 ] && echo "$p:name:"
			[ -n "$m" ] && printf '%s\n' "$m" | while IFS= read -r x; do printf '%s:name:%s\n' "$p" "$x"; done
		done < <(paths "$dir")
	} | EXC="$(printf '%s\n' "$@")" CLASS="$class" awk '
		BEGIN { n = split(ENVIRON["EXC"], e, "\n"); for (i = 1; i <= n; i++) if (e[i] != "") ok[e[i]] = 1 }
		{
			i = index($0, ":"); f = substr($0, 1, i - 1); rest = substr($0, i + 1)
			j = index(rest, ":"); l = substr(rest, 1, j - 1); m = substr(rest, j + 1)
			if (m == "" || !(m in ok)) print f ":" l ": " ENVIRON["CLASS"]
		}'
	if [ "$failed" = yes ]; then
		echo "scan-error:0: $class: grep failed"
	fi
}

# file_hashes <dir>: the sha256 of every regular file under dir, outside .git (the same files as paths).
file_hashes() {
	local p
	paths "$1" | while IFS= read -r p; do
		shasum -a 256 2>/dev/null <"$1/$p" | cut -d' ' -f1
	done
}

# forbidden_names <dir>: files that must never be published, by name.
forbidden_names() {
	local p c
	local -a parts
	paths "$1" | while IFS= read -r p; do
		IFS=/ read -ra parts <<<"$p"
		for c in "${parts[@]}"; do
			case "$c" in
			tailscaled.state | seed.sha256 | forbidden-hosts | server-addr | bridges.json | *.zip | *.dmg | *.app | *.state)
				printf '%s:name: forbidden file name\n' "$p"
				break
				;;
			esac
		done
	done
}

# private <dir>: the patterns of the file named by SCRUB_PRIVATE_PATTERNS.
private() {
	local file="${SCRUB_PRIVATE_PATTERNS:-}" n=0 line
	[ -n "$file" ] || return 0
	if [ ! -r "$file" ]; then
		echo "SCRUB_PRIVATE_PATTERNS:0: private pattern file not readable"
		return 0
	fi
	local word fixed pat
	while IFS= read -r line || [ -n "$line" ]; do
		n=$((n + 1))
		line="${line%$'\r'}"
		[ -n "$line" ] || continue
		word=no fixed=no pat="$line"
		case "$line" in
		fw:*) word=yes fixed=yes pat="${line#fw:}" ;;
		f:*) fixed=yes pat="${line#f:}" ;;
		w:*) word=yes pat="${line#w:}" ;;
		esac
		# A whole-word pattern skips go.sum; an empty or rejected pattern is a hit, and is not scanned.
		if [ -z "$pat" ] || ! valid_pattern "$word" "$fixed" "$pat"; then
			echo "SCRUB_PRIVATE_PATTERNS:$n: invalid private pattern"
			continue
		fi
		scan "$1" "private pattern $n" "$word" "$word" "$fixed" "$pat"
	done <"$file"
}

# valid_pattern <word> <fixed> <pattern>: false when grep rejects the pattern (status 2).
valid_pattern() {
	local -a flags=()
	local f
	while IFS= read -r f; do flags+=("$f"); done < <(grep_flags "$1" "$2")
	grep "${flags[@]}" -e "$3" </dev/null >/dev/null 2>&1
	[ $? -lt 2 ]
}

# check <dir>: print every hit; return 1 on any.
check() {
	local dir="$1" out h
	local -a hashes=()
	while IFS= read -r h; do hashes+=("$h"); done < <(file_hashes "$dir")
	out="$(
		scan "$dir" "home path" no no no '/Users/[A-Za-z0-9._-]+/' /Users/x/ /Users/alice/
		scan "$dir" "volume path" no no no '/Volumes/[A-Za-z0-9._-]+' /Volumes/Disk
		scan "$dir" "tailnet name" no no no '[A-Za-z0-9-]+\.ts\.net' example.ts.net
		scan "$dir" "e-mail" no no no '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
		scan "$dir" "tailnet address" no no no '100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+' \
			100.64.0.0 100.64.0.1 100.64.0.2 100.64.0.9 100.127.255.254 100.101.102.103
		scan "$dir" "hex key" no no no '[0-9a-f]{64}' "$FAKE_KEY_1" "$FAKE_KEY_2" ${hashes[@]+"${hashes[@]}"}
		forbidden_names "$dir"
		private "$dir"
	)"
	if [ -n "$out" ]; then
		printf '%s\n' "$out" | sort -u
		return 1
	fi
	return 0
}

TMP=""
self_test() {
	local tmp out fail=0 class
	TMP="$(mktemp -d)"
	trap 'rm -rf "$TMP"' EXIT
	tmp="$TMP"
	mkdir -p "$tmp/clean" "$tmp/dirty/sub" "$tmp/private"

	# The planted values are built here at run time, so this script itself stays clean.
	local u=Users v=Volumes t=ts at=@ hex="" i
	for i in $(seq 32); do hex="${hex}ab"; done
	printf 'ok: /%s/x/ /%s/alice/ /%s/Disk/x example.%s.net 100.64.0.1 100.101.102.103 %s\n' \
		"$u" "$u" "$v" "$t" "$FAKE_KEY_1" >"$tmp/clean/ok.txt"
	# A checksum line: the real sha256 of a sibling file is not a key.
	printf '%s  ok.txt\n' "$(shasum -a 256 <"$tmp/clean/ok.txt" | cut -d' ' -f1)" >"$tmp/clean/sums.txt"
	cp "$tmp/clean/ok.txt" "$tmp/clean/sums.txt" "$tmp/dirty/"
	printf 'home /%s/bob/Documents\n' "$u" >"$tmp/dirty/a.txt"
	printf 'disk /%s/Data/x\n' "$v" >"$tmp/dirty/b.txt"
	printf 'mail bob%sexample.org\n' "$at" >"$tmp/dirty/c.txt"
	printf 'node 100.%s.3.4\n' 100 >"$tmp/dirty/d.txt"
	printf 'key %s\n' "$hex" >"$tmp/dirty/e.txt"
	: >"$tmp/dirty/sub/tailscaled.state"
	# The tailnet name is only in a file name, so the class proves that names are read.
	: >"$tmp/dirty/sub/tailx1.$t.net.txt"

	out="$(SCRUB_PRIVATE_PATTERNS='' check "$tmp/dirty")"
	if [ $? -ne 1 ]; then
		echo "self-test: the dirty tree passed" >&2
		fail=1
	fi
	for class in "home path" "volume path" "tailnet name" "e-mail" "tailnet address" "hex key" "forbidden file name"; do
		if ! printf '%s\n' "$out" | grep -q ": $class\$"; then
			echo "self-test: class not found: $class" >&2
			fail=1
		fi
	done
	if printf '%s\n' "$out" | grep -qE '^(ok|sums)\.txt:'; then
		echo "self-test: an allowed value was reported:" >&2
		printf '%s\n' "$out" | grep -E '^(ok|sums)\.txt:' >&2
		fail=1
	fi
	# The planted 64-hex word is the hash of no file, so it is still a key.
	if ! printf '%s\n' "$out" | grep -qx 'e.txt:1: hex key'; then
		echo "self-test: the planted hex word that is no file hash was not reported" >&2
		fail=1
	fi
	if ! SCRUB_PRIVATE_PATTERNS='' check "$tmp/clean" >/dev/null; then
		echo "self-test: the clean tree failed" >&2
		fail=1
	fi

	# Private patterns: an ERE and a whole word; go.sum is skipped for the word; no pattern text is printed.
	printf 'Zebra[0-9]+\nw:QX9\n' >"$tmp/patterns"
	printf 'see Zebra42\n' >"$tmp/private/a.txt"
	printf 'QX9 here\n' >"$tmp/private/b.txt"
	printf 'QX9abc is not the word\n' >"$tmp/private/c.txt"
	printf 'h1:QX9 go.sum\n' >"$tmp/private/go.sum"
	out="$(SCRUB_PRIVATE_PATTERNS="$tmp/patterns" check "$tmp/private")"
	if [ $? -ne 1 ] || [ "$out" != "$(printf 'a.txt:1: private pattern 1\nb.txt:1: private pattern 2')" ]; then
		echo "self-test: private patterns: got:" >&2
		printf '%s\n' "$out" >&2
		fail=1
	fi
	if ! SCRUB_PRIVATE_PATTERNS="$tmp/patterns" check "$tmp/clean" >/dev/null; then
		echo "self-test: the clean tree failed with private patterns" >&2
		fail=1
	fi
	out="$(SCRUB_PRIVATE_PATTERNS="$tmp/missing" check "$tmp/clean")"
	if [ $? -ne 1 ]; then
		echo "self-test: an unreadable private pattern file passed" >&2
		fail=1
	fi

	# An invalid private pattern is a hit, and its text is not printed.
	printf '(\n' >"$tmp/invalid"
	out="$(SCRUB_PRIVATE_PATTERNS="$tmp/invalid" check "$tmp/clean")"
	if [ $? -ne 1 ] || ! printf '%s\n' "$out" | grep -q 'invalid private pattern' || printf '%s\n' "$out" | grep -qF '('; then
		echo "self-test: invalid private pattern: got:" >&2
		printf '%s\n' "$out" >&2
		fail=1
	fi

	# Fixed strings: f: matches only the literal text, fw: a literal whole word (go.sum skipped).
	mkdir -p "$tmp/fixed"
	printf 'f:a.b(c\nfw:Q.9\n' >"$tmp/fixedpatterns"
	printf 'see a.b(c here\n' >"$tmp/fixed/x.txt"
	printf 'aXb(c is no literal match\n' >"$tmp/fixed/y.txt"
	printf 'Q.9 here\n' >"$tmp/fixed/z.txt"
	printf 'Q.9x is not the word\n' >"$tmp/fixed/w.txt"
	printf 'h1:Q.9 go.sum\n' >"$tmp/fixed/go.sum"
	out="$(SCRUB_PRIVATE_PATTERNS="$tmp/fixedpatterns" check "$tmp/fixed")"
	if [ $? -ne 1 ] || [ "$out" != "$(printf 'x.txt:1: private pattern 1\nz.txt:1: private pattern 2')" ]; then
		echo "self-test: fixed-string patterns: got:" >&2
		printf '%s\n' "$out" >&2
		fail=1
	fi

	# A grep error in a scan (here an unreadable file) is a hit, not "no match".
	mkdir -p "$tmp/unreadable"
	printf 'hidden\n' >"$tmp/unreadable/x.txt"
	chmod 000 "$tmp/unreadable/x.txt"
	if [ ! -r "$tmp/unreadable/x.txt" ]; then
		out="$(SCRUB_PRIVATE_PATTERNS='' check "$tmp/unreadable")"
		if [ $? -ne 1 ] || ! printf '%s\n' "$out" | grep -q 'grep failed'; then
			echo "self-test: a grep error passed as clean: got:" >&2
			printf '%s\n' "$out" >&2
			fail=1
		fi
	fi
	chmod 600 "$tmp/unreadable/x.txt"

	if [ "$fail" = 0 ]; then
		echo "scrub-check: self-test OK"
	fi
	return "$fail"
}

case "${1:-}" in
--self-test)
	[ $# -eq 1 ] || usage
	self_test
	exit $?
	;;
"" | -*) usage ;;
esac
[ $# -eq 1 ] || usage
[ -d "$1" ] || {
	echo "scrub-check.sh: not a directory: $1" >&2
	exit 2
}
if check "$1"; then
	echo "scrub-check: clean"
	exit 0
fi
echo "scrub-check: FAILED" >&2
exit 1
