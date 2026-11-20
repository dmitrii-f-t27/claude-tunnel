#!/bin/bash
# Regenerate the C that Claude Tunnel compiles from the t27 specs, and run every spec's own tests.
#   T27C=/path/to/t27c bash scripts/gen-rules.sh           write internal/rules/<spec>.h and SPECS.sha256
#   T27C=/path/to/t27c bash scripts/gen-rules.sh --check   regenerate into a temp dir and compare; change nothing
# Without T27C, t27c is taken from PATH. specs/T27C_PIN names the t27c the committed C was generated with.
# The generated C is committed, so building and testing the app needs only Go and a C compiler, never t27c.
# internal/rules/<spec>.h is the full output of t27c gen-c (constants, bodies and tests); internal/rules/rules.go
# includes the headers in its cgo preamble. SPECS.sha256 holds the sha256 of every spec and every header; the Go
# test TestManifest checks it without t27c.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPECS="$ROOT/specs"
OUT="$ROOT/internal/rules"
CC="${CC:-cc}"

check=no
case "${1:-}" in
"") ;;
--check) check=yes ;;
*)
	echo "usage: $0 [--check]" >&2
	exit 2
	;;
esac

T27C="${T27C:-$(command -v t27c || true)}"
if [ -z "$T27C" ] || [ ! -x "$T27C" ]; then
	echo "gen-rules.sh: t27c not found: set T27C or put t27c on PATH" >&2
	exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

die() {
	echo "gen-rules.sh: $*" >&2
	exit 1
}

sha() { shasum -a 256 <"$1" | cut -d' ' -f1; }

# Guards over the whole tree: the parser must consume every spec completely (a silently dropped tail loses
# functions or tests), and every call must match its callee's signature.
"$T27C" parse-complete --specs-dir "$SPECS" >"$WORK/parse.txt"
for field in "parse but TRUNCATE" "parse but DISCARD" "do not parse"; do
	grep -Eq "^ *$field +0( |\$)" "$WORK/parse.txt" || {
		cat "$WORK/parse.txt" >&2
		die "parse-complete: $field"
	}
done
"$T27C" check-calls --specs-dir "$SPECS" >"$WORK/calls.txt"
grep -Eq "^ *TOTAL +0\$" "$WORK/calls.txt" || {
	cat "$WORK/calls.txt" >&2
	die "check-calls: call sites do not match"
}

names=()
total=0
for spec in "$SPECS"/*.t27; do
	[ -f "$spec" ] || die "no specs in specs/"
	name="$(basename "$spec" .t27)"
	names+=("$name")
	if ! "$T27C" check "$spec" >"$WORK/$name.check" 2>&1; then
		cat "$WORK/$name.check" >&2
		die "$name: t27c check failed"
	fi
	# Typecheck warnings do not stop the run, but are shown.
	sed -n "s/^ *- warning: /  $name warning: /p" "$WORK/$name.check"
	"$T27C" gen-c "$spec" >"$WORK/$name.h"
	cp "$WORK/$name.h" "$WORK/$name-test.c"
	"$CC" -std=c11 -Wall -Wshorten-64-to-32 -Wno-parentheses-equality -Werror -DT27_TEST_MAIN \
		"$WORK/$name-test.c" -o "$WORK/$name-test"
	result="$("$WORK/$name-test")" || die "$name: spec tests failed: $result"
	ran="${result#All }"
	ran="${ran%% tests passed.*}"
	written="$(grep -c '^test ' "$spec" || true)"
	[ "$ran" = "$written" ] || die "$name: $ran tests ran, $written written"
	echo "$name: $ran tests passed"
	total=$((total + ran))
done

# The manifest: every spec, then every header, with paths from the repository root.
{
	for name in "${names[@]}"; do
		printf '%s  specs/%s.t27\n' "$(sha "$SPECS/$name.t27")" "$name"
	done
	for name in "${names[@]}"; do
		printf '%s  internal/rules/%s.h\n' "$(sha "$WORK/$name.h")" "$name"
	done
} >"$WORK/SPECS.sha256"

if [ "$check" = yes ]; then
	stale=0
	for name in "${names[@]}"; do
		cmp -s "$WORK/$name.h" "$OUT/$name.h" || {
			echo "gen-rules.sh: internal/rules/$name.h is not the output of specs/$name.t27" >&2
			stale=1
		}
	done
	cmp -s "$WORK/SPECS.sha256" "$OUT/SPECS.sha256" || {
		echo "gen-rules.sh: internal/rules/SPECS.sha256 differs" >&2
		stale=1
	}
	for h in "$OUT"/*.h; do
		[ -f "$h" ] || continue
		[ -f "$SPECS/$(basename "$h" .h).t27" ] || {
			echo "gen-rules.sh: internal/rules/$(basename "$h") has no spec" >&2
			stale=1
		}
	done
	[ "$stale" = 0 ] || die "the generated C is out of date: run scripts/gen-rules.sh"
	echo "${#names[@]} specs, $total tests passed; internal/rules is up to date"
	exit 0
fi

# Copy a file only when its content changed, so builds see no new timestamps.
mkdir -p "$OUT"
for name in "${names[@]}"; do
	cmp -s "$WORK/$name.h" "$OUT/$name.h" || cp "$WORK/$name.h" "$OUT/$name.h"
done
cmp -s "$WORK/SPECS.sha256" "$OUT/SPECS.sha256" || cp "$WORK/SPECS.sha256" "$OUT/SPECS.sha256"
echo "${#names[@]} specs, $total tests passed; generated into internal/rules"
