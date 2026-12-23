#!/bin/sh
# Offline tests for download.sh: a stub curl serves a fake release from disk.
# Usage: ci/test-download.sh [shell]
set -eu

sh=${1:-sh}
script=$(cd "$(dirname "$0")/.." && pwd)/download.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export WWW="$work/www" TMPDIR="$work/tmp"
mkdir -p "$WWW" "$TMPDIR" "$work/stub" "$work/pkg"

# The stub maps .../<program>/releases/... to $WWW/<file name>, logs the URL, and
# fails like "curl -f" when the file is absent.
cat >"$work/stub/curl" <<'EOF'
#!/bin/sh
while [ $# -gt 1 ]; do
	[ "$1" != -o ] || out=$2
	shift
done
echo "$1" >>"$WWW/log"
cp "$WWW/${1##*/}" "$out" 2>/dev/null || exit 22
EOF
chmod +x "$work/stub/curl"
PATH=$work/stub:$PATH

# release <program> <os> <arch>: add one archive to the fake 9.8.7 release.
release() {
	echo "$1 $2 $3" >"$work/pkg/$1"
	tar -czf "$WWW/$1_9.8.7_$2_$3.tar.gz" -C "$work/pkg" "$1"
	(cd "$WWW" && sha256sum "$1_9.8.7_$2_$3.tar.gz" >>checksums.txt)
}
release gozer linux amd64
release gozer freebsd amd64
release gdcc freebsd arm64
release gyzor openbsd arm64

fail() {
	echo "FAIL: $*" >&2
	cat "$work/out" >&2
	exit 1
}
# expect <exit status> <output text> <download.sh arguments...>
expect() {
	status=$1 text=$2
	shift 2
	rc=0
	"$sh" "$script" "$@" >"$work/out" 2>&1 || rc=$?
	[ "$rc" -eq "$status" ] || fail "[$*] exit $rc, want $status"
	grep -qF -- "$text" "$work/out" || fail "[$*] output lacks: $text"
	[ -z "$(ls -A "$TMPDIR")" ] || fail "[$*] left temporary files"
}

bin="$work/my bin"
mkdir "$bin"
expect 0 "gozer 9.8.7 (freebsd/amd64)" freebsd amd64 "$bin"
[ "$(cat "$bin/gozer")" = "gozer freebsd amd64" ] || fail "wrong binary"
[ -x "$bin/gozer" ] || fail "not executable"
grep -qx 'https://github.com/myguard-labs/gozer/releases/download/v9.8.7/gozer_9.8.7_freebsd_amd64.tar.gz' \
	"$WWW/log" || fail "archive not fetched by version"
expect 0 "gdcc 9.8.7 (freebsd/arm64)" freebsd arm64 "$bin" gdcc
expect 0 "gyzor 9.8.7 (openbsd/arm64)" openbsd arm64 "$bin" gyzor

# sha256sum separates with two blanks; a tab is as good.
sed 's/  /\t/' "$WWW/checksums.txt" >"$work/tabs" && mv "$work/tabs" "$WWW/checksums.txt"
expect 0 "gozer 9.8.7 (freebsd/amd64)" freebsd amd64 "$bin"

expect 2 usage:
expect 2 usage: freebsd amd64
expect 2 usage: windows amd64 "$bin"
expect 2 usage: freebsd sparc "$bin"
expect 2 usage: freebsd amd64 "$bin" other
expect 1 "not a directory" freebsd amd64 "$work/missing"
expect 1 "no linux/arm64 binary" linux arm64 "$bin"

# A symlink planted at a guessable staging name must not redirect the write. exec
# keeps the PID, so the link matches a PID-based name.
echo untouched >"$work/victim"
"$sh" -c 'ln -s "$1" "$3/.gozer.$$" && exec "$0" "$2" freebsd amd64 "$3"' \
	"$sh" "$work/victim" "$script" "$bin" >"$work/out" 2>&1 || fail "symlink case exited non-zero"
[ "$(cat "$work/victim")" = untouched ] || fail "wrote through a planted symlink"
find "$bin" -type l -exec rm {} +

# A valid archive with other content must fail and leave the installed binary alone.
echo tampered >"$work/pkg/gozer"
tar -czf "$WWW/gozer_9.8.7_linux_amd64.tar.gz" -C "$work/pkg" gozer
expect 1 "checksum mismatch" linux amd64 "$bin"
[ "$(cat "$bin/gozer")" = "gozer freebsd amd64" ] || fail "mismatch replaced the binary"
rm "$WWW/gozer_9.8.7_linux_amd64.tar.gz"
expect 1 "download failed" linux amd64 "$bin"
rm "$WWW/checksums.txt"
expect 1 "download failed" linux amd64 "$bin"
[ "$(find "$bin" -type f | wc -l)" -eq 3 ] || fail "leftovers in destination"

echo "download.sh tests passed ($sh)"
