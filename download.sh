#!/bin/sh
# Download the latest released binary of gozer (or gazor, gyzor, gdcc), check it
# against the release's checksums.txt, and place it in a directory.
#
#   sh download.sh <os> <arch> <directory> [program]
#   sh download.sh freebsd amd64 /usr/local/bin
#
# Needs only a POSIX shell, tar, one of curl/fetch/wget/OpenBSD ftp, and one of
# sha256sum/sha256/shasum. Nothing is installed unless the checksum matches.
set -eu

usage() {
	cat >&2 <<'EOF'
usage: sh download.sh <os> <arch> <directory> [program]

  os         linux | freebsd | openbsd
  arch       amd64 | arm64
  directory  existing directory to put the binary in
  program    gozer (default) | gazor | gyzor | gdcc

example: sh download.sh freebsd amd64 /usr/local/bin
EOF
	exit 2
}

die() {
	echo "download.sh: $*" >&2
	exit 1
}

have() {
	command -v "$1" >/dev/null 2>&1
}

# get <url> <file>
get() {
	if have curl; then
		curl -fsSL --proto '=https' --retry 3 -o "$2" "$1"
	elif have fetch; then
		fetch -q -o "$2" "$1"
	elif have wget; then
		wget -q -O "$2" "$1"
	elif [ "$(uname -s)" = OpenBSD ]; then
		# Only OpenBSD's ftp is known to speak HTTPS.
		ftp -V -o "$2" "$1"
	else
		die "need curl, fetch or wget"
	fi || die "download failed: $1"
}

# sha256_of <file>
sha256_of() {
	if have sha256sum; then
		sha256sum <"$1" | cut -d ' ' -f 1
	elif have sha256; then
		sha256 -q "$1"
	elif have shasum; then
		shasum -a 256 <"$1" | cut -d ' ' -f 1
	else
		die "need sha256sum, sha256 or shasum"
	fi
}

[ $# -eq 3 ] || [ $# -eq 4 ] || usage
os=$1
arch=$2
dest=$3
program=${4:-gozer}

case $os in linux | freebsd | openbsd) ;; *) usage ;; esac
case $arch in amd64 | arm64) ;; *) usage ;; esac
case $program in gozer | gazor | gyzor | gdcc) ;; *) usage ;; esac
[ -d "$dest" ] || die "not a directory: $dest"
[ -w "$dest" ] || die "directory is not writable: $dest"
# A leading "-" would be read as an option by the commands below.
case $dest in -*) dest=./$dest ;; esac
[ ! -d "$dest/$program" ] || die "is a directory: $dest/$program"

releases=https://github.com/myguard-labs/$program/releases
tmp=$(mktemp -d "${TMPDIR:-/tmp}/download.XXXXXX")
staged=
trap 'rm -rf "$tmp"; [ -z "$staged" ] || rm -f "$staged"' EXIT
trap 'exit 1' HUP INT TERM

# checksums.txt names every archive of the latest release, version included.
get "$releases/latest/download/checksums.txt" "$tmp/checksums.txt"
entry=$(awk -v p="${program}_" -v s="_${os}_${arch}.tar.gz" '
	NF == 2 && index($2, p) == 1 && length($2) > length(p s) &&
	substr($2, length($2) - length(s) + 1) == s { print $1 " " $2; exit }
' "$tmp/checksums.txt")
[ -n "$entry" ] || die "the latest $program release has no $os/$arch binary"
want=${entry%% *}
archive=${entry##* }
version=${archive#"${program}_"}
version=${version%"_${os}_${arch}.tar.gz"}
case $version in *[!0-9A-Za-z.+-]*) die "unexpected version in checksums.txt: $version" ;; esac

# Fetch by version, so a release published meanwhile cannot mix two versions.
get "$releases/download/v$version/$archive" "$tmp/archive.tar.gz"
got=$(sha256_of "$tmp/archive.tar.gz")
[ "$got" = "$want" ] || die "checksum mismatch for $archive
  expected $want
  got      $got"

tar -xzf "$tmp/archive.tar.gz" -C "$tmp" "$program"
# Rename into place, so a running or existing binary is never half-written. mktemp
# creates the file itself, so nobody can plant a symlink at its name first.
staged=$(mktemp "$dest/.$program.XXXXXX")
cp "$tmp/$program" "$staged"
chmod 755 "$staged"
mv -f "$staged" "$dest/$program"
staged=

echo "$program $version ($os/$arch) installed as $dest/$program, checksum OK"
