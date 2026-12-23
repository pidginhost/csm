#!/bin/sh
# Lists setuid and setgid files that Debian and Ubuntu packages ship but
# debianPrivilegedPrograms does not know. Needs docker and network access.
#
#   scripts/debian-privilege-bits.sh debian:13 ubuntu:26.10
#
# Checks the packages a release came with and its latest updates. Add a release
# to debianPrivilegedReleases only when this reports "complete" and no "MISSING".
set -eu
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || { echo "usage: $0 <image>..." >&2; exit 2; }

PKGS=$(sed -n '/^var debianCriticalPackages/,/^}/p' internal/checks/system.go | grep -o '"[^"]*"' | tr -d '"' | tr '\n' ' ')
KNOWN=$(sed -n '/^var debianPrivilegedPrograms/,/^}/p' internal/checks/pkg_integrity.go |
	awk -F'"' '/os.Mode/ {print $2 ($0 ~ /Setuid/ ? ":u" : ":g")}' | tr '\n' ' ')
[ -n "$PKGS" ] && [ -n "$KNOWN" ] || { echo "cannot read the lists from the source" >&2; exit 1; }

status=0
for image in "$@"; do
	docker run --rm -i --network host -e PKGS="$PKGS" -e KNOWN="$KNOWN" "$image" sh -s <<'INNER' || status=1
. /etc/os-release
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
src() { echo "deb [trusted=yes check-valid-until=no] $*" >> /etc/apt/sources.list; }
if [ "$ID" = debian ]; then
	host=deb.debian.org
	# The archive keeps only the latest point release; the snapshot has the first.
	case $VERSION_ID in
		11) first=20210816T000000Z host=archive.debian.org ;;
		12) first=20230612T000000Z ;;
		13) first=20250811T000000Z ;;
		*) echo "$ID $VERSION_ID: add its release date to this script"; exit 1 ;;
	esac
	src "http://snapshot.debian.org/archive/debian/$first $VERSION_CODENAME main"
	src "http://$host/debian $VERSION_CODENAME main"
	src "http://$host/debian-security $VERSION_CODENAME-security main"
else
	for pocket in "" -updates -security; do
		src "http://archive.ubuntu.com/ubuntu $VERSION_CODENAME$pocket main universe"
	done
	if apt-get update 2>&1 | grep -q '^\(E\|Err\|W: Failed\)'; then
		sed -i "s/archive.ubuntu.com/old-releases.ubuntu.com/" /etc/apt/sources.list
	fi
fi
if apt-get update 2>&1 | grep '^\(E\|Err\|W: Failed\)'; then echo "$ID $VERSION_ID: INCOMPLETE index"; exit 1; fi
mkdir /debs && chmod 777 /debs && cd /debs
apt-cache madison $PKGS 2>/dev/null | awk -F'|' '$3 !~ /Sources/ {gsub(/ /, ""); print $1 "=" $2}' | sort -u > /tmp/want
xargs -P 4 -n 1 apt-get download -qq < /tmp/want > /dev/null 2>&1
want=$(wc -l < /tmp/want); got=$(ls | grep -c '\.deb$')
for deb in *.deb; do
	name=${deb%.deb}
	dpkg-deb -c "$deb" | awk -v n="$name" '$1 ~ /^-..[sS]/ {print $6 ":u", n} $1 ~ /^-.....[sS]/ {print $6 ":g", n}' | sed 's/^\.//'
	dpkg-deb --ctrl-tarfile "$deb" | tar -xO ./postinst 2> /dev/null | grep -E '(chmod|statoverride.*--add|set_perms)' |
		awk -v n="$name" '/[ "](4[0-7][0-7][0-7]|u\+s)/ {print $NF ":u", n} /[ "](2[0-7][0-7][0-7]|g\+s)/ {print $NF ":g", n}'
done | sed 's/^\/usr\//\//' | sort -u > /tmp/bits
awk -v known="$KNOWN" -v rel="$ID $VERSION_ID" '
	BEGIN {split(known, k, " "); for (i in k) ok[k[i]] = 1}
	!($1 in ok) {print rel ": MISSING", $1, "from", $2; bad = 1} END {exit bad}' /tmp/bits; missing=$?
[ "$want" -gt 0 ] && [ "$want" = "$got" ] && state=complete || { state=INCOMPLETE; missing=1; }
echo "$ID $VERSION_ID: $state, $got of $want packages, $(cut -d' ' -f1 /tmp/bits | sort -u | wc -l) bits"
exit "$missing"
INNER
done
exit $status
