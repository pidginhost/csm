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

# Read each list in one command. A pipeline would hide a failed reader
# under dash, even when it produced only part of the list.
PKGS=$(awk '
	/^var debianCriticalPackages = / {reading = 1; next}
	reading && /^}/ {done = 1; exit}
	reading {
		sub(/\/\/.*/, "")
		gsub(/[[:space:]]/, "")
		while (match($0, /^"[a-z0-9][a-z0-9+.-]*",/)) {
			printf "%s ", substr($0, 2, RLENGTH-3)
			$0 = substr($0, RLENGTH+1)
		}
		if (length) exit 1
	}
	END {if (!done) exit 1}' internal/checks/system.go)
KNOWN=$(awk -F'"' '
	/^var debianPrivilegedPrograms = / {reading = 1; next}
	reading && /^}/ {done = 1; exit}
	reading && /^[[:space:]]*(\/\/.*)?$/ {next}
	reading && /^[[:space:]]*"([a-z]+:[0-9.]+:)?\/[^"]+": *os\.ModeSet(uid|gid),$/ {
		printf "%s:%s ", $2, ($3 ~ /Setuid/ ? "u" : "g")
		next
	}
	reading {exit 1}
	END {if (!done) exit 1}' internal/checks/pkg_integrity.go)
[ -n "$PKGS" ] && [ -n "$KNOWN" ] || { echo "cannot read the lists from the source" >&2; exit 1; }

status=0
for image in "$@"; do
	docker run --rm -i --network host -e PKGS="$PKGS" -e KNOWN="$KNOWN" "$image" sh -s <<'INNER' || status=1
set -eu
export LC_ALL=C
. /etc/os-release
rel="$ID $VERSION_ID"
stage=index
trap 'echo "$rel: INCOMPLETE $stage" >&2' 0

# Old apt can return success after losing an index. Check both the exit
# status and the untranslated diagnostics, including on the archive retry.
update() {
	apt-get update > /tmp/update 2>&1 || return 1
	awk '/^(E:|Err:|W: (Failed|Some index files|GPG error)|[NW]: Skipping acquire)/ {exit 1}' /tmp/update
}

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
src() { echo "deb [check-valid-until=no] $*" >> /etc/apt/sources.list; }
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
	update || { cat /tmp/update >&2; exit 1; }
elif [ "$ID" = ubuntu ]; then
	for pocket in "" -updates -security; do
		src "http://archive.ubuntu.com/ubuntu $VERSION_CODENAME$pocket main universe"
	done
	if ! update; then
		sed -i "s/archive.ubuntu.com/old-releases.ubuntu.com/" /etc/apt/sources.list
		update || { cat /tmp/update >&2; exit 1; }
	fi
else
	echo "unsupported image: $rel" >&2
	exit 1
fi

stage=inventory
mkdir /debs
chmod 777 /debs
cd /debs
apt-cache madison $PKGS > /tmp/madison
awk -F'|' '
	NF != 3 {exit 1}
	$3 ~ /Sources/ {next}
	{
		gsub(/^ +| +$/, "", $1)
		gsub(/^ +| +$/, "", $2)
		if ($1 !~ /^[a-z0-9][a-z0-9+.-]*$/ || $2 !~ /^[a-zA-Z0-9.+:~-]+$/ || $3 !~ /Packages/) exit 1
		print $1 "=" $2
	}' /tmp/madison > /tmp/versions
sort -u /tmp/versions > /tmp/want
[ -s /tmp/want ]

stage=download
xargs -P 4 -n 1 apt-get download -qq < /tmp/want
want=$(wc -l < /tmp/want)
set -- *.deb
[ -f "$1" ] && [ "$#" -eq "$want" ] || exit 1

for deb do
	stage=$deb
	name=${deb%.deb}
	dpkg-deb -c "$deb" > /tmp/list
	[ -s /tmp/list ]
	awk -v n="$name" '
		NF < 6 {exit 1}
		$1 ~ /^-..[sS]/ {print $6 ":u", n}
		$1 ~ /^-.....[sS]/ {print $6 ":g", n}' /tmp/list >> /tmp/raw

	# A missing postinst is normal. Extract the whole control archive so
	# a corrupt archive cannot look like a package with no postinst.
	ctrl=/tmp/control-$name
	dpkg-deb -e "$deb" "$ctrl"
	awk '/^Package: / {p=$2} /^Version: / {v=$2} END {print p "=" v}' "$ctrl/control" >> /tmp/got
	[ -f "$ctrl/postinst" ] || continue
	awk -v n="$name" '
		/^[[:space:]]*#/ {next}
		{
			while (sub(/\\$/, "")) {
				line = $0
				if ((getline) <= 0) exit 1
				$0 = line $0
			}
		}
		/(chmod|statoverride.*--add|set_perms)/ {
			gsub(/["\047]/, "")
			gsub(/[;|&]/, " & ")
			for (i=1; i<=NF; i++) {
				u = ($i ~ /^0*[4567][0-7][0-7][0-7]$/ || $i ~ /(^|,)(u|ug|gu|a)?[+=][rwxXst]*s/)
				g = ($i ~ /^0*[2367][0-7][0-7][0-7]$/ || $i ~ /(^|,)(g|ug|gu|a)?[+=][rwxXst]*s/)
				if (!u && !g) continue
				if (i == NF) exit 1
				for (j=i+1; j<=NF && $j !~ /^[;|&#<>]/; j++) {
					if (u) print $j ":u", n
					if (g) print $j ":g", n
				}
			}
		}' "$ctrl/postinst" >> /tmp/raw
done
stage=inventory
sort /tmp/got > /tmp/downloaded
[ "$(cat /tmp/want)" = "$(cat /tmp/downloaded)" ]

stage=comparison
sed 's/^\.//; s/^\/usr\//\//' /tmp/raw > /tmp/paths
sort -u /tmp/paths > /tmp/bits
# Every supported release ships privileged programs in its base packages.
[ -s /tmp/bits ]
awk -v known="$KNOWN" -v rel="$rel" -v release="$ID:$VERSION_ID" '
	BEGIN {split(known, k, " "); for (i in k) ok[k[i]] = 1}
	!($1 in ok) && !(release ":" $1 in ok) {print rel ": MISSING", $1, "from", $2}' /tmp/bits > /tmp/missing
cat /tmp/missing
count=$(awk '!seen[$1]++ {n++} END {print n+0}' /tmp/bits)
trap - 0
echo "$rel: complete, $# of $want packages, $count bits"
[ ! -s /tmp/missing ]
INNER
done
exit $status
