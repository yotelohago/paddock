#!/bin/sh
# Runs in the container: /repo holds pool/*.deb, pool/*.rpm and
# channels/<channel>.list (one pool path per line). Writes, per channel,
# dists/<channel>/ (apt) and rpm/<channel>/repodata (dnf, yum, zypper).
# $SITE_URL: the public base URL (rpm metadata points at ../../pool by it).
set -eu
cd /repo
: "${SITE_URL:?}"
ARCHES="amd64 arm64 armhf"
apt-ftparchive packages pool > /tmp/all-packages 2>/dev/null
for list in channels/*.list; do
	ch=$(basename "$list" .list)
	# apt: the channel's stanzas, by Filename.
	rm -rf "dists/$ch"
	for arch in $ARCHES; do
		d="dists/$ch/main/binary-$arch"
		mkdir -p "$d"
		awk -v list="$list" -v arch="$arch" '
			BEGIN { while ((getline l < list) > 0) want[l] = 1; RS = ""; ORS = "\n\n" }
			{ keep = 0; a = ""
			  n = split($0, ls, "\n")
			  for (i = 1; i <= n; i++) {
			    if (ls[i] ~ /^Filename: /) { f = substr(ls[i], 11); if (f in want) keep = 1 }
			    if (ls[i] ~ /^Architecture: /) a = substr(ls[i], 15)
			  }
			  if (keep && (a == arch || a == "all")) print }' /tmp/all-packages > "$d/Packages"
		gzip -9nkf "$d/Packages"
	done
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=Paddock -o APT::FTPArchive::Release::Label=Paddock \
		-o APT::FTPArchive::Release::Suite="$ch" -o APT::FTPArchive::Release::Codename="$ch" \
		-o APT::FTPArchive::Release::Architectures="$ARCHES" -o APT::FTPArchive::Release::Components=main \
		-o APT::FTPArchive::Release::Description="Paddock $ch" \
		release "dists/$ch" > /tmp/Release
	mv /tmp/Release "dists/$ch/Release"
	# rpm: the channel's packages, located by absolute URL (xml:base).
	rm -rf "rpm/$ch"
	mkdir -p "rpm/$ch"
	grep '\.rpm$' "$list" > /tmp/rpms || true
	if [ -s /tmp/rpms ]; then
		createrepo_c --quiet --no-database --simple-md-filenames --general-compress-type=gz --baseurl "$SITE_URL/" \
			--pkglist /tmp/rpms --outputdir "rpm/$ch" . >/dev/null
	fi
done
echo "indexes built"
