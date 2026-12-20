#!/bin/sh
# Builds the site in $1: the signed indexes from this repo plus every package
# in manifest.tsv (pool path, SHA-256, release URL), downloaded from Paddock's
# GitHub releases and checked. Any mismatch fails the deploy.
set -eu
out=${1:?usage: fetch-packages.sh OUTDIR}
rm -rf "$out"
mkdir -p "$out/pool"
cp -R dists rpm "$out/"
cp index.html paddock.asc paddock.gpg paddock-stable.repo paddock-beta.repo "$out/"
touch "$out/.nojekyll"
while IFS="$(printf '\t')" read -r path sum url; do
	case "$path" in pool/*) ;; *) echo "bad path: $path" >&2; exit 1 ;; esac
	case "$path" in *[!A-Za-z0-9._+/~-]*|*..*) echo "bad path: $path" >&2; exit 1 ;; esac
	case "$url" in https://github.com/yotelohago/paddock/releases/download/*) ;; *) echo "bad url: $url" >&2; exit 1 ;; esac
	case "$sum" in *[!0-9a-f]*|"") echo "bad checksum for $path" >&2; exit 1 ;; esac
	curl -fsSL --retry 3 -o "$out/$path" "$url"
	echo "$sum  $out/$path" | sha256sum -c --quiet -
done < manifest.tsv
echo "site ready: $(find "$out/pool" -type f | wc -l | tr -d ' ') packages"
