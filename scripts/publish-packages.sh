#!/bin/sh
# Publishes a release's Linux packages to Paddock's apt and dnf repository
# (GitHub Pages, repo yotelohago/paddock-packages). Run on the maintainer's
# Mac after the GitHub release is published:
#
#   scripts/publish-packages.sh v0.3.0-beta.1
#
# It downloads the release's .deb and .rpm files (checked against the
# release's checksums.txt), builds the indexes in a Podman container,
# signs them with the maintainer's GPG key (it never leaves this Mac), and
# commits only the signed indexes and a manifest to the Pages repo; that
# repo's workflow fetches the packages from the release and checks them
# against the manifest before publishing.
#
# Channels: a pre-release (v1.2.3-beta.1) goes to "beta"; a release to
# "stable" and "beta". The newest 3 versions are kept.
#
# Needs: gh (signed in), podman (machine running), gpg with the signing key
# (PADDOCK_REPO_KEY: a fingerprint or user id; default "Paddock package
# signing"). Options: --dry-run (no signing, no push; for testing).
set -eu

REPO=yotelohago/paddock
PAGES=yotelohago/paddock-packages
SITE_URL=${PADDOCK_SITE_URL:-https://yotelohago.github.io/paddock-packages}
KEY=${PADDOCK_REPO_KEY:-Paddock package signing}
CACHE=${PADDOCK_PACKAGES_CACHE:-$HOME/Library/Caches/paddock-packages}
KEEP=3
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "publish-packages: $*" >&2; exit 1; }

VERSION= DRY=0
for a in "$@"; do
	case "$a" in
		--dry-run) DRY=1 ;;
		v[0-9]*) VERSION=$a ;;
		*) die "usage: scripts/publish-packages.sh vX.Y.Z[-pre] [--dry-run]" ;;
	esac
done
[ -n "$VERSION" ] || die "usage: scripts/publish-packages.sh vX.Y.Z[-pre] [--dry-run]"
case "$VERSION" in *[!A-Za-z0-9.+-]*) die "version has unexpected characters" ;; esac
case "$VERSION" in *-*) CHANNELS=beta ;; *) CHANNELS="stable beta" ;; esac

command -v gh >/dev/null || die "needs the GitHub CLI (gh)"
command -v podman >/dev/null || die "needs Podman (brew install podman)"
podman info >/dev/null 2>&1 || die "Podman isn't running: podman machine start"
if [ "$DRY" = 0 ]; then
	command -v gpg >/dev/null || die "needs GnuPG: brew install gnupg pinentry-mac (then create the key: docs/releasing.md)"
	gpg --list-secret-keys "$KEY" >/dev/null 2>&1 || die "no secret key \"$KEY\" in GnuPG (docs/releasing.md: package signing key)"
	draft=$(gh release view "$VERSION" --repo "$REPO" --json isDraft -q .isDraft 2>/dev/null) || die "no $VERSION release in $REPO"
	[ "$draft" = false ] || die "publish the $VERSION release on GitHub first (the repository would point at a draft)"
fi

WORK=$CACHE/site
POOL=$CACHE/pool
mkdir -p "$POOL"
if [ -d "$WORK/.git" ] && git -C "$WORK" remote get-url origin >/dev/null 2>&1; then
	git -C "$WORK" pull --quiet --ff-only || die "can't update $WORK"
elif [ -d "$WORK/.git" ]; then
	: # a dry run's local copy
elif gh repo view "$PAGES" >/dev/null 2>&1; then
	gh repo clone "$PAGES" "$WORK" -- --quiet || die "can't clone $PAGES"
else
	[ "$DRY" = 1 ] || die "create $PAGES first (docs/releasing.md: package repository)"
	mkdir -p "$WORK" && git -C "$WORK" init --quiet
fi
cd "$WORK"
touch manifest.tsv tags.tsv

# 1. The release's packages, checked against its checksums.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
gh release download "$VERSION" --repo "$REPO" -D "$TMP" -p '*.deb' -p '*.rpm' -p checksums.txt || die "can't download $VERSION's packages"
(cd "$TMP" && for f in *.deb *.rpm; do grep "  $f\$" checksums.txt; done > ours.txt && shasum -a 256 -c --quiet ours.txt) \
	|| die "a downloaded package doesn't match the release's checksums.txt"
TAB=$(printf '\t')
grep -v "/releases/download/$VERSION/" manifest.tsv > "$TMP/manifest" || true
for f in "$TMP"/*.deb "$TMP"/*.rpm; do
	n=$(basename "$f")
	sum=$(shasum -a 256 "$f" | cut -d' ' -f1)
	cp "$f" "$POOL/$n"
	printf 'pool/%s\t%s\thttps://github.com/%s/releases/download/%s/%s\n' "$n" "$sum" "$REPO" "$VERSION" "$n" >> "$TMP/manifest"
done
grep -v "^$VERSION$TAB" tags.tsv > "$TMP/tags" || true
printf '%s\t%s\n' "$VERSION" "$CHANNELS" >> "$TMP/tags"

# 2. Keep the newest $KEEP versions (in publishing order).
tail -n "$KEEP" "$TMP/tags" > tags.tsv
: > manifest.tsv
while IFS="$TAB" read -r path sum url; do
	tag=${url#https://github.com/$REPO/releases/download/}; tag=${tag%%/*}
	grep -q "^$tag$TAB" tags.tsv && printf '%s\t%s\t%s\n' "$path" "$sum" "$url" >> manifest.tsv
done < "$TMP/manifest"

# 3. Every kept package in the local pool (re-downloaded if this Mac lacks it).
STAGE=$TMP/stage
mkdir -p "$STAGE/pool" "$STAGE/channels"
while IFS="$TAB" read -r path sum url; do
	n=${path#pool/}
	if [ ! -f "$POOL/$n" ] || [ "$(shasum -a 256 "$POOL/$n" | cut -d' ' -f1)" != "$sum" ]; then
		curl -fsSL --retry 3 -o "$POOL/$n" "$url" || die "can't download $url"
		[ "$(shasum -a 256 "$POOL/$n" | cut -d' ' -f1)" = "$sum" ] || die "$n doesn't match the manifest"
	fi
	cp "$POOL/$n" "$STAGE/pool/$n"
	tag=${url#https://github.com/$REPO/releases/download/}; tag=${tag%%/*}
	for ch in $(grep "^$tag$TAB" tags.tsv | cut -f2); do echo "$path" >> "$STAGE/channels/$ch.list"; done
done < manifest.tsv

# 4. Indexes, built in a container (nothing installed on this Mac).
podman build --quiet -t paddock-pkgrepo "$HERE/packages" >/dev/null || die "can't build the index container"
podman run --rm -e SITE_URL="$SITE_URL" -v "$STAGE:/repo" paddock-pkgrepo >/dev/null || die "building the indexes failed"
rm -rf dists rpm
cp -R "$STAGE/dists" "$STAGE/rpm" .

# 5. Signatures (apt: InRelease and Release.gpg; dnf/zypper: repomd.xml.asc) and the public key.
if [ "$DRY" = 0 ]; then
	for d in dists/*; do
		gpg --batch --yes --local-user "$KEY" --clearsign -o "$d/InRelease" "$d/Release"
		gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$d/Release.gpg" "$d/Release"
	done
	for r in rpm/*/repodata/repomd.xml; do
		gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$r.asc" "$r"
	done
	gpg --armor --export "$KEY" > paddock.asc
	gpg --export "$KEY" > paddock.gpg
fi

# 6. Repo files, the page and the deploy workflow.
for ch in stable beta; do
	cat > "paddock-$ch.repo" <<EOF
[paddock-$ch]
name=Paddock ($ch)
baseurl=$SITE_URL/rpm/$ch
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=$SITE_URL/paddock.asc
EOF
done
sed "s|@SITE_URL@|$SITE_URL|g" "$HERE/packages/index.html" > index.html
mkdir -p .github/workflows
cp "$HERE/packages/site/.github/workflows/deploy.yml" .github/workflows/deploy.yml
cp "$HERE/packages/site/fetch-packages.sh" fetch-packages.sh

echo "packages for $VERSION ($CHANNELS): $(grep -c . manifest.tsv) files in the repository, versions: $(cut -f1 tags.tsv | tr '\n' ' ')"
if [ "$DRY" = 1 ]; then
	echo "dry run: built in $WORK (unsigned); not committed"
	exit 0
fi
git add manifest.tsv tags.tsv dists rpm paddock.asc paddock.gpg paddock-stable.repo paddock-beta.repo index.html \
	.github/workflows/deploy.yml fetch-packages.sh
git commit --quiet -m "Paddock $VERSION ($CHANNELS)"
git push --quiet origin HEAD:main
echo "pushed; GitHub Pages deploys it in a minute or two: $SITE_URL"
