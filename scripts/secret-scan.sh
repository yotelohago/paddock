#!/bin/sh
# Refuses commits and pushes that contain keys, tokens or secret files.
#
#   scripts/secret-scan.sh --staged          what is about to be committed (pre-commit hook)
#   scripts/secret-scan.sh --range REVS…     every commit git rev-list REVS… lists (pre-push hook)
#   scripts/secret-scan.sh --all             every tracked file (CI)
#
# A line that must contain a look-alike (test vectors, documented examples)
# carries the marker "secret-scan:allow". Example values from vendor docs
# (key ids containing EXAMPLE, secrets ending in EXAMPLEKEY) are always allowed.
# Install the hooks once per clone: git config core.hooksPath scripts/githooks
set -eu

# Content patterns (extended regex).
PATTERNS='tskey-[a-z]+-[A-Za-z0-9]{6,}|(^|[^A-Za-z0-9])(AKIA|ASIA)[A-Z0-9]{16}([^A-Za-z0-9]|$)|aws_secret_access_key[[:space:]]*=[[:space:]]*[A-Za-z0-9/+=]{30,}|aws_session_token[[:space:]]*=[[:space:]]*[A-Za-z0-9/+=]{100,}|^[[:space:]]*-----BEGIN ([A-Z]+ )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35}|^[[:space:]]*-----BEGIN PGP PRIVATE KEY BLOCK-----|^PuTTY-User-Key-File'
ALLOW='secret-scan:allow|(AKIA|ASIA)[A-Z0-9]*EXAMPLE|EXAMPLEKEY'
# File names that never belong in git.
BADNAMES='(^|/)(id_rsa|id_ecdsa|id_ed25519|id_dsa)$|authkey|auth-key|(^|/)\.env(\..*)?$|\.(p12|pfx|jks|keystore|keychain|mobileprovision)$|(^|/)credentials(\.json)?$|(^|/)aws-credentials\.json$|(^|/)vault\.json$|(^|/)hub-tls\.key$|\.key$'

report() { echo "secret-scan: $*"; }

check_names() { # file names on stdin
	while IFS= read -r f; do
		[ -n "$f" ] || continue
		if printf '%s\n' "$f" | grep -Eiq "$BADNAMES"; then report "$f: this kind of file must not be committed"; fi
	done
}

check_text() { # label; content on stdin
	hits=$(grep -nE "$PATTERNS" 2>/dev/null | grep -Ev "$ALLOW" || true)
	if [ -n "$hits" ]; then
		# Show where, never the secret itself.
		printf '%s\n' "$hits" | cut -d: -f1 | while IFS= read -r n; do report "$1:$n: looks like a key or token"; done
	fi
}

case "${1:-}" in --staged|--all) ;; --range) [ -n "${2:-}" ] || { echo "usage: $0 --range REVS…" >&2; exit 2; } ;; *) echo "usage: $0 --staged | --range REVS… | --all" >&2; exit 2 ;; esac

scan() {
case "${1:-}" in
--staged)
	git diff --cached --name-only --diff-filter=ACMR | check_names
	git diff --cached --name-only --diff-filter=ACMR | while IFS= read -r f; do
		git show ":$f" 2>/dev/null | check_text "$f"
	done
	;;
--range)
	shift
	# Every file added or changed, and every added line, in each commit.
	for c in $(git rev-list "$@"); do
		git show --format= --name-only --diff-filter=ACMR "$c" | check_names
		git show --format= --unified=0 --no-color "$c" | grep -E '^\+[^+]' | sed 's/^+//' | check_text "commit $(git rev-parse --short "$c")"
	done
	;;
--all)
	git ls-files | check_names
	git ls-files | while IFS= read -r f; do
		[ -f "$f" ] && check_text "$f" < "$f"
	done
	;;
*) echo "usage: $0 --staged | --range REVS… | --all" >&2; return 2 ;;
esac

}

found=$(scan "$@")
if [ -n "$found" ]; then
	printf '%s\n' "$found" >&2
	echo "secret-scan: refused. Remove the secret (and revoke it if it was real), or mark a harmless line with secret-scan:allow." >&2
	exit 1
fi
