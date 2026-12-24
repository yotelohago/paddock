#!/usr/bin/env bash
# Refuses commits and pushes that contain keys, tokens, secret files or compiled binaries.
#
#   scripts/secret-scan.sh --staged          what is about to be committed (pre-commit hook)
#   scripts/secret-scan.sh --range REVS...   every commit `git rev-list REVS...` lists (pre-push hook, CI)
#   scripts/secret-scan.sh --all             every tracked file, as it is in the work tree (CI)
#
# Exit status: 0 clean; 1 refused (where, never the secret itself, on stderr);
# 2 usage or git error. It fails closed: if git can't list or read something,
# the scan stops with status 2 instead of passing.
#
# What it refuses:
#   - keys and tokens: AWS (also AWS_SECRET_ACCESS_KEY= / YAML / JSON / XML forms),
#     GitHub, Slack, OpenAI (sk-, sk-proj-, sk-svcacct-), Anthropic, xAI, Google,
#     Tailscale, Telegram bot tokens, Slack/Teams/Discord webhook URLs, Paddock
#     tokens (at_ et_ ad_ mt_ nt_, 12 hex, ".", 43 base64url), and PEM, PGP and
#     PuTTY private keys anywhere on a line;
#   - file names: private keys, key stores, .env files, credentials, and hub data
#     (*.db, hub-tls.*, hub-identity.json, hub-settings.json, tailscale/, acme/);
#   - compiled executables (Mach-O, ELF, PE). Every file, binary or not, is also
#     scanned as text. File names are read NUL-delimited, so none is skipped.
# --staged and --all scan whole files. --range scans, for each commit, every file it
# adds or changes (for a merge: every file its resolution changed, so lines written
# while resolving conflicts are scanned too) and its message.
#
# A line that must contain a look-alike (test vectors, documented examples) carries
# the marker "secret-scan:allow". Example values never match: AWS key ids containing
# EXAMPLE, secrets ending in EXAMPLEKEY, Paddock tokens with the id 0123456789ab or a
# secret starting with EXAMPLE.
#
# Public repositories. With a file "secret-scan.public" next to this script, it also
# refuses what would identify the maintainers or their machines:
#   - anything on the local deny list: personal names, user names, home paths, host
#     names, private repository names, real addresses; one per line (# comments),
#     matched case-insensitively as whole words in file contents, file names,
#     commit messages and decoded certificates (secret-scan:allow doesn't apply).
#     The list is never committed: it's read from $SECRET_SCAN_DENY or, by default,
#     .git/info/secret-scan-deny (shared by every worktree of the clone). Without it
#     these checks are skipped, with a notice;
#   - routable addresses outside the documentation ranges: any public IPv4 address
#     but 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, and any global IPv6
#     address outside 2001:db8::/32. Private, CGNAT (Tailscale) and loopback
#     addresses are only caught when the deny list names them. Addresses listed in
#     secret-scan.public (one per line) are allowed;
#   - certificates naming real hosts: every PEM certificate (and DER *.crt, *.cer,
#     *.der) is decoded with openssl, when it's installed; its SANs (and a host-name
#     CN) may only name localhost, *.example, *.test, *.invalid, *.localhost or
#     example.com/.net/.org, and documentation or loopback addresses.
#
# Install the hooks once per clone: git config core.hooksPath scripts/githooks
# Tests: scripts/secret-scan-test.sh
set -euo pipefail
export LC_ALL=C

usage() { echo "usage: $0 --staged | --range REVS... | --all" >&2; exit 2; }
die() { echo "secret-scan: $*; refusing (fail closed)" >&2; exit 2; }

case "${1:-}" in
--staged | --all) [ $# -eq 1 ] || usage ;;
--range) [ $# -ge 2 ] || usage ;;
*) usage ;;
esac

here=$(cd "$(dirname "$0")" && pwd) || die "can't find the script's directory"
top=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a git work tree"
cd "$top" || die "can't enter $top"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/secret-scan.XXXXXX") || die "mktemp failed"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/blobs"
: > "$tmp/found"
: > "$tmp/list"  # files to scan, one per line: work-tree paths (./…) or $tmp/blobs/N
: > "$tmp/names" # file names to check, one per line
LABELS=()        # $tmp/blobs/N -> what to call it in reports
NAMEP=()         # line N+1 of names -> report prefix (the commit)
SEEN=" "         # blobs already listed

# Content patterns (extended regex), case-sensitive.
PATTERNS='tskey-[a-z]+-[A-Za-z0-9]{6,}'
PATTERNS+='|(^|[^A-Za-z0-9])(AKIA|ASIA)[A-Z0-9]{16}([^A-Za-z0-9]|$)'
PATTERNS+='|-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----|PuTTY-User-Key-File-[0-9]'
PATTERNS+='|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'
PATTERNS+='|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,}'
PATTERNS+='|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}'
PATTERNS+='|xai-[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35}'
PATTERNS+='|hooks\.slack\.com/(services|workflows|triggers)/[A-Za-z0-9_/-]{20,}'
PATTERNS+='|webhook\.office\.com/webhookb2/[A-Za-z0-9@/._-]{20,}'
PATTERNS+='|(logic\.azure\.com|api\.powerplatform\.com)[^[:space:]]*/workflows/[^[:space:]]*sig=[A-Za-z0-9_%-]{20,}'
PATTERNS+='|discord(app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}'
PATTERNS+='|(^|[^0-9A-Za-z_]|bot)[0-9]{8,10}:[A-Za-z0-9_-]{35}([^A-Za-z0-9_-]|$)'
PATTERNS+='|(^|[^A-Za-z0-9])(at|et|ad|mt|nt)_[0-9a-f]{12}\.[A-Za-z0-9_-]{43}([^A-Za-z0-9_-]|$)'
# Case-insensitive: AWS secrets and session tokens assigned in any syntax
# (AWS_SECRET_ACCESS_KEY=…, aws_secret_access_key: …, "SecretAccessKey": "…", <SecretAccessKey>…).
Q="[\"'>]?[[:space:]]*[:=]?[[:space:]]*[\"']?"
IPATTERNS="(^|[^a-z0-9])secret_?access_?key$Q[a-z0-9/+=]{30,}"
IPATTERNS+="|(^|[^a-z0-9])(session|security)[_-]?token$Q[a-z0-9/+=]{100,}"
# A match containing one of these documented example values isn't a finding.
EXAMPLES='(AKIA|ASIA)[A-Z0-9]*EXAMPLE|EXAMPLEKEY|(at|et|ad|mt|nt)_0123456789ab\.|(at|et|ad|mt|nt)_[0-9a-f]{12}\.EXAMPLE'
ALLOW='secret-scan:allow'
PEMCERT='^[[:space:]]*-----BEGIN CERTIFICATE-----[[:space:]]*$' # a certificate block (not a mention)
# File names that never belong in git (case-insensitive).
BADNAMES='(^|/)(id_rsa|id_ecdsa|id_ed25519|id_dsa)$|authkey|auth-key|(^|/)\.env(\..*)?$'
BADNAMES+='|\.(p12|pfx|jks|keystore|keychain|mobileprovision|key)$|(^|/)credentials(\.json)?$'
BADNAMES+='|(^|/)aws-credentials\.json$|(^|/)vault\.json$|\.db(-wal|-shm|-journal)?$'
BADNAMES+='|(^|/)hub-tls\.(key|crt)$|(^|/)hub-identity\.json$|(^|/)hub-settings\.json$|(^|/)(tailscale|acme)/'

report() { printf 'secret-scan: %s\n' "$*" >> "$tmp/found"; }
notice() { echo "secret-scan: note: $*" >&2; }

# grep for filters: "no match" (status 1) is fine, an error (status 2) stops the scan.
g() {
	local s=0
	grep "$@" || s=$?
	[ "$s" -le 1 ] || die "grep failed"
}
# grep for conditions: status 0 on a match, 1 without; an error stops the scan.
# Never in a pipeline: give it a file or a here-string, so a failure can't read as "no match".
gq() {
	local s=0
	grep -q "$@" || s=$?
	[ "$s" -le 1 ] || die "grep failed"
	return "$s"
}
# grep over every file in the scan list (NUL-delimited, in batches); an error stops the scan.
xgrep() {
	xargs -0 sh -c 'grep "$@"; s=$?; [ "$s" -le 1 ] || exit 255' xgrep "$@" -- < "$tmp/list0" || die "grep failed"
}

# grep -n -H --null -o over the scan list. -o is slow, so it only reads the files
# a plain grep -l found a match in.
xgrep_o() {
	xgrep -a -l --null "$@" > "$tmp/match0"
	[ -s "$tmp/match0" ] || return 0
	xargs -0 sh -c 'grep "$@"; s=$?; [ "$s" -le 1 ] || exit 255' xgrep -a -n -H --null -o "$@" -- < "$tmp/match0" || die "grep failed"
}

# Sets LABEL to the report name of scanned file $1.
label_of() {
	case "$1" in
	"$tmp/blobs/"*) LABEL=${LABELS[${1##*/}]} ;;
	./*) LABEL=${1#./} ;;
	*) LABEL=$1 ;;
	esac
}

# --- what to scan ---
add_name() { # prefix path
	case "$2" in
	*$'\n'*) report "$1${2//$'\n'/\\n}: a file name with a line break" ;;
	*) NAMEP[${#NAMEP[@]}]=$1; printf '%s\n' "$2" >> "$tmp/names" ;;
	esac
}
add_blob() { # label sha
	local i=${#LABELS[@]}
	case "$SEEN" in *" $2 "*) return 0 ;; esac
	SEEN+="$2 "
	git cat-file blob "$2" > "$tmp/blobs/$i" || die "can't read $1 ($2)"
	LABELS[i]=$1
	printf '%s\n' "$tmp/blobs/$i" >> "$tmp/list"
}
add_text() { # label; content on stdin
	local i=${#LABELS[@]}
	cat > "$tmp/blobs/$i"
	LABELS[i]=$1
	printf '%s\n' "$tmp/blobs/$i" >> "$tmp/list"
}

# Raw diff records (-z): ":modes… shas… status\0path\0", one colon per parent.
# Adds every path the records add or change: its name and its new content.
add_raw() { # report-prefix rawfile
	local prefix=$1 raw=$2 meta path colons n mode sha
	while IFS= read -r -d '' meta && IFS= read -r -d '' path; do
		colons=${meta%%[!:]*}
		n=${#colons}
		set -- ${meta#"$colons"}
		[ $# -eq $((2 * n + 3)) ] || die "unexpected git diff output"
		shift "$n"
		mode=$1
		shift "$((n + 1))"
		sha=$1
		case "$mode" in 000000 | 160000) continue ;; esac # deleted; submodule
		add_name "$prefix" "$path"
		case "$path" in *$'\n'*) path=${path//$'\n'/\\n} ;; esac
		add_blob "$prefix$path" "$sha"
	done < "$raw"
}

# --- public-repository checks (only with secret-scan.public next to the script) ---
public=false
deny=""
if [ -f "$here/secret-scan.public" ]; then
	public=true
	# Allowed routable addresses, lower case.
	sed -e 's/#.*//' -e 's/[[:space:]]//g' "$here/secret-scan.public" | tr 'A-Z' 'a-z' | g -v '^$' > "$tmp/allow-ip"
	denysrc=${SECRET_SCAN_DENY:-$(git rev-parse --git-path info/secret-scan-deny)} || die "git rev-parse failed"
	if [ -f "$denysrc" ]; then
		# Values shorter than 3 characters would match nearly everything: ignored.
		sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' "$denysrc" | tr -d '\r' | g -E '...' > "$tmp/deny"
		[ -s "$tmp/deny" ] && deny="$tmp/deny"
	fi
	[ -n "$deny" ] || notice "no deny list ($denysrc): personal names, paths and private addresses not checked"
	command -v openssl >/dev/null 2>&1 || notice "openssl isn't installed: certificate names not checked"
fi

# Prints "file<TAB>line" for each line of the scan list's files with a routable
# non-documentation address (lines marked secret-scan:allow excepted).
ip_lines() {
	awk -v list="$tmp/list" -v allowfile="$tmp/allow-ip" -v marker="$ALLOW" '
	function routable4(a, b, c) {
		if (a == 0 || a == 10 || a == 127 || a >= 224) return 0
		if (a == 100 && b >= 64 && b <= 127) return 0      # CGNAT, Tailscale
		if (a == 169 && b == 254) return 0                 # link-local
		if (a == 172 && b >= 16 && b <= 31) return 0
		if (a == 192 && b == 168) return 0
		if (a == 192 && b == 0 && (c == 0 || c == 2)) return 0
		if (a == 198 && (b == 18 || b == 19)) return 0     # benchmarking
		if (a == 198 && b == 51 && c == 100) return 0
		if (a == 203 && b == 0 && c == 113) return 0
		return 1
	}
	function bad(line,    s, pre, post, ip, o, t, u, n, ok, m, gr, i) {
		s = line
		while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
			pre = RSTART > 1 ? substr(s, RSTART - 1, 1) : ""; post = substr(s, RSTART + RLENGTH, 2)
			ip = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
			if (pre ~ /[0-9A-Za-z._-]/ || post ~ /^[0-9]/ || post ~ /^\.[0-9]/) continue  # a version, a longer number
			split(ip, o, ".")
			if (o[1] > 255 || o[2] > 255 || o[3] > 255 || o[4] > 255) continue
			if (routable4(o[1] + 0, o[2] + 0, o[3] + 0) && !(ip in allow)) return 1
		}
		s = line
		while (match(s, /[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*/)) {
			pre = RSTART > 1 ? substr(s, RSTART - 1, 1) : ""; post = substr(s, RSTART + RLENGTH, 1)
			t = tolower(substr(s, RSTART, RLENGTH)); s = substr(s, RSTART + RLENGTH)
			if (pre ~ /[0-9A-Za-z_.]/ || post ~ /[0-9A-Za-z_]/) continue
			if (t !~ /^[23][0-9a-f][0-9a-f][0-9a-f]:/ || t ~ /^2001:0?db8:/ || t ~ /:::/) continue  # global unicast only
			u = t; n = gsub(/:/, ":", u)
			if (n < 7 && t !~ /::/) continue                   # not a whole address (a time, a ratio)
			ok = 1; m = split(t, gr, ":"); for (i = 1; i <= m; i++) if (length(gr[i]) > 4) ok = 0
			if (ok && !(t in allow)) return 1
		}
		return 0
	}
	BEGIN {
		while ((getline l < allowfile) > 0) allow[l] = 1
		while ((getline p < list) > 0) {
			n = 0
			while ((r = (getline l < p)) > 0) { n++; if (!index(l, marker) && bad(l)) print p "\t" n }
			if (r < 0) { print "can not read " p > "/dev/stderr"; exit 2 }
			close(p)
		}
	}' || die "awk failed"
}

# Checks the names a decoded certificate gives (openssl -text output in $2).
check_cert_names() { # label textfile
	local label=$1 text=$2 names cn n why
	if [ -n "$deny" ] && gq -i -w -F -f "$deny" "$text"; then
		report "$label: a certificate names something on the local deny list"
	fi
	# SAN entries (and a host-name CN): reserved example names, documentation or loopback addresses.
	names=$(awk '/Subject Alternative Name/ { getline; print }' "$text" | tr ',' '\n' | sed 's/^[[:space:]]*//') || die "awk failed"
	cn=$(sed -n 's/^[[:space:]]*Subject:.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' "$text" | head -1) || die "sed failed"
	case "$cn" in *" "* | "") ;; *.*) names="$names"$'\n'"DNS:$cn" ;; esac
	printf '%s\n' "$names" | tr 'A-Z' 'a-z' > "$tmp/cert-names"
	: > "$tmp/cert-why"
	while IFS= read -r n; do
		why=""
		case "$n" in
		dns:*)
			case "${n#dns:}" in
			localhost | *.localhost | example | *.example | *.test | *.invalid | example.com | *.example.com | example.net | *.example.net | example.org | *.example.org) ;;
			*) why="a host name that isn't a reserved example name" ;;
			esac ;;
		"ip address:"*)
			case "${n#ip address:}" in
			192.0.2.* | 198.51.100.* | 203.0.113.* | 127.* | 2001:db8:* | 0:0:0:0:0:0:0:1 | ::1) ;;
			*) why="an address outside the documentation ranges" ;;
			esac ;;
		email:* | uri:*) why="an e-mail address or URI" ;;
		esac
		[ -z "$why" ] || echo "$why" >> "$tmp/cert-why"
	done < "$tmp/cert-names"
	sort -u "$tmp/cert-why" > "$tmp/cert-why.u"
	while IFS= read -r why; do report "$label: a certificate names $why"; done < "$tmp/cert-why.u"
}

# Decodes and checks every certificate in file $2 (PEM blocks; DER when $3 = der).
check_certs() { # label file [der]
	local label=$1 f=$2 c i=0
	command -v openssl >/dev/null 2>&1 || return 0
	if [ "${3:-}" = der ]; then
		openssl x509 -inform der -in "$f" -noout -text > "$tmp/cert.txt" 2>/dev/null || return 0 # not a certificate
		check_cert_names "$label" "$tmp/cert.txt"
		return 0
	fi
	rm -f "$tmp"/cert.*.pem
	awk -v dir="$tmp" '
		/^[[:space:]]*-----BEGIN CERTIFICATE-----[[:space:]]*$/ { n++; out = dir "/cert." n ".pem"; inside = 1 }
		inside { sub(/^[[:space:]]*/, ""); print > out }
		/-----END CERTIFICATE-----/ { if (inside) close(out); inside = 0 }' "$f" || die "awk failed"
	for c in "$tmp"/cert.*.pem; do
		[ -f "$c" ] || continue
		i=$((i + 1))
		if openssl x509 -in "$c" -noout -text > "$tmp/cert.txt" 2>/dev/null; then
			check_cert_names "$label (certificate $i)" "$tmp/cert.txt"
		else
			report "$label: a PEM certificate that openssl can't decode, so its names can't be checked"
		fi
	done
}

# Prints Mach-O, ELF or PE when file $1 is a compiled executable.
exe_kind() {
	local magic off sig
	magic=$(od -An -tx1 -N8 "$1" 2>/dev/null | tr -d ' \n' || true)
	case "$magic" in
	7f454c46*) echo ELF ;;
	feedface* | feedfacf* | cefaedfe* | cffaedfe*) echo Mach-O ;;
	cafebabe* | cafebabf*)
		# A universal Mach-O counts its architectures here; a Java class file has its version (>= 45).
		[ "${#magic}" -eq 16 ] && [ "${magic:8:4}" = 0000 ] && [ $((16#${magic:12:4})) -lt 45 ] && echo Mach-O ;;
	4d5a*)
		off=$(od -An -tu4 -j60 -N4 "$1" 2>/dev/null | tr -d ' \n' || true)
		[ -n "$off" ] && sig=$(od -An -tx1 -j"$off" -N4 "$1" 2>/dev/null | tr -d ' \n' || true)
		[ "${sig:-}" = 50450000 ] && echo PE ;;
	esac
	return 0
}

# Reports each "file\0line:…" record of grep -n -H --null -o output in $1 with message $2,
# skipping matches that are documented examples and, unless $3 = always, allow-marked lines.
report_hits() { # file message [always]
	local file rest n m
	while IFS= read -r -d '' file && IFS= read -r rest; do
		n=${rest%%:*}
		m=${rest#*:}
		if [ "${3:-}" != always ]; then
			[[ $m =~ $EXAMPLES ]] && continue
			case "$ALLOWED" in *$'\n'"$file"$'\t'"$n"$'\n'*) continue ;; esac
		fi
		label_of "$file"
		report "$LABEL:$n: $2"
	done < "$1"
}

scan() {
	local n p f kind
	# File names.
	if [ -s "$tmp/names" ]; then
		g -n -E -i -e "$BADNAMES" "$tmp/names" > "$tmp/bad"
		while IFS= read -r n; do report "${NAMEP[${n%%:*} - 1]}${n#*:}: this kind of file must not be committed"; done < "$tmp/bad"
		if [ -n "$deny" ]; then
			g -n -i -w -F -f "$deny" "$tmp/names" > "$tmp/bad"
			while IFS= read -r n; do report "${NAMEP[${n%%:*} - 1]}${n#*:}: the file name matches the local deny list"; done < "$tmp/bad"
		fi
	fi
	[ -s "$tmp/list" ] || return 0
	tr '\n' '\0' < "$tmp/list" > "$tmp/list0"
	# Lines marked secret-scan:allow, as "file<TAB>line".
	xgrep_o -F -e "$ALLOW" > "$tmp/hits"
	ALLOWED=$'\n'
	while IFS= read -r -d '' f && IFS= read -r n; do ALLOWED+="$f"$'\t'"${n%%:*}"$'\n'; done < "$tmp/hits"
	# Keys and tokens.
	{
		xgrep_o -E -e "$PATTERNS"
		xgrep_o -i -E -e "$IPATTERNS"
	} > "$tmp/hits"
	report_hits "$tmp/hits" "looks like a key or token"
	# Compiled executables: only files grep doesn't take for text can be one.
	xgrep -I -l -e '' | sort > "$tmp/text"
	sort "$tmp/list" | comm -23 - "$tmp/text" > "$tmp/nontext"
	while IFS= read -r f; do
		kind=$(exe_kind "$f")
		[ -z "$kind" ] || { label_of "$f"; report "$LABEL: a compiled $kind executable; build it instead of committing it"; }
	done < "$tmp/nontext"
	$public || return 0
	if [ -n "$deny" ]; then
		xgrep_o -i -w -F -f "$deny" > "$tmp/hits"
		report_hits "$tmp/hits" "matches the local deny list (a personal or private name, path or address)" always
	fi
	ip_lines > "$tmp/ips"
	while IFS= read -r p; do
		label_of "${p%$'\t'*}"
		report "$LABEL:${p##*$'\t'}: a routable IP address outside the documentation ranges"
	done < "$tmp/ips"
	xgrep -a -l -E -e "$PEMCERT" > "$tmp/pem"
	while IFS= read -r f; do label_of "$f"; check_certs "$LABEL" "$f"; done < "$tmp/pem"
	while IFS= read -r f; do
		label_of "$f"
		case "$LABEL" in
		*.crt | *.cer | *.der | *.CRT | *.CER | *.DER) gq -x -F -e "$f" "$tmp/pem" || check_certs "$LABEL" "$f" der ;;
		esac
	done < "$tmp/list"
}

case "$1" in
--staged)
	git diff --cached --raw -z --no-renames --no-abbrev > "$tmp/raw" || die "git diff --cached failed"
	add_raw "" "$tmp/raw"
	;;
--range)
	shift
	git rev-list "$@" > "$tmp/commits" || die "git rev-list $* failed"
	while IFS= read -r c; do
		short=$(git rev-parse --short "$c") || die "git rev-parse failed"
		git diff-tree -r -z -c --root --no-commit-id --no-renames --no-abbrev "$c" > "$tmp/raw" || die "git diff-tree $short failed"
		add_raw "commit $short: " "$tmp/raw"
		git log -1 --format=%B "$c" > "$tmp/msg" || die "git log $short failed"
		add_text "commit $short message" < "$tmp/msg"
	done < "$tmp/commits"
	;;
--all)
	git ls-files -s -z > "$tmp/files" || die "git ls-files failed"
	while IFS= read -r -d '' rec; do
		path=${rec#*$'\t'}
		set -- ${rec%%$'\t'*}
		[ $# -eq 3 ] || die "unexpected git ls-files output"
		[ "$1" = 160000 ] && continue # submodule
		add_name "" "$path"
		# The work-tree file; the index copy for symlinks, files missing on disk and odd names.
		case "$path" in
		*$'\n'*) add_blob "${path//$'\n'/\\n}" "$2" ;;
		*) if [ "$1" != 120000 ] && [ -f "$path" ] && [ ! -L "$path" ]; then printf '%s\n' "./$path" >> "$tmp/list"; else add_blob "$path" "$2"; fi ;;
		esac
	done < "$tmp/files"
	;;
esac
scan

if [ -s "$tmp/found" ]; then
	sort -u "$tmp/found" >&2
	echo "secret-scan: refused. Remove the secret (and revoke it if it was real), or mark a harmless line with secret-scan:allow." >&2
	exit 1
fi
