#!/usr/bin/env bash
# Tests for scripts/secret-scan.sh: scratch repositories with fake keys, tokens,
# file names, binaries and certificates, and what the scanner must refuse or let
# through. Run from anywhere: scripts/secret-scan-test.sh
#
# Every fake secret here is assembled at run time ("gh""p_…"), so this file
# passes the scanner itself. Nothing real: the deny list uses made-up names.
set -euo pipefail
export LC_ALL=C
unset SECRET_SCAN_DENY

src=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/secret-scan-test.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/nohooks"
runs=0 fails=0

rep() { printf "%${2}s" "" | tr ' ' "$1"; } # rep CHAR COUNT

new_repo() { # name [public]
	repo="$scratch/$1"
	mkdir -p "$repo/scripts"
	cd "$repo"
	git init -q
	git config user.name "Alex Example"
	git config user.email alex@example.com
	git config commit.gpgsign false
	git config core.hooksPath "$scratch/nohooks"
	cp "$src/secret-scan.sh" scripts/
	if [ "${2:-}" = public ]; then printf '# allowed\n1.2.3.4\n' > scripts/secret-scan.public; fi
	git add scripts
	git commit -qm init
}
reset_repo() { git reset -q; git clean -fdxq; }
put() { # path; content on stdin
	mkdir -p "$(dirname -- "$1")"
	cat > "$1"
}

expect() { # want(0 clean, 1 refused, 2 error) description scanner-args...
	local want=$1 desc=$2 got=0
	shift 2
	scripts/secret-scan.sh "$@" > "$scratch/out" 2>&1 || got=$?
	runs=$((runs + 1))
	if [ "$got" != "$want" ]; then
		fails=$((fails + 1))
		echo "FAIL: $desc: exit $got, want $want"
		sed 's/^/    /' "$scratch/out"
	fi
}
said() { # description text: the last scan's output must contain text
	runs=$((runs + 1))
	grep -qF -- "$2" "$scratch/out" || { fails=$((fails + 1)); echo "FAIL: $1: output lacks \"$2\""; sed 's/^/    /' "$scratch/out"; }
}
hidden() { # description secret: the last scan's output must not show it
	runs=$((runs + 1))
	! grep -qF -- "$2" "$scratch/out" || { fails=$((fails + 1)); echo "FAIL: $1: output shows the secret"; }
}
staged() { # want description path; content on stdin
	put "$3"
	git add -f -- "$3"
	expect "$1" "$2" --staged
	reset_repo
}
refuses() { # description secret-line: staged in a file, must be refused without showing it
	local secret=$2
	printf 'config = 1\n%s\n' "$secret" | put "conf/$1.txt"
	git add -f -- "conf/$1.txt"
	expect 1 "$1" --staged
	said "$1" "conf/$1.txt:2: looks like a key or token"
	hidden "$1" "$secret"
	reset_repo
}
passes() { # description line
	printf '%s\n' "$2" | staged 0 "$1" "conf/$1.txt"
}

# --- keys and tokens ---------------------------------------------------------
new_repo tokens
refuses github-classic "token: gh""p_$(rep a 36)"
refuses github-fine-grained "token: github""_pat_$(rep b 40)"
refuses aws-key-id "id = AKIA""$(rep Q 16)"
refuses aws-secret-env "AWS_SECRET_ACCESS""_KEY=$(rep k 40)"
refuses aws-secret-export "export AWS_SECRET_ACCESS""_KEY=\"$(rep k 40)\""
refuses aws-secret-yaml "  aws_secret_access""_key: $(rep K 40)"
refuses aws-secret-json "{\"SecretAccess""Key\": \"$(rep z 40)\"}"
refuses aws-secret-xml "<SecretAccess""Key>$(rep z 40)</SecretAccessKey>"
refuses aws-session-token "AWS_SESSION""_TOKEN=$(rep t 120)"
refuses slack-token "xox""b-$(rep 1 12)-abcdef"
refuses openai-legacy "sk-""$(rep C 40)"
refuses openai-project "OPENAI_API_KEY=sk-""proj-$(rep A 40)"
refuses openai-service "sk-""svcacct-$(rep B 40)"
refuses anthropic "sk-""ant-api03-$(rep D 40)"
refuses xai "XAI_API_KEY=xai""-$(rep E 60)"
refuses google "AIza""$(rep F 35)"
refuses tailscale "tskey""-auth-$(rep G 20)"
refuses pem-line-start "-----BEGIN"" PRIVATE KEY-----"
refuses pem-mid-line "key := \"-----BEGIN"" RSA PRIVATE KEY-----\\nMIIB\""
refuses pem-openssh "  \"-----BEGIN"" OPENSSH PRIVATE KEY-----\","
refuses pem-encrypted "x = '-----BEGIN"" ENCRYPTED PRIVATE KEY-----'"
refuses pgp "-----BEGIN"" PGP PRIVATE KEY BLOCK-----"
refuses putty "PuTTY-User-Key-""File-3: ssh-ed25519"
refuses slack-webhook "url: https://hooks.slack"".com/services/T0000/B0000/$(rep x 24)"
refuses teams-webhook "https://contoso.webhook.office"".com/webhookb2/$(rep 0 8)-0000@0000/IncomingWebhook/$(rep a 32)/0000"
refuses teams-workflow "https://prod-00.westus.logic.azure"".com:443/workflows/$(rep a 32)/triggers/manual/paths/invoke?api-version=2016-06-01&sig=$(rep S 43)"
refuses discord-webhook "https://discord"".com/api/webhooks/$(rep 1 18)/$(rep w 68)"
refuses telegram-token "TELEGRAM_TOKEN=$(rep 1 10)"":AA$(rep h 33)"
refuses telegram-url "https://api.telegram.org/bot$(rep 2 9)"":AA$(rep h 33)/sendMessage"
refuses paddock-agent "Authorization: Bearer at""_$(rep a 12).$(rep x 43)"
refuses paddock-enrollment "PADDOCK_ENROLL_TOKEN=et""_$(rep 9 12).$(rep y 43)"
refuses paddock-admin "\"ad""_$(rep f 12).$(rep Z 43)\""
refuses paddock-mcp "mt""_$(rep 0 12).$(rep - 43)"
refuses paddock-notify "nt""_$(rep b 12).$(rep _ 43)"
# An example value on the line doesn't hide a real one.
refuses example-and-real "AKIA""IOSFODNN7EXAMPLE and gh""p_$(rep a 36)"

passes aws-docs-example "id = AKIA""IOSFODNN7EXAMPLE"
passes aws-docs-secret "aws_secret_access_key = wJalrXUtn""FEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
passes paddock-example-id "\"token\": \"et""_0123456789ab.$(rep c 43)\""
passes paddock-example-secret "\"token\": \"mt""_0a1b2c3d4e5f.EXAMPLE-$(rep A 35)\""
passes allow-marker "gh""p_$(rep a 36) # a test vector; secret-scan:allow"
passes aws-field-names "SecretAccessKey string \`json:\"secretAccessKey\"\`"
passes short-test-secret "AWS_SECRET_ACCESS""_KEY=envsecretenvsecret"
passes paddock-wrong-shape "at_123.abc and data_0123456789abcdef"
passes pem-certificate "-----BEGIN CERTIFICATE-----"
passes pem-type-name "pem.Block{Type: \"EC PRIVATE KEY\"}"

# --- file names --------------------------------------------------------------
for f in .env .env.local app/.env.production config/credentials.json credentials hub.db data/paddock.db-wal \
	hub-identity.json state/hub-tls.crt hub-tls.key hub-settings.json tailscale/tailscaled.state acme/account.json \
	id_ed25519 keys/release.p12 server.key tskey-authkey.txt vault.json aws-credentials.json; do
	echo x | staged 1 "bad name $f" "$f"
done
for f in docs/tailscale.md go/internal/acme.go env.example credentials.md hub-cert.pem database.go; do
	echo x | staged 0 "good name $f" "$f"
done

# Names git would quote (non-ASCII, quotes, tabs, a leading dash) are scanned like any other.
for f in "café key.txt" 'say "hi".txt' $'tab\there.txt' "-n.txt" "dir with space/ü.txt"; do
	echo "gh""p_$(rep a 36)" | staged 1 "token in $f" "$f"
done
printf 'x\n' | staged 1 "a line break in a name" $'odd\nname.txt'
said "a line break in a name" "a file name with a line break"
printf 'x\n' > "clé privée.key"
git add -f -- "clé privée.key"
expect 1 "bad quoted name" --staged
said "bad quoted name" "clé privée.key: this kind of file must not be committed"
reset_repo

# --- binaries ----------------------------------------------------------------
{ printf '\177ELF\002\001\001\000'; rep x 64; } | staged 1 "ELF executable" bin/tool
{ printf '\317\372\355\376\014\000\000\001'; rep x 64; } | staged 1 "Mach-O executable" bin/tool
{ printf '\312\376\272\276\000\000\000\002'; rep x 64; } | staged 1 "universal Mach-O" bin/tool
{ printf 'MZ'; rep x 58; printf '\200\000\000\000'; rep x 64; printf 'PE\000\000'; rep x 16; } | staged 1 "PE executable" bin/tool.exe
said "PE executable" "a compiled PE executable"
{ printf '\312\376\272\276\000\000\000\064'; rep x 64; } | staged 0 "Java class file" Tool.class
printf 'MZ is not a program\n' | staged 0 "text starting with MZ" notes.txt
{ printf 'x\000\001\002 gh''p_'; rep a 36; printf ' \000\377'; } | staged 1 "token inside a binary" data.bin
printf '\000\001\002\003' | staged 0 "harmless binary" data.bin

# --all: the work tree, the same checks.
{ printf '\177ELF\002\001\001\000'; rep x 64; } | put bin/tool
git add -f bin/tool && git commit -qm "add a binary"
expect 1 "--all finds a committed executable" --all
said "--all finds a committed executable" "bin/tool: a compiled ELF executable"
git rm -q bin/tool && git commit -qm "remove the binary"
expect 0 "--all after removing it" --all

# --- ranges, messages, merges, failures --------------------------------------
new_repo range
base=$(git rev-parse HEAD)
echo "gh""p_$(rep a 36)" | put leak.txt
git add leak.txt && git commit -qm "add"
git rm -q leak.txt && git commit -qm "remove"
expect 0 "--all doesn't see a removed secret" --all
expect 1 "--range sees a secret added and removed" --range "$base..HEAD"
said "--range sees a secret added and removed" "leak.txt:1: looks like a key or token"
expect 1 "--range with rev-list arguments" --range HEAD --not "$base"
base=$(git rev-parse HEAD)
git commit -q --allow-empty -m "fix with gh""p_$(rep a 36)"
expect 1 "a token in a commit message" --range "$base..HEAD"
said "a token in a commit message" "message:1: looks like a key or token"
git reset -q --hard "$base"

# A merge whose conflict resolution writes a new secret.
printf 'line\n' > m.txt && git add m.txt && git commit -qm m
git checkout -q -b side && printf 'side\n' > m.txt && git commit -qam side
git checkout -q - && printf 'main\n' > m.txt && git commit -qam main
git merge -q side > /dev/null 2>&1 || true
printf 'resolved\n%s\n' "gh""p_$(rep a 36)" > m.txt && git add m.txt && git commit -qm "merge side"
expect 1 "a secret written while resolving a merge" --range HEAD --not HEAD^1 HEAD^2
said "a secret written while resolving a merge" "m.txt:2: looks like a key or token"
printf 'resolved\n' > m.txt && git commit -qam "clean up"
git checkout -q -b side2 HEAD~1 && printf 'other\n' > o.txt && git add o.txt && git commit -qm other
git checkout -q - && git merge -q --no-edit side2 > /dev/null
expect 0 "a clean merge" --range HEAD --not HEAD^1 HEAD^2
expect 1 "every commit from the root (deletions, merges)" --range HEAD
said "every commit from the root (deletions, merges)" "leak.txt:1: looks like a key or token"

expect 2 "an unknown revision fails closed" --range no-such-revision
expect 2 "no arguments" ""
expect 2 "an unknown mode" --everything
expect 2 "an extra argument" --staged now
mkdir -p "$scratch/bin"
cat > "$scratch/bin/git" <<EOF
#!/bin/sh
case "\$1" in ls-files|diff-tree|cat-file) exit 128 ;; esac
exec "$(command -v git)" "\$@"
EOF
chmod +x "$scratch/bin/git"
PATH="$scratch/bin:$PATH" expect 2 "git ls-files failing fails closed" --all
PATH="$scratch/bin:$PATH" expect 2 "git diff-tree failing fails closed" --range HEAD~1..HEAD
echo x > new.txt && git add new.txt
PATH="$scratch/bin:$PATH" expect 2 "git cat-file failing fails closed" --staged
reset_repo
mkdir -p "$scratch/norepo" && cp "$src/secret-scan.sh" "$scratch/norepo/"
(cd "$scratch/norepo" && ./secret-scan.sh --all > "$scratch/out" 2>&1) && got=0 || got=$?
runs=$((runs + 1))
[ "$got" = 2 ] || { fails=$((fails + 1)); echo "FAIL: outside a repository: exit $got, want 2"; }
cd "$repo"

# --- private repositories: no public checks ----------------------------------
printf 'Jordan Quill\n' > "$scratch/deny"
export SECRET_SCAN_DENY="$scratch/deny"
printf 'dns = 8.8.''8.8\nby Jordan Quill\n' | staged 0 "private repo: no address or deny-list checks" notes.txt

# --- public repositories -----------------------------------------------------
new_repo public public
cat > "$scratch/deny" <<'EOF'
# made-up personal values
Jordan Quill
jquill
/Users/jquill
quill-mbp.local
private-thing-app
x
EOF
printf 'written by Jordan Quill\n' | staged 1 "deny list: a name" notes.txt
said "deny list: a name" "notes.txt:1: matches the local deny list"
hidden "deny list: a name" "Jordan Quill"
printf 'see /users/JQUILL/Library\n' | staged 1 "deny list: a home path, any case" notes.txt
printf 'clone private-thing-app next to this one\n' | staged 1 "deny list: a repository name" notes.txt
printf 'jquill # secret-scan:allow\n' | staged 1 "deny list ignores the allow marker" notes.txt
printf 'jquillx and xjquill and maxim\n' | staged 0 "deny list matches whole words; short values ignored" notes.txt
echo x | staged 1 "deny list: a file name" "docs/jquill-notes.md"
echo ok > ok.txt && git add ok.txt && git commit -qm "notes from Jordan Quill"
expect 1 "deny list: a commit message" --range HEAD~1..HEAD
git reset -q --hard HEAD~1

mkdir -p "$repo/.git/info" && cp "$scratch/deny" "$repo/.git/info/secret-scan-deny"
unset SECRET_SCAN_DENY
printf 'by jquill\n' | staged 1 "deny list from .git/info/secret-scan-deny" notes.txt
rm "$repo/.git/info/secret-scan-deny"
printf 'by jquill\n' | staged 0 "no deny list: skipped" notes.txt
said "no deny list: skipped" "no deny list"
export SECRET_SCAN_DENY="$scratch/deny"

printf 'dns 8.8.''8.8\n' | staged 1 "a public IPv4 address" net.txt
said "a public IPv4 address" "net.txt:1: a routable IP address"
printf 'dns [2606:4700:''4700::1111]:53\n' | staged 1 "a global IPv6 address" net.txt
printf 'full 2a00:1450:4001:''82b:0:0:0:200e\n' | staged 1 "a full global IPv6 address" net.txt
printf '%s\n' "192.0.2.1 198.51.100.7 203.0.113.9 2001:db8::1 2001:DB8:0:0:0:0:0:10" "10.1.2.3 172.16.0.1 192.168.1.20 100.64.0.1 100.101.102.103 169.254.1.1" \
	"127.0.0.1 0.0.0.0 255.255.255.255 224.0.0.251 ::1 fe80::1 fd7a:115c:a1e0::1" "v8.8.8.8 1.2.3.4.5 at 12:34:56 ratio 2024:1 1.2.3.4" \
	"std::string, a::b::c, 2001:db8:0:0:0:0:0:1" | staged 0 "documentation, private and look-alike addresses" net.txt
printf 'dns 8.8.''8.8 # secret-scan:allow\n' | staged 0 "the allow marker covers an address" net.txt

if command -v openssl > /dev/null 2>&1; then
	cert() { # out.pem subject-cn subjectAltName
		printf '[req]\ndistinguished_name = dn\n[dn]\n[san]\nsubjectAltName = %s\n' "$3" > "$scratch/cert.cnf"
		openssl req -x509 -newkey rsa:2048 -nodes -keyout "$scratch/cert.key" -out "$1" -days 1 -subj "/CN=$2" \
			-config "$scratch/cert.cnf" -extensions san > /dev/null 2>&1
	}
	cert "$scratch/good.pem" hub.example "DNS:hub.example,DNS:localhost,IP:192.0.2.10,IP:2001:db8::10,IP:127.0.0.1"
	staged 0 "a certificate with example names" fixtures/good.pem < "$scratch/good.pem"
	{ echo "a bundle:"; cat "$scratch/good.pem"; } | staged 0 "a certificate inside a text file" docs/bundle.txt
	cert "$scratch/bad.pem" hub.example "DNS:hub.example,DNS:mini-01.local"
	staged 1 "a certificate naming a .local host" fixtures/bad.pem < "$scratch/bad.pem"
	said "a certificate naming a .local host" "a host name that isn't a reserved example name"
	cert "$scratch/bad.pem" hub.example "DNS:hub.example,IP:192.168.1.20"
	staged 1 "a certificate naming a LAN address" fixtures/bad.pem < "$scratch/bad.pem"
	said "a certificate naming a LAN address" "an address outside the documentation ranges"
	cert "$scratch/bad.pem" "Paddock hub jquill" "DNS:hub.example"
	staged 1 "a certificate naming a deny-listed host" fixtures/bad.pem < "$scratch/bad.pem"
	cert "$scratch/bad.pem" hub.corp.acme.com "DNS:hub.example"
	staged 1 "a certificate whose CN is a real host" fixtures/bad.pem < "$scratch/bad.pem"
	cert "$scratch/bad.pem" hub.example "DNS:hub.example,IP:192.168.1.20"
	openssl x509 -in "$scratch/bad.pem" -outform der -out "$scratch/bad.der"
	staged 1 "a DER certificate" fixtures/hub.cer < "$scratch/bad.der"
	printf '%s\n' "-----BEGIN CERTIFICATE-----" "not base64" "-----END CERTIFICATE-----" | staged 1 "a certificate that doesn't decode" fixtures/broken.pem
	printf 'the file starts with -----BEGIN CERTIFICATE----- and ends with END\n' | staged 0 "a mention of a certificate" docs/tls.md
else
	echo "note: openssl isn't installed; certificate tests skipped"
fi

if [ "$fails" -gt 0 ]; then
	echo "secret-scan tests: $fails of $runs checks failed"
	exit 1
fi
echo "secret-scan tests: all $runs checks passed"
