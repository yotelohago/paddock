#!/bin/zsh
# Real-systems lab: tiny Lima VMs (and containers inside them) running the real
# Paddock agent against the local dev hub (scripts/dev.sh).
#
#   scripts/lab.sh up [name…]       create/start VMs (all by default)
#   scripts/lab.sh enroll [name…]   build the Linux agent, install it and enroll against the dev hub
#   scripts/lab.sh update [name…]   build the Linux agent and swap the binary only (keeps enrollment and trust)
#   scripts/lab.sh retrust KEYID[,KEYID] [name…]   recovery: agents trust only these admin keys (paddock agent trust reset)
#   scripts/lab.sh status           VMs and their agent service state
#   scripts/lab.sh stop [name…]     stop VMs (keeps them)
#   scripts/lab.sh destroy [name…]  delete VMs (asks first)
#   scripts/lab.sh tailscale [name…]  join VMs to your tailnet (Tailscale's official
#                                   installer; auth key from PADDOCK_TS_AUTHKEY_FILE,
#                                   default ~/.config/paddock-dev/ts-authkey; never printed)
#
# Windows (opt-in, name it explicitly: scripts/lab.sh up paddock-windows):
# Windows 11 ARM64 under QEMU (brew install qemu swtpm). Download the ISO
# (English (United States), Arm64) from Microsoft and point PADDOCK_WIN_ISO at
# it, or save it as ~/Downloads/Win11_25H2_English_Arm64_v2.iso. The first boot
# installs Windows unattended (takes a while).
#
# Needs: the dev hub running (scripts/dev.sh) and PADDOCK_ADMIN_TOKEN exported.
# Agents pin the hub key and the admin keys of the paired admin Mac(s).
set -euo pipefail
root=${0:A:h:h}

# name | lima template | cpus | memory GiB | kind (systemd | openrc | docker | podman | windows | freebsd)
LAB=(
  "paddock-debian|debian-13|1|1|systemd"
  "paddock-fedora|fedora|1|1|systemd"
  "paddock-ubuntu|ubuntu-lts|1|0.75|systemd"
  "paddock-alpine|alpine|1|0.5|openrc"
  "paddock-opensuse|opensuse-leap|1|1|systemd"
  "paddock-rocky|rocky|1|0.75|systemd"
  "paddock-docker|docker-rootful|1|1|docker"
  "paddock-podman|podman-rootful|1|1|podman"
  "paddock-freebsd|freebsd|1|0.5|freebsd"
  "paddock-windows|windows-11|2|4|windows"
)
# FreeBSD: the VM is here so non-Linux systems can be tried; there's no FreeBSD
# agent yet, so enroll/update/retrust/tailscale skip it.
# Arch Linux is x86_64-only (its ARM image doesn't boot under Apple Virtualization);
# it needs an emulated x86_64 VM (brew install qemu), not part of the default lab.
# Bind mounts use ",z" so SELinux hosts (Fedora/podman) let containers read them.
# Containers started inside the docker/podman VMs: kind | container name | image
CONTAINERS=(
  "docker|pdk-docker-debian|docker.io/library/debian:stable-slim"
  "docker|pdk-docker-alpine|docker.io/library/alpine:3.21"
  "podman|pdk-podman-ubuntu|docker.io/library/ubuntu:24.04"
  "podman|pdk-podman-fedora|registry.fedoraproject.org/fedora-minimal:41"
)

# VMs get a second NIC (lima0, vzNAT) with an address the Mac can reach, like a LAN machine.
# From inside a Lima VM the host's loopback is the user-mode gateway.
HUB_FROM_VM=${PADDOCK_LAB_HUB:-https://192.168.5.2:8080}
HUB_LOCAL=${PADDOCK_LAB_HUB_LOCAL:-https://127.0.0.1:8080}
export PADDOCK_DB_PATH=${PADDOCK_DB_PATH:-$HOME/Library/Application Support/Paddock-dev-hub/paddock.db}

field() { echo "$1" | cut -d'|' -f$2; }
selected() {
  local names=("$@") e
  for e in $LAB; do
    if (( ${#names} == 0 )); then
      [[ $(field $e 5) == windows ]] || echo $e # Windows only when named
    elif (( ${names[(Ie)$(field $e 1)]} )); then
      echo $e
    fi
  done
}
vm_status() { limactl list --format '{{.Status}}' "$1" 2>/dev/null || echo "Missing"; }

up() {
  for e in $(selected "$@"); do
    local n=$(field $e 1) t=$(field $e 2) c=$(field $e 3) m=$(field $e 4)
    # One VM failing must not stop the others.
    case $(vm_status $n) in
      Missing)
        echo "== creating $n ($t, ${c} CPU, ${m} GiB)"
        if [[ $(field $e 5) == windows ]]; then up_windows $n $t $c $m; continue; fi
        # FreeBSD runs under QEMU, which has no vzNAT: Lima's user-mode network only.
        local net=(--network=vzNAT)
        [[ $(field $e 5) == freebsd ]] && net=()
        { limactl create --name=$n --cpus=$c --memory=$m --disk=12 $net --plain --tty=false template:$t >/dev/null &&
          limactl start --tty=false $n >/dev/null; } || echo "!! $n failed to start (see ~/.lima/$n/ha.stderr.log)" ;;
      Stopped) echo "== starting $n"; limactl start --tty=false $n >/dev/null || echo "!! $n failed to start" ;;
      *) echo "== $n already running" ;;
    esac
  done
}

up_windows() { # name template cpus mem
  local args=(--name=$1 --cpus=$3 --memory=$4 --disk=64 --tty=false)
  if [[ -n ${PADDOCK_WIN_ISO:-} ]]; then
    [[ -f $PADDOCK_WIN_ISO ]] || { echo "!! PADDOCK_WIN_ISO: $PADDOCK_WIN_ISO not found"; return; }
    args+=(--set ".images = [{\"location\": \"$PADDOCK_WIN_ISO\", \"arch\": \"aarch64\"}]")
  fi
  command -v qemu-system-aarch64 >/dev/null && command -v swtpm >/dev/null || { echo "!! needs: brew install qemu swtpm"; return; }
  echo "   installing Windows unattended; this takes a while (watch: tail -f ~/.lima/$1/serial*.log)"
  { limactl create $args template:$2 >/dev/null && limactl start --tty=false --timeout=60m $1; } ||
    echo "!! $1 failed (see ~/.lima/$1/ha.stderr.log)"
}

build_agent_windows() {
  (cd "$root/go" && CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o .bin/windows-arm64/paddock.exe ./cmd/paddock)
  echo "$root/go/.bin/windows-arm64/paddock.exe"
}

# Run PowerShell in a Windows VM. Lima's remote shell there is cmd.exe, which
# mangles quoting, so the script goes as -EncodedCommand (UTF-16LE base64).
winps() { # name  (script on stdin)
  local enc=$( { echo "\$ProgressPreference='SilentlyContinue'"; cat; } | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
  ssh -F ~/.lima/$1/ssh.config lima-$1 "powershell -NoProfile -NonInteractive -EncodedCommand $enc" 2>&1 | grep -v '^#< CLIXML\|^<Objs '
}

# Windows: enroll, then install the service (it copies itself to Program Files).
install_windows() { # name binary
  local n=$1 bin=$2 out id
  limactl copy "$bin" $n:paddock.exe
  out=$(winps $n <<PS
.\\paddock.exe agent service stop 2>\$null | Out-Null
.\\paddock.exe agent enroll $(enroll_args) 2>&1 | % { "\$_" }
.\\paddock.exe agent service install 2>&1 | % { "\$_" }
PS
)
  print -r -- "$out"
  id=$(print -r -- "$out" | sed -n 's/^enrolled as \([^;]*\);.*/\1/p')
  [[ -n $id ]] && echo "   enrolled $id"
}

update_windows() { # name binary
  limactl copy "$2" $1:paddock.exe
  winps $1 <<<'.\paddock.exe agent service install 2>&1 | % { "$_" }'
}

build_agent_readonly() {
  (cd "$root/go" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags readonly -o .bin/linux-arm64-readonly/paddock ./cmd/paddock)
  echo "$root/go/.bin/linux-arm64-readonly/paddock"
}

build_agent() {
  (cd "$root/go" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o .bin/linux-arm64/paddock ./cmd/paddock)
  echo "$root/go/.bin/linux-arm64/paddock"
}

hub_info() {
  : "${PADDOCK_ADMIN_TOKEN:?export PADDOCK_ADMIN_TOKEN (the static dev token) first}"
  curl -skf "$HUB_LOCAL/healthz" >/dev/null || { echo "dev hub not reachable at $HUB_LOCAL (run scripts/dev.sh)"; exit 1; }
  FP=$("$root/go/.bin/paddock" hub fingerprint --raw)
  # -k only for this local admin call; the agents pin the hub key ($FP).
  KEYS=$(curl -sk -H "Authorization: Bearer $PADDOCK_ADMIN_TOKEN" "$HUB_LOCAL/api/v1/admin-keys" |
         python3 -c 'import json,sys; print(",".join(k["keyId"] for k in json.load(sys.stdin)))')
  TOKEN=$(curl -sk -X POST -H "Authorization: Bearer $PADDOCK_ADMIN_TOKEN" -d '{"uses":50,"expiresInHours":2}' \
          "$HUB_LOCAL/api/v1/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
  if [[ -z $KEYS ]]; then echo "note: no admin Mac paired yet; agents will trust the first key the hub announces"; fi
}

enroll_args() {
  local a="--hub $HUB_FROM_VM --token $TOKEN --hub-fingerprint $FP"
  [[ -n $KEYS ]] && a="$a --admin-keys $KEYS"
  echo $a
}

# Your SSH public keys, so `ssh <vm address>` (and Paddock's Terminal) works like on a real machine.
ssh_pubkeys() { setopt local_options null_glob; local f=(~/.ssh/*.pub); (( ${#f} )) && cat $f || true; }

install_ssh_key() { # name
  local keys=$(ssh_pubkeys)
  [[ -n $keys ]] || { echo "   (no ~/.ssh/*.pub to install)"; return; }
  print -r -- "$keys" | limactl shell $1 sh -c 'mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys &&
    while IFS= read -r k; do grep -qxF "$k" ~/.ssh/authorized_keys || echo "$k" >> ~/.ssh/authorized_keys; done && chmod 600 ~/.ssh/authorized_keys'
}

vm_lan_ip() { limactl shell $1 sh -c "ip -4 -o addr show lima0 2>/dev/null | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null; }

# Tell the hub how to reach the machine (Remote host = its vzNAT address).
set_remote_host() { # agentId host
  curl -sk -o /dev/null -X PATCH -H "Authorization: Bearer $PADDOCK_ADMIN_TOKEN" \
    -d "{\"screenSharingHost\":\"$2\"}" "$HUB_LOCAL/api/v1/machines/$1"
}

install_vm() { # name kind binary
  local n=$1 kind=$2 bin=$3 out id ip
  limactl copy "$bin" $n:/tmp/paddock
  if [[ $kind == openrc ]]; then
    limactl shell $n sudo sh -eu -c "
      rc-service paddock-agent stop 2>/dev/null || true
      install -m 0755 /tmp/paddock /usr/bin/paddock
      cat > /etc/init.d/paddock-agent <<'RC'
#!/sbin/openrc-run
name=paddock-agent
command=/usr/bin/paddock
command_args='agent run'
supervisor=supervise-daemon
respawn_delay=2
output_log=/var/log/paddock-agent.log
error_log=/var/log/paddock-agent.log
depend() { need net; }
RC
      chmod 0755 /etc/init.d/paddock-agent
      paddock agent enroll $(enroll_args) 2>&1
      rc-update add paddock-agent default >/dev/null
      rc-service paddock-agent start >/dev/null" | tee /dev/stderr | sed -n 's/^enrolled as \([^;]*\);.*/\1/p' > /tmp/paddock-lab-id.$$
  else
    limactl shell $n sudo sh -eu -c "
      systemctl stop paddock-agent 2>/dev/null || true
      install -m 0755 /tmp/paddock /usr/bin/paddock
      printf '[Unit]\nDescription=Paddock agent\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart=/usr/bin/paddock agent run\nRestart=always\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/paddock-agent.service
      paddock agent enroll $(enroll_args) 2>&1
      systemctl daemon-reload
      systemctl enable --now paddock-agent >/dev/null 2>&1" | tee /dev/stderr | sed -n 's/^enrolled as \([^;]*\);.*/\1/p' > /tmp/paddock-lab-id.$$
  fi
  id=$(cat /tmp/paddock-lab-id.$$ 2>/dev/null); rm -f /tmp/paddock-lab-id.$$
  install_ssh_key $n
  ip=$(vm_lan_ip $n)
  if [[ -n $id && -n $ip ]]; then set_remote_host $id $ip && echo "   remote host $ip (ssh $USER@$ip)"; fi
}

install_containers() { # vm engine binary
  local vm=$1 engine=$2 bin=$3 c name image sudo=""
  sudo="sudo" # rootful engines: --plain skips the rootless setup (subuid/subgid)
  if [[ $engine == docker ]]; then
    # Lima's docker templates may mask the system service (rootless setup that --plain skips).
    limactl shell $vm sudo sh -c 'systemctl unmask docker.service docker.socket containerd.service containerd.socket >/dev/null 2>&1; systemctl enable --now containerd docker >/dev/null 2>&1' || true
  fi
  limactl copy "$bin" $vm:/tmp/paddock
  for c in $CONTAINERS; do
    [[ $(field $c 1) == $engine ]] || continue
    name=$(field $c 2) image=$(field $c 3)
    echo "   container $name ($image)"
    # Each container gets its own machine-id, state and config volumes.
    limactl shell $vm sh -eu -c "
      $sudo $engine rm -f $name >/dev/null 2>&1 || true
      mkdir -p \$HOME/paddock-lab/$name && cp /tmp/paddock \$HOME/paddock-lab/paddock && chmod 0755 \$HOME/paddock-lab/paddock
      # Keep the container's identity across re-enrolls (no duplicate records).
      [ -s \$HOME/paddock-lab/$name/machine-id ] || cat /proc/sys/kernel/random/uuid | tr -d - > \$HOME/paddock-lab/$name/machine-id
      run() { $sudo $engine run --hostname $name \
        -v \$HOME/paddock-lab/paddock:/usr/bin/paddock:ro,z -v \$HOME/paddock-lab/$name/machine-id:/etc/machine-id:ro,z \
        -v $name-state:/var/lib/paddock -v $name-etc:/etc/paddock \"\$@\"; }
      run --rm $image /usr/bin/paddock agent enroll $(enroll_args) >/dev/null
      run -d --name $name --restart unless-stopped $image /usr/bin/paddock agent run >/dev/null" ||
      echo "!! container $name failed (SELinux? image pull?)"
  done
}

enroll() {
  local bin=$(build_agent)
  hub_info
  echo "hub fingerprint ${FP[1,16]}…, admin keys: ${KEYS:-none}"
  for e in $(selected "$@"); do
    local n=$(field $e 1) kind=$(field $e 5)
    [[ $(vm_status $n) == Running ]] || { echo "== $n is not running (scripts/lab.sh up $n)"; continue; }
    [[ $kind == freebsd ]] && { echo "== $n: no FreeBSD agent yet (skipped)"; continue; }
    echo "== enrolling $n ($kind)"
    case $kind in
      windows) install_windows $n $(build_agent_windows) ;;
      systemd|openrc) install_vm $n $kind $bin ;;
      docker|podman) install_containers $n $kind $bin ;;
    esac
  done
}

# New binary, same identity: no re-enroll, so pinned keys, key sets and the
# hub URL stay as they are (e.g. to watch an admin key set arrive live).
update() {
  local bin=$(build_agent) robin="" e n kind c name use
  for e in $(selected "$@"); do
    n=$(field $e 1) kind=$(field $e 5)
    [[ $(vm_status $n) == Running ]] || { echo "== $n is not running"; continue; }
    [[ $kind == freebsd ]] && { echo "== $n: no FreeBSD agent yet (skipped)"; continue; }
    if [[ $kind == windows ]]; then echo "== updating $n ($kind)"; update_windows $n $(build_agent_windows); continue; fi
    # Keep a read-only agent read-only (`paddock version` says so).
    use=$bin
    if [[ $kind == (systemd|openrc) ]] && limactl shell $n paddock version 2>/dev/null | grep -q read-only; then
      [[ -n $robin ]] || robin=$(build_agent_readonly)
      use=$robin
      echo "== updating $n ($kind, read-only agent)"
    else
      echo "== updating $n ($kind)"
    fi
    limactl copy "$use" $n:/tmp/paddock
    case $kind in
      systemd) limactl shell $n sudo sh -eu -c 'install -m 0755 /tmp/paddock /usr/bin/paddock && systemctl restart paddock-agent' ;;
      openrc) limactl shell $n sudo sh -eu -c 'install -m 0755 /tmp/paddock /usr/bin/paddock && rc-service paddock-agent restart >/dev/null' ;;
      docker|podman)
        for c in $CONTAINERS; do
          [[ $(field $c 1) == $kind ]] || continue
          name=$(field $c 2)
          # Rename over the running binary (copying onto it fails: text file busy).
          limactl shell $n sh -eu -c "cp /tmp/paddock \$HOME/paddock-lab/paddock.new && chmod 0755 \$HOME/paddock-lab/paddock.new &&
            mv -f \$HOME/paddock-lab/paddock.new \$HOME/paddock-lab/paddock && sudo $kind restart $name >/dev/null" &&
            echo "   container $name restarted"
        done ;;
    esac
  done
}

# Recovery after losing the only approved admin key (see `paddock hub admins reset`).
retrust() {
  local keys=${1:?usage: scripts/lab.sh retrust KEYID[,KEYID] [name…]}; shift
  [[ $keys =~ '^[0-9a-f,]+$' ]] || { echo "key ids are hex, comma-separated"; exit 2; }
  local e n kind c name
  for e in $(selected "$@"); do
    n=$(field $e 1) kind=$(field $e 5)
    [[ $(vm_status $n) == Running ]] || { echo "== $n is not running"; continue; }
    [[ $kind == freebsd ]] && { echo "== $n: no FreeBSD agent yet (skipped)"; continue; }
    echo "== $n ($kind)"
    case $kind in
      systemd) limactl shell $n sudo sh -c "paddock agent trust reset --admin-keys $keys --yes && systemctl restart paddock-agent" ;;
      openrc) limactl shell $n sudo sh -c "paddock agent trust reset --admin-keys $keys --yes && rc-service paddock-agent restart >/dev/null" ;;
      windows) winps $n <<PS
\$exe = "\$env:ProgramFiles\\Paddock\\paddock.exe"
& \$exe agent trust reset --admin-keys $keys --yes 2>&1 | % { "\$_" }
Restart-Service Paddock
PS
        ;;
      docker|podman)
        for c in $CONTAINERS; do
          [[ $(field $c 1) == $kind ]] || continue
          name=$(field $c 2)
          limactl shell $n sh -c "sudo $kind exec $name /usr/bin/paddock agent trust reset --admin-keys $keys --yes && sudo $kind restart $name >/dev/null && echo '   $name restarted'"
        done ;;
    esac
  done
}

status() {
  limactl list | grep -E '^NAME|^paddock-' || true
  for e in $LAB; do
    local n=$(field $e 1) kind=$(field $e 5)
    [[ $(vm_status $n) == Running ]] || continue
    case $kind in
      systemd) echo "$n agent: $(limactl shell $n systemctl is-active paddock-agent 2>/dev/null || true)" ;;
      openrc) echo "$n agent: $(limactl shell $n sudo rc-service paddock-agent status 2>/dev/null | tail -1 || true)" ;;
      docker) limactl shell $n sudo docker ps --format '{{.Names}}: {{.Status}}' 2>/dev/null | sed "s/^/$n: /" ;;
      podman) limactl shell $n sudo podman ps --format '{{.Names}}: {{.Status}}' 2>/dev/null | sed "s/^/$n: /" ;;
      windows) echo "$n agent: $(winps $n <<<'& "$env:ProgramFiles\Paddock\paddock.exe" agent service status' || true)" ;;
      freebsd) echo "$n agent: none (no FreeBSD agent yet)" ;;
    esac
  done
}

stop() { for e in $(selected "$@"); do limactl stop $(field $e 1) 2>/dev/null || true; done; }

# Joins VMs to the tailnet so the Mac reaches them (SSH, VNC, RDP) at their
# 100.x address, like real machines elsewhere. Containers share their VM's.
# The key is copied into the VM for `tailscale up` and deleted right after.
tailscale() {
  local key=${PADDOCK_TS_AUTHKEY_FILE:-$HOME/.config/paddock-dev/ts-authkey} e n kind
  [[ -s $key ]] || { echo "!! no auth key at $key (a reusable key from the Tailscale admin console)"; return 1; }
  for e in $(selected "$@"); do
    n=$(field $e 1) kind=$(field $e 5)
    [[ $(vm_status $n) == Running ]] || { echo "== $n is not running"; continue; }
    [[ $kind == freebsd ]] && { echo "== $n: no FreeBSD agent yet (skipped)"; continue; }
    echo "== $n: tailscale"
    if [[ $kind == windows ]]; then
      limactl copy "$key" $n:ts-authkey
      winps $n <<PS
\$ts = 'C:\\Program Files\\Tailscale\\tailscale.exe'
if (-not (Test-Path \$ts)) {
  Invoke-WebRequest https://pkgs.tailscale.com/stable/tailscale-setup-latest-arm64.msi -OutFile \$env:TEMP\\ts.msi
  Start-Process msiexec -Wait -ArgumentList '/i', "\$env:TEMP\\ts.msi", '/qn', 'TS_UNATTENDEDMODE=always'
}
for (\$i = 0; \$i -lt 30 -and (Get-Service Tailscale -ErrorAction SilentlyContinue).Status -ne 'Running'; \$i++) { Start-Sleep 1 }
Start-Sleep 3
& \$ts up --unattended --hostname=$n "--auth-key=file:\$((Resolve-Path ts-authkey).Path)" 2>&1 | % { "\$_" }
Remove-Item ts-authkey
& \$ts ip -4
PS
      continue
    fi
    limactl copy "$key" $n:/tmp/ts-authkey
    limactl shell $n sudo sh -eu -c '
      chmod 600 /tmp/ts-authkey
      if ! command -v tailscale >/dev/null; then
        if command -v apk >/dev/null; then apk add -q tailscale >/tmp/ts-install.log 2>&1
        else curl -fsSL https://tailscale.com/install.sh | sh >/tmp/ts-install.log 2>&1; fi
      fi
      if command -v rc-service >/dev/null; then rc-update add tailscale default >/dev/null 2>&1 || true; rc-service tailscale start >/dev/null 2>&1 || true
      else systemctl enable --now tailscaled >/dev/null 2>&1 || true; fi
      tailscale up --hostname="$1" --auth-key=file:/tmp/ts-authkey; rc=$?
      rm -f /tmp/ts-authkey
      tailscale ip -4; exit $rc' sh $n || echo "!! $n: tailscale failed (see /tmp/ts-install.log in the VM)"
  done
}

destroy() {
  local names=($(for e in $(selected "$@"); do field $e 1; done))
  read -q "?Delete ${names[*]}? [y/N] " || { echo; exit 0; }
  echo; for n in $names; do limactl delete -f $n; done
}

cmd=${1:-}; shift || true
case $cmd in
  up|enroll|update|retrust|status|stop|destroy|tailscale) $cmd "$@" ;;
  *) sed -n '2,21p' "$0"; exit 2 ;;
esac
