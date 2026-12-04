#!/usr/bin/env bash
# Called through SSH with a private staging directory and validated arguments.
set -euo pipefail
umask 077
bind_ip=$1
port=$2
san=$3
stage=$(dirname -- "$0")
config=/etc/amnezia-worker
socket=/var/run/docker.sock
container=amnezia-worker
volume=amnezia_worker_data
image=amnezia-worker:managed
label=io.amnezia.worker.managed
identity="$bind_ip:$port $san"

[[ $(uname -s) == Linux && -S $socket ]] || exit 20
for tool in docker openssl flock ss ip; do command -v "$tool" >/dev/null || exit 20; done
addresses=$(ip -o -4 addr show) || exit 20
awk -v ip="$bind_ip" '$3 == "inet" {split($4, a, "/"); if (a[1] == ip) found=1} END {exit !found}' <<< "$addresses" || exit 24
# Never inherit the SSH user's Docker context or target a remote daemon.
docker() { command docker --host "unix://$socket" "$@"; }
docker info >/dev/null 2>&1 || exit 20
mkdir -p -- "$config" || exit 25
[[ ! -L $config && $(stat -c '%u:%a' "$config") == 0:700 ]] || exit 25
exec 9<"$config"
flock -n 9 || exit 21

if [[ -f $config/runtime/identity ]]; then
    [[ $(<"$config/runtime/identity") == "$identity" ]] || exit 22
else
    [[ ! -e $config/runtime ]] || exit 22
fi

if docker container inspect "$container" >/dev/null 2>&1; then
    [[ $(docker inspect -f '{{index .Config.Labels "io.amnezia.worker.managed"}}' "$container") == 1 && -f $config/runtime/identity ]] || exit 22
    [[ $(docker inspect -f '{{with index .HostConfig.PortBindings "8443/tcp"}}{{range .}}{{.HostIp}}:{{.HostPort}}{{end}}{{end}}' "$container") == "$bind_ip:$port" ]] || exit 22
    docker start "$container" >/dev/null 2>&1 || exit 24
else
    # Docker still performs the authoritative bind check when it starts the container.
    listeners=$(ss -H -ltn "sport = :$port") || exit 20
    [[ -z $listeners ]] || exit 24
    build=$(mktemp -d "$config/.build.XXXXXXXX") || exit 25
    cleanup() {
        rm -rf -- "$build"
        if [[ -n ${scratch:-} ]]; then rm -rf -- "$scratch"; fi
    }
    trap cleanup EXIT
    mkdir -m 755 "$build/worker" || exit 25
    for file in Dockerfile __init__.py __main__.py docker.py events.py server.py; do
        # Docker COPY preserves modes, and the image runs as UID 65534.
        install -m 644 -- "$stage/$file" "$build/worker/$file" || exit 25
    done
    docker build -f "$build/worker/Dockerfile" -t "$image" "$build" >/dev/null 2>&1 || exit 23
    docker volume create "$volume" >/dev/null 2>&1 || exit 25
    new_identity=0
    if [[ ! -f $config/runtime/identity ]]; then
        scratch=$(mktemp -d "$config/.setup.XXXXXXXX") || exit 25
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -nodes -days 365 -subj '/CN=Amnezia Worker' -addext "subjectAltName=$san" \
            -addext 'basicConstraints=critical,CA:FALSE' \
            -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1 || exit 25
        openssl rand -hex 32 > "$scratch/token" || exit 25
        printf '%s\n' "$identity" > "$scratch/identity" || exit 25
        chown -R 65534:65534 "$scratch" || exit 25
        mv -T -- "$scratch" "$config/runtime" || exit 25
        new_identity=1
    fi
    if ! id=$(docker create --name "$container" --label "$label=1" --restart unless-stopped \
        --group-add "$(stat -c '%g' "$socket")" --cap-drop ALL --security-opt no-new-privileges --read-only \
        -p "$bind_ip:$port:8443" \
        --mount "type=bind,src=$socket,dst=$socket,readonly" \
        --mount "type=bind,src=$config/runtime,dst=/config,readonly" \
        --mount "type=volume,src=$volume,dst=/data" "$image" 2>/dev/null); then
        if [[ $new_identity == 1 ]]; then rm -rf -- "$config/runtime"; fi
        exit 24
    fi
    if ! docker start "$id" >/dev/null 2>&1; then
        if docker rm "$id" >/dev/null 2>&1 && [[ $new_identity == 1 ]]; then rm -rf -- "$config/runtime"; fi
        exit 24
    fi
fi
printf 'AMNEZIA_WORKER_RESULT\n'
cat "$config/runtime/token" "$config/runtime/cert.pem"
