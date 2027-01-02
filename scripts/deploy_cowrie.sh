#!/bin/bash
#
# Deploy the CHN cowrie sensor (main-line cowrie/cowrie — official upstream
# image, cowrie v3.1.14 + hpfeeds3 output built in) publishing to a CHN
# hpfeeds broker.
#
# Usage: deploy_cowrie.sh <CHN_SERVER_URL> <DEPLOY_KEY> [ARCH]
#   e.g. sudo bash deploy.sh https://mhn.h-i-r.net AyBab7u
#
# ARCH ($3) is accepted for UI-compat (the Deploy tab appends "-arm" when
# the ARM architecture dropdown is selected) but is ignored: cowrie/cowrie
# is multi-arch (linux/amd64 + linux/arm64), so Docker pulls the right
# manifest automatically. 32-bit ARM (arm/v7 — Pi 2 / Zero W class) is
# DEPRECATED: upstream publishes no arm/v7 manifest; use the legacy
# ax0n/cowrie:2.3.0 wrapper build for those boards.
#
# Target hardware: Raspberry Pi 3/4/5, Zero 2W (arm64) or plain x86_64.
# The image is distroless-based and runs as non-root uid 999; its state
# lives in /cowrie/cowrie-git/{var,etc} (unmounted here — logs go to
# docker logs, session state is ephemeral, fine for a honeypot).
#
# Layout: everything lives in ./cowrie/ (docker-compose.yml, cowrie.env,
# sensor.json) so co-located honeypots (e.g. dionaea) never clobber each
# other's compose file.
#
# Idempotency: re-running is safe.
#   - Registration is cached in ./cowrie/sensor.json; CHN-Server creates a
#     NEW sensor row on every POST /api/sensor/ (and rate-limits 10/min),
#     so re-POSTing would spam the registry. Delete sensor.json to force a
#     fresh registration.
#   - Docker is installed via get.docker.com only if missing; /etc/docker/
#     daemon.json gets log rotation + containerd-snapshotter=false only if
#     absent/incomplete; docker restarts only when daemon.json changed.
#   - The real sshd is moved off port 22 to 2101 (cowrie needs 22) only if
#     it isn't already on 2101.
#   - zram swap is enabled via systemd-zram-generator (native on Raspberry
#     Pi OS) only if no zram device is active. Colliding zram-tools is NOT
#     installed.
#
# The script self-completes: it ends with `docker compose up -d` +
# `docker compose ps` inside ./cowrie/, so the one-liner from the CHN
# Deploy tab is all a human needs to run.

set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <CHN_SERVER_URL> <DEPLOY_KEY> [ARCH]" >&2
  exit 1
fi

URL=$1
DEPLOY=$2
ARCH=${3:-}
SERVER=$(echo "${URL}" | awk -F/ '{print $3}')

# Upstream cowrie release the image is pinned to (github tag v3.1.14;
# DockerHub tag has no "v" prefix).
VERSION=3.1.14
# Main-line maintainer image (amd64 + arm64). Pinned, not :latest.
IMAGE=cowrie/cowrie
IMAGE_VERSION=${VERSION}

SSHD_PORT=2101

# ---------------------------------------------------------------- helpers

log() { echo "[deploy-cowrie] $*"; }

ensure_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    log 'Docker not found — installing via get.docker.com...'
    curl -fsSL https://get.docker.com | sh
  else
    log "Docker already installed: $(docker --version)"
  fi

  if ! docker compose version >/dev/null 2>&1; then
    log 'compose plugin missing — installing docker-compose-plugin...'
    apt-get update -qq
    apt-get install -y docker-compose-plugin
  fi

  systemctl enable --now docker >/dev/null 2>&1 || true
}

ensure_daemon_json() {
  # Log rotation for json-file driver + disable the containerd snapshotter
  # (the Pi kernel's overlayfs/layer handling corrupts images with it on;
  # see PI-SENSOR-REFRESH-PLAN.md). Idempotent: only touch the file when
  # it is missing or lacks our settings.
  local changed=0
  mkdir -p /etc/docker
  if [ ! -f /etc/docker/daemon.json ]; then
    changed=1
  elif ! grep -q 'containerd-snapshotter' /etc/docker/daemon.json; then
    # Existing file without our quirk fix — merge by rewriting the whole
    # file; existing operators who care will notice and re-add their keys.
    changed=1
  fi

  if [ "${changed}" -eq 1 ]; then
    log 'Writing /etc/docker/daemon.json (log rotation + snapshotter off)...'
    cat > /etc/docker/daemon.json <<'DAEMON'
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "features": {
    "containerd-snapshotter": false
  }
}
DAEMON
    log 'Restarting docker to apply daemon.json...'
    systemctl restart docker
  else
    log 'daemon.json already configured; docker untouched.'
  fi
}

ensure_zram() {
  # 1GB-RAM Pis: zram swap via systemd-zram-generator (native on Raspberry
  # Pi OS). Do NOT install zram-tools — its units collide.
  if swapon --show=NAME 2>/dev/null | grep -q '^/dev/zram'; then
    log 'zram swap already active.'
    return 0
  fi
  if ! dpkg -s systemd-zram-generator >/dev/null 2>&1; then
    log 'Installing systemd-zram-generator...'
    apt-get update -qq
    apt-get install -y systemd-zram-generator || {
      log 'WARN: could not install systemd-zram-generator; skipping zram.'
      return 0
    }
  fi
  if [ ! -f /etc/systemd/zram-generator.conf ]; then
    cat > /etc/systemd/zram-generator.conf <<'ZRAM'
[zram0]
zram-size = min(ram / 2, 512)
compression-type = zstd
ZRAM
  fi
  systemctl daemon-reload
  systemctl restart systemd-zram-generator || true
  log 'zram swap enabled via systemd-zram-generator.'
}

ensure_sshd_port() {
  # Cowrie binds host port 22; the real sshd must move to ${SSHD_PORT}.
  # Idempotent: check the *effective* port first, only sed+restart if needed.
  local current
  current=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')
  [ -z "${current}" ] && current=22

  if [ "${current}" = "${SSHD_PORT}" ]; then
    log "sshd already listening on ${SSHD_PORT}; nothing to do."
    return 0
  fi

  log "Moving real sshd from port ${current} to ${SSHD_PORT} (cowrie needs 22)..."
  sed -i -E 's/^([#[:space:]]*)Port[[:space:]]+.*/Port '"${SSHD_PORT}"'/' /etc/ssh/sshd_config
  grep -qE '^Port[[:space:]]+'"${SSHD_PORT}" /etc/ssh/sshd_config || \
    echo "Port ${SSHD_PORT}" >> /etc/ssh/sshd_config
  # Include-dirs override the main file — fix any Port line there too.
  local f
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -e "${f}" ] || continue
    sed -i -E 's/^([#[:space:]]*)Port[[:space:]]+.*/Port '"${SSHD_PORT}"'/' "${f}"
  done

  if sshd -t; then
    systemctl restart ssh 2>/dev/null || service ssh restart || true
    sleep 1
    local new
    new=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')
    if [ "${new}" = "${SSHD_PORT}" ]; then
      log "sshd now on port ${SSHD_PORT}. Reach the real shell with: ssh -p ${SSHD_PORT} <user>@$(hostname)"
    else
      log "WARN: sshd still reports port ${new}; check /etc/ssh/sshd_config manually." >&2
    fi
  else
    log 'ERROR: sshd -t failed after edit — sshd left on its previous port. Fix /etc/ssh/sshd_config before relying on 22.' >&2
  fi
}

# ------------------------------------------------------------------ main

# Root check — the one-liner runs via sudo, but be explicit.
if [ "$(id -u)" -ne 0 ]; then
  echo 'Run with sudo: sudo bash deploy.sh <URL> <DEPLOY_KEY>' >&2
  exit 1
fi

ensure_docker
ensure_daemon_json
ensure_zram
ensure_sshd_port

APP_DIR=cowrie
mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

SENSOR_FILE=sensor.json

if [ -f "${SENSOR_FILE}" ]; then
  log "Reusing cached registration from ${SENSOR_FILE}..."
  SENSOR_JSON=$(cat "${SENSOR_FILE}")
else
  HOSTNAME=$(hostname)
  IP=$(curl -s ifconfig.me || true)

  log 'Registering sensor with CHN server...'
  SENSOR_JSON=$(curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"cowrie-${HOSTNAME}\",\"hostname\":\"${HOSTNAME}\",\"ip\":\"${IP}\",\"honeypot\":\"cowrie\",\"deploy_key\":\"${DEPLOY}\"}" \
    "${URL}/api/sensor/")

  if ! echo "${SENSOR_JSON}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d.get('identifier') and d.get('secret')" 2>/dev/null; then
    echo "ERROR: Registration failed. Response was: ${SENSOR_JSON}" >&2
    exit 1
  fi

  # Persist the full sensor JSON (name/identifier/secret/...) for reuse.
  echo "${SENSOR_JSON}" > "${SENSOR_FILE}"
  log "Cached registration in ${APP_DIR}/${SENSOR_FILE}"
fi

IDENTIFIER=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['identifier'])")
SECRET=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['secret'])")

log 'Creating docker-compose.yml...'
cat << EOF > docker-compose.yml
services:
  cowrie:
    image: ${IMAGE}:${IMAGE_VERSION}
    restart: always
    ports:
      - "22:2222"
      - "23:2223"
    env_file:
      - cowrie.env
EOF
log 'Done!'

# Upstream cowrie's hpfeeds3 output has no tags option, so there is no bare
# TAGS= here (the STINGAR fork's tags/reported_ip were never consumed by
# mnemosyne anyway).
log 'Creating cowrie.env...'
cat << EOF > cowrie.env
COWRIE_TELNET_ENABLED=yes

COWRIE_OUTPUT_HPFEEDS3_ENABLED=true
COWRIE_OUTPUT_HPFEEDS3_SERVER=${SERVER}
COWRIE_OUTPUT_HPFEEDS3_PORT=10000
COWRIE_OUTPUT_HPFEEDS3_IDENTIFIER=${IDENTIFIER}
COWRIE_OUTPUT_HPFEEDS3_SECRET=${SECRET}
COWRIE_OUTPUT_HPFEEDS3_CHANNEL=cowrie.sessions
EOF
log 'Done!'

log 'Starting cowrie...'
docker compose up -d
docker compose ps

echo ''
echo 'Cowrie sensor deployed.'
echo '  - SSH bait on port 22, telnet bait on 23.'
echo "  - Real sshd moved to port ${SSHD_PORT} (if it wasn't already there)."
echo '  - Type "docker compose ps" / "docker compose logs" in ./cowrie/ to inspect.'
