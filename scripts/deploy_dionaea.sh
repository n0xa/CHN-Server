#!/bin/bash
#
# Deploy the CHN dionaea sensor (ax0n/dionaea — DinoTools dionaea master +
# hpfeeds ihandler, CHN bundle build) publishing to a CHN hpfeeds broker.
#
# Usage: deploy_dionaea.sh <CHN_SERVER_URL> <DEPLOY_KEY> [ARCH]
#   e.g. sudo bash deploy.sh https://mhn.h-i-r.net AyBab7u
#
# ARCH ($3) is accepted for UI-compat (the Deploy tab appends "-arm" when
# the ARM architecture dropdown is selected) but is ignored: ax0n/dionaea:2.3.1
# is multi-arch (linux/amd64 + linux/arm/v7 + linux/arm64), so Docker pulls
# the right manifest automatically.
#
# Target hardware: anything from a Raspberry Pi 2 (BCM2836, ARMv7 32-bit,
# 1GB RAM) up to Pi 3/4/5 / Zero 2W (arm64) and plain x86_64 VMs.
#
# Layout: everything lives in ./dionaea/ (docker-compose.yml, dionaea.env,
# sensor.json, var/) so co-located honeypots (e.g. cowrie) never clobber
# each other's compose file.
#
# Idempotency: re-running is safe.
#   - Registration is cached in ./dionaea/sensor.json; CHN-Server creates a
#     NEW sensor row on every POST /api/sensor/ (and rate-limits 10/min),
#     so re-POSTing would spam the registry. Delete sensor.json to force a
#     fresh registration.
#   - Docker is installed via get.docker.com only if missing; /etc/docker/
#     daemon.json gets log rotation + containerd-snapshotter=false only if
#     absent/incomplete; docker restarts only when daemon.json changed.
#   - The real sshd is moved off port 22 to 2101 only if it isn't already
#     on 2101 (dionaea itself doesn't bind 22, but doing this here keeps
#     a cowrie+dionaea Pi deploy order-independent).
#   - zram swap is enabled via systemd-zram-generator (native on Raspberry
#     Pi OS) only if no zram device is active. Colliding zram-tools is NOT
#     installed.
#
# The ax0n/dionaea image is self-sufficient: its entrypoint generates
# ihandlers-enabled/hpfeeds.yaml from the HPFEEDS_* env vars below (server,
# port, ident, secret, reconnect_timeout). Dionaea runs in host network
# mode to get the full raw port spread (ftp 21, 42, epmap 135, smb 445,
# mssql 1433, sip 5060, mysql 3306, memcache 11211, mongodb 27017, mqtt
# 1883, pptp 1723).
#
# The script self-completes: it ends with `docker compose up -d` +
# `docker compose ps` inside ./dionaea/, so the one-liner from the CHN
# Deploy tab is all a human needs to run.
#
# NOTE: ./var (captures/bistreams/sqlite) grows with traffic on 1GB-RAM
# Pis — the old rig had a daily cleanup cron; port it if this box soaks.

set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <CHN_SERVER_URL> <DEPLOY_KEY> [ARCH]" >&2
  exit 1
fi

URL=$1
DEPLOY=$2
ARCH=${3:-}
SERVER=$(echo "${URL}" | awk -F/ '{print $3}')

VERSION=2.3.1
IMAGE=ax0n/dionaea

SSHD_PORT=2101

# ---------------------------------------------------------------- helpers

log() { echo "[deploy-dionaea] $*"; }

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
  # Idempotent: check the *effective* sshd port first, only sed+restart if
  # it isn't already on ${SSHD_PORT}. (Dionaea doesn't bind 22, but a
  # cowrie+dionaea Pi needs the real sshd off 22 eventually, and doing it
  # here keeps deploy order irrelevant.)
  local current
  current=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')
  [ -z "${current}" ] && current=22

  if [ "${current}" = "${SSHD_PORT}" ]; then
    log "sshd already listening on ${SSHD_PORT}; nothing to do."
    return 0
  fi

  log "Moving real sshd from port ${current} to ${SSHD_PORT}..."
  sed -i -E 's/^([#[:space:]]*)Port[[:space:]]+.*/Port '"${SSHD_PORT}"'/' /etc/ssh/sshd_config
  grep -qE '^Port[[:space:]]+'"${SSHD_PORT}" /etc/ssh/sshd_config || \
    echo "Port ${SSHD_PORT}" >> /etc/ssh/sshd_config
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
    log 'ERROR: sshd -t failed after edit — sshd left on its previous port.' >&2
  fi
}

ensure_ufw_ftp_pasv() {
  # Dionaea FTP PASV data connections come from the kernel ephemeral port
  # range (default 32768-60999). On a default-deny-ufw host these inbound
  # data connections get refused, breaking passive transfers (banner/auth on
  # :21 still work, which makes it look like FTP is half-broken). Allow the
  # range idempotently; no-op when ufw is absent or inactive.
  command -v ufw >/dev/null 2>&1 || { log 'ufw not present; skipping FTP PASV rule.'; return 0; }
  ufw status 2>/dev/null | grep -q 'Status: active' || { log 'ufw not active; skipping FTP PASV rule.'; return 0; }
  local lo hi
  read lo hi < /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || { lo=32768; hi=60999; }
  if ufw status numbered 2>/dev/null | grep -q "${lo}:${hi}/tcp"; then
    log "ufw already allows the FTP PASV ephemeral range (${lo}-${hi})."
    return 0
  fi
  ufw allow "${lo}:${hi}/tcp" comment 'ftp passive data' >/dev/null
  log "ufw: allowed ${lo}:${hi}/tcp for dionaea FTP PASV data connections."
}

# ------------------------------------------------------------------ main

if [ "$(id -u)" -ne 0 ]; then
  echo 'Run with sudo: sudo bash deploy.sh <URL> <DEPLOY_KEY>' >&2
  exit 1
fi

ensure_docker
ensure_daemon_json
ensure_zram
ensure_sshd_port
ensure_ufw_ftp_pasv

APP_DIR=dionaea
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
    -d "{\"name\":\"dionaea-${HOSTNAME}\",\"hostname\":\"${HOSTNAME}\",\"ip\":\"${IP}\",\"honeypot\":\"dionaea\",\"deploy_key\":\"${DEPLOY}\"}" \
    "${URL}/api/sensor/")

  if ! echo "${SENSOR_JSON}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d.get('identifier') and d.get('secret')" 2>/dev/null; then
    echo "ERROR: Registration failed. Response was: ${SENSOR_JSON}" >&2
    exit 1
  fi

  echo "${SENSOR_JSON}" > "${SENSOR_FILE}"
  log "Cached registration in ${APP_DIR}/${SENSOR_FILE}"
fi

IDENTIFIER=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['identifier'])")
SECRET=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['secret'])")

log 'Creating docker-compose.yml...'
cat << EOF > docker-compose.yml
services:
  dionaea:
    image: ${IMAGE}:${VERSION}
    restart: always
    network_mode: host
    cap_add:
      - NET_ADMIN
    volumes:
      # Captured files, bistreams and the sqlite database persist here;
      # clean up periodically on 1GB-RAM Pis.
      - ./var:/opt/dionaea/var
    env_file:
      - dionaea.env
EOF
log 'Done!'

# The image entrypoint turns these into ihandlers-enabled/hpfeeds.yaml on
# first start; no hand-written yaml needed.
log 'Creating dionaea.env...'
cat << EOF > dionaea.env
HPFEEDS_SERVER=${SERVER}
HPFEEDS_PORT=10000
HPFEEDS_IDENT=${IDENTIFIER}
HPFEEDS_SECRET=${SECRET}
HPFEEDS_RECONNECT_TIMEOUT=10.0
EOF
log 'Done!'

log 'Starting dionaea...'
docker compose up -d
docker compose ps

echo ''
echo 'Dionaea sensor deployed.'
echo '  - Host-network ports: 21, 42, 80, 135, 445, 1433, 1883, 3306, 5060, 11211, 27017, 1723.'
echo '  - Type "docker compose ps" / "docker compose logs" in ./dionaea/ to inspect.'
