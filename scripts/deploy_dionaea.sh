#!/bin/bash
#
# Deploy the CHN dionaea sensor (main-line cowrie/dionaea image + hpfeeds
# ihandler) publishing to a CHN hpfeeds broker.
#
# Usage: deploy_dionaea.sh <CHN_SERVER_URL> <DEPLOY_KEY> [ARCH]
#   e.g. sudo bash deploy.sh https://mhn.h-i-r.net AyBab7u
#
# ARCH ($3) is accepted for UI-compat (the Deploy tab appends "-arm" when
# the ARM architecture dropdown is selected) but is ignored: cowrie/dionaea
# is multi-arch (linux/amd64 + linux/arm64), so Docker pulls the right
# manifest automatically.
#
# Target hardware: arm64 (Raspberry Pi 3/4/5, Zero 2W) or amd64. 32-bit
# ARM (Pi 2 / arm/v7) is DEPRECATED. The old ax0n/dionaea wrapper builds
# stay on DockerHub as legacy arm/v7 fallbacks; new deploys use the
# genuine maintainer image, version-pinned (not :latest).
#
# Image: cowrie/dionaea:0.12.0 — the latest tag actually PUBLISHED on
# DockerHub (the GitHub repo is further along at v0.12.9, but the
# DockerHub publish lags; pin what's published). trixie-slim runtime
# (gdb/vim/nc inside for debugging), cap_net_bind_service baked in via
# setcap — but the container still needs NET_ADMIN for the full service
# set, which compose grants. libemu is gone upstream; the image ships
# speakeasy-emulator + unicorn instead.
#
# Image behavior you need to know (verified against docker/entrypoint.sh
# and modules/python/dionaea/hpfeeds.py at tag v0.12.0):
#   - The entrypoint stages config on first run: if /opt/dionaea/etc/
#     dionaea does NOT exist it copies the image's template/etc into it
#     (same for var/lib and var/log from template/). With ./etc bind-
#     mounted, that copy would land in the host dir. This script PRE-SEEDS
#     ./etc and ./var from the image template itself (throwaway docker
#     run), so the mount is complete from the start and the entrypoint
#     never clobbers it.
#   - The entrypoint has NO hpfeeds env handling. This script generates
#     ./etc/dionaea/ihandlers-enabled/hpfeeds.yaml directly (dionaea.cfg
#     loads ihandler_configs=@DIONAEA_CONFDIR@/ihandlers-enabled/*.yaml;
#     keys per hpfeeds.py: server, port, ident, secret, reconnect_timeout).
#   - dionaea drops privileges to its system `dionaea` user (useradd -r;
#     the uid is NOT 1000 and typically differs from the host user, unlike
#     the old ax0n builds), so the bind-mounted ./etc and ./var are
#     chowned to the container's dionaea uid/gid — otherwise captures and
#     the sqlite db fail to write.
#   - The default blackhole.yaml listens on telnet 23/tcp; when cowrie is
#     co-located (it owns host port 23) that collides. This script writes
#     a blackhole.yaml with DNS/NTP only.
#   - Known rough edge (documented, not fixed): dionaea's connection.c has
#     a ~10s DNS-resolve timeout, so on a cold boot with DNS not yet up the
#     first hpfeeds connect attempt burns that before retrying after
#     reconnect_timeout. Harmless on arm64; the ax0n entrypoint's DNS-wait
#     loop is not carried over.
#
# Dionaea runs in host network mode to get the full raw port spread (ftp
# 21, 42, epmap 135, smb 445, mssql 1433, sip 5060, mysql 3306, memcache
# 11211, mongodb 27017, mqtt 1883, pptp 1723, ...).
#
# Layout: everything lives in ./dionaea/ (docker-compose.yml, sensor.json,
# etc/, var/) so co-located honeypots (e.g. cowrie) never clobber each
# other's compose file.
#
# Idempotency: re-running is safe.
#   - Registration is cached in ./dionaea/sensor.json; CHN-Server creates
#     a NEW sensor row on every POST /api/sensor/ (and rate-limits 10/min),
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
#   - Template seed is a no-op when ./etc/dionaea already exists (cp -au);
#     the hpfeeds.yaml/blackhole.yaml are rewritten from sensor.json every
#     run so ident/secret never drift.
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

# Main-line maintainer image (amd64 + arm64). 0.12.0 is the latest
# PUBLISHED DockerHub tag at time of writing (the GitHub repo is at v0.12.9
# but the DockerHub publish lags). Pinned, not :latest.
IMAGE=cowrie/dionaea
IMAGE_VERSION=0.12.0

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

# ------------------------------------------------- etc/var template seed
# The image stages its default config on first run (entrypoint copies
# template/etc -> etc/dionaea when etc/dionaea is absent; same for var/lib
# and var/log). Pre-seed from the image itself so the bind-mounted dirs are
# complete before dionaea ever starts and the entrypoint never has to
# touch them. No-op on re-runs (cp -au only copies newer files).
log 'Seeding ./etc and ./var from the image template...'
mkdir -p etc var
docker run --rm \
  -v "${PWD}/etc:/seed/etc" \
  -v "${PWD}/var:/seed/var" \
  --entrypoint /bin/sh "${IMAGE}:${IMAGE_VERSION}" -c '
    set -e
    cd /seed/etc && cp -au /opt/dionaea/template/etc/. .
    cd /seed/var && cp -au /opt/dionaea/template/lib . && cp -au /opt/dionaea/template/log .
  '

# ------------------------------------------------- hpfeeds ihandler config
# The upstream entrypoint has NO hpfeeds env handling — dionaea.cfg loads
# ihandlers-enabled/*.yaml, so generate the yaml directly. Regenerated on
# every run so ident/secret stay in sync with sensor.json.
log 'Generating ihandlers-enabled/hpfeeds.yaml...'
mkdir -p etc/dionaea/ihandlers-enabled
cat > etc/dionaea/ihandlers-enabled/hpfeeds.yaml <<EOF
- name: hpfeeds
  config:
    server: "${SERVER}"
    port: 10000
    ident: "${IDENTIFIER}"
    secret: "${SECRET}"
    reconnect_timeout: 10.0
EOF

# ------------------------------------------------- blackhole: no telnet 23
# The image default blackhole.yaml also listens on 23/tcp; cowrie owns
# host port 23 when co-located. DNS/NTP only.
log 'Writing services-enabled/blackhole.yaml (telnet removed for cowrie)...'
cat > etc/dionaea/services-enabled/blackhole.yaml <<'EOF'
- name: blackhole
  config:
    services:
      # DNS
      - port: 53
        protocol: udp
      - port: 53
        protocol: tcp

      # NTP
      - port: 123
        protocol: udp
EOF

# ------------------------------------------------- bind-mount ownership
# dionaea execs as its system `dionaea` user (useradd -r — the uid is NOT
# 1000 and typically differs from the host user), so the root/axon-owned
# host dirs must belong to that uid or captures/sqlite writes fail.
DIONAEA_UIDGID=$(docker run --rm --entrypoint /bin/sh "${IMAGE}:${IMAGE_VERSION}" -c 'echo "$(id -u dionaea):$(id -g dionaea)"')
log "chown ./etc ./var to container dionaea uid:gid (${DIONAEA_UIDGID})..."
chown -R "${DIONAEA_UIDGID}" etc var

log 'Creating docker-compose.yml...'
cat << EOF > docker-compose.yml
services:
  dionaea:
    image: ${IMAGE}:${IMAGE_VERSION}
    restart: always
    network_mode: host
    cap_add:
      - NET_ADMIN
    volumes:
      # Full config tree (dionaea.cfg, services-enabled/, ihandlers-enabled/
      # with the generated hpfeeds.yaml) — persists across recreates.
      - ./etc:/opt/dionaea/etc
      # Captured files, bistreams and the sqlite database persist here;
      # clean up periodically on 1GB-RAM Pis.
      - ./var:/opt/dionaea/var
EOF
log 'Done!'

log 'Starting dionaea...'
docker compose up -d
docker compose ps

echo ''
echo 'Dionaea sensor deployed.'
echo '  - Host-network ports: 21, 42, 80, 135, 445, 1433, 1883, 3306, 5060, 11211, 27017, 1723.'
echo '  - hpfeeds ihandler config: ./dionaea/etc/dionaea/ihandlers-enabled/hpfeeds.yaml'
echo '  - Type "docker compose ps" / "docker compose logs" in ./dionaea/ to inspect.'