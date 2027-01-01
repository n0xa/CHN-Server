#!/bin/bash
#
# Deploy DinoTools dionaea (ax0n/dionaea) publishing to a CHN hpfeeds broker.
#
# Usage: ./deploy_dionaea_upstream.sh <CHN_SERVER_URL> <DEPLOY_KEY>
#   e.g. ./deploy_dionaea_upstream.sh https://mhn.h-i-r.net <deploy_key>
#
# Target hardware: Raspberry Pi 2 (BCM2836, ARMv7 32-bit, 1GB RAM) —
# PI-SENSOR-REFRESH-PLAN.md §2. ax0n/dionaea:2.3.0 is multi-arch
# (amd64/arm/v7/arm64), so it runs on Pi 2 through Pi 5 / Zero 2W alike.
#
# Layout: everything lives in ./dionaea/ (docker-compose.yml, dionaea.env,
# sensor.json, var/) so co-located honeypots (e.g. cowrie) never clobber
# each other's compose file. Re-running the script is idempotent: it reuses
# the cached registration and just rewrites the compose/env files.
#
# Registration: first run POSTs to ${URL}/api/sensor/ and caches the
# identifier/secret in ./dionaea/sensor.json. Subsequent runs skip
# registration — CHN-Server creates a NEW sensor row on every POST (and
# rate-limits 10/min), so re-POSTing would spam the registry. This mirrors
# the old STINGAR entrypoints, which cached creds in dionaea.json.
# Delete ./dionaea/sensor.json to force a fresh registration.
#
# The ax0n/dionaea image is self-sufficient: its entrypoint generates
# ihandlers-enabled/hpfeeds.yaml from the HPFEEDS_* env vars below (server,
# port, ident, secret, reconnect_timeout), so this script no longer
# hand-writes the yaml into the template path. Dionaea runs in host network
# mode to get the full raw port spread (ftp 21, 42, epmap 135, smb 445,
# mssql 1433, sip 5060, mysql 3306, memcache 11211, mongodb 27017, mqtt
# 1883, pptp 1723).

set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <CHN_SERVER_URL> <DEPLOY_KEY>" >&2
  exit 1
fi

URL=$1
DEPLOY=$2
SERVER=$(echo "${URL}" | awk -F/ '{print $3}')
VERSION=2.3.0

APP_DIR=dionaea
mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

SENSOR_FILE=sensor.json

if [ -f "${SENSOR_FILE}" ]; then
  echo "Reusing cached registration from ${SENSOR_FILE}..."
  SENSOR_JSON=$(cat "${SENSOR_FILE}")
else
  HOSTNAME=$(hostname)
  IP=$(curl -s ifconfig.me || true)

  echo 'Registering sensor with CHN server...'
  SENSOR_JSON=$(curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"dionaea-${HOSTNAME}\",\"hostname\":\"${HOSTNAME}\",\"ip\":\"${IP}\",\"honeypot\":\"dionaea\",\"deploy_key\":\"${DEPLOY}\"}" \
    "${URL}/api/sensor/")

  if ! echo "${SENSOR_JSON}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d.get('identifier') and d.get('secret')" 2>/dev/null; then
    echo "ERROR: Registration failed. Response was: ${SENSOR_JSON}" >&2
    exit 1
  fi

  # Persist the full sensor JSON (name/identifier/secret/...) for reuse.
  echo "${SENSOR_JSON}" > "${SENSOR_FILE}"
  echo "Cached registration in ${APP_DIR}/${SENSOR_FILE}"
fi

IDENTIFIER=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['identifier'])")
SECRET=$(echo "${SENSOR_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['secret'])")

echo 'Creating docker-compose.yml...'
cat << EOF > docker-compose.yml
services:
  dionaea:
    image: ax0n/dionaea:${VERSION}
    restart: always
    network_mode: host
    cap_add:
      - NET_ADMIN
    volumes:
      # Captured files, bistreams and the sqlite database persist here;
      # clean up periodically on 1GB-RAM Pis (old rig had a daily cron).
      - ./var:/opt/dionaea/var
    env_file:
      - dionaea.env
EOF
echo 'Done!'

# The image entrypoint turns these into ihandlers-enabled/hpfeeds.yaml on
# first start; no hand-written yaml needed.
echo 'Creating dionaea.env...'
cat << EOF > dionaea.env
HPFEEDS_SERVER=${SERVER}
HPFEEDS_PORT=10000
HPFEEDS_IDENT=${IDENTIFIER}
HPFEEDS_SECRET=${SECRET}
HPFEEDS_RECONNECT_TIMEOUT=10.0
EOF
echo 'Done!'

echo ''
echo 'Type "docker compose ps" to confirm your honeypot is running'
echo 'You may type "docker compose logs" to get any error or informational logs from your honeypot'