#!/bin/bash
#
# Deploy upstream cowrie (ax0n/cowrie multi-arch build of cowrie/cowrie
# v3.1.14) publishing to a CHN hpfeeds broker.
#
# Usage: ./deploy_cowrie_upstream.sh <CHN_SERVER_URL> <DEPLOY_KEY>
#   e.g. ./deploy_cowrie_upstream.sh https://mhn.h-i-r.net <deploy_key>
#
# Target hardware: Raspberry Pi 2 (BCM2836, ARMv7 32-bit, 1GB RAM) —
# PI-SENSOR-REFRESH-PLAN.md §2. Also fine on Pi 3/4/5 / Zero 2W (arm64).
#
# Layout: everything lives in ./cowrie/ (docker-compose.yml, cowrie.env,
# sensor.json) so co-located honeypots (e.g. dionaea) never clobber each
# other's compose file. Re-running the script is idempotent: it reuses the
# cached registration and just rewrites the compose/env files.
#
# Registration: first run POSTs to ${URL}/api/sensor/ and caches the
# identifier/secret in ./cowrie/sensor.json. Subsequent runs skip
# registration — CHN-Server creates a NEW sensor row on every POST (and
# rate-limits 10/min), so re-POSTing would spam the registry. This mirrors
# the old STINGAR entrypoints, which cached creds in cowrie.json.
# Delete ./cowrie/sensor.json to force a fresh registration.
#
# NOTE on arm/v7 (checked 2026-12-31 via the DockerHub registry API):
# upstream cowrie/cowrie:3.1.14 publishes linux/amd64 + linux/arm64 ONLY —
# no linux/arm/v7 manifest (its distroless runtime base has no arm/v7 at
# all). We therefore deploy ax0n/cowrie:2.3.0, our own multi-arch build of
# upstream v3.1.14 + the hpfeeds output (image source:
# chnserver/cowrie-image/ on wildflower), which fills the arm/v7 gap for
# 32-bit armhf Pi 2 sensors. 2.3.0 is CHN's bundle numbering; the cowrie
# version inside the image is still ${VERSION} below.

set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <CHN_SERVER_URL> <DEPLOY_KEY>" >&2
  exit 1
fi

URL=$1
DEPLOY=$2
SERVER=$(echo "${URL}" | awk -F/ '{print $3}')
# Upstream cowrie release packaged in the image (github tag v3.1.14).
VERSION=3.1.14
# Our multi-arch wrapper image (amd64 + arm/v7 + arm64); IMAGE_VERSION is
# CHN's bundle numbering, cowrie inside is ${VERSION}.
IMAGE=ax0n/cowrie
IMAGE_VERSION=2.3.0

APP_DIR=cowrie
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
    -d "{\"name\":\"cowrie-${HOSTNAME}\",\"hostname\":\"${HOSTNAME}\",\"ip\":\"${IP}\",\"honeypot\":\"cowrie\",\"deploy_key\":\"${DEPLOY}\"}" \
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
  cowrie:
    image: ${IMAGE}:${IMAGE_VERSION}
    restart: always
    ports:
      - "22:2222"
      - "23:2223"
    env_file:
      - cowrie.env
EOF
echo 'Done!'

echo 'Creating cowrie.env...'
# Upstream cowrie's hpfeeds3 output has no tags option, so there is no bare
# TAGS= here (the STINGAR fork's tags/reported_ip were never consumed by
# mnemosyne anyway).
cat << EOF > cowrie.env
COWRIE_TELNET_ENABLED=yes

COWRIE_OUTPUT_HPFEEDS3_ENABLED=true
COWRIE_OUTPUT_HPFEEDS3_SERVER=${SERVER}
COWRIE_OUTPUT_HPFEEDS3_PORT=10000
COWRIE_OUTPUT_HPFEEDS3_IDENTIFIER=${IDENTIFIER}
COWRIE_OUTPUT_HPFEEDS3_SECRET=${SECRET}
COWRIE_OUTPUT_HPFEEDS3_CHANNEL=cowrie.sessions
EOF
echo 'Done!'

echo ''
echo 'Type "docker compose ps" to confirm your honeypot is running'
echo 'You may type "docker compose logs" to get any error or informational logs from your honeypot'