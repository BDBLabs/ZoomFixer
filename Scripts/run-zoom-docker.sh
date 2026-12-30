#!/usr/bin/env bash
set -euo pipefail

IMAGE="zoomfixer-sandbox"
CONTAINER="zoomfixer-sandbox"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTEXT="${SCRIPT_DIR}/../Docker"

log() { printf "[%s] %s\n" "$(date +"%H:%M:%S")" "$*"; }

if ! command -v docker >/dev/null 2>&1; then
  log "Docker is required but not installed."
  exit 1
fi

if [ ! -f "${CONTEXT}/Dockerfile" ]; then
  log "Dockerfile not found at ${CONTEXT}"
  exit 1
fi

# Always build so an older image (which ran VNC with no password) is never
# reused. Docker's layer cache keeps this quick after the first build.
log "Building image ${IMAGE}"
docker build -t "${IMAGE}" "${CONTEXT}"

# One password per launch unless you set VNC_PASSWORD yourself. Classic VNC
# authentication only uses the first eight characters.
if [ -z "${VNC_PASSWORD:-}" ]; then
  VNC_PASSWORD="$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 8 || true)"
fi
[ -n "${VNC_PASSWORD}" ] || { log "Could not generate a VNC password."; exit 1; }
export VNC_PASSWORD

log "Stopping previous container (if any)"
docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true

log "Starting sandbox container"
docker run -d --rm \
  --name "${CONTAINER}" \
  -e VNC_PASSWORD \
  -p 127.0.0.1:5901:5901 \
  -p 127.0.0.1:6080:6080 \
  -v zoomfixer_home:/home/zoomuser \
  "${IMAGE}"

log "Container is running. VNC and noVNC listen on this Mac only (127.0.0.1)."
log "Connect via browser (noVNC): http://localhost:6080/vnc.html"
log "Or VNC client: localhost:5901"
log "Password: ${VNC_PASSWORD}"
