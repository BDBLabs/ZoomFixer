#!/usr/bin/env bash
set -e
export DISPLAY=:0

# Set up the VNC password first and clear it from the environment, so no
# background process started below inherits it.
if [ -z "${VNC_PASSWORD:-}" ]; then
  VNC_PASSWORD="$(tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 8)"
  echo "Generated VNC password: ${VNC_PASSWORD}"
fi
mkdir -p /root/.vnc
x11vnc -storepasswd "${VNC_PASSWORD}" /root/.vnc/passwd >/dev/null
chmod 600 /root/.vnc/passwd
unset VNC_PASSWORD

pulseaudio -D --exit-idle-time=-1 --log-target=syslog || true
Xvfb :0 -screen 0 1280x800x24 &
sleep 2
fluxbox &

x11vnc -display :0 -forever -shared -rfbport 5901 -rfbauth /root/.vnc/passwd &
/usr/share/novnc/utils/launch.sh --vnc localhost:5901 --listen 6080 --forever &

su - zoomuser -c "/usr/bin/zoom" &
wait -n
