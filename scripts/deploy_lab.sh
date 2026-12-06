#!/usr/bin/env bash
# Deploy the ProxyTrace laboratory to pc1 (server) and pc2 (client).
# Secrets are read from ~/.config/proxytrace by render_config.py and never
# printed. This script is safe to commit; it contains no credentials.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="${PROXYTRACE_XRAY_DIST:-/tmp/opencode/xray-dist}"
SECRETS="${PROXYTRACE_SECRETS:-$HOME/.config/proxytrace}"
RENDER="$ROOT/scripts/render_config.py"
WORK="/tmp/opencode/proxytrace-configs"
SERVER_HOST="${PROXYTRACE_SERVER:-pc1}"
CLIENT_HOST="${PROXYTRACE_CLIENT:-pc2}"
FINGERPRINT="${PROXYTRACE_FP:-chrome}"
SUDO_PASSWORD="${PROXYTRACE_SUDO_PASSWORD:-}"

mkdir -p "$WORK"
chmod 700 "$WORK"

usage() {
  cat <<'EOF'
Usage: deploy_lab.sh <command>
Commands:
  install       copy Xray binaries and render/copy configs
  server-start  start the Xray server on pc1 (root, port 443)
  server-stop   stop the Xray server on pc1
  client-start  start the Xray client on pc2 (SOCKS 127.0.0.1:1080)
  client-stop   stop the Xray client on pc2
  verify        run basic connectivity checks
  status        show process/version status
EOF
}

require_dist() {
  [[ -x "$DIST/x64/xray" && -x "$DIST/arm64/xray" ]] || {
    echo "missing Xray distribution in $DIST" >&2
    exit 1
  }
}

server_sudo() {
  [[ -n "$SUDO_PASSWORD" ]] || {
    echo "PROXYTRACE_SUDO_PASSWORD must be set for sudo on $SERVER_HOST" >&2
    exit 1
  }
  printf '%s\n' "$SUDO_PASSWORD" | ssh "$SERVER_HOST" "sudo -S -p '' $1"
}

install_all() {
  require_dist
  python3 "$RENDER" "$ROOT/lab/server/config.server.json" "$WORK/server.json"
  python3 "$RENDER" "$ROOT/lab/client/config.client.json" "$WORK/client.json" --fingerprint "$FINGERPRINT"

  ssh "$SERVER_HOST" 'mkdir -p ~/proxytrace/bin ~/proxytrace/logs'
  ssh "$CLIENT_HOST" 'mkdir -p ~/proxytrace/bin ~/proxytrace/logs'

  scp -q "$DIST/x64/xray" "$SERVER_HOST:~/proxytrace/bin/xray"
  scp -q "$DIST/arm64/xray" "$CLIENT_HOST:~/proxytrace/bin/xray"
  ssh "$SERVER_HOST" 'chmod +x ~/proxytrace/bin/xray'
  ssh "$CLIENT_HOST" 'chmod +x ~/proxytrace/bin/xray'

  scp -q "$WORK/server.json" "$SERVER_HOST:/tmp/proxytrace-server.json"
  server_sudo "install -m 600 /tmp/proxytrace-server.json /home/bh/proxytrace/config.json"
  ssh "$SERVER_HOST" 'rm -f /tmp/proxytrace-server.json'
  scp -q "$WORK/client.json" "$CLIENT_HOST:~/proxytrace/config.json"
  ssh "$CLIENT_HOST" 'chmod 600 ~/proxytrace/config.json'

  echo "installed; configs rendered in $WORK (mode 600)"
}

server_start() {
  if ssh "$SERVER_HOST" 'pgrep -f "[p]roxytrace/bin/xray run" >/dev/null'; then
    echo "server already running"
  else
    server_sudo "bash -c 'cd /home/bh/proxytrace && setsid nohup ./bin/xray run -c config.json > logs/server.log 2>&1 < /dev/null &'"
    sleep 1
  fi
  ssh "$SERVER_HOST" 'pgrep -af "[p]roxytrace/bin/xray run" || true'
}

server_stop() {
  server_sudo "pkill -f '[p]roxytrace/bin/xray run' || true"
  sleep 0.5
  ssh "$SERVER_HOST" 'pgrep -af "[p]roxytrace/bin/xray run" || true'
}

client_start() {
  ssh "$CLIENT_HOST" 'if pgrep -f "[p]roxytrace/bin/xray run" >/dev/null; then echo "client already running"; else cd /home/bh/proxytrace && setsid nohup ./bin/xray run -c config.json > logs/client.log 2>&1 < /dev/null & sleep 1; fi'
  ssh "$CLIENT_HOST" 'pgrep -af "[p]roxytrace/bin/xray run" || true'
}

client_stop() {
  ssh "$CLIENT_HOST" 'pkill -f "[p]roxytrace/bin/xray run" || true; sleep 0.5; pgrep -af "[p]roxytrace/bin/xray run" || true'
}

verify() {
  echo "--- server process ---"
  ssh "$SERVER_HOST" 'pgrep -af "proxytrace/bin/xray run" || true; ss -ltnp 2>/dev/null | grep ":443" || true'
  echo "--- client process ---"
  ssh "$CLIENT_HOST" 'pgrep -af "proxytrace/bin/xray run" || true; ss -ltnp 2>/dev/null | grep ":1080" || true'
  echo "--- direct egress from pc2 ---"
  ssh "$CLIENT_HOST" 'curl -sS --max-time 15 https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" || true'
  echo "--- proxied egress via pc2 SOCKS ---"
  ssh "$CLIENT_HOST" 'curl -sS --max-time 20 --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" || true'
}

status() {
  ssh "$SERVER_HOST" 'echo "server:"; ~/proxytrace/bin/xray version | head -1; pgrep -af "proxytrace/bin/xray run" || true'
  ssh "$CLIENT_HOST" 'echo "client:"; ~/proxytrace/bin/xray version | head -1; pgrep -af "proxytrace/bin/xray run" || true'
}

case "${1:-}" in
  install) install_all ;;
  server-start) server_start ;;
  server-stop) server_stop ;;
  client-start) client_start ;;
  client-stop) client_stop ;;
  verify) verify ;;
  status) status ;;
  *) usage; exit 1 ;;
esac
