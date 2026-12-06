#!/usr/bin/env bash
# Workload runner executed inside the pc2 client namespace.
# Usage: run_workload.sh <proxy|direct> <workload> [url]
set -euo pipefail

MODE="${1:?mode}"
WORKLOAD="${2:?workload}"
URL="${3:-}"
PROXY=()
if [[ "$MODE" == "proxy" ]]; then
  PROXY=(--socks5-hostname 127.0.0.1:1080)
fi

run_curl() {
  curl -4 -sS "${PROXY[@]}" -o /dev/null "$@"
}

case "$WORKLOAD" in
  smallget)
    run_curl --max-time 20 -w 'code=%{http_code} ver=%{http_version} size=%{size_download}\n' "$URL"
    ;;
  html)
    run_curl --max-time 20 -w 'code=%{http_code} ver=%{http_version} size=%{size_download}\n' "$URL"
    ;;
  api)
    run_curl --max-time 20 -w 'code=%{http_code} ver=%{http_version} size=%{size_download}\n' "$URL"
    ;;
  http1)
    run_curl --http1.1 --max-time 20 -w 'code=%{http_code} ver=%{http_version}\n' "$URL"
    ;;
  http2)
    run_curl --http2 --max-time 20 -w 'code=%{http_code} ver=%{http_version}\n' "$URL"
    ;;
  download1m)
    run_curl --max-time 30 -w 'code=%{http_code} size=%{size_download} speed=%{speed_download}\n' "$URL"
    ;;
  download1m_ovh)
    run_curl --max-time 30 -w 'code=%{http_code} size=%{size_download} speed=%{speed_download}\n' "$URL"
    ;;
  download10m)
    run_curl --max-time 60 -w 'code=%{http_code} size=%{size_download} speed=%{speed_download}\n' "$URL"
    ;;
  upload1m)
    test -f /home/bh/proxytrace/payload1m.bin
    run_curl --max-time 60 -X POST --data-binary @/home/bh/proxytrace/payload1m.bin -w 'code=%{http_code} size=%{size_upload}\n' "$URL"
    ;;
  slowstream)
    run_curl --max-time 30 --limit-rate 100k -w 'code=%{http_code} size=%{size_download}\n' "$URL"
    ;;
  longlived)
    run_curl --max-time 45 --limit-rate 50k -w 'code=%{http_code} size=%{size_download}\n' "$URL"
    ;;
  concurrent)
    for i in 1 2 3 4; do
      run_curl --max-time 20 "$URL" &
    done
    wait
    echo "concurrent done"
    ;;
  websocket)
    run_curl --max-time 5 -w 'code=%{http_code} ver=%{http_version}\n' "$URL" || true
    ;;
  quic)
    run_curl --http3 --max-time 20 -w 'code=%{http_code} ver=%{http_version}\n' "$URL"
    ;;
  utls|utls_api|utls_download1m)
    /home/bh/proxytrace/utls_client -url "$URL" -fp "${UTLS_FP:-chrome}"
    ;;
  ssh)
    ssh -i /home/bh/.ssh/proxytrace_lab \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=5 -o BatchMode=yes \
      bh@10.200.0.1 'echo proxytrace-ssh-ok' >/dev/null
    ;;
  *)
    echo "unknown workload: $WORKLOAD" >&2
    exit 2
    ;;
esac
