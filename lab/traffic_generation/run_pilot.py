#!/usr/bin/env python3
"""Run a labelled pilot capture session in the ProxyTrace laboratory.

This script is intentionally explicit: it starts tcpdump on the client (and
optionally the server), runs one workload inside the pc2 network namespace,
stops the captures, copies the pcaps to the controller and writes metadata.

It assumes the lab is already provisioned (see docs/LAB_SETUP.md). Secrets are
not read here; the Xray client config is rendered by scripts/render_config.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPERIMENTS = ROOT / "experiments"
MANIFESTS = ROOT / "datasets" / "manifests"
RENDER = ROOT / "scripts" / "render_config.py"
CLIENT_TEMPLATE = ROOT / "lab" / "client" / "config.client.json"
SERVER_HOST = "pc1"
CLIENT_HOST = "pc2"
NS = "proxytrace"
SUDO_PASS = (
    os.environ.get("PROXYTRACE_SUDO_PASSWORD")
    or os.environ.get("PROXYTRACE_SUDO_PASS")
    or ""
)

URLS = {
    "smallget": "https://www.cloudflare.com/cdn-cgi/trace",
    "html": "https://www.wikipedia.org/",
    "api": "https://api.github.com/repos/XTLS/Xray-core",
    "download1m": "https://speed.cloudflare.com/__down?bytes=1000000",
    "download1m_ovh": "https://proof.ovh.net/files/1Mb.dat",
    "download10m": "https://speed.cloudflare.com/__down?bytes=10000000",
    "upload1m": "https://speed.cloudflare.com/__up",
    "slowstream": "https://speed.cloudflare.com/__down?bytes=1000000",
    "longlived": "https://speed.cloudflare.com/__down?bytes=1000000",
    "concurrent": "https://www.cloudflare.com/cdn-cgi/trace",
    "websocket": "wss://echo.websocket.org",
    "quic": "https://www.cloudflare.com/",
    "http1": "https://www.cloudflare.com/",
    "http2": "https://www.cloudflare.com/",
    "utls": "https://www.cloudflare.com/cdn-cgi/trace",
    "utls_api": "https://api.github.com/repos/XTLS/Xray-core",
    "utls_download1m": "https://proof.ovh.net/files/1Mb.dat",
    "ssh": "",
}

# (class, mode, workload, repeats, tail_seconds)
MATRIX = {
    "smoke": [
        ("reality", "proxy", "smallget", 1, 1.0),
        ("https", "direct", "smallget", 1, 1.0),
        ("utls", "direct", "utls", 1, 1.0),
    ],
    "chrome-utls": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("reality", "proxy", "websocket", 1, 1.0),
        ("utls", "direct", "utls", 2, 1.0),
        ("utls", "direct", "utls_api", 1, 1.0),
        ("utls", "direct", "utls_download1m", 1, 1.5),
        ("https", "direct", "smallget", 1, 1.0),
        ("http2", "direct", "http2", 1, 1.0),
    ],
    "matched-chrome": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("reality", "proxy", "websocket", 1, 1.0),
        ("utls", "direct", "utls", 2, 1.0),
        ("utls", "direct", "utls_api", 1, 1.0),
        ("utls", "direct", "utls_download1m", 1, 1.5),
        ("https", "direct", "smallget", 1, 1.0),
    ],
    "matched-firefox": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("utls", "direct", "utls", 2, 1.0),
        ("utls", "direct", "utls_api", 1, 1.0),
        ("https", "direct", "smallget", 1, 1.0),
    ],
    "matched-download": [
        ("reality", "proxy", "download1m_ovh", 2, 2.0),
        ("reality", "proxy", "smallget", 1, 1.0),
        ("utls", "direct", "utls_download1m", 2, 2.0),
        ("utls", "direct", "utls", 1, 1.0),
        ("download", "direct", "download1m_ovh", 2, 2.0),
    ],
    "chrome-lan": [
        ("reality", "proxy", "smallget", 3, 1.0),
        ("reality", "proxy", "html", 2, 1.0),
        ("reality", "proxy", "api", 2, 1.0),
        ("reality", "proxy", "download1m", 2, 1.5),
        ("reality", "proxy", "download10m", 1, 2.0),
        ("reality", "proxy", "upload1m", 2, 1.5),
        ("reality", "proxy", "slowstream", 1, 2.0),
        ("reality", "proxy", "longlived", 1, 2.0),
        ("reality", "proxy", "concurrent", 1, 1.5),
        ("reality", "proxy", "websocket", 2, 1.0),
        ("https", "direct", "http1", 2, 1.0),
        ("https", "direct", "smallget", 2, 1.0),
        ("http2", "direct", "http2", 2, 1.0),
        ("https", "direct", "html", 2, 1.0),
        ("api", "direct", "api", 2, 1.0),
        ("download", "direct", "download1m", 2, 1.5),
        ("download", "direct", "download10m", 1, 2.0),
        ("upload", "direct", "upload1m", 2, 1.5),
        ("download", "direct", "slowstream", 1, 2.0),
        ("api", "direct", "concurrent", 1, 1.5),
        ("websocket", "direct", "websocket", 2, 1.0),
        ("ssh", "direct", "ssh", 2, 1.0),
        ("quic", "direct", "quic", 2, 1.0),
    ],
    "firefox-lan": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 2, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 2, 1.5),
        ("reality", "proxy", "websocket", 1, 1.0),
        ("https", "direct", "smallget", 1, 1.0),
        ("https", "direct", "html", 1, 1.0),
        ("api", "direct", "api", 1, 1.0),
        ("download", "direct", "download1m", 1, 1.5),
        ("websocket", "direct", "websocket", 1, 1.0),
        ("utls", "direct", "utls", 2, 1.0),
    ],
    "safari-lan": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("reality", "proxy", "websocket", 1, 1.0),
        ("https", "direct", "smallget", 1, 1.0),
        ("https", "direct", "html", 1, 1.0),
        ("api", "direct", "api", 1, 1.0),
        ("utls", "direct", "utls", 2, 1.0),
    ],
    "chrome-wan10": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("reality", "proxy", "websocket", 1, 1.0),
        ("https", "direct", "smallget", 1, 1.0),
        ("https", "direct", "html", 1, 1.0),
        ("api", "direct", "api", 1, 1.0),
        ("download", "direct", "download1m", 1, 1.5),
    ],
    "chrome-wan30": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "api", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("https", "direct", "smallget", 1, 1.0),
        ("https", "direct", "html", 1, 1.0),
        ("api", "direct", "api", 1, 1.0),
        ("download", "direct", "download1m", 1, 1.5),
    ],
    "chrome-lossy": [
        ("reality", "proxy", "smallget", 2, 1.0),
        ("reality", "proxy", "html", 1, 1.0),
        ("reality", "proxy", "download1m", 1, 1.5),
        ("https", "direct", "smallget", 1, 1.0),
        ("https", "direct", "html", 1, 1.0),
        ("download", "direct", "download1m", 1, 1.5),
    ],
}

NETEM = {
    "lan": None,
    "wan10": "delay 5ms 0.5ms",
    "wan30": "delay 15ms 2.5ms",
    "lossy": "delay 10ms 2ms loss 0.25%",
}


def run(cmd: list[str] | str, timeout: int = 120, check: bool = False) -> subprocess.CompletedProcess[str]:
    if isinstance(cmd, str):
        cmd = ["bash", "-lc", cmd]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=check)


def ssh(host: str, command: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, command], timeout=timeout)


def sudo_pc1(inner: str) -> str:
    if not SUDO_PASS:
        raise RuntimeError(
            "PROXYTRACE_SUDO_PASSWORD must be exported before running the pilot"
        )
    return f"printf '%s\\n' {shlex.quote(SUDO_PASS)} | sudo -S -p '' {inner}"


def start_capture(host: str, iface: str, filt: str, pcap: str, pidfile: str, namespace: str | None = None) -> None:
    if host == SERVER_HOST:
        inner = (
            f"sh -c 'rm -f {pcap} {pidfile}; "
            f"tcpdump -i {iface} -s 0 -U -w {pcap} \"{filt}\" >/dev/null 2>&1 & echo $! > {pidfile}'"
        )
        cmd = sudo_pc1(inner)
    else:
        assert namespace
        inner = (
            f"sh -c 'rm -f {pcap} {pidfile}; "
            f"tcpdump -i {iface} -s 0 -U -w {pcap} \"{filt}\" >/dev/null 2>&1 & echo $! > {pidfile}'"
        )
        cmd = f"sudo -n ip netns exec {namespace} {inner}"
    result = ssh(host, cmd, timeout=20)
    if result.returncode != 0:
        raise RuntimeError(f"capture start failed on {host}: {result.stderr}")


def stop_capture(host: str, pidfile: str, namespace: str | None = None) -> None:
    if host == SERVER_HOST:
        cmd = sudo_pc1(f"sh -c 'kill -INT $(cat {pidfile}) 2>/dev/null || true'")
    else:
        assert namespace
        cmd = f"sudo -n ip netns exec {namespace} sh -c 'kill -INT $(cat {pidfile}) 2>/dev/null || true'"
    ssh(host, cmd, timeout=20)


def set_netem(profile: str) -> None:
    ssh(CLIENT_HOST, "sudo -n tc qdisc del dev veth-pt-host root 2>/dev/null || true", timeout=20)
    ssh(CLIENT_HOST, f"sudo -n ip netns exec {NS} /usr/sbin/tc qdisc del dev veth-pt-lab root 2>/dev/null || true", timeout=20)
    spec = NETEM.get(profile)
    if spec:
        ssh(CLIENT_HOST, f"sudo -n tc qdisc replace dev veth-pt-host root netem {spec}", timeout=20)
        ssh(CLIENT_HOST, f"sudo -n ip netns exec {NS} /usr/sbin/tc qdisc replace dev veth-pt-lab root netem {spec}", timeout=20)


def set_fingerprint(fingerprint: str) -> None:
    out = Path("/tmp/opencode/proxytrace-configs/client.json")
    run(["python3", str(RENDER), str(CLIENT_TEMPLATE), str(out), "--fingerprint", fingerprint], timeout=20, check=True)
    run(["scp", "-q", str(out), f"{CLIENT_HOST}:/home/bh/proxytrace/config.json"], timeout=30, check=True)
    ssh(CLIENT_HOST, f"chmod 600 /home/bh/proxytrace/config.json", timeout=20)
    ssh(CLIENT_HOST, f"sudo -n ip netns exec {NS} pkill -x xray 2>/dev/null || true", timeout=20)
    time.sleep(0.5)
    start = (
        f"sudo -n ip netns exec {NS} sh -c 'cd /home/bh/proxytrace && "
        f"setsid nohup ./bin/xray run -c config.json > logs/client-netns.log 2>&1 </dev/null &'"
    )
    # The background process can keep the SSH channel open; a timeout is expected.
    run(["timeout", "6", "ssh", "-o", "BatchMode=yes", CLIENT_HOST, start], timeout=12)
    time.sleep(1.5)
    check = ssh(
        CLIENT_HOST,
        f"sudo -n ip netns exec {NS} curl -4 -sS --max-time 15 --socks5-hostname 127.0.0.1:1080 "
        f"-o /dev/null -w '%{{http_code}}' https://www.cloudflare.com/cdn-cgi/trace",
        timeout=25,
    )
    if check.stdout.strip() != "200":
        raise RuntimeError(f"proxy check failed for fingerprint {fingerprint}: {check.stdout} {check.stderr}")


def run_workload(mode: str, workload: str, fingerprint: str, timeout: int = 90) -> tuple[int, str]:
    url = URLS.get(workload, "")
    quoted_url = shlex.quote(url)
    cmd = (
        f"sudo -n ip netns exec {NS} env UTLS_FP={shlex.quote(fingerprint)} "
        f"bash /home/bh/proxytrace/run_workload.sh "
        f"{shlex.quote(mode)} {shlex.quote(workload)} {quoted_url}"
    )
    result = ssh(CLIENT_HOST, cmd, timeout=timeout)
    return result.returncode, (result.stdout + result.stderr).strip()


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("session", choices=sorted(MATRIX))
    parser.add_argument("--fingerprint", default=None, help="override the session fingerprint")
    parser.add_argument("--netem", default=None, help="override the session netem profile")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--limit", type=int, default=0, help="run at most N experiments (debug)")
    args = parser.parse_args()

    default_fp = "chrome" if args.session.startswith("chrome") else args.session.split("-")[0]
    fingerprint = args.fingerprint or default_fp
    netem = args.netem or args.session.rsplit("-", 1)[-1]
    if netem not in NETEM:
        netem = "lan"

    session_id = f"20261206-{args.session}"
    outdir = EXPERIMENTS / session_id
    outdir.mkdir(parents=True, exist_ok=True)

    if args.dry_run:
        for cls, mode, workload, repeats, tail in MATRIX[args.session]:
            for i in range(repeats):
                print(f"{session_id} {cls:10s} {mode:6s} {workload:12s} {fingerprint:8s} {netem:6s} #{i+1}")
        return

    print(f"session={session_id} fingerprint={fingerprint} netem={netem}")
    set_netem(netem)
    set_fingerprint(fingerprint)

    records = []
    seq = 0
    stop = False
    for cls, mode, workload, repeats, tail in MATRIX[args.session]:
        if stop:
            break
        for i in range(repeats):
            seq += 1
            if args.limit and seq > args.limit:
                stop = True
                break
            ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            exp_id = f"{ts}-{cls}-{workload}-{fingerprint}-{netem}-{seq:02d}"
            expdir = outdir / exp_id
            expdir.mkdir(parents=True, exist_ok=True)
            server_pcap = f"/tmp/proxytrace-{exp_id}-server.pcap"
            client_pcap = f"/tmp/proxytrace-{exp_id}-client.pcap"
            server_pid = f"/tmp/proxytrace-{exp_id}-server.pid"
            client_pid = f"/tmp/proxytrace-{exp_id}-client.pid"
            server_filter = "tcp and host 192.168.1.65 and port 443"
            client_filter = "not port 53"
            use_server = cls == "reality"

            print(f"[{seq}] {exp_id}")
            start_capture(CLIENT_HOST, "veth-pt-lab", client_filter, client_pcap, client_pid, namespace=NS)
            if use_server:
                start_capture(SERVER_HOST, "eno1", server_filter, server_pcap, server_pid)
            time.sleep(1.5)
            rc, output = run_workload(mode, workload, fingerprint)
            time.sleep(tail)
            stop_capture(CLIENT_HOST, client_pid, namespace=NS)
            if use_server:
                stop_capture(SERVER_HOST, server_pid)
            time.sleep(1.0)

            local_client = expdir / "client.pcap"
            local_server = expdir / "server.pcap"
            cp1 = run(["scp", "-q", f"{CLIENT_HOST}:{client_pcap}", str(local_client)], timeout=60)
            cp2 = run(["scp", "-q", f"{SERVER_HOST}:{server_pcap}", str(local_server)], timeout=60) if use_server else None
            ssh(CLIENT_HOST, f"rm -f {client_pcap} {client_pid}", timeout=20)
            if use_server:
                ssh(SERVER_HOST, sudo_pc1(f"sh -c 'rm -f {server_pcap} {server_pid}'"), timeout=20)

            meta = {
                "schema_version": "1.0",
                "experiment_id": exp_id,
                "session_id": session_id,
                "class": cls,
                "protocol": "vless_reality_xtls_vision" if cls == "reality" else cls,
                "workload": workload,
                "mode": mode,
                "url": URLS.get(workload, ""),
                "fingerprint": fingerprint,
                "netem": netem,
                "network": {"profile": netem},
                "client": {"host": CLIENT_HOST, "namespace": NS, "xray_version": "26.11.9"},
                "server": {
                    "host": SERVER_HOST,
                    "xray_version": "26.11.9",
                    "listen": "192.168.1.116:443",
                    "target": "www.cloudflare.com:443",
                    "server_name": "www.cloudflare.com",
                }
                if use_server
                else None,
                "workload_exit": rc,
                "workload_output": output[:2000],
                "capture": {
                    "client_pcap": "client.pcap" if local_client.exists() else None,
                    "server_pcap": "server.pcap" if (use_server and local_server.exists()) else None,
                    "client_pcap_sha256": sha256(local_client) if local_client.exists() else None,
                    "server_pcap_sha256": sha256(local_server) if (use_server and local_server.exists()) else None,
                    "client_bytes": local_client.stat().st_size if local_client.exists() else 0,
                    "server_bytes": local_server.stat().st_size if (use_server and local_server.exists()) else 0,
                },
                "operator": "proxytrace",
                "notes": "" if rc == 0 or workload == "websocket" else "workload returned non-zero",
            }
            (expdir / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
            records.append(meta)

    manifest = {
        "schema_version": "1.0",
        "dataset": "proxytrace-pilot",
        "session_id": session_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "fingerprint": fingerprint,
        "netem": netem,
        "experiments": [r["experiment_id"] for r in records],
        "counts": {
            "experiments": len(records),
            "by_class": {c: sum(1 for r in records if r["class"] == c) for c in sorted({r["class"] for r in records})},
        },
        "notes": "Pilot capture. Raw pcaps are stored under experiments/ and are not committed.",
    }
    MANIFESTS.mkdir(parents=True, exist_ok=True)
    (MANIFESTS / f"{session_id}.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest["counts"], indent=2))


if __name__ == "__main__":
    main()
