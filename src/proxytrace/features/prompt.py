"""Compact textual serialisation of a flow for the Qwen System 1 model.

Only passive metadata is included. Identity fields (IP/port/raw SNI) and
fingerprint hashes are deliberately omitted so the model must use flow shape,
timing and TLS handshake statistics.
"""
from __future__ import annotations

import json
import math


def _fmt(value, digits: int = 2) -> str:
    if value is None:
        return "na"
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    if math.isnan(f) or math.isinf(f):
        return "na"
    if abs(f) >= 1000:
        return f"{f:.0f}"
    return f"{f:.{digits}f}"


def _seq_text(sequence_json: str | list, limit: int = 24) -> str:
    try:
        seq = json.loads(sequence_json) if isinstance(sequence_json, str) else sequence_json
    except Exception:
        return "na"
    parts = []
    for item in seq[:limit]:
        d = "U" if item.get("dir") == 1 else "D"
        parts.append(f"{d}{int(item.get('size', 0))}:{_fmt(item.get('dt_ms', 0), 1)}")
    return " ".join(parts) if parts else "na"


def flow_to_text(row: dict, max_seq: int = 24) -> str:
    """Return the user-side flow card. No label or identity fields."""
    return "\n".join([
        f"duration_ms={_fmt(row.get('duration_ms'))} packets={int(row.get('packets') or 0)} "
        f"bytes_up={int(row.get('bytes_up') or 0)} bytes_down={int(row.get('bytes_down') or 0)} "
        f"pkt_up={int(row.get('packets_up') or 0)} pkt_down={int(row.get('packets_down') or 0)}",
        f"size_up_mean={_fmt(row.get('size_up_mean'))} size_down_mean={_fmt(row.get('size_down_mean'))} "
        f"iat_mean_ms={_fmt(row.get('iat_ms_mean'))} iat_p90_ms={_fmt(row.get('iat_ms_q90'))} "
        f"bursts={int(row.get('burst_count') or 0)} dir_changes={int(row.get('direction_changes') or 0)}",
        f"syn_rtt_ms={_fmt(row.get('tcp_syn_rtt_ms'), 3)} mss={_fmt(row.get('tcp_mss'), 0)} "
        f"wscale={_fmt(row.get('tcp_wscale'), 0)} psh={_fmt(row.get('flag_psh'), 0)}",
        f"tls_version={row.get('tls_tls_version') or 'na'} ch_len={_fmt(row.get('tls_client_hello_len'), 0)} "
        f"ciphers={_fmt(row.get('tls_cipher_count'), 0)} exts={_fmt(row.get('tls_extension_count'), 0)} "
        f"alpn={row.get('tls_alpn') or 'na'} sni={row.get('tls_sni_present')} "
        f"records={_fmt(row.get('tls_record_count'), 0)} rec_max={_fmt(row.get('tls_record_max'), 0)}",
        f"early10_pkts={_fmt(row.get('early_first10_packets'), 0)} "
        f"early10_bytes={_fmt(row.get('early_first10_bytes_up'), 0)}+{_fmt(row.get('early_first10_bytes_down'), 0)} "
        f"early1000ms_pkts={_fmt(row.get('early_first1000ms_packets'), 0)}",
        f"SEQ {_seq_text(row.get('sequence_json', []), max_seq)}",
    ])


SYSTEM = (
    "You are a fast network-flow classifier. Use only the passive metadata. "
    "Reply with exactly one label and nothing else. Labels: benign, proxy, vpn, unknown."
)


def label_from_class(cls: str, protocol: str | None = None) -> str:
    if cls == "reality":
        return "proxy"
    if cls in ("vpn",):
        return "vpn"
    if cls in ("unknown",):
        return "unknown"
    return "benign"


def prompt_text(row: dict, tokenizer=None, max_seq: int = 24) -> str:
    user = "FLOW\n" + flow_to_text(row, max_seq) + "\nLABEL:"
    if tokenizer is None:
        return f"SYSTEM: {SYSTEM}\nUSER: {user}\nASSISTANT:"
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": "FLOW\n" + flow_to_text(row, max_seq)},
    ]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
    )
