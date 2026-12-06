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


def _seq_text(sequence_json: str | list, limit: int = 24, with_dt: bool = True) -> str:
    try:
        seq = json.loads(sequence_json) if isinstance(sequence_json, str) else sequence_json
    except Exception:
        return "na"
    parts = []
    for item in seq[:limit]:
        d = "U" if item.get("dir") == 1 else "D"
        if with_dt:
            parts.append(f"{d}{int(item.get('size', 0))}:{_fmt(item.get('dt_ms', 0), 1)}")
        else:
            parts.append(f"{d}{int(item.get('size', 0))}")
    return " ".join(parts) if parts else "na"


# Prompt variants used to probe how much of the signal comes from the laboratory
# topology rather than from proxy behaviour. In this lab the proxy server sits on
# the same LAN as the client, so the TCP SYN RTT of a proxied flow is ~0.6 ms
# while a direct flow to the Internet is 20-300 ms. Timing fields are therefore
# treated as a confounder, not as a proxy characteristic.
#   full       - every field (original card)
#   no_timing  - drop SYN RTT, inter-arrival statistics, the 1000 ms window count
#                and per-packet inter-arrival times; keep flow duration
#   no_time    - as no_timing, and additionally drop flow duration
PROMPT_VARIANTS = ("full", "no_timing", "no_time")


def flow_to_text(row: dict, max_seq: int = 24, variant: str = "full") -> str:
    """Return the user-side flow card. No label or identity fields."""
    if variant not in PROMPT_VARIANTS:
        raise ValueError(f"unknown prompt variant {variant!r}; expected one of {PROMPT_VARIANTS}")
    timing = variant == "full"
    duration = variant in ("full", "no_timing")

    line1 = []
    if duration:
        line1.append(f"duration_ms={_fmt(row.get('duration_ms'))}")
    line1 += [
        f"packets={int(row.get('packets') or 0)}",
        f"bytes_up={int(row.get('bytes_up') or 0)}",
        f"bytes_down={int(row.get('bytes_down') or 0)}",
        f"pkt_up={int(row.get('packets_up') or 0)}",
        f"pkt_down={int(row.get('packets_down') or 0)}",
    ]

    line2 = [
        f"size_up_mean={_fmt(row.get('size_up_mean'))}",
        f"size_down_mean={_fmt(row.get('size_down_mean'))}",
    ]
    if timing:
        line2 += [f"iat_mean_ms={_fmt(row.get('iat_ms_mean'))}",
                  f"iat_p90_ms={_fmt(row.get('iat_ms_q90'))}"]
    line2 += [f"bursts={int(row.get('burst_count') or 0)}",
              f"dir_changes={int(row.get('direction_changes') or 0)}"]

    line3 = []
    if timing:
        line3.append(f"syn_rtt_ms={_fmt(row.get('tcp_syn_rtt_ms'), 3)}")
    line3 += [f"mss={_fmt(row.get('tcp_mss'), 0)}",
              f"wscale={_fmt(row.get('tcp_wscale'), 0)}",
              f"psh={_fmt(row.get('flag_psh'), 0)}"]

    line4 = [
        f"tls_version={row.get('tls_tls_version') or 'na'}",
        f"ch_len={_fmt(row.get('tls_client_hello_len'), 0)}",
        f"ciphers={_fmt(row.get('tls_cipher_count'), 0)}",
        f"exts={_fmt(row.get('tls_extension_count'), 0)}",
        f"alpn={row.get('tls_alpn') or 'na'}",
        f"sni={row.get('tls_sni_present')}",
        f"records={_fmt(row.get('tls_record_count'), 0)}",
        f"rec_max={_fmt(row.get('tls_record_max'), 0)}",
    ]

    line5 = [
        f"early10_pkts={_fmt(row.get('early_first10_packets'), 0)}",
        f"early10_bytes={_fmt(row.get('early_first10_bytes_up'), 0)}+"
        f"{_fmt(row.get('early_first10_bytes_down'), 0)}",
    ]
    if timing:
        line5.append(f"early1000ms_pkts={_fmt(row.get('early_first1000ms_packets'), 0)}")

    line6 = f"SEQ {_seq_text(row.get('sequence_json', []), max_seq, with_dt=timing)}"

    return "\n".join([" ".join(line1), " ".join(line2), " ".join(line3),
                      " ".join(line4), " ".join(line5), line6])


SYSTEM = (
    "You are a fast network-flow classifier. Use only the passive metadata. "
    "Reply with exactly one label and nothing else. Labels: benign, proxy, vpn, unknown."
)

# Binary task used by the LoRA experiments. The label set is restricted to the
# two classes that actually exist in the labelled data so that probability mass
# is never spent on undefined classes.
SYSTEM_BINARY = (
    "You are a network-flow classifier. Use only the passive metadata. "
    "Reply with exactly one label and nothing else. Labels: benign, proxy."
)
BINARY_LABELS = ("benign", "proxy")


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


def prompt_text_binary(row: dict, tokenizer=None, max_seq: int = 24,
                       variant: str = "full") -> str:
    """Binary (benign/proxy) variant of :func:`prompt_text`.

    Identical flow card, identical chat template and identical
    `add_generation_prompt=True, enable_thinking=False` settings; only the
    system prompt's label list differs. Training and inference must both call
    this function with the same `variant` so the two views of a flow are
    byte-identical.
    """
    user = "FLOW\n" + flow_to_text(row, max_seq, variant) + "\nLABEL:"
    if tokenizer is None:
        return f"SYSTEM: {SYSTEM_BINARY}\nUSER: {user}\nASSISTANT:"
    messages = [
        {"role": "system", "content": SYSTEM_BINARY},
        {"role": "user", "content": "FLOW\n" + flow_to_text(row, max_seq, variant)},
    ]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
    )


def binary_label(row: dict) -> str:
    """Ground-truth answer string for the binary task."""
    return "proxy" if int(row["is_proxy"]) == 1 else "benign"
