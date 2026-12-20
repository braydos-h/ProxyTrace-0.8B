# ProxyTrace-0.8B

**A reproducible research platform for detecting Xray VLESS + REALITY + XTLS Vision traffic from passive network observations, and for measuring how far a small language model can be pushed as a calibrated System 1 classifier.**

> **Status: active research. Results are preliminary and clearly labelled.**
> This is not a production censorship system. It is an authorised-network
> measurement and machine-learning project. Read [`SECURITY.md`](SECURITY.md)
> and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) before using any code.
>
> Project page: <https://huggingface.co/spaces/braydos/proxytrace> ·
> Measured results: [`docs/RESULTS.md`](docs/RESULTS.md) ·
> Model card: [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md)

## Why this project exists

REALITY is designed to make a proxy connection look like an ordinary TLS 1.3
connection to a real website. A conventional DPI rule that searches for a
`VLESS` magic value or a known proxy handshake has nothing to match: the outer
protocol is TLS-shaped and the payload is encrypted. The interesting research
question is therefore not "can we find a REALITY signature?" but:

> Given only passive, unencrypted metadata from an authorised vantage point,
> which observable properties of a flow carry information about whether the flow
> is a proxied tunnel, and how well-calibrated can a lightweight classifier be
> when legitimate HTTPS traffic is deliberately similar?

The project builds a controlled laboratory, collects ground-truth traffic,
extracts features that do not require decryption, trains classical and neural
baselines, fine-tunes a Qwen3.5-0.8B System 1 model, calibrates its confidence,
and evaluates the whole pipeline with base-rate-aware metrics.

## Research questions

1. Which passive features distinguish REALITY/VLESS/XTLS Vision from matched
   legitimate TLS traffic when destination identity, IP addresses, ports and
   laboratory artefacts are removed?
2. Do TLS-handshake shape, packet-size/timing sequences, burst structure and
   connection-level behaviour remain informative under realistic jitter, loss
   and workload variation?
3. Does XTLS Vision's padding and direct-copy path suppress the nested-TLS
   burst signature reported for older TLS-in-TLS proxies?
4. Can a 0.8B language model be used as a fast, single-forward-pass classifier
   with calibrated probabilities and abstention, and does it beat a small
   gradient-boosted or CNN baseline at equal latency?
5. How much does performance degrade under cross-session, cross-workload,
   cross-fingerprint and cross-version evaluation?

## Repository layout

```text
docs/                 research paper, plan, methodology, threat model, lab notes
lab/                  Xray server/client configs, capture and workload harnesses
datasets/             schemas, manifests, provenance; raw pcaps are not committed
src/proxytrace/       capture, flow reconstruction, features, models, policy
training/             reproducible baseline and Qwen training pipelines
models/               model cards and small checkpoints/manifests (no secrets)
experiments/          one directory per experiment with config + results
benchmarks/           latency and throughput measurements
evidence/             findings registry, hashes, sanitised result artefacts
reports/              generated figures and evaluation reports
configs/              versioned experiment configuration
scripts/              operational helper scripts
tests/                unit and integration tests
```

The optional AnyJev reference is vendored under `AnyJev/` at upstream commit
`35311c5` (v0.3.0) and keeps its own Apache-2.0 license. It is a separate
project; its results are not ours.

The authoritative research narrative is
[`docs/RESEARCH_PAPER.md`](docs/RESEARCH_PAPER.md). The living task list is
[`TODO.md`](TODO.md); the findings registry is [`docs/FINDINGS.md`](docs/FINDINGS.md).

## Laboratory in one picture

```text
                 authorised 1 GbE LAN (192.168.1.0/24)
  +-------------------+          +--------------------------+
  | pc1 (x86_64)      |          | pc2 (Raspberry Pi 5)     |
  | Xray REALITY      |<-------->| isolated netns client    |
  | server :443       |   TLS    | Xray client + workloads  |
  | tcpdump (server)  |          | tcpdump (client)         |
  +-------------------+          +--------------------------+
             ^                              ^
             |        controller / analysis |
  +----------+------------------------------+----------+
  | local workstation: capture orchestration, features, |
  | training, evaluation, detection engine              |
  +-----------------------------------------------------+
```

The proxy is bound to the LAN only. It is never exposed to the public
Internet. The client runs in a network namespace on pc2 so that Pi-hole and the
rest of the LAN are not disturbed; `tc netem` inside that namespace provides
controlled latency, jitter and loss.

## Quick start (after the lab is provisioned)

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev,ml]'

# Validate a capture and extract flows
.venv/bin/proxytrace extract --pcap evidence/pcaps/sample.pcap --out /tmp/flows.jsonl

# Train baselines from a dataset manifest
.venv/bin/python training/train_baselines.py --config configs/pilot.yaml

# Evaluate a trained model with calibration and base-rate analysis
.venv/bin/python training/evaluate.py --config configs/pilot.yaml
```

See [`docs/LAB_SETUP.md`](docs/LAB_SETUP.md) for the exact, reproducible
provisioning commands and [`docs/TRAINING_PLAN.md`](docs/TRAINING_PLAN.md) for
the model pipeline.

## What is *not* claimed

- No claim of perfect or protocol-invariant REALITY detection.
- No claim that a model trained on one Xray/uTLS version generalises to future
  versions without re-validation.
- No use of payload decryption, key access, endpoint compromise or active
  exploitation in the passive classifier.
- No training on unrelated users' private traffic. The laboratory traffic is
  generated by the authors on owned hardware.

## Ethics and scope

This work is intended for authorised network defence, measurement research and
reproducible security evaluation. The laboratory is isolated to a private LAN.
Operational blocking is disabled by default; the policy engine runs in passive
or shadow mode unless an operator explicitly enables enforcement on a network
they control. See [`SECURITY.md`](SECURITY.md).

## License

Apache-2.0. Third-party tools and model weights retain their own licenses; see
[`docs/REFERENCES.md`](docs/REFERENCES.md) and [`THIRD_PARTY.md`](THIRD_PARTY.md).
