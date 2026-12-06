# Third-Party Components

This project uses or references the following third-party software and data.
Their licenses apply to their respective components; this repository's
Apache-2.0 license does not override them.

| Component | Version | License | Use |
|---|---|---|---|
| Xray-core | v26.11.9 | MPL-2.0 | Laboratory proxy server/client |
| REALITY | pinned commit | MPL-2.0 | Protocol source reference |
| uTLS | pinned via Xray | BSD-3-Clause | ClientHello mimicry |
| tcpdump/libpcap | distribution | BSD-3-Clause | Packet capture |
| dpkt | pinned | BSD-3-Clause | pcap parsing |
| scapy | pinned | GPL-2.0 | Test fixtures / validation (not linked into model) |
| scikit-learn | pinned | BSD-3-Clause | Baselines |
| XGBoost | pinned | Apache-2.0 | Baselines |
| LightGBM | pinned | MIT | Baselines |
| PyTorch | pinned | BSD-3-Clause | Neural models |
| Transformers | pinned | Apache-2.0 | Qwen loading |
| PEFT | pinned | Apache-2.0 | LoRA experiments |
| Qwen3.5-0.8B | pinned revision | Apache-2.0 | System 1 model |
| AnyJev | vendored v0.3.0 (`35311c5`, optional) | Apache-2.0 | Calibrated readout experiments |
| JA3 | reference | BSD-3-Clause | Fingerprint definition |
| JA4/JA4+ | reference | FoxIO license | Fingerprint definition |

No third-party model weights are committed to this repository. Qwen weights are
downloaded from Hugging Face at the pinned revision after accepting the model
license. Xray binaries are downloaded from the official GitHub release and
verified by SHA256/dgst.

If a dependency's license changes or is incompatible with the intended use,
document it here and in the experiment record.
