# Evidence

This directory holds sanitised artefacts that back a claim in `docs/` or
`TODO.md`: small JSON/CSV extracts, hashes and reports. It never holds raw
captures or secrets.

## What is kept out of Git

- Raw pcaps (`*.pcap`, `*.pcapng`, `*.cap`) and `evidence/pcaps/`; see
  `.gitignore`. Manifests in `datasets/manifests/` carry per-capture SHA-256.
- Proxy UUIDs, REALITY private keys, short IDs, tokens and passwords. The lab
  files use `*private*`, `*shortid*` and `*uuid*` patterns that are ignored.
- Model weights and adapters (`models/*/`, `experiments/**/adapter/`).

## Sanitisation audit (2026-12-20)

Scanned every tracked file for private keys, Hub/GitHub/OpenAI/AWS tokens and
UUID-like strings:

```bash
git grep -n -I -E "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|hf_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}" -- .
git grep -h -I -o -E "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" -- .
```

Result: no matches for credentials or UUIDs. The only addresses in committed
files are private laboratory addresses (192.168.1.0/24, 10.200.0.0/24 and
documentation ranges), which are intentionally documented in
`docs/LAB_SETUP.md`. Public SNI/IP pairs from the pilot are not committed; the
feature table is not in Git.

## Reproducible artefacts

The measured results live under `experiments/` (JSON/CSV, committed) and
`benchmarks/` (JSON, committed). `docs/RESULTS.md` lists the command behind
every number.
