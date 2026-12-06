# Security Policy

## Scope

This repository contains research code and laboratory configuration templates
for passive encrypted-proxy detection. It does not include production secrets,
live credentials or a turnkey blocking appliance.

## Reporting a vulnerability

If you find a security issue in this repository (for example, a secret leak, a
dangerous default, or code that could be abused), please open a private security
advisory on GitHub or contact the maintainer listed in the repository profile.
Do not open a public issue containing exploit details or secrets.

## Secrets

The following must never be committed:

- VLESS UUIDs
- REALITY X25519 private keys
- REALITY short IDs
- SSH private keys or passwords
- API tokens, cookies, or session identifiers
- Raw pcaps containing third-party traffic

Laboratory secrets live in `~/.config/proxytrace/` on the controller and in
root-only files on the server. The repository contains placeholders only.
`.gitignore` excludes `.env`, `secrets/`, `*.pcap`, `*.pcapng`, key material and
model weights.

If a secret is exposed, rotate it immediately, remove it from history with
authorisation, and record the incident in `CHANGELOG.md` without reproducing the
secret.

## Laboratory safety

- The Xray server binds to the private LAN only. Do not add public port
  forwarding.
- Do not stop or reconfigure Pi-hole on pc2.
- Use `tc netem` only inside the client network namespace.
- Do not run blocking/enforcement against a network you do not own or have
  explicit written authorisation to manage.
- Default the policy engine to `monitor` or `shadow`.

## Dual use

This is dual-use security research. Use it only for authorised defence,
measurement and education. Do not use it to surveil individuals, target
dissidents, or build censorship infrastructure. See `docs/THREAT_MODEL.md`.

## Supported versions

Only the current `main` branch is supported. Research artefacts are provided
as-is, without warranty, under the Apache-2.0 license.
