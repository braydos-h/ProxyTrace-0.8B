#!/usr/bin/env python3
"""Render a sanitised Xray config template using local laboratory secrets.

Secrets are read from ~/.config/proxytrace by default. The output is written
with mode 0600. Nothing is printed except the output path.
"""
from __future__ import annotations

import argparse
import os
import re
import stat
from pathlib import Path

SECRET_DIR = Path(os.environ.get("PROXYTRACE_SECRETS", Path.home() / ".config/proxytrace"))


def read_secret(name: str) -> str:
    path = SECRET_DIR / name
    value = path.read_text().strip()
    if not value:
        raise SystemExit(f"empty secret: {path}")
    return value


def parse_x25519(text: str) -> tuple[str, str]:
    private = re.search(r"PrivateKey:\s*(\S+)", text)
    public = re.search(r"(?:Password \(PublicKey\)|PublicKey):\s*(\S+)", text)
    if not private or not public:
        raise SystemExit("could not parse x25519 secrets")
    return private.group(1), public.group(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("template", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--fingerprint", default="chrome")
    parser.add_argument("--uuid", default=None, help="override UUID (testing only)")
    args = parser.parse_args()

    uuid = args.uuid or read_secret("uuid")
    private, public = parse_x25519(read_secret("x25519.txt"))
    short_id = read_secret("shortid")

    text = args.template.read_text()
    replacements = {
        "${UUID}": uuid,
        "${REALITY_PRIVATE_KEY}": private,
        "${REALITY_PUBLIC_KEY}": public,
        "${REALITY_SHORT_ID}": short_id,
        "${UTLS_FINGERPRINT}": args.fingerprint,
    }
    for key, value in replacements.items():
        text = text.replace(key, value)

    if "${" in text:
        raise SystemExit("unreplaced placeholder remains")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text)
    args.output.chmod(stat.S_IRUSR | stat.S_IWUSR)
    print(args.output)


if __name__ == "__main__":
    main()
