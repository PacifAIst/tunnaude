#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude status in one screen: the active tunnel backend, the active transfer backend, what that means
on claude.ai today, and which FLAGS (flags.py) are True. Standard library only - runs before
`pip install`.

    python verify.py                    # reads config.json next to this file
    python verify.py --config other.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import flags  # noqa: E402
from transfer_backend import claude_ai_today, describe_mode  # noqa: E402
from tunnaude_core import Config, load_config, validate_config  # noqa: E402
from tunnel_backend import select_tunnel  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=str(HERE / "config.json"))
    args = ap.parse_args()
    path = Path(args.config)
    if path.is_file():
        cfg, source = load_config(path), str(path.resolve())
    else:
        cfg, source = Config(), f"{path} not found - showing defaults (run: python tunnaude.py setup)"
    tunnel = select_tunnel(cfg)
    true = flags.true_flags()
    print(f"Tunnaude status (platform facts in flags.py checked {flags.CHECKED_ON})")
    print(f"  config            : {source}")
    print(f"  tunnel backend    : {tunnel.name} - {tunnel.label}")
    print(f"                      connector URL {cfg.resource}")
    print(f"  transfer backend  : {describe_mode(cfg)}")
    print(f"  on claude.ai today: {claude_ai_today(cfg)}")
    print(f"  flags set to True : {', '.join(true) if true else 'none'}")
    if not path.is_file():
        return 0
    errors, warnings = validate_config(cfg)
    e2, w2 = tunnel.validate(cfg)
    errors, warnings = errors + e2, warnings + w2
    for w in warnings:
        print(f"  warning           : {w}")
    if errors:
        print(f"  config problems   : {len(errors)}")
        for e in errors:
            print("    - " + e.replace("\n", "\n      "))
        return 1
    print("  config problems   : none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
