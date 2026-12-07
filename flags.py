# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude FLAGS - dated facts about the platform, kept in one place.

Each flag records something about Claude / Anthropic as checked on CHECKED_ON, with the source. When
the platform changes, the activation is a one-line flip here; then re-run `python verify.py` and
`python selftest.py`. Neither flag hides unfinished code: the behaviour each one refers to is already
implemented and covered by selftest.py (against Tunnaude's own imitation of Claude, never Claude itself).
"""
from __future__ import annotations

CHECKED_ON = "2026-12-07"

# ------------------------------------------------------------------------------------------------
# NATIVE_FT_AVAILABLE
# Does claude.ai send native file transfers - the MCP extension io.modelcontextprotocol/files
# (experimental, not ratified; MCP revision 2026-07-28) - to CUSTOM connectors (added by URL, like
# Tunnaude)?
#
#   2026-12-07: NO. Anthropic's connector docs ("Support file uploads and downloads") limit file
#   transfers to connectors added from the Connectors Directory with Anthropic-approved file hosts. A
#   connector added by URL receives no files, and Claude strips file targets from its results without
#   any error. On claude.ai, Tunnaude therefore only ever uses the Base64 fallback (< 1 MiB).
#
# What flipping it to True changes: the guidance Tunnaude gives (server instructions, tool
# descriptions, verify.py, the snake sample's verify.py). It does NOT gate behaviour: with
# native_file_transfer = "auto" in config.json, Tunnaude already switches to native per call as soon
# as a client declares the extension, so no code change is needed when Claude starts declaring it.
# ------------------------------------------------------------------------------------------------
NATIVE_FT_AVAILABLE = False

# ------------------------------------------------------------------------------------------------
# ANTHROPIC_TUNNEL_AVAILABLE
# Can Tunnaude's intended user (a personal claude.ai account) put Tunnaude behind Anthropic's own
# MCP tunnels instead of a Cloudflare Named Tunnel on their own domain?
#
#   2026-12-07: NO. Anthropic's docs ("MCP tunnels") describe a research preview for organizations on
#   the Claude Enterprise plan, by request. It needs a tunnel stack (cloudflared + Anthropic's
#   mcp-proxy containers) on a Linux/Docker or Kubernetes host, assigns hostnames under
#   *.tunnel.anthropic.com that only Claude can open, reaches upstream servers on private IPv4
#   (RFC 1918) addresses only, and is added in Organization settings > Connectors, where the dialog has
#   a "Tunnel OAuth configuration" option. Tunnaude has never been run behind one.
#
# What flipping it to True changes: tunnel_backend = "anthropic" stops warning that it is
# unavailable/untested. The backend itself (split OAuth metadata, LAN binding, header trust) already
# exists in tunnel_backend.py.
# ------------------------------------------------------------------------------------------------
ANTHROPIC_TUNNEL_AVAILABLE = False


ALL = {
    "NATIVE_FT_AVAILABLE": NATIVE_FT_AVAILABLE,
    "ANTHROPIC_TUNNEL_AVAILABLE": ANTHROPIC_TUNNEL_AVAILABLE,
}


def true_flags() -> list[str]:
    return [k for k, v in ALL.items() if v]
