# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude tunnel backends: how Claude's requests reach this server, and what that implies for the
server (which hostnames to accept, which client-IP header to trust, where browsers sign in).

Tunnaude never starts or configures a tunnel itself: cloudflared (or Anthropic's tunnel stack) runs
as its own service. A backend only adapts Tunnaude to the tunnel in front of it. Select one with
`tunnel_backend` in config.json.

  * CloudflareNamedTunnel ("cloudflare", default, the supported setup)
      Your domain on Cloudflare -> Named Tunnel -> http://127.0.0.1:8787. Claude and your browser
      both use https://mcp.<your-domain>. Refuses *.trycloudflare.com (the URL changes on restart).

  * AnthropicMCPTunnel ("anthropic", UNTESTED - see flags.ANTHROPIC_TUNNEL_AVAILABLE)
      Anthropic's MCP tunnels, as documented on 2026-12-07: research preview for Claude Enterprise
      organizations, by request. Requirements this backend enforces or adapts to:
        - public_url is the route hostname Anthropic assigns, e.g. https://tunnaude.abc123.tunnel.anthropic.com
        - Tunnaude must listen on a private IPv4 address (RFC 1918): the tunnel proxy only connects to
          those by default, so 127.0.0.1 is unreachable from it
        - tunnel hostnames accept connections only from Claude, so your browser can't load the sign-in
          page there: browser_url must be an origin your browser can load (for example your LAN address)
          and Tunnaude publishes "split" OAuth metadata - authorization_endpoint on browser_url, every
          other endpoint on the tunnel hostname (the pattern Anthropic's tunnel OAuth docs describe)
        - no Cloudflare client-IP header is trusted
      You still deploy the tunnel stack (cloudflared + Anthropic's mcp-proxy containers) and add the
      connector in Organization settings > Connectors yourself; with split metadata the dialog's
      "Tunnel OAuth configuration" can stay off.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import flags
from tunnaude_core import BUY_DOMAIN_URL, DOMAIN_WARNING, LOOPBACK_HOSTS, Config, canonical_url


class TunnelBackend:
    name = "base"
    label = "base"

    def validate(self, cfg: Config) -> tuple[list[str], list[str]]:
        return [], []

    def client_ip(self, cfg: Config, peer: str, headers) -> str:
        return peer

    def authorization_origin(self, cfg: Config) -> str:
        """Origin of the browser-facing /authorize endpoint."""
        return cfg.origin

    def allowed_hosts(self, cfg: Config) -> list[str]:
        return [cfg.public_host, "127.0.0.1:*", "localhost:*", "[::1]:*", "127.0.0.1", "localhost"]

    def setup_hint(self, cfg: Config) -> str:
        return ""


class CloudflareNamedTunnel(TunnelBackend):
    name = "cloudflare"
    label = "Cloudflare Named Tunnel on your own domain"

    def validate(self, cfg: Config) -> tuple[list[str], list[str]]:
        errors: list[str] = []
        warnings: list[str] = []
        host = (urlsplit(cfg.public_url).hostname or "").lower()
        if host == "trycloudflare.com" or host.endswith(".trycloudflare.com"):
            errors.append("public_url is a Cloudflare Quick Tunnel (*.trycloudflare.com). Tunnaude refuses "
                          "to start on it.\n\n" + DOMAIN_WARNING)
        if host.endswith(".tunnel.anthropic.com"):
            errors.append("public_url is an Anthropic tunnel hostname; set tunnel_backend to \"anthropic\"")
        if cfg.browser_url:
            warnings.append("browser_url is ignored by the cloudflare backend (browsers use public_url)")
        return errors, warnings

    def client_ip(self, cfg: Config, peer: str, headers) -> str:
        # cloudflared connects from this machine; only then is CF-Connecting-IP trustworthy.
        if cfg.trust_proxy_headers and peer in LOOPBACK_HOSTS:
            h = headers.get("cf-connecting-ip")
            if h:
                return h.strip()[:64]
        return peer

    def setup_hint(self, cfg: Config) -> str:
        return (f"Cloudflare route: {cfg.public_host} -> http://127.0.0.1:{cfg.bind_port} "
                f"(no Access app on that hostname). Domain needed: {BUY_DOMAIN_URL}")


class AnthropicMCPTunnel(TunnelBackend):
    name = "anthropic"
    label = "Anthropic MCP tunnel (research preview, Enterprise; untested with Tunnaude)"

    def validate(self, cfg: Config) -> tuple[list[str], list[str]]:
        errors: list[str] = []
        warnings: list[str] = []
        host = (urlsplit(cfg.public_url).hostname or "").lower()
        if not host.endswith(".tunnel.anthropic.com"):
            errors.append("tunnel_backend \"anthropic\": public_url must be the route hostname Anthropic "
                          "assigned, e.g. https://tunnaude.abc123.tunnel.anthropic.com")
        try:
            ip = ipaddress.ip_address(cfg.bind_host)
            private_v4 = ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in
                                                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        except ValueError:
            private_v4 = False
        if not private_v4:
            errors.append("tunnel_backend \"anthropic\": bind_host must be this machine's private IPv4 address "
                          "(10.x, 172.16-31.x or 192.168.x). Anthropic's tunnel proxy only connects to RFC 1918 "
                          "addresses by default, so 127.0.0.1 is unreachable from it.")
        b = urlsplit(cfg.browser_url or "")
        if not cfg.browser_url or b.scheme not in ("http", "https") or not b.hostname or b.path not in ("", "/"):
            errors.append("tunnel_backend \"anthropic\": browser_url must be an origin your browser can load "
                          "(e.g. http://192.168.1.20:8787). Tunnel hostnames refuse browsers, so the sign-in "
                          "page can't live there.")
        elif (b.hostname or "").endswith(".tunnel.anthropic.com"):
            errors.append("browser_url can't be a tunnel.anthropic.com hostname (those accept only Claude)")
        if not flags.ANTHROPIC_TUNNEL_AVAILABLE:
            warnings.append(f"Anthropic MCP tunnels were a research preview for Claude Enterprise organizations "
                            f"(by request) when checked on {flags.CHECKED_ON}; Tunnaude has never been run "
                            "behind one. Expect to debug.")
        return errors, warnings

    def authorization_origin(self, cfg: Config) -> str:
        return canonical_url(cfg.browser_url) if cfg.browser_url else cfg.origin

    def allowed_hosts(self, cfg: Config) -> list[str]:
        # How the tunnel proxy sets Host upstream is not documented; accept the tunnel hostname and
        # this machine's private address.
        return super().allowed_hosts(cfg) + [cfg.bind_host, f"{cfg.bind_host}:*"]

    def setup_hint(self, cfg: Config) -> str:
        return (f"Anthropic tunnel route -> http://{cfg.bind_host}:{cfg.bind_port}; browsers sign in at "
                f"{self.authorization_origin(cfg)}/authorize")


BACKENDS: dict[str, type[TunnelBackend]] = {"cloudflare": CloudflareNamedTunnel, "anthropic": AnthropicMCPTunnel}


def select_tunnel(cfg: Config) -> TunnelBackend:
    return BACKENDS.get(cfg.tunnel_backend, CloudflareNamedTunnel)()
