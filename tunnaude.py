#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude - share ONE folder of your computer with Claude as a remote MCP server.

    Claude (Anthropic cloud) --HTTPS--> Cloudflare edge --Named Tunnel--> cloudflared
        --> http://127.0.0.1:8787   (this program)
              /.well-known/oauth-protected-resource[/mcp]   RFC 9728 metadata
              /.well-known/oauth-authorization-server       RFC 8414 metadata
              /register  /authorize  /login  /token  /revoke OAuth 2.1 server (DCR + PKCE S256)
              /mcp                                          MCP Streamable HTTP (plain JSON, no SSE)
              /files/u/... /files/d/...                     native file transfer (experimental)

Cloudflare provides reachability and TLS only; your password (plus an optional authenticator code)
is the gate. Source layout:
    tunnaude.py         OAuth server, MCP tools, CLI (this file)
    tunnaude_core.py    config, crypto, store, file jail, logging
    tunnel_backend.py   CloudflareNamedTunnel (supported) | AnthropicMCPTunnel (untested)
    transfer_backend.py Base64Backend | NativeFTBackend (experimental extension) | AutoBackend
    flags.py            dated platform facts (NATIVE_FT_AVAILABLE, ANTHROPIC_TUNNEL_AVAILABLE)

Commands:
    python tunnaude.py setup          interactive first-time configuration
    python tunnaude.py serve          run the server
    python tunnaude.py check          validate config, show backends, probe the local server
    python tunnaude.py set-password   change the password
    python tunnaude.py totp           enable / rotate / disable authenticator codes
    python tunnaude.py revoke-all     sign out every connected client (kill switch)
"""
from __future__ import annotations

import argparse
import base64
import collections
import getpass
import hashlib
import hmac
import html
import json
import logging
import mimetypes
import os
import re
import secrets
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import flags
from transfer_backend import AutoBackend, CallInfo, build_transfer, claude_ai_today, describe_mode
from tunnaude_core import (  # noqa: F401  (several names are re-exported for selftest.py / verify.py)
    AUTH, BUY_DOMAIN_URL, CLAUDE_REDIRECT_URIS, CODE_TTL, DOMAIN_WARNING, FILES_EXT, IMAGE_TYPES, LOOPBACK_HOSTS,
    MAX_OAUTH_BODY, PENDING_TTL, PKCE_RE, SCOPE, SUPPORTED_SCOPES, VERSION, Config, FileJail, RedactSecrets,
    Store, RateLimiter, ToolFail, _fmt_size, _fmt_time, _is_within, _safe_name, audit, b64u, canonical_url,
    generate_password, hash_password, load_config, log, new_totp_secret, save_config, setup_logging,
    sha256_hex, totp_at, totp_match, totp_uri, validate_config, verify_password)
from tunnel_backend import TunnelBackend, select_tunnel


# --------------------------------------------------------------------------------------
# OAuth 2.1 authorization server + protected-resource metadata
# --------------------------------------------------------------------------------------

def _is_loopback_redirect(uri: str) -> bool:
    s = urlsplit(uri)
    return s.scheme == "http" and (s.hostname or "") in LOOPBACK_HOSTS and not s.fragment


def _strip_port(uri: str) -> str:
    s = urlsplit(uri)
    host = s.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return urlunsplit((s.scheme, host, s.path, s.query, ""))


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status


LOGIN_CSS = """
:root{color-scheme:light dark;--bg:#f6f5f2;--card:#fff;--ink:#1d1b18;--mute:#6b665e;--line:#e4e0d8;--acc:#c2623f;--bad:#b3261e}
@media(prefers-color-scheme:dark){:root{--bg:#1b1a18;--card:#262422;--ink:#efece6;--mute:#a59f94;--line:#3a3733;--acc:#e07a53;--bad:#f2b8b5}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:24px}
.card{width:100%;max-width:420px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px}
h1{font-size:20px;margin:0 0 4px}p{margin:0 0 14px;color:var(--mute);font-size:14px}
.facts{border-top:1px solid var(--line);border-bottom:1px solid var(--line);margin:16px 0;padding:10px 0;font-size:14px}
.facts div{display:flex;justify-content:space-between;gap:12px;padding:3px 0}.facts b{font-weight:600;color:var(--ink)}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}
input{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:9px;background:transparent;color:var(--ink);font-size:16px}
input:focus{outline:2px solid var(--acc);outline-offset:1px}
.row{display:flex;gap:10px;margin-top:20px}button{flex:1;padding:11px;border-radius:9px;border:1px solid var(--line);
font-size:15px;font-weight:600;cursor:pointer;background:transparent;color:var(--ink)}
button.go{background:var(--acc);border-color:var(--acc);color:#fff}.err{color:var(--bad);font-size:14px;margin:10px 0 0}
.warn{font-size:12px;color:var(--mute);margin-top:16px}
"""


class OAuthServer:
    def __init__(self, cfg: Config, store: Store, tunnel: TunnelBackend, extra_routes: list | None = None):
        from starlette.applications import Starlette
        from starlette.routing import Route

        self.cfg, self.store, self.tunnel = cfg, store, tunnel
        self.limiter = RateLimiter()
        p = cfg.mcp_path
        routes = [
            Route("/", self.home, methods=["GET", "HEAD"]),
            Route("/healthz", self.health, methods=["GET", "HEAD"]),
            Route("/.well-known/oauth-protected-resource", self.protected_resource, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource" + p, self.protected_resource, methods=["GET"]),
            Route("/.well-known/oauth-authorization-server", self.auth_server_metadata, methods=["GET"]),
            Route("/.well-known/oauth-authorization-server" + p, self.auth_server_metadata, methods=["GET"]),
            Route("/register", self.register, methods=["POST"]),
            Route("/authorize", self.authorize, methods=["GET"]),
            Route("/login", self.login, methods=["POST"]),
            Route("/token", self.token, methods=["POST"]),
            Route("/revoke", self.revoke, methods=["POST"]),
        ]
        self.app = Starlette(routes=routes + list(extra_routes or []))

    # ---- helpers ---------------------------------------------------------------------
    def client_ip(self, request) -> str:
        peer = request.client.host if request.client else ""
        return self.tunnel.client_ip(self.cfg, peer, request.headers)

    @staticmethod
    def _json(data: Any, status: int = 200, headers: dict | None = None):
        from starlette.responses import JSONResponse
        h = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        h.update(headers or {})
        return JSONResponse(data, status_code=status, headers=h)

    def _err(self, e: OAuthError):
        h = {"WWW-Authenticate": 'Basic realm="tunnaude"'} if e.status == 401 else None
        return self._json({"error": e.error, "error_description": e.description}, e.status, h)

    async def _body(self, request) -> tuple[dict[str, str], dict[str, list[str]]]:
        """Parse a small x-www-form-urlencoded (or JSON) body. Returns (first_values, all_values)."""
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_OAUTH_BODY:
            raise OAuthError("invalid_request", "request body too large", 413)
        body = await request.body()
        if len(body) > MAX_OAUTH_BODY:
            raise OAuthError("invalid_request", "request body too large", 413)
        ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
        multi: dict[str, list[str]] = collections.defaultdict(list)
        if ctype == "application/json":
            try:
                data = json.loads(body or b"{}")
            except ValueError:
                raise OAuthError("invalid_request", "malformed JSON body")
            if not isinstance(data, dict):
                raise OAuthError("invalid_request", "JSON body must be an object")
            for k, v in data.items():
                multi[k] = [str(x) for x in v] if isinstance(v, list) else [str(v)]
        else:
            for k, v in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True):
                multi[k].append(v)
        first = {k: v[0] for k, v in multi.items() if v}
        return first, dict(multi)

    def resource_ok(self, value: str) -> bool:
        c = canonical_url(value)
        return c in (self.cfg.resource, self.cfg.origin)

    def redirect_registrable(self, uri: str) -> bool:
        if uri in self.cfg.allowed_redirect_uris:
            return True
        return self.cfg.allow_loopback_redirects and _is_loopback_redirect(uri)

    @staticmethod
    def redirect_matches(registered: list[str], given: str) -> bool:
        if given in registered:
            return True
        if _is_loopback_redirect(given):  # RFC 8252 7.3: ignore the port for loopback redirects
            g = _strip_port(given)
            return any(_is_loopback_redirect(r) and _strip_port(r) == g for r in registered)
        return False

    @staticmethod
    def _with_params(uri: str, params: dict[str, str | None]) -> str:
        clean = {k: v for k, v in params.items() if v is not None}
        return uri + ("&" if "?" in uri else "?") + urlencode(clean)

    @staticmethod
    def _scope(requested: str | None) -> str:
        wanted = set((requested or "").split())
        granted = [s for s in SUPPORTED_SCOPES if s in wanted]
        if SCOPE not in granted:
            granted.insert(0, SCOPE)
        return " ".join(granted)

    def _page(self, title: str, inner: str, status: int = 200):
        from starlette.responses import HTMLResponse
        origins = " ".join(sorted({f"{urlsplit(u).scheme}://{urlsplit(u).netloc}"
                                   for u in self.cfg.allowed_redirect_uris}))
        if self.cfg.allow_loopback_redirects:
            origins += " http://localhost:* http://127.0.0.1:*"
        csp = (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self' {origins}; "
               "frame-ancestors 'none'; base-uri 'none'")
        doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
               f"<meta name=viewport content='width=device-width,initial-scale=1'>"
               f"<meta name=robots content=noindex><title>{html.escape(title)}</title>"
               f"<style>{LOGIN_CSS}</style></head><body><main class=card>{inner}</main></body></html>")
        return HTMLResponse(doc, status_code=status, headers={
            "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Content-Security-Policy": csp,
            "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"})

    def _error_page(self, message: str, status: int = 400):
        return self._page("Tunnaude", f"<h1>Can't continue</h1><p>{html.escape(message)}</p>", status)

    def _login_page(self, pending: dict, client: dict | None, error: str | None = None, status: int = 200):
        e = html.escape
        dest = urlsplit(pending["redirect_uri"]).netloc
        name = (client or {}).get("client_name") or "an MCP client"
        mode = "read only" if self.cfg.read_only else ("read, write & delete" if self.cfg.allow_delete
                                                      else "read & write")
        totp = ("<label for=totp>Authenticator code</label>"
                "<input id=totp name=totp inputmode=numeric autocomplete=one-time-code pattern='[0-9 ]*' "
                "maxlength=7 required>") if self.cfg.totp_secret else ""
        err = f"<p class=err role=alert>{e(error)}</p>" if error else ""
        inner = f"""
<h1>Connect Claude to Tunnaude</h1>
<p><b>{e(name)}</b> is asking for access to your shared folder.</p>
<div class=facts>
  <div><span>Access</span><b>{e(mode)}</b></div>
  <div><span>Returns you to</span><b>{e(dest)}</b></div>
  <div><span>Server</span><b>{e(self.cfg.public_host)}</b></div>
</div>
<form method=post action="/login" autocomplete=off>
  <input type=hidden name=request_id value="{e(pending['id'])}">
  <label for=pw>Tunnaude password</label>
  <input id=pw name=password type=password autocomplete=current-password required autofocus>
  {totp}{err}
  <div class=row><button name=action value=deny type=submit formnovalidate>Deny</button>
  <button class=go name=action value=allow type=submit>Allow</button></div>
</form>
<p class=warn>Only continue if <b>you</b> just pressed &ldquo;Connect&rdquo; in Claude. If someone sent you
this link, close the page.</p>"""
        return self._page("Connect Claude to Tunnaude", inner, status)

    # ---- metadata --------------------------------------------------------------------
    async def home(self, request):
        from starlette.responses import PlainTextResponse
        return PlainTextResponse("Tunnaude MCP gateway. Add " + self.cfg.resource +
                                 " as a custom connector in Claude.\n")

    async def health(self, request):
        from starlette.responses import PlainTextResponse
        return PlainTextResponse("ok\n", headers={"Cache-Control": "no-store"})

    async def protected_resource(self, request):
        return self._json({
            "resource": self.cfg.resource,
            "authorization_servers": [self.cfg.origin],
            "scopes_supported": [SCOPE],
            "bearer_methods_supported": ["header"],
            "resource_name": "Tunnaude",
        }, headers={"Cache-Control": "public, max-age=300"})

    async def auth_server_metadata(self, request):
        o = self.cfg.origin
        return self._json({
            "issuer": o,
            # browsers may need another origin than Claude (anthropic tunnel backend: split metadata)
            "authorization_endpoint": self.tunnel.authorization_origin(self.cfg) + "/authorize",
            "token_endpoint": o + "/token",
            "registration_endpoint": o + "/register",
            "revocation_endpoint": o + "/revoke",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": list(SUPPORTED_SCOPES),
        }, headers={"Cache-Control": "public, max-age=300"})

    # ---- RFC 7591 dynamic client registration ----------------------------------------
    async def register(self, request):
        ip = self.client_ip(request)
        if not self.limiter.allow(f"reg:{ip}", 3600, 30):
            return self._json({"error": "slow_down", "error_description": "too many registrations"}, 429)
        try:
            ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                raise OAuthError("invalid_client_metadata", "Content-Type must be application/json")
            body = await request.body()
            if len(body) > MAX_OAUTH_BODY:
                raise OAuthError("invalid_client_metadata", "request too large", 413)
            try:
                meta = json.loads(body or b"{}")
            except ValueError:
                raise OAuthError("invalid_client_metadata", "malformed JSON")
            if not isinstance(meta, dict):
                raise OAuthError("invalid_client_metadata", "body must be a JSON object")
            uris = meta.get("redirect_uris")
            if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris) or len(uris) > 10:
                raise OAuthError("invalid_redirect_uri", "redirect_uris must be a non-empty list of strings")
            bad = [u for u in uris if not self.redirect_registrable(u)]
            if bad:
                raise OAuthError("invalid_redirect_uri",
                                 "redirect URI not allowed by this server: " + ", ".join(bad[:3]))
            method = meta.get("token_endpoint_auth_method") or "none"
            if method not in ("none", "client_secret_post", "client_secret_basic"):
                raise OAuthError("invalid_client_metadata", f"unsupported token_endpoint_auth_method {method}")
            grants = meta.get("grant_types") or ["authorization_code", "refresh_token"]
            if not isinstance(grants, list) or not set(grants) <= {"authorization_code", "refresh_token"}:
                raise OAuthError("invalid_client_metadata", "unsupported grant_types")
            rtypes = meta.get("response_types") or ["code"]
            if not isinstance(rtypes, list) or set(rtypes) != {"code"}:
                raise OAuthError("invalid_client_metadata", "only response_type 'code' is supported")
            name = str(meta.get("client_name") or "MCP client")[:80]
        except OAuthError as e:
            log.info("DCR rejected from %s: %s", ip, e.description)
            return self._err(e)

        self.store.prune_clients()
        client_id = "tnd_c_" + secrets.token_urlsafe(18)
        secret = ("tnd_cs_" + secrets.token_urlsafe(32)) if method != "none" else None
        self.store.add_client(client_id, sha256_hex(secret) if secret else None, uris, name, method)
        audit("client_registered", ip=ip, client=client_id, name=name)
        resp: dict[str, Any] = {
            "client_id": client_id, "client_id_issued_at": int(time.time()),
            "client_name": name, "redirect_uris": uris, "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "scope": " ".join(SUPPORTED_SCOPES),
        }
        if secret:
            resp["client_secret"] = secret
            resp["client_secret_expires_at"] = 0
        return self._json(resp, 201)

    # ---- authorization endpoint ------------------------------------------------------
    async def authorize(self, request):
        from starlette.responses import RedirectResponse
        ip = self.client_ip(request)
        if not self.limiter.allow(f"authz:{ip}", 600, 60):
            return self._error_page("Too many requests. Wait a few minutes and try again.", 429)
        qp = request.query_params
        client = self.store.get_client(qp.get("client_id"))
        if not client:
            return self._error_page("Unknown client. Remove the connector in Claude and add it again.")
        redirect_uri = qp.get("redirect_uri")
        if redirect_uri is None and len(client["redirect_uris"]) == 1:
            redirect_uri = client["redirect_uris"][0]
        if not redirect_uri or not self.redirect_matches(client["redirect_uris"], redirect_uri):
            return self._error_page("The redirect address does not match this client's registration.")
        state = qp.get("state")

        def fail(code: str, desc: str):
            return RedirectResponse(self._with_params(redirect_uri, {
                "error": code, "error_description": desc, "state": state}), status_code=302)

        if qp.get("response_type") != "code":
            return fail("unsupported_response_type", "only response_type=code is supported")
        challenge = qp.get("code_challenge") or ""
        if qp.get("code_challenge_method") != "S256" or not PKCE_RE.fullmatch(challenge):
            return fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
        for r in qp.getlist("resource"):
            if not self.resource_ok(r):
                return fail("invalid_target", f"unknown resource; this server is {self.cfg.resource}")
        rid = secrets.token_urlsafe(24)
        self.store.add_pending(rid, client["client_id"], redirect_uri, state, challenge,
                               self._scope(qp.get("scope")), self.cfg.resource)
        pending = self.store.get_pending(rid)
        return self._login_page(pending, client)

    async def login(self, request):
        from starlette.responses import RedirectResponse
        ip = self.client_ip(request)
        try:
            form, _ = await self._body(request)
        except OAuthError as e:
            return self._error_page(e.description, e.status)
        pending = self.store.get_pending(form.get("request_id"))
        if not pending:
            return self._error_page("This sign-in page has expired. Go back to Claude and press Connect again.")
        client = self.store.get_client(pending["client_id"])
        if form.get("action") == "deny":
            self.store.delete_pending(pending["id"])
            audit("login_denied", ip=ip, client=pending["client_id"])
            return RedirectResponse(self._with_params(pending["redirect_uri"], {
                "error": "access_denied", "error_description": "the user denied access",
                "state": pending["state"]}), status_code=302)

        per_ip = self.limiter.count(f"fail:{ip}", 900)
        glob = self.limiter.count("fail:*", 3600)
        if per_ip >= self.cfg.login_max_failures_per_ip or glob >= self.cfg.login_max_failures_global:
            audit("login_locked", ip=ip)
            return self._login_page(pending, client, "Too many failed attempts. Try again later.", 429)

        import anyio
        ok_pw = await anyio.to_thread.run_sync(verify_password, form.get("password", ""), self.cfg.password_hash)
        ok_totp, counter = True, None
        if self.cfg.totp_secret:
            counter = totp_match(self.cfg.totp_secret, form.get("totp", ""))
            last = int(self.store.kv_get("totp_last_counter") or -1)
            ok_totp = counter is not None and counter > last  # no replay of a used code
        if not (ok_pw and ok_totp):
            self.limiter.record(f"fail:{ip}")
            self.limiter.record("fail:*")
            attempts = self.store.bump_pending(pending["id"])
            audit("login_failed", ip=ip, client=pending["client_id"])
            if attempts >= 5:
                self.store.delete_pending(pending["id"])
                return self._error_page("Too many attempts on this sign-in page. Start again from Claude.", 401)
            msg = "Wrong password or authenticator code." if self.cfg.totp_secret else "Wrong password."
            return self._login_page(pending, client, msg, 401)

        if counter is not None:
            self.store.kv_set("totp_last_counter", str(counter))
        self.limiter.clear(f"fail:{ip}")
        self.store.delete_pending(pending["id"])
        code = "tnd_code_" + secrets.token_urlsafe(32)
        self.store.add_code(code, pending)
        self.store.touch_client(pending["client_id"])
        audit("login_ok", ip=ip, client=pending["client_id"])
        return RedirectResponse(self._with_params(pending["redirect_uri"], {
            "code": code, "state": pending["state"]}), status_code=302)

    # ---- token endpoint --------------------------------------------------------------
    def _authenticate_client(self, request, form: dict[str, str]) -> dict:
        auth = request.headers.get("authorization") or ""
        cid, csec = form.get("client_id"), form.get("client_secret")
        if auth.lower().startswith("basic "):
            try:
                from urllib.parse import unquote_plus
                dec = base64.b64decode(auth[6:].strip()).decode("utf-8")
                b_id, _, b_sec = dec.partition(":")
                cid, csec = unquote_plus(b_id), unquote_plus(b_sec)
            except Exception:
                raise OAuthError("invalid_client", "malformed Basic credentials", 401)
        client = self.store.get_client(cid)
        if not client:
            raise OAuthError("invalid_client", "unknown client", 401)
        if client["secret_hash"]:
            if not csec or not hmac.compare_digest(sha256_hex(csec), client["secret_hash"]):
                raise OAuthError("invalid_client", "client authentication failed", 401)
        return client

    async def token(self, request):
        ip = self.client_ip(request)
        if not self.limiter.allow(f"token:{ip}", 60, 120):
            return self._json({"error": "slow_down", "error_description": "too many requests"}, 429)
        try:
            form, multi = await self._body(request)
            client = self._authenticate_client(request, form)
            for r in multi.get("resource", []):
                if not self.resource_ok(r):
                    raise OAuthError("invalid_target", f"unknown resource; this server is {self.cfg.resource}")
            grant = form.get("grant_type")
            if grant == "authorization_code":
                result = self._grant_code(client, form)
            elif grant == "refresh_token":
                result = self._grant_refresh(client, form)
            else:
                raise OAuthError("unsupported_grant_type", "use authorization_code or refresh_token")
            self.store.purge_expired()
            return self._json(result)
        except OAuthError as e:
            log.info("token error for %s: %s (%s)", ip, e.error, e.description)
            return self._err(e)

    def _grant_code(self, client: dict, form: dict[str, str]) -> dict:
        row, used = self.store.take_code(form.get("code", ""))
        if not row:
            raise OAuthError("invalid_grant", "unknown authorization code")
        if used:
            self.store.revoke_family(row["family"])  # code replay: kill anything it produced
            audit("code_replay", client=client["client_id"])
            raise OAuthError("invalid_grant", "authorization code already used")
        if row["expires_at"] < time.time():
            raise OAuthError("invalid_grant", "authorization code expired")
        if row["client_id"] != client["client_id"]:
            raise OAuthError("invalid_grant", "code was issued to another client")
        ru = form.get("redirect_uri")
        if ru is not None and ru != row["redirect_uri"]:
            raise OAuthError("invalid_grant", "redirect_uri does not match the authorization request")
        verifier = form.get("code_verifier", "")
        if not PKCE_RE.fullmatch(verifier):
            raise OAuthError("invalid_grant", "missing or malformed code_verifier")
        computed = b64u(hashlib.sha256(verifier.encode("ascii")).digest())
        if not hmac.compare_digest(computed, row["code_challenge"]):
            raise OAuthError("invalid_grant", "PKCE verification failed")
        tokens = self.store.issue_tokens(self.cfg, client["client_id"], row["scope"], row["resource"], row["family"])
        audit("tokens_issued", client=client["client_id"], grant="authorization_code")
        return tokens

    def _grant_refresh(self, client: dict, form: dict[str, str]) -> dict:
        tok = self.store.get_token(form.get("refresh_token"))
        now = time.time()
        if not tok or tok["kind"] != "refresh" or tok["client_id"] != client["client_id"]:
            raise OAuthError("invalid_grant", "invalid refresh token")
        if tok["revoked_at"] is not None:
            # a just-rotated token is tolerated briefly (parallel refresh races); later reuse = theft
            if now - tok["revoked_at"] >= self.cfg.refresh_reuse_grace_seconds:
                self.store.revoke_family(tok["family"])  # reuse of a rotated token: assume theft
                audit("refresh_reuse_detected", client=client["client_id"])
                raise OAuthError("invalid_grant", "refresh token already used")
        if tok["expires_at"] < now:
            raise OAuthError("invalid_grant", "refresh token expired")
        if self.store.get_client(client["client_id"]) is None:
            raise OAuthError("invalid_grant", "client no longer registered")
        scope = tok["scope"]
        if form.get("scope"):
            asked = set(form["scope"].split())
            if not asked <= set(scope.split()):
                raise OAuthError("invalid_scope", "cannot widen scope on refresh")
            scope = " ".join(s for s in SUPPORTED_SCOPES if s in asked) or SCOPE
        self.store.revoke_token_hash(tok["token_hash"])  # rotation
        tokens = self.store.issue_tokens(self.cfg, client["client_id"], scope, tok["resource"], tok["family"])
        audit("tokens_issued", client=client["client_id"], grant="refresh_token")
        return tokens

    async def revoke(self, request):
        try:
            form, _ = await self._body(request)
            self._authenticate_client(request, form)
        except OAuthError as e:
            return self._err(e)
        tok = self.store.get_token(form.get("token"))
        if tok:
            if tok["kind"] == "refresh":
                self.store.revoke_family(tok["family"])
            else:
                self.store.revoke_token_hash(tok["token_hash"])
            audit("token_revoked", client=tok["client_id"])
        return self._json({})


# --------------------------------------------------------------------------------------
# ASGI gateway: bearer check in front of the MCP endpoint, everything else -> OAuth app
# --------------------------------------------------------------------------------------

class Gateway:
    def __init__(self, cfg: Config, store: Store, oauth_app, mcp_app):
        self.cfg, self.store, self.oauth_app, self.mcp_app = cfg, store, oauth_app, mcp_app

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "lifespan":
            await self.mcp_app(scope, receive, send)  # the MCP session manager needs its lifespan
            return
        if kind != "http":
            if kind == "websocket":
                await receive()
                await send({"type": "websocket.close", "code": 1008})
            return
        if scope["path"] == self.cfg.mcp_path:
            tok, error = self._check_bearer(scope)
            if tok is None:
                await self._unauthorized(send, error)
                return
            marker = AUTH.set({"client_id": tok["client_id"], "family": tok["family"]})
            try:
                await self.mcp_app(scope, receive, send)
            finally:
                AUTH.reset(marker)
            return
        await self.oauth_app(scope, receive, send)

    def _check_bearer(self, scope) -> tuple[dict | None, str | None]:
        auth = ""
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                auth = v.decode("latin-1")
                break
        if not auth:
            return None, None
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return None, "invalid_token"
        tok = self.store.get_token(token.strip())
        if (not tok or tok["kind"] != "access" or tok["revoked_at"] is not None
                or tok["expires_at"] < time.time() or canonical_url(tok["resource"]) != self.cfg.resource):
            return None, "invalid_token"
        return tok, None

    async def _unauthorized(self, send, error: str | None) -> None:
        parts = ['Bearer realm="tunnaude"', f'resource_metadata="{self.cfg.prm_url}"', f'scope="{SCOPE}"']
        body: dict[str, str] = {"error": "unauthorized", "error_description": "authorization required"}
        if error:
            parts.insert(1, f'error="{error}"')
            parts.insert(2, 'error_description="the access token is invalid or expired"')
            body = {"error": error, "error_description": "the access token is invalid or expired"}
        data = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": 401, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(data)).encode()),
            (b"cache-control", b"no-store"), (b"www-authenticate", ", ".join(parts).encode())]})
        await send({"type": "http.response.body", "body": data})


# --------------------------------------------------------------------------------------
# MCP tools (low-level server: needed for upload_required results, see Claude's file docs)
# --------------------------------------------------------------------------------------

FILE_INPUT_SCHEMA = {   # the FileInput shape of the extension; keep properties/required unchanged
    "type": "object",
    "properties": {
        "id": {"type": "string", "minLength": 1, "maxLength": 128},
        "name": {"type": "string"},
        "mimeType": {"type": "string"},
        "size": {"type": "integer", "minimum": 0},
        "digest": {
            "type": "object",
            "properties": {"algorithm": {"const": "sha-256"}, "value": {"type": "string"}},
            "required": ["algorithm", "value"],
        },
    },
    "required": ["id", "mimeType", "size"],
}


@dataclass
class ToolDef:
    name: str
    title: str
    description: str
    properties: dict
    required: list[str]
    annotations: dict
    fn: Any

    def schema(self) -> dict:
        s: dict[str, Any] = {"type": "object", "properties": self.properties}
        if self.required:
            s["required"] = self.required
        return s

    def wire(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.schema(), "annotations": {"title": self.title, **self.annotations}}


def _text(s: str, is_error: bool = False) -> dict:
    r: dict[str, Any] = {"resultType": "complete", "content": [{"type": "text", "text": s}]}
    if is_error:
        r["isError"] = True
    return r


def build_tools(cfg: Config, jail: FileJail, transfer: AutoBackend) -> list[ToolDef]:

    RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    W = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
    WD = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False}
    PATH = {"type": "string", "description": "Path relative to the shared folder ('.' = top level)."}
    tools: list[ToolDef] = []

    def tool(name, title, description, properties, required, annotations):
        def deco(fn):
            tools.append(ToolDef(name, title, description, properties, required, annotations, fn))
            return fn
        return deco

    def a(name: str, path: str, **extra: Any) -> None:
        audit("tool", tool=name, path=path, **extra)

    # ---- read-only tools ---------------------------------------------------------------
    @tool("list_directory", "List folder",
          "List the files and sub-folders in a folder of the shared folder ('.' = top level), "
          "with size and last-modified time for files.",
          {"path": {**PATH, "default": "."}}, [], RO)
    def list_directory(info: CallInfo, path: str = ".") -> str:
        d = jail.resolve(path)
        a("list_directory", jail.rel(d))
        if not d.is_dir():
            raise ToolFail(f"Not a folder: {path}")
        items = sorted((c for c in d.iterdir() if jail.visible(c)), key=lambda c: (not c.is_dir(), c.name.lower()))
        if not items:
            return f"{jail.rel(d)}/ is empty."
        lines = [f"Contents of {jail.rel(d)}/ ({len(items)} entries):"]
        for c in items[:1000]:
            try:
                st = c.stat()
            except OSError:
                continue
            lines.append(f"[DIR]  {c.name}/" if c.is_dir() else
                         f"[FILE] {c.name}  ({_fmt_size(st.st_size)}, modified {_fmt_time(st.st_mtime)})")
        if len(items) > 1000:
            lines.append(f"... {len(items) - 1000} more entries not shown")
        return "\n".join(lines)

    @tool("directory_tree", "Folder tree",
          "Show a folder as an indented tree, down to max_depth levels (1-8). Capped at 800 lines.",
          {"path": {**PATH, "default": "."}, "max_depth": {"type": "integer", "minimum": 1, "maximum": 8, "default": 3}},
          [], RO)
    def directory_tree(info: CallInfo, path: str = ".", max_depth: int = 3) -> str:
        d = jail.resolve(path)
        a("directory_tree", jail.rel(d))
        if not d.is_dir():
            raise ToolFail(f"Not a folder: {path}")
        out = [f"{jail.rel(d)}/"]

        def walk(folder: Path, depth: int, prefix: str) -> None:
            try:
                kids = sorted((c for c in folder.iterdir() if jail.visible(c)),
                              key=lambda c: (not c.is_dir(), c.name.lower()))
            except OSError:
                return
            for i, c in enumerate(kids):
                if len(out) >= 800:
                    out.append(prefix + "... (truncated)")
                    return
                last = i == len(kids) - 1
                is_dir = c.is_dir() and not c.is_symlink()
                out.append(f"{prefix}{'└── ' if last else '├── '}{c.name}{'/' if is_dir else ''}")
                if is_dir and depth < max_depth:
                    walk(c, depth + 1, prefix + ("    " if last else "│   "))
                if len(out) >= 800:
                    return

        walk(d, 1, "")
        return "\n".join(out)

    @tool("read_text_file", "Read text file",
          "Read a UTF-8 text file. For big files pass start_line (1-based) and max_lines to read a chunk; "
          "max_lines=0 means 'to the end'.",
          {"path": PATH, "start_line": {"type": "integer", "minimum": 1, "default": 1},
           "max_lines": {"type": "integer", "minimum": 0, "default": 0}}, ["path"], RO)
    def read_text_file(info: CallInfo, path: str, start_line: int = 1, max_lines: int = 0) -> str:
        p = jail.resolve(path)
        a("read_text_file", jail.rel(p), start=start_line, n=max_lines)
        if not p.is_file():
            raise ToolFail(f"Not a file: {path}")
        size = p.stat().st_size
        if jail.is_binary(p):
            raise ToolFail(f"{path} looks like a binary file ({_fmt_size(size)}); use get_file or read_image.")
        start, n = max(1, int(start_line)), max(0, int(max_lines))
        if start == 1 and n == 0:
            if size > cfg.max_read_bytes:
                raise ToolFail(f"{path} is {_fmt_size(size)}, above the {_fmt_size(cfg.max_read_bytes)} limit. "
                               "Read it in chunks with start_line and max_lines (e.g. max_lines=500).")
            return p.read_text(encoding="utf-8-sig", errors="replace")
        chunk, used, last = [], 0, start - 1
        with open(p, "r", encoding="utf-8-sig", errors="replace", newline="") as f:
            for i, line in enumerate(f, 1):
                if i < start:
                    continue
                if (n and i >= start + n) or used + len(line) > cfg.max_read_bytes:
                    break
                chunk.append(line)
                used += len(line)
                last = i
        if not chunk:
            return f"[{path}: no lines at or after line {start}]"
        return f"[{path}: lines {start}-{last}]\n" + "".join(chunk)

    @tool("read_image", "View image",
          "Show you a PNG, JPEG, GIF or WebP image from the shared folder so you can look at it (max 5 MB). "
          "This is for viewing; to hand the file itself over, use get_file.",
          {"path": PATH}, ["path"], RO)
    def read_image(info: CallInfo, path: str) -> dict:
        p = jail.resolve(path)
        a("read_image", jail.rel(p))
        fmt = IMAGE_TYPES.get(p.suffix.lower())
        if not p.is_file() or not fmt:
            raise ToolFail("read_image only supports .png, .jpg, .jpeg, .gif and .webp files.")
        if p.stat().st_size > 5_000_000:
            raise ToolFail("Image is larger than 5 MB.")
        return {"resultType": "complete", "content": [
            {"type": "image", "data": base64.b64encode(p.read_bytes()).decode("ascii"), "mimeType": f"image/{fmt}"}]}

    @tool("get_file_info", "File info", "Size, type, timestamps and (for text files) line count of a file or folder.",
          {"path": PATH}, ["path"], RO)
    def get_file_info(info: CallInfo, path: str) -> str:
        p = jail.resolve(path)
        a("get_file_info", jail.rel(p))
        if not p.exists():
            raise ToolFail(f"Not found: {path}")
        st = p.stat()
        out = [f"path: {jail.rel(p)}", f"type: {'folder' if p.is_dir() else 'file'}",
               f"modified: {_fmt_time(st.st_mtime)}"]
        if p.is_file():
            out += [f"size: {_fmt_size(st.st_size)} ({st.st_size} bytes)",
                    f"mime: {mimetypes.guess_type(p.name)[0] or 'unknown'}"]
            if jail.is_binary(p):
                out.append("binary: yes")
            elif st.st_size <= cfg.max_read_bytes:
                with open(p, "rb") as f:
                    out.append(f"lines: {sum(1 for _ in f)}")
        return "\n".join(out)

    def _glob(base: Path, pattern: str):
        pat = (pattern or "**/*").replace("\\", "/")
        if ".." in pat.split("/") or pat.startswith("/") or PureWindowsPath(pat).drive:
            raise ToolFail("Patterns must be relative and must not contain '..'.")
        for hit in base.glob(pat):
            if jail.visible(hit):
                yield hit

    @tool("search_files", "Find files",
          "Find files/folders by glob pattern, e.g. '**/*.pdf' or 'reports/2026-*'. Returns relative paths.",
          {"pattern": {"type": "string", "default": "**/*"}, "path": {**PATH, "default": "."},
           "max_results": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200}}, [], RO)
    def search_files(info: CallInfo, pattern: str = "**/*", path: str = ".", max_results: int = 200) -> str:
        base = jail.resolve(path)
        a("search_files", jail.rel(base), pattern=pattern)
        if not base.is_dir():
            raise ToolFail(f"Not a folder: {path}")
        hits: list[str] = []
        for h in _glob(base, pattern):
            hits.append(jail.rel(h) + ("/" if h.is_dir() else ""))
            if len(hits) >= max_results:
                break
        if not hits:
            return f"No matches for {pattern!r} in {jail.rel(base)}/."
        return "\n".join(sorted(hits)) + (f"\n(stopped at {max_results} results)" if len(hits) >= max_results else "")

    @tool("search_text", "Search inside files",
          "Search inside text files for a word/phrase (or a regular expression with regex=true). Returns "
          "'path:line: text' matches. Skips binary files and files over the read limit.",
          {"query": {"type": "string", "minLength": 1}, "path": {**PATH, "default": "."},
           "file_pattern": {"type": "string", "default": "**/*"},
           "case_sensitive": {"type": "boolean", "default": False}, "regex": {"type": "boolean", "default": False},
           "max_results": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100}}, ["query"], RO)
    def search_text(info: CallInfo, query: str, path: str = ".", file_pattern: str = "**/*",
                    case_sensitive: bool = False, regex: bool = False, max_results: int = 100) -> str:
        base = jail.resolve(path)
        a("search_text", jail.rel(base), query=query[:80])
        try:
            rx = re.compile(query if regex else re.escape(query), 0 if case_sensitive else re.IGNORECASE)
        except re.error as ex:
            raise ToolFail(f"Bad regular expression: {ex}")
        deadline = time.monotonic() + 20
        hits: list[str] = []
        scanned = 0
        for f in ([base] if base.is_file() else _glob(base, file_pattern)):
            if time.monotonic() > deadline or len(hits) >= max_results:
                break
            try:
                if not f.is_file() or f.stat().st_size > cfg.max_read_bytes or jail.is_binary(f):
                    continue
                scanned += 1
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if rx.search(line):
                            hits.append(f"{jail.rel(f)}:{i}: {line.strip()[:300]}")
                            if len(hits) >= max_results:
                                break
            except OSError:
                continue
        if not hits:
            return f"No matches for {query!r} ({scanned} files scanned)."
        note = " (time limit reached)" if time.monotonic() > deadline else ""
        return f"{len(hits)} match(es) in {scanned} files scanned{note}:\n" + "\n".join(hits)

    @tool("get_file", "Get file",
          "Hand a file from the shared folder over to the user/app (any type: PDF, xlsx, zip, images...). "
          + transfer.describe_get() + " For reading text, prefer read_text_file; to look at an image, read_image.",
          {"path": PATH}, ["path"], RO)
    def get_file(info: CallInfo, path: str) -> dict:
        p = jail.resolve(path)
        if not p.is_file():
            raise ToolFail(f"Not a file: {path}")
        return transfer.for_get(info).deliver(info, p)

    if cfg.read_only:
        return tools

    # ---- write tools -------------------------------------------------------------------
    @tool("write_text_file", "Write text file",
          "Create a UTF-8 text file (parent folders are created). Refuses to replace an existing file unless "
          "overwrite=true. Only use when the user asked you to write.",
          {"path": PATH, "content": {"type": "string"}, "overwrite": {"type": "boolean", "default": False}},
          ["path", "content"], WD)
    def write_text_file(info: CallInfo, path: str, content: str, overwrite: bool = False) -> str:
        p = jail.resolve(path)
        data = content.encode("utf-8")
        a("write_text_file", jail.rel(p), bytes=len(data), overwrite=overwrite)
        if p == jail.root or p.is_dir():
            raise ToolFail(f"{path} is a folder.")
        if len(data) > cfg.max_write_bytes:
            raise ToolFail(f"Content is {_fmt_size(len(data))}, above the {_fmt_size(cfg.max_write_bytes)} limit.")
        existed = p.exists()
        if existed and not overwrite:
            raise ToolFail(f"{path} already exists. Pass overwrite=true only if the user wants it replaced.")
        jail.atomic_write(p, data)
        return f"{'Replaced' if existed else 'Created'} {jail.rel(p)} ({_fmt_size(len(data))})."

    @tool("edit_text_file", "Edit text file",
          "Replace exact text in a UTF-8 file. Fails unless old_text occurs exactly expected_occurrences times, "
          "so include enough surrounding text to be unique.",
          {"path": PATH, "old_text": {"type": "string", "minLength": 1}, "new_text": {"type": "string"},
           "expected_occurrences": {"type": "integer", "minimum": 1, "default": 1}},
          ["path", "old_text", "new_text"], WD)
    def edit_text_file(info: CallInfo, path: str, old_text: str, new_text: str, expected_occurrences: int = 1) -> str:
        p = jail.resolve(path)
        a("edit_text_file", jail.rel(p))
        if not p.is_file():
            raise ToolFail(f"Not a file: {path}")
        if p.stat().st_size > cfg.max_write_bytes or jail.is_binary(p):
            raise ToolFail("File is too large or binary.")
        raw = p.read_bytes()
        bom = raw.startswith(b"\xef\xbb\xbf")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ToolFail("File is not valid UTF-8; refusing to edit it.")
        count = text.count(old_text)
        if count != expected_occurrences:
            raise ToolFail(f"old_text occurs {count} time(s), expected {expected_occurrences}. Nothing was changed.")
        data = (b"\xef\xbb\xbf" if bom else b"") + text.replace(old_text, new_text).encode("utf-8")
        if len(data) > cfg.max_write_bytes:
            raise ToolFail("Result would exceed the write limit.")
        jail.atomic_write(p, data)
        return f"Edited {jail.rel(p)}: replaced {count} occurrence(s)."

    @tool("create_directory", "Create folder", "Create a folder (and any missing parents) inside the shared folder.",
          {"path": PATH}, ["path"], W)
    def create_directory(info: CallInfo, path: str) -> str:
        p = jail.resolve(path)
        a("create_directory", jail.rel(p))
        if p.exists() and not p.is_dir():
            raise ToolFail(f"{path} exists and is a file.")
        p.mkdir(parents=True, exist_ok=True)
        return f"Folder ready: {jail.rel(p)}/"

    @tool("move_path", "Move or rename",
          "Move or rename a file/folder within the shared folder. Replaces an existing destination file only "
          "with overwrite=true; never replaces a folder.",
          {"source": PATH, "destination": PATH, "overwrite": {"type": "boolean", "default": False}},
          ["source", "destination"], WD)
    def move_path(info: CallInfo, source: str, destination: str, overwrite: bool = False) -> str:
        src, dst = jail.resolve(source), jail.resolve(destination)
        a("move_path", jail.rel(src), to=jail.rel(dst))
        if src == jail.root:
            raise ToolFail("Cannot move the shared folder itself.")
        if not src.exists():
            raise ToolFail(f"Not found: {source}")
        if _is_within(dst, src):
            raise ToolFail("Cannot move a folder into itself.")
        if dst.exists() and (dst.is_dir() or not overwrite):
            raise ToolFail(f"{destination} already exists" + ("" if dst.is_dir() else "; pass overwrite=true to replace it."))
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src, dst)
        except OSError:
            shutil.move(str(src), str(dst))
        return f"Moved {jail.rel(src)} -> {jail.rel(dst)}"

    file_schema = {**FILE_INPUT_SCHEMA,
                   "description": f"The file to save (any type, up to {_fmt_size(cfg.max_upload_bytes)}). "
                                  + transfer.describe_save(),
                   "x-mcp-file": {"maxSize": cfg.max_upload_bytes}}

    @tool("save_file", "Save file to folder",
          "Save a file (PDF, image, spreadsheet, archive...) into the shared folder. 'path' is the destination; "
          "end it with '/' to keep the file's own name. Refuses to replace an existing file unless overwrite=true. "
          "Only use when the user asked to save. " + transfer.describe_save(),
          {"path": PATH, "file": file_schema, "overwrite": {"type": "boolean", "default": False}},
          ["path", "file"], WD)
    def save_file(info: CallInfo, path: str, file: dict, overwrite: bool = False) -> dict | str:
        dest = jail.resolve(path.rstrip("/") + "/" + _safe_name(file.get("name"), f"upload-{file['id']}")
                            if (path.endswith("/") or path in ("", ".")) else path)
        return transfer.for_save(info, file).receive(info, file, dest, overwrite)

    if cfg.allow_delete:
        trash = cfg.state() / "trash"

        @tool("delete_path", "Delete (to trash)",
              "Delete a file or folder. It is moved to Tunnaude's trash on the user's computer (recoverable), not "
              "erased. Only use when the user explicitly asks for deletion.", {"path": PATH}, ["path"], WD)
        def delete_path(info: CallInfo, path: str) -> str:
            p = jail.resolve(path)
            a("delete_path", jail.rel(p))
            if p == jail.root:
                raise ToolFail("Cannot delete the shared folder itself.")
            if not p.exists() and not p.is_symlink():
                raise ToolFail(f"Not found: {path}")
            trash.mkdir(parents=True, exist_ok=True)
            target = trash / f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(3)}-{p.name}"
            shutil.move(str(p), str(target))
            return f"Moved {jail.rel(p)} to the Tunnaude trash (recoverable on the computer)."

    return tools


def build_mcp_server(cfg: Config, jail: FileJail, transfer: AutoBackend):
    import anyio
    import jsonschema
    from mcp.server.lowlevel import Server
    from mcp.shared.exceptions import MCPError

    tools = {t.name: t for t in build_tools(cfg, jail, transfer)}
    validators = {n: jsonschema.Draft202012Validator(t.schema()) for n, t in tools.items()}
    mode = "read-only" if cfg.read_only else "read & write"
    instructions = (
        "Tunnaude gives you access to ONE folder on the user's own computer (the 'shared folder'). Every path "
        "is relative to that folder; '.' is its top level and nothing outside it is reachable. "
        f"This server is {mode}. Never create, modify, move or delete anything unless the user explicitly asks "
        "for that change in the current conversation. Read large files in chunks with start_line/max_lines. "
        "Hidden files (names starting with '.') are not shared. "
        "File transfer rule: when your client supports native MCP file transfer (io.modelcontextprotocol/files, "
        "experimental), save_file and get_file use it automatically and you must prefer it - attach files "
        "natively, don't pre-encode Base64. Base64 is only a fallback when native transfer is unavailable: if "
        "save_file is rejected with error -32021, resend with file.data (Base64, small files only); get_file "
        "falls back to an inline Base64 resource by itself. Switch automatically; don't wait to be told."
        + ("" if flags.NATIVE_FT_AVAILABLE else
           f" Current reality (checked {flags.CHECKED_ON}): claude.ai does not offer native transfer to custom "
           "connectors like this one, so on claude.ai go straight to the Base64 fallback "
           f"(max {_fmt_size(cfg.max_inline_bytes)}) and tell the user to copy larger files by hand.")
    )
    wire = [t.wire() for t in tools.values()]

    async def list_tools(ctx, params):
        return {"resultType": "complete", "tools": wire, "ttlMs": 600_000, "cacheScope": "private"}

    async def call_tool(ctx, params):
        t = tools.get(params.name)
        if t is None:
            raise MCPError(-32602, f"Unknown tool: {params.name}")
        args = dict(params.arguments or {})
        errs = sorted(validators[t.name].iter_errors(args), key=lambda e: list(e.path))
        if errs:
            e = errs[0]
            where = ".".join(str(x) for x in e.path) or "arguments"
            return _text(f"Invalid arguments for {t.name} ({where}): {e.message}", is_error=True)
        info = CallInfo(tool=t.name, args=args, declared=transfer.declared(ctx),
                        request_state=getattr(params, "request_state", None), auth=AUTH.get())
        known = {k: v for k, v in args.items() if k in t.properties}
        try:
            out = await anyio.to_thread.run_sync(lambda: t.fn(info, **known))
        except MCPError:
            raise
        except ToolFail as e:
            return _text(str(e), is_error=True)
        except Exception as e:  # noqa: BLE001 - log the type only: messages can hold URLs
            log.warning("tool %s failed: %s", t.name, type(e).__name__)
            log.debug("tool failure", exc_info=True)
            return _text("The tool failed. It might have done part of its work.", is_error=True)
        return _text(out) if isinstance(out, str) else out

    server = Server("tunnaude", version=VERSION, title="Tunnaude", instructions=instructions,
                    on_list_tools=list_tools, on_call_tool=call_tool)
    advertised = transfer.advertised()      # None when native_file_transfer is "off"
    if advertised is not None:
        server.extensions[FILES_EXT] = advertised  # 'download' is a client setting, never advertised
    return server


# --------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------

def validate_all(cfg: Config) -> tuple[list[str], list[str]]:
    """Core checks + the selected tunnel backend's checks (e.g. the *.trycloudflare.com refusal)."""
    errors, warnings = validate_config(cfg)
    e2, w2 = select_tunnel(cfg).validate(cfg)
    return errors + e2, warnings + w2


def build_app(cfg: Config):
    from mcp.server.transport_security import TransportSecuritySettings
    tunnel = select_tunnel(cfg)
    store = Store(cfg.state() / "tunnaude.db")
    store.purge_expired()
    jail = FileJail(cfg)
    transfer, transfer_routes = build_transfer(cfg, store, jail)
    server = build_mcp_server(cfg, jail, transfer)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=tunnel.allowed_hosts(cfg),
        allowed_origins=["https://claude.ai", "https://claude.com", cfg.origin],
    )
    body_limit = max(4 * 1024 * 1024, cfg.max_write_bytes * 2, cfg.max_inline_bytes * 2) + 1024 * 1024
    mcp_app = server.streamable_http_app(
        streamable_http_path=cfg.mcp_path, json_response=True, stateless_http=True,
        transport_security=security, host=cfg.bind_host, max_request_body_size=body_limit,
    )
    oauth = OAuthServer(cfg, store, tunnel, extra_routes=transfer_routes)
    return Gateway(cfg, store, oauth.app, mcp_app), store


def _status_lines(cfg: Config) -> list[str]:
    tunnel = select_tunnel(cfg)
    true = flags.true_flags()
    return [f"  tunnel       : {tunnel.name} - {tunnel.label}",
            f"  transfer     : {describe_mode(cfg)}",
            f"  on claude.ai : {claude_ai_today(cfg)}",
            f"  flags True   : {', '.join(true) if true else 'none'} (checked {flags.CHECKED_ON})"]


def cmd_serve(args) -> None:
    cfg = load_config(args.config)
    errors, warnings = validate_all(cfg)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if errors:
        raise SystemExit("Tunnaude will not start:\n  - " + "\n  - ".join(errors))
    if sys.stdout is None or sys.stderr is None:   # pythonw.exe / background task: no console
        cfg.state().mkdir(parents=True, exist_ok=True)
        out = open(cfg.state() / "server.log", "a", buffering=1, encoding="utf-8")
        sys.stdout, sys.stderr = sys.stdout or out, sys.stderr or out
    import uvicorn
    setup_logging(cfg)
    app, _ = build_app(cfg)
    mode = "READ-ONLY" if cfg.read_only else ("read/write + delete-to-trash" if cfg.allow_delete else "read/write")
    print(f"""
Tunnaude {VERSION}
  sharing      : {cfg.root()}   [{mode}]
  listening    : http://{cfg.bind_host}:{cfg.bind_port}
  connector URL: {cfg.resource}
  2-factor     : {'on' if cfg.totp_secret else 'off'}
""" + "\n".join(_status_lines(cfg)) + f"""
  setup        : {select_tunnel(cfg).setup_hint(cfg)}
  audit log    : {cfg.state() / 'audit.log'}
""", flush=True)
    config = uvicorn.Config(app, host=cfg.bind_host, port=cfg.bind_port, log_level=str(cfg.log_level).lower(),
                            proxy_headers=False, server_header=False, date_header=True, timeout_keep_alive=30)
    for name in ("uvicorn.access", "uvicorn.error"):   # uvicorn.Config has configured logging by now
        logging.getLogger(name).addFilter(RedactSecrets())
    uvicorn.Server(config).run()


def _ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        v = input(f"{prompt}{suffix}: ").strip()
        if v:
            return v
        if default is not None:
            return default


def _yes(prompt: str, default: bool) -> bool:
    v = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not v else v.startswith("y")


def _choose_password() -> tuple[str, str]:
    print("\nPassword for the Claude sign-in page.")
    if _yes("Generate a strong random password for you?", True):
        pw = generate_password()
        print(f"\n  Your Tunnaude password:  {pw}\n  Store it in your password manager now. It is not saved in clear text.\n")
        input("Press Enter once you have saved it...")
        return pw, hash_password(pw)
    while True:
        pw = getpass.getpass("Type a password (min 14 characters): ")
        if len(pw) < 14:
            print("Too short.")
            continue
        if getpass.getpass("Repeat it: ") != pw:
            print("They don't match.")
            continue
        return pw, hash_password(pw)


def _setup_totp(cfg: Config) -> None:
    secret = new_totp_secret()
    print("\nAdd this to an authenticator app (Google Authenticator, Aegis, 1Password, Bitwarden...):")
    print(f"  Account : Tunnaude ({cfg.public_host})\n  Key     : {' '.join(secret[i:i+4] for i in range(0, len(secret), 4))}")
    print(f"  Or URI  : {totp_uri(secret, cfg.public_host)}")
    while True:
        code = input("Enter the 6-digit code your app shows now (or 'skip' to turn 2FA off): ").strip()
        if code.lower() == "skip":
            cfg.totp_secret = None
            return
        if totp_match(secret, code) is not None:
            cfg.totp_secret = secret
            print("Authenticator confirmed.")
            return
        print("That code didn't match; check the phone's clock and try again.")


def cmd_setup(args) -> None:
    path = Path(args.config).resolve()
    if path.exists() and not args.force:
        raise SystemExit(f"{path} already exists. Use --force to overwrite, or set-password / totp to change parts.")
    print("Tunnaude setup\n==============\n")
    print(DOMAIN_WARNING + "\n")
    if input('Type "yes" if your domain is on Cloudflare (or you accept you need one) to continue: ').strip().lower() != "yes":
        raise SystemExit(f"Setup stopped. Get a domain onto Cloudflare first: {BUY_DOMAIN_URL}")
    cfg = Config()
    cfg.config_path = path
    while True:
        root = Path(os.path.expanduser(_ask("Folder to share with Claude (full path)"))).resolve()
        if not root.exists() and _yes(f"{root} doesn't exist. Create it?", True):
            root.mkdir(parents=True)
        if root.is_dir():
            if _is_within(path, root) or _is_within(cfg.state(), root):
                print("That folder contains Tunnaude's own config/state. Pick a different folder "
                      "(or install Tunnaude elsewhere).")
                continue
            break
        print("Not a folder, try again.")
    cfg.root_dir = str(root)
    while True:
        cfg.public_url = canonical_url(_ask("Public URL of the tunnel hostname (on YOUR domain)",
                                            "https://mcp.tunnaude.com"))
        e, _ = select_tunnel(cfg).validate(cfg)
        if not e:
            break
        print("\n" + e[0] + "\n")
    cfg.read_only = not _yes("Allow Claude to create and edit files (write access)?", True)
    if not cfg.read_only:
        cfg.allow_delete = _yes("Also allow deletions? (files go to Tunnaude's trash, recoverable)", False)
    cfg.bind_port = int(_ask("Local port for the server", "8787"))
    _, cfg.password_hash = _choose_password()
    if _yes("Require an authenticator-app code at every sign-in (recommended)?", True):
        _setup_totp(cfg)
    errors, warnings = validate_all(cfg)
    for w in warnings:
        print(f"warning: {w}")
    if errors:
        raise SystemExit("Config errors:\n  - " + "\n  - ".join(errors))
    save_config(cfg)
    print(f"\nSaved {path}\nNext: python tunnaude.py serve   (then follow the README to start the tunnel)")


def cmd_set_password(args) -> None:
    cfg = load_config(args.config)
    _, cfg.password_hash = _choose_password()
    save_config(cfg)
    print("Password updated.")
    if _yes("Also sign out every connected Claude client now?", False):
        n = Store(cfg.state() / "tunnaude.db").revoke_all()
        print(f"Revoked {n} tokens. Press Connect again in Claude.")
    print("Restart the server for the new password to take effect.")


def cmd_totp(args) -> None:
    cfg = load_config(args.config)
    if cfg.totp_secret and _yes("2FA is on. Turn it OFF?", False):
        cfg.totp_secret = None
    else:
        _setup_totp(cfg)
    save_config(cfg)
    print(f"2FA is now {'on' if cfg.totp_secret else 'off'}. Restart the server.")


def cmd_revoke_all(args) -> None:
    cfg = load_config(args.config)
    n = Store(cfg.state() / "tunnaude.db").revoke_all()
    print(f"Revoked {n} tokens and removed all registered clients. "
          "Claude must Connect again (takes effect immediately, no restart needed).")




def cmd_check(args) -> None:
    cfg = load_config(args.config)
    errors, warnings = validate_all(cfg)
    print(f"config      : {cfg.config_path}\nshared root : {cfg.root()}\nconnector   : {cfg.resource}")
    print("\n".join(_status_lines(cfg)))
    for w in warnings:
        print(f"warning     : {w}")
    for e in errors:
        print(f"ERROR       : {e}")
    import urllib.request
    host = cfg.bind_host if cfg.bind_host not in ("0.0.0.0", "::") else "127.0.0.1"
    base = f"http://{host}:{cfg.bind_port}"
    try:
        with urllib.request.urlopen(base + "/healthz", timeout=3) as r:
            print(f"local server: {r.read().decode().strip()} ({base})")
    except Exception as ex:  # noqa: BLE001
        print(f"local server: not reachable at {base} ({ex.__class__.__name__}). Is 'serve' running?")
    if cfg.tunnel_backend == "cloudflare":
        print("\nFrom another network, run:  python selftest.py --remote " + cfg.origin)
    if errors:
        raise SystemExit(1)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="tunnaude", description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", default=str(Path(__file__).with_name("config.json")),
                    help="path to config.json (default: next to tunnaude.py)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="interactive first-time configuration")
    s.add_argument("--force", action="store_true", help="overwrite an existing config.json")
    s.set_defaults(fn=cmd_setup)
    sub.add_parser("serve", help="run the server").set_defaults(fn=cmd_serve)
    sub.add_parser("check", help="validate config and probe the local server").set_defaults(fn=cmd_check)
    sub.add_parser("set-password", help="change the sign-in password").set_defaults(fn=cmd_set_password)
    sub.add_parser("totp", help="enable, rotate or disable authenticator codes").set_defaults(fn=cmd_totp)
    sub.add_parser("revoke-all", help="sign out every connected client").set_defaults(fn=cmd_revoke_all)
    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
