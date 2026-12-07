#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude core: configuration, crypto helpers, the SQLite store, rate limiting, the file jail and
logging. Shared by tunnaude.py (server + CLI), tunnel_backend.py and transfer_backend.py. Standard
library only, so it imports without the MCP SDK installed.
"""
from __future__ import annotations

import base64
import collections
import contextvars
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import re
import secrets
import shutil
import sqlite3
import struct
import sys
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

VERSION = "1.1.0"

log = logging.getLogger("tunnaude")
audit_log = logging.getLogger("tunnaude.audit")
AUTH: contextvars.ContextVar[dict | None] = contextvars.ContextVar("tunnaude_auth", default=None)

CLAUDE_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]
SCOPE = "files"
SUPPORTED_SCOPES = ("files", "offline_access")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
PKCE_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
MAX_OAUTH_BODY = 64 * 1024
PENDING_TTL = 600          # seconds a login page stays valid
CODE_TTL = 300             # seconds an authorization code stays valid
MAX_CLIENTS = 300
# MCP file-transfer extension used by Claude's file-transfer beta. EXPERIMENTAL, NOT RATIFIED: it is a
# draft in the modelcontextprotocol GitHub organization (experimental-ext-file-uploads) and Anthropic's
# docs say to expect breaking changes. Tunnaude follows the wire format of both as of 2026-12-07.
FILES_EXT = "io.modelcontextprotocol/files"
MODERN_REVISION = "2026-07-28"                   # first MCP revision that carries the extension
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"
IMAGE_TYPES = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif", ".webp": "webp"}



TRANSFER_MODES = ("auto", "on", "off")
TUNNEL_BACKENDS = ("cloudflare", "anthropic")
BUY_DOMAIN_URL = "https://www.cloudflare.com/products/registrar/"
DOMAIN_WARNING = f"""\
A domain managed on Cloudflare is REQUIRED for Tunnaude's supported setup.

Cloudflare Quick Tunnels (free *.trycloudflare.com URLs) get a new random URL every time
cloudflared restarts. Claude stores your connector under one fixed URL, so every restart
breaks the connection and you would have to delete and re-add the connector each time.
(Quick Tunnels also lack SSE; that part does not affect Tunnaude, which answers in plain JSON.)

Buy or transfer a domain (about $10/year) to Cloudflare before starting:
  {BUY_DOMAIN_URL}
There is no zero-cost path that Tunnaude supports today. Free stable-URL services exist
(Tailscale Funnel, ngrok's free dev domain), but Tunnaude has not been tested with them."""


# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------

@dataclass
class Config:
    public_url: str = "https://mcp.tunnaude.com"
    root_dir: str = ""
    password_hash: str = ""
    totp_secret: str | None = None
    read_only: bool = False
    allow_delete: bool = False
    mcp_path: str = "/mcp"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8787
    tunnel_backend: str = "cloudflare"             # "cloudflare" | "anthropic" (see tunnel_backend.py)
    browser_url: str = ""                          # anthropic backend only: origin your browser can load
    state_dir: str = "state"
    allowed_redirect_uris: list[str] = field(default_factory=lambda: list(CLAUDE_REDIRECT_URIS))
    allow_loopback_redirects: bool = False
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 86400
    max_read_bytes: int = 2_000_000
    max_write_bytes: int = 5_000_000
    # "auto": per call - native when the client declares io.modelcontextprotocol/files, else Base64.
    # "on":   native only (testing against a known-good client); undeclared calls get error -32021.
    # "off":  Base64 only; the extension is not advertised (escape hatch if a client misbehaves).
    native_file_transfer: str = "auto"
    max_upload_bytes: int = 95_000_000             # Cloudflare Free/Pro reject request bodies > 100 MB
    max_inline_bytes: int = 1024 * 1024            # base64 fallback limit, each direction
    show_hidden: bool = False
    trust_proxy_headers: bool = True
    login_max_failures_per_ip: int = 5
    login_max_failures_global: int = 30
    refresh_reuse_grace_seconds: int = 20
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.config_path: Path = Path("config.json").resolve()

    # ---- derived values -----------------------------------------------------------
    @property
    def origin(self) -> str:
        return canonical_url(self.public_url)

    @property
    def resource(self) -> str:
        return self.origin + self.mcp_path

    @property
    def prm_url(self) -> str:
        return self.origin + "/.well-known/oauth-protected-resource" + self.mcp_path

    @property
    def public_host(self) -> str:
        return urlsplit(self.origin).netloc

    def _abs(self, p: str) -> Path:
        q = Path(os.path.expandvars(os.path.expanduser(p)))
        return (q if q.is_absolute() else self.config_path.parent / q).resolve()

    def root(self) -> Path:
        return self._abs(self.root_dir)

    def state(self) -> Path:
        return self._abs(self.state_dir)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


def load_config(path: str | Path) -> Config:
    p = Path(path).resolve()
    if not p.is_file():
        raise SystemExit(f"Config file not found: {p}\nRun:  python tunnaude.py setup")
    raw = json.loads(p.read_text(encoding="utf-8"))
    known = {f.name for f in fields(Config)}
    unknown = sorted(set(raw) - known)
    if unknown:
        print(f"warning: ignoring unknown config keys: {', '.join(unknown)}", file=sys.stderr)
    if isinstance(raw.get("native_file_transfer"), bool):          # 1.0.0 stored a boolean
        raw["native_file_transfer"] = "auto" if raw["native_file_transfer"] else "off"
    cfg = Config(**{k: v for k, v in raw.items() if k in known})
    cfg.config_path = p
    return cfg


def save_config(cfg: Config) -> None:
    cfg.config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.config_path.with_suffix(".tmp")
    tmp.write_text(cfg.to_json() + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    os.replace(tmp, cfg.config_path)


def _is_within(child: Path, parent: Path) -> bool:
    c, p = os.path.normcase(str(child)), os.path.normcase(str(parent))
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def validate_config(cfg: Config) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    s = urlsplit(cfg.public_url)
    host = (s.hostname or "").lower()
    if s.scheme not in ("https", "http") or not host:
        errors.append("public_url must look like https://mcp.example.com")
    elif s.scheme == "http" and host not in LOOPBACK_HOSTS:
        errors.append("public_url must use https:// (http is only allowed for localhost testing)")
    if s.path not in ("", "/") or s.query or s.fragment:
        errors.append("public_url must be an origin only (no path); the MCP path is set with mcp_path")
    if not re.fullmatch(r"(/[A-Za-z0-9._~-]+)+", cfg.mcp_path or ""):
        errors.append("mcp_path must look like /mcp (leading slash, no trailing slash)")
    if not cfg.root_dir:
        errors.append("root_dir is empty")
    else:
        root = cfg.root()
        if not root.is_dir():
            errors.append(f"root_dir does not exist or is not a folder: {root}")
        else:
            state = cfg.state()
            if _is_within(state, root):
                errors.append("state_dir must NOT be inside the shared folder (it holds your tokens)")
            if _is_within(cfg.config_path, root):
                errors.append("config.json must NOT be inside the shared folder (it holds your password hash)")
            if _is_within(root, state):
                errors.append("the shared folder must not be inside state_dir")
            if root == Path(root.anchor) or root == Path.home().resolve():
                warnings.append(f"you are sharing a very broad folder ({root}); consider a dedicated sub-folder")
    if not cfg.password_hash.startswith("scrypt$"):
        errors.append("password_hash is missing; run: python tunnaude.py set-password")
    if cfg.totp_secret:
        try:
            _totp_key(cfg.totp_secret)
        except Exception:
            errors.append("totp_secret is not valid base32")
    for u in cfg.allowed_redirect_uris:
        us = urlsplit(u)
        if us.scheme != "https" and not ((us.hostname or "") in LOOPBACK_HOSTS and us.scheme == "http"):
            errors.append(f"redirect URI must be https: {u}")
    if cfg.access_token_ttl < 60 or cfg.refresh_token_ttl < cfg.access_token_ttl:
        errors.append("token lifetimes are invalid")
    if cfg.native_file_transfer not in TRANSFER_MODES:
        errors.append(f"native_file_transfer must be one of {', '.join(TRANSFER_MODES)}")
    if cfg.tunnel_backend not in TUNNEL_BACKENDS:
        errors.append(f"tunnel_backend must be one of {', '.join(TUNNEL_BACKENDS)}")
    if cfg.max_upload_bytes < 1 or cfg.max_inline_bytes < 0 or cfg.max_read_bytes < 1 or cfg.max_write_bytes < 1:
        errors.append("size limits must be positive")
    if cfg.max_upload_bytes > 100_000_000:
        warnings.append("max_upload_bytes is above 100 MB: Cloudflare Free/Pro plans reject bigger uploads")
    if cfg.bind_host not in ("127.0.0.1", "localhost", "::1"):
        warnings.append(f"bind_host is {cfg.bind_host}: the server is reachable from your LAN, not only via the tunnel")
    if cfg.allow_loopback_redirects:
        warnings.append("allow_loopback_redirects is on (needed only for Claude Code)")
    return errors, warnings


# --------------------------------------------------------------------------------------
# Small crypto helpers (standard library only)
# --------------------------------------------------------------------------------------

def canonical_url(u: str) -> str:
    """Canonical form used for RFC 8707 resource comparison: lowercase scheme+host,
    no default port, no trailing slash, no fragment."""
    try:
        s = urlsplit((u or "").strip())
        scheme = s.scheme.lower()
        host = (s.hostname or "").lower()
        if ":" in host:
            host = f"[{host}]"
        port = s.port
        if port is None or (scheme, port) in (("https", 443), ("http", 80)):
            netloc = host
        else:
            netloc = f"{host}:{port}"
        return urlunsplit((scheme, netloc, s.path.rstrip("/"), s.query, ""))
    except ValueError:
        return ""


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def hash_password(password: str, n_log2: int = 15) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** n_log2, r=8, p=1,
                        maxmem=128 * 1024 * 1024, dklen=32)
    return f"scrypt${n_log2}$8$1${b64u(salt)}${b64u(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n_log2, r, p, salt_s, dk_s = encoded.split("$")
        if algo != "scrypt":
            return False
        pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
        salt = base64.urlsafe_b64decode(pad(salt_s))
        expected = base64.urlsafe_b64decode(pad(dk_s))
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** int(n_log2), r=int(r), p=int(p),
                            maxmem=128 * 1024 * 1024, dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def _totp_key(secret: str) -> bytes:
    s = re.sub(r"\s", "", secret).upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def totp_at(secret: str, counter: int, digits: int = 6) -> str:
    h = hmac.new(_totp_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code:0{digits}d}"


def totp_match(secret: str, code: str, now: float | None = None, window: int = 1) -> int | None:
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    c = int((time.time() if now is None else now) // 30)
    for d in range(-window, window + 1):
        if hmac.compare_digest(totp_at(secret, c + d), code):
            return c + d
    return None


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_uri(secret: str, label: str) -> str:
    return (f"otpauth://totp/{quote('Tunnaude:' + label)}?secret={secret}"
            f"&issuer=Tunnaude&algorithm=SHA1&digits=6&period=30")


def generate_password() -> str:
    # ~120 bits, grouped for readability, no ambiguous characters
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(24))
    return "-".join(raw[i:i + 6] for i in range(0, 24, 6))


# --------------------------------------------------------------------------------------
# Persistent store (SQLite): OAuth clients, pending logins, codes, tokens
# --------------------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients(
    client_id TEXT PRIMARY KEY, secret_hash TEXT, redirect_uris TEXT NOT NULL,
    client_name TEXT, auth_method TEXT NOT NULL, created_at INTEGER NOT NULL, last_used INTEGER);
CREATE TABLE IF NOT EXISTS pending(
    id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, state TEXT,
    code_challenge TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
    expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS codes(
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
    expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, family TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(
    token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL, scope TEXT NOT NULL,
    resource TEXT NOT NULL, family TEXT NOT NULL, expires_at INTEGER NOT NULL,
    revoked_at INTEGER, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS up_states(
    state_hash TEXT PRIMARY KEY, tool TEXT NOT NULL, fingerprint TEXT NOT NULL, client_id TEXT,
    family TEXT, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS up_targets(
    target_hash TEXT PRIMARY KEY, state_hash TEXT NOT NULL, file_id TEXT NOT NULL, size INTEGER NOT NULL,
    expires_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', sha256 TEXT, staged_path TEXT);
CREATE TABLE IF NOT EXISTS downloads(
    dl_hash TEXT PRIMARY KEY, rel_path TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL, mime TEXT NOT NULL, etag TEXT NOT NULL, expires_at INTEGER NOT NULL, client_id TEXT);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        if os.name == "posix":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            return self.db.execute(sql, args).rowcount

    # ---- clients ------------------------------------------------------------------
    def add_client(self, client_id: str, secret_hash: str | None, redirect_uris: list[str],
                   name: str, method: str) -> None:
        self.x("INSERT INTO clients VALUES(?,?,?,?,?,?,NULL)",
               (client_id, secret_hash, json.dumps(redirect_uris), name, method, int(time.time())))

    def get_client(self, client_id: str | None) -> dict | None:
        if not client_id:
            return None
        r = self.one("SELECT * FROM clients WHERE client_id=?", (client_id,))
        if not r:
            return None
        d = dict(r)
        d["redirect_uris"] = json.loads(d["redirect_uris"])
        return d

    def touch_client(self, client_id: str) -> None:
        self.x("UPDATE clients SET last_used=? WHERE client_id=?", (int(time.time()), client_id))

    def prune_clients(self) -> None:
        now = int(time.time())
        # registered but never completed a login within a day
        self.x("DELETE FROM clients WHERE last_used IS NULL AND created_at < ?", (now - 86400,))
        n = self.one("SELECT COUNT(*) AS n FROM clients")["n"]
        if n >= MAX_CLIENTS:
            self.x("""DELETE FROM clients WHERE client_id IN (
                        SELECT client_id FROM clients c WHERE NOT EXISTS (
                          SELECT 1 FROM tokens t WHERE t.client_id=c.client_id AND t.revoked_at IS NULL
                          AND t.expires_at > ?)
                        ORDER BY COALESCE(last_used, created_at) LIMIT ?)""", (now, n - MAX_CLIENTS + 1))

    # ---- pending logins ------------------------------------------------------------
    def add_pending(self, rid: str, client_id: str, redirect_uri: str, state: str | None,
                    challenge: str, scope: str, resource: str) -> None:
        self.x("INSERT INTO pending VALUES(?,?,?,?,?,?,?,?,0)",
               (rid, client_id, redirect_uri, state, challenge, scope, resource, int(time.time()) + PENDING_TTL))

    def get_pending(self, rid: str | None) -> dict | None:
        if not rid:
            return None
        r = self.one("SELECT * FROM pending WHERE id=? AND expires_at>?", (rid, int(time.time())))
        return dict(r) if r else None

    def bump_pending(self, rid: str) -> int:
        with self.lock:
            self.x("UPDATE pending SET attempts=attempts+1 WHERE id=?", (rid,))
            r = self.one("SELECT attempts FROM pending WHERE id=?", (rid,))
            return r["attempts"] if r else 99

    def delete_pending(self, rid: str) -> None:
        self.x("DELETE FROM pending WHERE id=?", (rid,))

    # ---- codes -----------------------------------------------------------------------
    def add_code(self, code: str, p: dict) -> None:
        self.x("INSERT INTO codes VALUES(?,?,?,?,?,?,?,0,?)",
               (sha256_hex(code), p["client_id"], p["redirect_uri"], p["code_challenge"], p["scope"],
                p["resource"], int(time.time()) + CODE_TTL, secrets.token_hex(16)))

    def take_code(self, code: str) -> tuple[dict | None, bool]:
        """Return (code_row, was_already_used) and mark the code as used, atomically."""
        h = sha256_hex(code or "")
        with self.lock:
            r = self.one("SELECT * FROM codes WHERE code_hash=?", (h,))
            if not r:
                return None, False
            self.x("UPDATE codes SET used=1 WHERE code_hash=?", (h,))
            return dict(r), bool(r["used"])

    # ---- tokens ----------------------------------------------------------------------
    def issue_tokens(self, cfg: Config, client_id: str, scope: str, resource: str, family: str) -> dict:
        now = int(time.time())
        access = "tnd_at_" + secrets.token_urlsafe(32)
        refresh = "tnd_rt_" + secrets.token_urlsafe(32)
        with self.lock:
            self.x("INSERT INTO tokens VALUES(?,?,?,?,?,?,?,NULL,?)",
                   (sha256_hex(access), "access", client_id, scope, resource, family,
                    now + cfg.access_token_ttl, now))
            self.x("INSERT INTO tokens VALUES(?,?,?,?,?,?,?,NULL,?)",
                   (sha256_hex(refresh), "refresh", client_id, scope, resource, family,
                    now + cfg.refresh_token_ttl, now))
        self.touch_client(client_id)
        return {"access_token": access, "token_type": "Bearer", "expires_in": cfg.access_token_ttl,
                "refresh_token": refresh, "scope": scope}

    def get_token(self, token: str | None) -> dict | None:
        if not token:
            return None
        r = self.one("SELECT * FROM tokens WHERE token_hash=?", (sha256_hex(token),))
        return dict(r) if r else None

    def revoke_token_hash(self, token_hash: str) -> None:
        self.x("UPDATE tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
               (int(time.time()), token_hash))

    def revoke_family(self, family: str) -> None:
        self.x("UPDATE tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL", (int(time.time()), family))

    def revoke_all(self) -> int:
        with self.lock:
            n = self.x("UPDATE tokens SET revoked_at=? WHERE revoked_at IS NULL", (int(time.time()),))
            self.x("DELETE FROM codes")
            self.x("DELETE FROM pending")
            self.x("DELETE FROM clients")
            self.x("UPDATE up_states SET expires_at=0")
            self.x("UPDATE up_targets SET expires_at=0")
            self.x("DELETE FROM downloads")
            return n

    # ---- native file transfer ------------------------------------------------------
    def add_upload(self, state_hash: str, tool: str, fingerprint: str, auth: dict | None, state_exp: int,
                   targets: list[tuple[str, str, int]], target_exp: int) -> None:
        with self.lock:
            self.x("INSERT INTO up_states VALUES(?,?,?,?,?,?,0)",
                   (state_hash, tool, fingerprint, (auth or {}).get("client_id"), (auth or {}).get("family"),
                    state_exp))
            for th, file_id, size in targets:
                self.x("INSERT INTO up_targets VALUES(?,?,?,?,?,'open',NULL,NULL)",
                       (th, state_hash, file_id, size, target_exp))

    def claim_target(self, target_hash: str) -> dict | None:
        """open -> writing, once. Returns the target row or None (unknown, expired, already written)."""
        with self.lock:
            r = self.one("SELECT * FROM up_targets WHERE target_hash=? AND status='open' AND expires_at>?",
                         (target_hash, int(time.time())))
            if not r:
                return None
            self.x("UPDATE up_targets SET status='writing' WHERE target_hash=?", (target_hash,))
            return dict(r)

    def finish_target(self, target_hash: str, ok: bool, sha: str | None = None, path: str | None = None) -> None:
        self.x("UPDATE up_targets SET status=?, sha256=?, staged_path=? WHERE target_hash=?",
               ("done" if ok else "failed", sha, path, target_hash))

    def get_upload_state(self, state_hash: str) -> dict | None:
        r = self.one("SELECT * FROM up_states WHERE state_hash=?", (state_hash,))
        return dict(r) if r else None

    def targets_of(self, state_hash: str) -> list[dict]:
        return [dict(r) for r in self.q("SELECT * FROM up_targets WHERE state_hash=?", (state_hash,))]

    def use_upload_state(self, state_hash: str) -> bool:
        return self.x("UPDATE up_states SET used=1 WHERE state_hash=? AND used=0 AND expires_at>?",
                      (state_hash, int(time.time()))) == 1

    def add_download(self, dl_hash: str, rel: str, name: str, size: int, mtime_ns: int, mime: str, etag: str,
                     client_id: str | None, ttl: int = 3600) -> None:
        self.x("INSERT INTO downloads VALUES(?,?,?,?,?,?,?,?,?)",
               (dl_hash, rel, name, size, mtime_ns, mime, etag, int(time.time()) + ttl, client_id))

    def get_download(self, dl_hash: str) -> dict | None:
        r = self.one("SELECT * FROM downloads WHERE dl_hash=? AND expires_at>?", (dl_hash, int(time.time())))
        return dict(r) if r else None

    def purge_transfers(self) -> list[str]:
        """Drop expired transfer records; return staged files that can be deleted."""
        now = int(time.time())
        with self.lock:
            rows = self.q("""SELECT t.staged_path FROM up_targets t LEFT JOIN up_states s
                               ON s.state_hash=t.state_hash
                             WHERE t.staged_path IS NOT NULL AND (s.state_hash IS NULL OR s.expires_at < ?)""",
                          (now,))
            self.x("""DELETE FROM up_targets WHERE state_hash IN
                        (SELECT state_hash FROM up_states WHERE expires_at < ?)
                      OR state_hash NOT IN (SELECT state_hash FROM up_states)""", (now,))
            self.x("DELETE FROM up_states WHERE expires_at < ?", (now,))
            self.x("DELETE FROM downloads WHERE expires_at < ?", (now,))
            return [r["staged_path"] for r in rows]

    def purge_expired(self) -> None:
        now = int(time.time())
        with self.lock:
            self.x("DELETE FROM pending WHERE expires_at < ?", (now,))
            self.x("DELETE FROM codes WHERE expires_at < ?", (now - 3600,))
            self.x("DELETE FROM tokens WHERE expires_at < ?", (now - 86400,))

    def kv_get(self, k: str) -> str | None:
        r = self.one("SELECT v FROM kv WHERE k=?", (k,))
        return r["v"] if r else None

    def kv_set(self, k: str, v: str) -> None:
        self.x("INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


# --------------------------------------------------------------------------------------
# Rate limiting (in memory)
# --------------------------------------------------------------------------------------

class RateLimiter:
    def __init__(self) -> None:
        self.events: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self.lock = threading.Lock()

    def _trim(self, key: str, window: float) -> collections.deque:
        dq = self.events[key]
        cutoff = time.monotonic() - window
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def count(self, key: str, window: float) -> int:
        with self.lock:
            return len(self._trim(key, window))

    def record(self, key: str) -> None:
        with self.lock:
            self.events[key].append(time.monotonic())

    def allow(self, key: str, window: float, limit: int) -> bool:
        """Record a hit and say whether it is within the limit."""
        with self.lock:
            dq = self._trim(key, window)
            if len(dq) >= limit:
                return False
            dq.append(time.monotonic())
            return True

    def clear(self, key: str) -> None:
        with self.lock:
            self.events.pop(key, None)


# --------------------------------------------------------------------------------------
# File access, jailed to one folder
# --------------------------------------------------------------------------------------

class ToolFail(Exception):
    """A tool-level failure, reported to Claude as an isError result it can act on."""


def _fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def _fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def _safe_name(name: str | None, fallback: str = "file") -> str:
    n = (name or "").replace("\\", "/").split("/")[-1]
    n = re.sub(r"[\x00-\x1f\x7f]", "", n).strip()
    if n in ("", ".", "..") or n.startswith("."):
        n = fallback + (Path(n).suffix if n.startswith(".") and len(n) > 1 else "")
    return n[:200]


class FileJail:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.root = cfg.root().resolve(strict=True)

    def inside(self, p: Path) -> bool:
        return _is_within(p, self.root)

    def hidden(self, p: Path) -> bool:
        if self.cfg.show_hidden or p == self.root:
            return False
        try:
            parts = p.relative_to(self.root).parts
        except ValueError:
            return True
        return any(part.startswith(".") for part in parts)

    def resolve(self, user_path: str | None) -> Path:
        raw = (user_path or ".").strip()
        if "\x00" in raw:
            raise ToolFail("Invalid path.")
        raw = raw.replace("\\", "/")
        if PureWindowsPath(raw).drive or raw.startswith("~"):
            raise ToolFail("Use paths relative to the shared folder, e.g. 'notes/todo.md'.")
        rel = raw.lstrip("/") or "."
        try:
            full = (self.root / rel).resolve(strict=False)
        except (OSError, RuntimeError):
            raise ToolFail("That path cannot be resolved.")
        if not self.inside(full):
            raise ToolFail("Access denied: that path is outside the shared folder.")
        if self.hidden(full):
            raise ToolFail("Access denied: hidden files and folders are not shared.")
        return full

    def rel(self, p: Path) -> str:
        r = p.relative_to(self.root).as_posix()
        return r if r else "."

    def visible(self, p: Path) -> bool:
        """True if an entry found while listing may be shown (stays inside, not hidden)."""
        try:
            return self.inside(p.resolve(strict=False)) and not self.hidden(p)
        except (OSError, RuntimeError):
            return False

    @staticmethod
    def is_binary(p: Path) -> bool:
        with open(p, "rb") as f:
            return b"\x00" in f.read(8192)

    def atomic_write(self, target: Path, data: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".tunnaude-tmp-{secrets.token_hex(6)}"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)

    def place(self, staged: Path, target: Path) -> None:
        """Move a fully received staged upload into the shared folder."""
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(staged, target)
        except OSError:  # staging on another drive
            tmp = target.parent / f".tunnaude-tmp-{secrets.token_hex(6)}"
            shutil.copyfile(staged, tmp)
            os.replace(tmp, target)
            staged.unlink(missing_ok=True)


# --------------------------------------------------------------------------------------
# Logging / audit
# --------------------------------------------------------------------------------------

def audit(event: str, **fields_: Any) -> None:
    parts = " ".join(f"{k}={json.dumps(v, ensure_ascii=False) if isinstance(v, str) else v}"
                     for k, v in fields_.items())
    audit_log.info("%s %s", event, parts)


class RedactSecrets(logging.Filter):
    """Keep single-use transfer URLs and OAuth state out of the access log."""
    PATTERNS = [(re.compile(r"(/files/[ud]/)[^?\s\"]+"), r"\1[redacted]"),
                (re.compile(r"([?&](?:code|state|request_id)=)[^&\s\"]+"), r"\1[redacted]")]

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(self.scrub(a) if isinstance(a, str) else a for a in record.args)
        if isinstance(record.msg, str):
            record.msg = self.scrub(record.msg)
        return True

    def scrub(self, s: str) -> str:
        for rx, rep in self.PATTERNS:
            s = rx.sub(rep, s)
        return s


def setup_logging(cfg: Config) -> None:
    level = getattr(logging, str(cfg.log_level).upper(), logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)
    cfg.state().mkdir(parents=True, exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(cfg.state() / "audit.log", maxBytes=5_000_000, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(fmt)
    audit_log.addHandler(fh)
    audit_log.setLevel(logging.INFO)


