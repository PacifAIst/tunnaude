#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude self-test: replays the exact sequence Claude performs, then attacks it a little.

  python selftest.py
      LOCAL. Starts a throw-away server (temp folder, temp password), simulating cloudflared
      (Host: mcp.tunnaude.com + CF-Connecting-IP headers), and runs ~90 checks: OAuth discovery,
      DCR, PKCE, login + 2FA, token rotation, path jail, write tools, native file transfer
      (MCP 2026-07-28) and the base64 fallback (MCP 2025-06-18). Touches nothing of yours.

  python selftest.py --remote https://mcp.tunnaude.com
      REMOTE, through Cloudflare. Discovery checks only (no password needed). Run it from any
      network to prove the tunnel + metadata are right before pressing Connect in Claude.

  python selftest.py --remote https://mcp.tunnaude.com --login
      REMOTE + sign-in: asks for your password (and 2FA code), lists the top folder read-only,
      then revokes the test tokens. Nothing is written.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
CLAUDE_CB = "https://claude.ai/api/mcp/auth_callback"
FILES = "io.modelcontextprotocol/files"
OLD, NEW = "2025-06-18", "2026-07-28"


# ----------------------------------------------------------------------------- plumbing
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Target:
    """Where requests go. Locally, the public origin is mapped onto 127.0.0.1 with a Host header,
    exactly what cloudflared does."""

    def __init__(self, public_origin: str, transport_origin: str | None = None, host_header: str | None = None,
                 ip: str | None = None, mcp_path: str = "/mcp"):
        self.public = public_origin.rstrip("/")
        self.transport = (transport_origin or public_origin).rstrip("/")
        self.host_header, self.ip, self.mcp_path = host_header, ip, mcp_path

    @property
    def resource(self) -> str:
        return self.public + self.mcp_path

    def url(self, u: str) -> str:
        return self.transport + u[len(self.public):] if u.startswith(self.public) else u

    def req(self, method: str, url: str, *, form=None, js=None, data: bytes | None = None,
            headers: dict | None = None, ip: str | None = None) -> tuple[int, Message, bytes]:
        h = {"User-Agent": "tunnaude-selftest"}
        if form is not None:
            data, h["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
        if js is not None:
            data, h["Content-Type"] = json.dumps(js).encode(), "application/json"
        if self.host_header:
            h["Host"] = self.host_header
        if ip or self.ip:
            h["CF-Connecting-IP"] = ip or self.ip
        h.update(headers or {})
        r = urllib.request.Request(self.url(url), data=data, method=method, headers=h)
        try:
            with OPENER.open(r, timeout=30) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()


PROV_NOTE = ("PROV = provisional: passed against Tunnaude's own imitation of Claude, built from Anthropic's docs "
             "for the experimental (not ratified) extension io.modelcontextprotocol/files - never against Claude itself")


class Report:
    def __init__(self):
        self.ok = self.bad = self.prov_n = self.skipped = 0

    def section(self, title: str) -> None:
        print(f"\n== {title}")

    def check(self, name: str, cond: bool, detail: str = "", backend: str | None = None) -> bool:
        label = f"{name}  [backend: {backend}]" if backend else name
        if cond:
            self.ok += 1
            print(f"  PASS  {label}")
        else:
            self.bad += 1
            print(f"  FAIL  {label}" + (f"\n        {detail[:600]}" if detail else ""))
        return cond

    def prov(self, name: str, cond: bool, detail: str = "") -> bool:
        """A native-file-transfer check: it must succeed, but it only proves self-consistency."""
        if cond:
            self.prov_n += 1
            print(f"  PROV  {name}  [backend: native]")
        else:
            self.bad += 1
            print(f"  FAIL  {name}  [backend: native]" + (f"\n        {detail[:600]}" if detail else ""))
        return cond

    def skip(self, name: str, why: str) -> None:
        self.skipped += 1
        print(f"  SKIP  {name} ({why})")

    def summary(self) -> str:
        return (f"{self.ok} passed, {self.prov_n} provisional, {self.skipped} skipped, {self.bad} failed"
                + (f"\n({PROV_NOTE})" if self.prov_n else ""))


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pkce() -> tuple[str, str]:
    v = b64u(secrets.token_bytes(32))
    return v, b64u(hashlib.sha256(v.encode()).digest())


def jbody(b: bytes) -> dict:
    try:
        return json.loads(b or b"{}")
    except ValueError:
        return {}


# ----------------------------------------------------------------------------- OAuth client (Claude-like)
def discover(t: Target, R: Report) -> dict:
    R.section("Discovery (what Claude does after pressing Connect)")
    st, h, b = t.req("POST", t.resource, js={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                     headers={"Accept": "application/json, text/event-stream"})
    wa = h.get("WWW-Authenticate", "") if h else ""
    R.check("unauthenticated POST /mcp -> 401", st == 401, f"status {st}")
    m = re.search(r'resource_metadata="([^"]+)"', wa)
    R.check("401 carries WWW-Authenticate: Bearer resource_metadata=...", wa.startswith("Bearer") and bool(m), wa)
    prm_url = m.group(1) if m else t.public + "/.well-known/oauth-protected-resource" + t.mcp_path
    R.check("resource_metadata points at this host", prm_url.startswith(t.public), prm_url)
    st, h, b = t.req("GET", prm_url)
    prm = jbody(b)
    R.check("protected-resource metadata -> 200 JSON", st == 200 and bool(prm), f"{st} {b[:200]!r}")
    R.check("PRM resource == connector URL exactly", prm.get("resource") == t.resource, str(prm.get("resource")))
    issuer = (prm.get("authorization_servers") or [""])[0]
    R.check("PRM authorization_servers[0] is this origin", issuer == t.public, issuer)
    st2, _, _ = t.req("GET", t.public + "/.well-known/oauth-protected-resource")
    R.check("root PRM path also served (fallback probe)", st2 == 200)
    st, h, b = t.req("GET", issuer + "/.well-known/oauth-authorization-server")
    asm = jbody(b)
    R.check("authorization-server metadata -> 200", st == 200 and bool(asm), f"{st}")
    R.check("issuer matches", asm.get("issuer") == issuer, str(asm.get("issuer")))
    R.check("S256 PKCE advertised", asm.get("code_challenge_methods_supported") == ["S256"])
    R.check("DCR registration_endpoint advertised", bool(asm.get("registration_endpoint")))
    R.check("public clients allowed (token auth 'none')", "none" in asm.get("token_endpoint_auth_methods_supported", []))
    st, h, _ = t.req("GET", t.resource, headers={"Accept": "application/json, text/event-stream"})
    R.check("no redirect on the MCP URL (Claude would drop the token)", not (300 <= st < 400), f"status {st}")
    return asm


def register(t: Target, asm: dict, method: str = "none", redirect: str = CLAUDE_CB) -> tuple[int, dict]:
    st, _, b = t.req("POST", asm["registration_endpoint"], js={
        "client_name": "Claude (selftest)", "redirect_uris": [redirect], "grant_types": ["authorization_code",
                                                                                          "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": method})
    return st, jbody(b)


def authorize(t: Target, asm: dict, client: dict, challenge: str, *, state: str = "st-123",
              resource: str | None = None, extra: dict | None = None, ip: str | None = None):
    q = {"response_type": "code", "client_id": client["client_id"], "redirect_uri": CLAUDE_CB,
         "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
         "scope": "files offline_access", "resource": resource or t.resource}
    q.update(extra or {})
    return t.req("GET", asm["authorization_endpoint"] + "?" + urlencode({k: v for k, v in q.items() if v is not None}),
                 ip=ip)


def request_id(body: bytes) -> str | None:
    m = re.search(rb'name=request_id value="([^"]+)"', body)
    return m.group(1).decode() if m else None


def login(t: Target, rid: str, password: str, code: str | None = None, action: str = "allow", ip: str | None = None):
    form = {"request_id": rid, "password": password, "action": action}
    if code is not None:
        form["totp"] = code
    return t.req("POST", t.public + "/login", form=form, ip=ip)


def exchange(t: Target, asm: dict, client: dict, code: str, verifier: str, resource: str | None = None):
    st, _, b = t.req("POST", asm["token_endpoint"], form={
        "grant_type": "authorization_code", "code": code, "redirect_uri": CLAUDE_CB, "code_verifier": verifier,
        "client_id": client["client_id"], "resource": resource or t.resource})
    return st, jbody(b)


def refresh(t: Target, asm: dict, client: dict, rt: str):
    st, _, b = t.req("POST", asm["token_endpoint"], form={
        "grant_type": "refresh_token", "refresh_token": rt, "client_id": client["client_id"], "resource": t.resource})
    return st, jbody(b)


# ----------------------------------------------------------------------------- MCP client
class MCP:
    def __init__(self, t: Target, token: str, revision: str = OLD, files: dict | None = None):
        self.t, self.token, self.rev, self.files, self.n = t, token, revision, files, 0

    def _meta(self) -> dict:
        caps: dict = {}
        if self.files is not None:
            caps = {"extensions": {FILES: self.files}}
        return {"io.modelcontextprotocol/protocolVersion": self.rev,
                "io.modelcontextprotocol/clientInfo": {"name": "tunnaude-selftest", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": caps}

    def rpc(self, method: str, params: dict | None = None, notify: bool = False, tool: str | None = None):
        self.n += 1
        body: dict = {"jsonrpc": "2.0", "method": method}
        if not notify:
            body["id"] = self.n
        p = dict(params or {})
        h = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": self.rev,
             "Authorization": f"Bearer {self.token}"}
        if self.rev >= NEW:
            p["_meta"] = self._meta()
            h["Mcp-Method"] = method
            if tool:
                h["Mcp-Name"] = tool
        if p:
            body["params"] = p
        st, hd, b = self.t.req("POST", self.t.resource, js=body, headers=h)
        txt = b.decode("utf-8", "replace")
        if (hd.get("Content-Type") or "").startswith("text/event-stream"):
            datas = [ln[5:].strip() for ln in txt.splitlines() if ln.startswith("data:")]
            txt = datas[-1] if datas else "{}"
        return st, (json.loads(txt) if txt.strip().startswith("{") else {"raw": txt})

    def init(self):
        st, r = self.rpc("initialize", {"protocolVersion": self.rev, "capabilities": {},
                                        "clientInfo": {"name": "tunnaude-selftest", "version": "1"}})
        self.rpc("notifications/initialized", notify=True)
        return st, r

    def tool(self, name: str, args: dict, request_state: str | None = None):
        p: dict = {"name": name, "arguments": args}
        if request_state is not None:
            p["requestState"] = request_state
        return self.rpc("tools/call", p, tool=name)


def text_of(r: dict) -> str:
    res = r.get("result") or {}
    return "\n".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")


def is_error(r: dict) -> bool:
    return bool((r.get("result") or {}).get("isError")) or "error" in r


# ----------------------------------------------------------------------------- local run
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Totp:
    """Hands out codes with strictly increasing counters, as the server refuses replays."""

    def __init__(self, secret: str):
        sys.path.insert(0, str(HERE))
        from tunnaude import totp_at  # noqa: PLC0415
        self.secret, self.totp_at, self.last = secret, totp_at, -1

    def next(self) -> str:
        while True:
            c = int(time.time() // 30)
            cand = max(self.last + 1, c - 1)
            if cand <= c + 1:
                self.last = cand
                return self.totp_at(self.secret, cand)
            time.sleep(1)


def start_server(cfg_path: Path, port: int, log_path: Path, host: str = "127.0.0.1") -> subprocess.Popen:
    logf = open(log_path, "w")
    proc = subprocess.Popen([sys.executable, str(HERE / "tunnaude.py"), "--config", str(cfg_path), "serve"],
                            stdout=logf, stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=1):
                return proc
        except Exception:  # noqa: BLE001
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    proc.kill()
    raise SystemExit(f"server did not start; see {log_path}:\n" + log_path.read_text()[-3000:])


def write_config(path: Path, **over) -> None:
    sys.path.insert(0, str(HERE))
    from tunnaude import Config, save_config  # noqa: PLC0415
    cfg = Config(**over)
    cfg.config_path = path
    save_config(cfg)


def login_flow(t, asm, client, password, totp: Totp | None, R: Report | None = None, ip=None) -> tuple[str, str]:
    verifier, challenge = pkce()
    st, _, body = authorize(t, asm, client, challenge, ip=ip)
    rid = request_id(body)
    st, h, _ = login(t, rid, password, totp.next() if totp else None, ip=ip)
    loc = h.get("Location", "") if h else ""
    q = parse_qs(urlsplit(loc).query)
    if R:
        R.check("login redirects to claude.ai callback with code+state", st == 302 and loc.startswith(CLAUDE_CB)
                and "code" in q and q.get("state") == ["st-123"], f"{st} {loc[:120]}")
    return (q.get("code") or [""])[0], verifier


def private_ipv4() -> str | None:
    """A private (RFC 1918) IPv4 address of this machine that we can bind to, for the anthropic backend."""
    import ipaddress
    cands: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.254.254.254", 1))
            cands.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        cands += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    cands.append("10.77.0.1")   # test address some CI sandboxes add on lo
    for c in cands:
        try:
            ip = ipaddress.ip_address(c)
            if ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in
                                       ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                with socket.socket() as s:
                    s.bind((c, 0))
                return c
        except (OSError, ValueError):
            continue
    return None


def _instance(home: Path, share: Path, password: str, name: str, port: int | None = None, **over):
    from tunnaude import hash_password  # noqa: PLC0415
    port = port or free_port()
    bind = over.pop("bind_host", "127.0.0.1")
    cfg = home / f"config-{name}.json"
    write_config(cfg, public_url=over.pop("public_url", "https://mcp.tunnaude.com"), root_dir=str(share),
                 password_hash=hash_password(password), bind_port=port, bind_host=bind, state_dir=f"state-{name}",
                 log_level="WARNING", **over)
    return start_server(cfg, port, home / f"server-{name}.log", host=bind), port, cfg


def _signin(t: Target, password: str):
    asm = jbody(t.req("GET", t.public + "/.well-known/oauth-authorization-server")[2])
    _, client = register(t, asm)
    code, v = login_flow(t, asm, client, password, None)
    _, tok = exchange(t, asm, client, code, v)
    return asm, client, tok.get("access_token", "")


def extra_instances(R: Report, home: Path, share: Path, password: str) -> None:
    # ---- native_file_transfer: off ---------------------------------------------------------
    R.section("native_file_transfer = off (Base64 only, extension not advertised)")
    proc, port, _ = _instance(home, share, password, "off", native_file_transfer="off")
    try:
        t = Target("https://mcp.tunnaude.com", f"http://127.0.0.1:{port}", host_header="mcp.tunnaude.com",
                   ip="203.0.113.31")
        _, _, at = _signin(t, password)
        n = MCP(t, at, NEW, files={"upload": {}, "download": {}})
        st, r = n.rpc("server/discover")
        ext = (r.get("result") or {}).get("capabilities", {}).get("extensions", {})
        R.check("server/discover does not advertise the files extension", FILES not in (ext or {}), str(r)[:300])
        st, r = n.tool("get_file", {"path": "pic.png"})
        R.check("get_file -> Base64 even though the client declares download", any(
            c.get("type") == "resource" for c in (r.get("result") or {}).get("content", [])), str(r)[:300],
            backend="base64")
        fi = {"id": "o1", "name": "off.bin", "mimeType": "application/octet-stream", "size": 10}
        st, r = n.tool("save_file", {"path": "off/", "file": fi})
        R.check("save_file without data -> refused, explains native is off", is_error(r) and "off" in text_of(r),
                str(r)[:300], backend="base64")
        st, r = n.tool("save_file", {"path": "off/", "file": {**fi, "data": base64.b64encode(b"0123456789").decode()}})
        R.check("save_file with data -> saved", (share / "off/off.bin").read_bytes() == b"0123456789",
                str(r)[:300], backend="base64")
        st, _, _ = t.req("GET", t.public + "/files/d/anything")
        R.check("native endpoints not mounted (/files/d -> 404)", st == 404)
    finally:
        proc.terminate()
        proc.wait(10)

    # ---- native_file_transfer: on ----------------------------------------------------------
    R.section("native_file_transfer = on (native only, for testing a known-good client)")
    proc, port, _ = _instance(home, share, password, "on", native_file_transfer="on")
    try:
        t = Target("https://mcp.tunnaude.com", f"http://127.0.0.1:{port}", host_header="mcp.tunnaude.com",
                   ip="203.0.113.32")
        _, _, at = _signin(t, password)
        old = MCP(t, at, OLD)
        st, r = old.tool("get_file", {"path": "pic.png"})
        R.check("undeclared get_file -> -32021 naming download", (r.get("error") or {}).get("code") == -32021 and
                "download" in json.dumps(r.get("error", {}).get("data", {})), str(r)[:300], backend="native(forced)")
        data = base64.b64encode(b"x" * 10).decode()
        st, r = old.tool("save_file", {"path": "on/", "file": {"id": "n1", "name": "on.bin",
                                                                "mimeType": "application/octet-stream", "size": 10,
                                                                "data": data}})
        R.check("inline Base64 refused when native is forced", is_error(r) and not (share / "on/on.bin").exists(),
                str(r)[:300], backend="native(forced)")
        n = MCP(t, at, NEW, files={"upload": {}, "download": {}})
        st, r = n.tool("save_file", {"path": "on/", "file": {"id": "n1", "name": "on.bin",
                                                             "mimeType": "application/octet-stream", "size": 10}})
        R.prov("declared save_file -> upload_required", (r.get("result") or {}).get("resultType") == "upload_required",
               str(r)[:300])
        st, r = n.tool("get_file", {"path": "pic.png"})
        R.prov("declared get_file -> download target", bool(((r.get("result") or {}).get("_meta") or {}).get(FILES)),
               str(r)[:300])
    finally:
        proc.terminate()
        proc.wait(10)

    # ---- tunnel_backend: anthropic (split OAuth metadata) ----------------------------------
    R.section("tunnel_backend = anthropic (simulated: no real Anthropic tunnel involved)")
    ip = private_ipv4()
    if not ip:
        R.skip("anthropic backend instance", "no private IPv4 address on this machine to bind to")
        return
    port = free_port()
    tunnel_host = "tunnaude.abc123.tunnel.anthropic.com"
    browser = f"http://{ip}:{port}"
    proc, port, _ = _instance(home, share, password, "anthropic", port=port, bind_host=ip,
                              public_url=f"https://{tunnel_host}", tunnel_backend="anthropic", browser_url=browser)
    try:
        t = Target(f"https://{tunnel_host}", browser, host_header=tunnel_host)
        st, _, b = t.req("GET", t.public + "/.well-known/oauth-protected-resource/mcp")
        prm = jbody(b)
        R.check("PRM resource is the tunnel URL", prm.get("resource") == f"https://{tunnel_host}/mcp", str(prm))
        asm = jbody(t.req("GET", t.public + "/.well-known/oauth-authorization-server")[2])
        R.check("split metadata: authorization_endpoint on browser_url", asm.get("authorization_endpoint") ==
                browser + "/authorize", str(asm.get("authorization_endpoint")))
        R.check("split metadata: token/registration endpoints on the tunnel host",
                asm.get("token_endpoint", "").startswith(f"https://{tunnel_host}/") and
                asm.get("registration_endpoint", "").startswith(f"https://{tunnel_host}/"))
        _, client, at = _signin(t, password)
        st, r = MCP(t, at, OLD).init()
        R.check("MCP works with the tunnel Host header", st == 200 and "result" in r, str(r)[:200])
        verifier, challenge = pkce()
        _, _, pb = authorize(t, asm, client, challenge)
        rid = request_id(pb)
        for i in range(5):
            login(t, rid if i < 4 else request_id(authorize(t, asm, client, challenge)[2]), "nope",
                  ip=f"198.51.100.{i + 1}")
        st, _, _ = login(t, request_id(authorize(t, asm, client, challenge)[2]), password, ip="198.51.100.99")
        R.check("CF-Connecting-IP is NOT trusted here (spoofed IPs still hit the lockout)", st == 429, f"{st}")
    finally:
        proc.terminate()
        proc.wait(10)


def _run_cli(args: list[str], cfg: Path | None = None, stdin: str = "", script: str = "tunnaude.py"):
    cmd = [sys.executable, str(HERE / script)] + (["--config", str(cfg)] if cfg else []) + args
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


def refusal_checks(R: Report, home: Path, share: Path, password: str) -> None:
    from tunnaude import hash_password  # noqa: PLC0415
    from tunnaude_core import load_config  # noqa: PLC0415
    R.section("Refusals, setup gate, config migration, verify.py")
    cfg = home / "config-quick.json"
    write_config(cfg, public_url="https://random-words-here.trycloudflare.com", root_dir=str(share),
                 password_hash=hash_password(password), state_dir="state-quick")
    rc, out = _run_cli(["serve"], cfg)
    R.check("serve refuses a *.trycloudflare.com public_url", rc != 0 and "trycloudflare" in out and
            "cloudflare.com/products/registrar" in out and "Quick Tunnel" in out, out[-500:])
    R.check("refusal gives the URL-churn reason", "new random URL every time" in out, out[-500:])
    cfg2 = home / "config-anth-bad.json"
    write_config(cfg2, public_url="https://tunnaude.abc123.tunnel.anthropic.com", tunnel_backend="anthropic",
                 root_dir=str(share), password_hash=hash_password(password), state_dir="state-anth-bad")
    rc, out = _run_cli(["serve"], cfg2)
    R.check("anthropic backend refuses 127.0.0.1 (proxy reaches RFC 1918 only) and a missing browser_url",
            rc != 0 and "RFC 1918" in out and "browser_url" in out, out[-500:])
    R.check("anthropic backend warns it is a research preview, untested", "research preview" in out, out[-500:])
    newcfg = home / "config-setup.json"
    rc, out = _run_cli(["setup"], newcfg, stdin="no\n")
    R.check("setup stops unless you type yes", rc != 0 and "REQUIRED" in out and not newcfg.exists(), out[-300:])
    answers = "\n".join(["yes", str(share), "https://abc.trycloudflare.com", "", "y", "n", "", "y", "", "n"]) + "\n"
    rc, out = _run_cli(["setup"], newcfg, stdin=answers)
    saved = json.loads(newcfg.read_text()) if newcfg.exists() else {}
    R.check("setup rejects a trycloudflare URL and re-asks", "Tunnaude refuses" in out and
            saved.get("public_url") == "https://mcp.tunnaude.com", out[-600:])
    raw = home / "config-v100.json"
    for old_value, expect in ((True, "auto"), (False, "off")):
        raw.write_text(json.dumps({"root_dir": str(share), "native_file_transfer": old_value}))
        R.check(f"1.0.0 config native_file_transfer={old_value} -> {expect!r}",
                load_config(raw).native_file_transfer == expect)
    rc, out = _run_cli([], home / "config-off.json", script="verify.py")
    R.check("verify.py reports backends and flags", rc == 0 and "transfer backend" in out and "off" in out and
            "tunnel backend" in out and "flags set to True" in out, out[-600:])


def run_local(keep: bool) -> int:
    sys.path.insert(0, str(HERE))
    from tunnaude import hash_password, new_totp_secret  # noqa: PLC0415

    R = Report()
    tmp = Path(tempfile.mkdtemp(prefix="tunnaude-selftest-"))
    share, home = tmp / "share", tmp / "app"
    (share / "notes").mkdir(parents=True)
    home.mkdir()
    (share / "hello.txt").write_text("Hello Tunnaude\nsecond line\n", encoding="utf-8")
    (share / "notes" / "a.md").write_text("# Notes\nfind-me-token here\n", encoding="utf-8")
    (share / ".secret").write_text("hidden", encoding="utf-8")
    report_bytes = os.urandom(300_000)
    (share / "report.bin").write_bytes(report_bytes)
    (share / "big.bin").write_bytes(os.urandom(1_200_000))
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    (share / "pic.png").write_bytes(png)
    (tmp / "outside.txt").write_text("you should never see this", encoding="utf-8")
    symlink_ok = False
    try:
        (share / "escape.txt").symlink_to(tmp / "outside.txt")
        symlink_ok = True
    except (OSError, NotImplementedError):
        pass

    password = "correct-horse-battery-staple-42"
    secret = new_totp_secret()
    port = free_port()
    cfg = home / "config.json"
    write_config(cfg, public_url="https://mcp.tunnaude.com", root_dir=str(share), password_hash=hash_password(password),
                 totp_secret=secret, read_only=False, allow_delete=True, bind_port=port,
                 refresh_reuse_grace_seconds=0, log_level="WARNING")
    proc = start_server(cfg, port, home / "server.log")
    t = Target("https://mcp.tunnaude.com", f"http://127.0.0.1:{port}", host_header="mcp.tunnaude.com",
               ip="203.0.113.10")
    totp = Totp(secret)
    try:
        asm = discover(t, R)

        R.section("Dynamic client registration")
        st, bad = register(t, asm, redirect="https://evil.example/cb")
        R.check("foreign redirect URI refused", st == 400 and bad.get("error") == "invalid_redirect_uri", str(bad))
        st, client = register(t, asm)
        R.check("Claude callback registers (201, public client)", st == 201 and client.get("client_id", "").startswith(
            "tnd_c_") and client.get("token_endpoint_auth_method") == "none", str(client))

        R.section("Authorization + sign-in page")
        v, c = pkce()
        st, h, _ = authorize(t, asm, client, c, resource="https://evil.example/mcp")
        R.check("wrong resource -> redirect error=invalid_target", st == 302 and "error=invalid_target" in h.get(
            "Location", ""))
        st, h, _ = authorize(t, asm, client, c, extra={"code_challenge_method": "plain"})
        R.check("non-S256 PKCE refused", st == 302 and "error=invalid_request" in h.get("Location", ""))
        st, h, b = authorize(t, asm, client, c, extra={"redirect_uri": "https://evil.example/cb"})
        R.check("unregistered redirect -> error page, no redirect", st == 400 and "Location" not in h)
        st, h, b = authorize(t, asm, client, c)
        rid = request_id(b)
        R.check("login page served", st == 200 and rid is not None and b"Tunnaude password" in b)
        R.check("login page cannot be framed (XFO DENY + CSP)", h.get("X-Frame-Options") == "DENY"
                and "frame-ancestors 'none'" in h.get("Content-Security-Policy", ""))
        R.check("login page shows where it returns (claude.ai)", b"claude.ai" in b)
        st, h, _ = login(t, rid, "wrong password", totp.next())
        R.check("wrong password -> 401, no redirect", st == 401 and "Location" not in h)
        st, h, _ = login(t, rid, password, "000000")
        R.check("right password + wrong 2FA code -> 401", st == 401 and "Location" not in h)
        code_now = totp.next()
        st, h, _ = login(t, rid, password, code_now)
        loc = h.get("Location", "")
        q = parse_qs(urlsplit(loc).query)
        R.check("correct password + code -> 302 to claude.ai with code & state",
                st == 302 and loc.startswith(CLAUDE_CB) and "code" in q and q.get("state") == ["st-123"], loc[:150])
        code = q.get("code", [""])[0]
        v2, c2 = pkce()
        _, _, b2 = authorize(t, asm, client, c2)
        st, h, _ = login(t, request_id(b2), password, code_now)
        R.check("2FA code replay refused", st == 401)

        R.section("Token endpoint")
        st, tok = exchange(t, asm, client, code, "x" * 50)
        R.check("wrong PKCE verifier -> invalid_grant", st == 400 and tok.get("error") == "invalid_grant", str(tok))
        st, tok = exchange(t, asm, client, code, v)
        R.check("code already consumed by the failed attempt -> invalid_grant", st == 400 and
                tok.get("error") == "invalid_grant")
        code, v = login_flow(t, asm, client, password, totp, R)
        st, tok = exchange(t, asm, client, code, v)
        R.check("code exchange (with RFC 8707 resource) -> tokens", st == 200 and tok.get("access_token", "").startswith(
            "tnd_at_") and tok.get("refresh_token") and tok.get("token_type") == "Bearer", str(tok))
        st, again = exchange(t, asm, client, code, v)
        R.check("authorization code replay -> invalid_grant", st == 400 and again.get("error") == "invalid_grant")
        st, _ = MCP(t, tok["access_token"]).rpc("tools/list")
        R.check("code replay also revokes the tokens that code produced", st == 401)
        code, v = login_flow(t, asm, client, password, totp)
        st, tok = exchange(t, asm, client, code, v)
        at, rt = tok["access_token"], tok["refresh_token"]

        R.section("MCP over 2025-06-18 (Claude custom connectors today)")
        m = MCP(t, at, OLD)
        st, r = m.init()
        R.check("initialize -> 200", st == 200 and r.get("result", {}).get("serverInfo", {}).get("name") == "tunnaude",
                str(r)[:300])
        st, r = m.rpc("tools/list")
        names = [x["name"] for x in r.get("result", {}).get("tools", [])]
        R.check("tools/list has read + write + transfer tools", {"list_directory", "read_text_file", "write_text_file",
                                                                 "save_file", "get_file", "delete_path"} <= set(names),
                str(names))
        sf = next((x for x in r["result"]["tools"] if x["name"] == "save_file"), {})
        R.check("save_file marks its file argument with x-mcp-file",
                "x-mcp-file" in sf.get("inputSchema", {}).get("properties", {}).get("file", {}))
        st, r = m.tool("list_directory", {"path": "."})
        tx = text_of(r)
        R.check("list_directory shows files", "hello.txt" in tx and "notes/" in tx, tx)
        R.check("hidden .secret not listed", ".secret" not in tx)
        st, r = m.tool("read_text_file", {"path": "hello.txt"})
        R.check("read_text_file", text_of(r).startswith("Hello Tunnaude"), str(r)[:200])
        st, r = m.tool("read_text_file", {"path": "hello.txt", "start_line": 2, "max_lines": 1})
        R.check("read_text_file chunk", "second line" in text_of(r) and "Hello" not in text_of(r))
        for evil in ("../outside.txt", "notes/../../outside.txt", "C:/Windows/win.ini", "~/x", ".secret"):
            st, r = m.tool("read_text_file", {"path": evil})
            R.check(f"jail blocks {evil!r}", is_error(r) and "never see" not in json.dumps(r))
        if symlink_ok:
            st, r = m.tool("read_text_file", {"path": "escape.txt"})
            R.check("jail blocks symlink pointing outside", is_error(r) and "never see" not in json.dumps(r))
        st, r = m.tool("search_text", {"query": "find-me-token"})
        R.check("search_text", "notes/a.md:2" in text_of(r), text_of(r))
        st, r = m.tool("search_files", {"pattern": "**/*.md"})
        R.check("search_files", "notes/a.md" in text_of(r))
        st, r = m.tool("search_files", {"pattern": "../*"})
        R.check("glob with '..' refused", is_error(r))
        st, r = m.tool("read_image", {"path": "pic.png"})
        R.check("read_image returns an image block", any(cc.get("type") == "image" for cc in r.get("result", {}).get(
            "content", [])))
        st, r = m.tool("write_text_file", {"path": "out/new.txt", "content": "v1"})
        R.check("write_text_file creates", not is_error(r) and (share / "out/new.txt").read_text() == "v1", text_of(r))
        st, r = m.tool("write_text_file", {"path": "out/new.txt", "content": "v2"})
        R.check("no silent overwrite", is_error(r) and (share / "out/new.txt").read_text() == "v1")
        st, r = m.tool("edit_text_file", {"path": "out/new.txt", "old_text": "v1", "new_text": "v3"})
        R.check("edit_text_file", (share / "out/new.txt").read_text() == "v3")
        st, r = m.tool("move_path", {"source": "out/new.txt", "destination": "out/renamed.txt"})
        R.check("move_path", (share / "out/renamed.txt").exists())
        st, r = m.tool("delete_path", {"path": "out/renamed.txt"})
        R.check("delete_path moves to trash (outside the share)", not (share / "out/renamed.txt").exists()
                and any((home / "state" / "trash").iterdir()))
        st, r = m.tool("write_text_file", {"path": "../escape-write.txt", "content": "x"})
        R.check("write outside the share refused", is_error(r) and not (tmp / "escape-write.txt").exists())

        R.section("Base64 fallback (no native transfer declared)")
        st, r = m.tool("get_file", {"path": "report.bin"})
        res = (r.get("result") or {}).get("content", [])
        blob = next((cc.get("resource", {}).get("blob") for cc in res if cc.get("type") == "resource"), None)
        R.check("get_file -> inline base64 resource, bytes intact", blob is not None and base64.b64decode(blob) ==
                report_bytes, str(r)[:300], backend="base64")
        R.check("fallback is labelled as fallback", "fallback" in text_of(r).lower(), backend="base64")
        st, r = m.tool("get_file", {"path": "big.bin"})
        R.check("fallback refuses files above max_inline_bytes", is_error(r) and "native file transfer" in
                json.dumps(r).lower(), backend="base64")
        payload = os.urandom(5000)
        fi = {"id": "f1", "name": "up.bin", "mimeType": "application/octet-stream", "size": len(payload)}
        st, r = m.tool("save_file", {"path": "inbox/", "file": fi})
        err = r.get("error") or {}
        R.check("save_file without data and no native -> -32021 with fallback hint",
                err.get("code") == -32021 and "base64" in err.get("message", "").lower() and
                FILES in json.dumps(err.get("data", {})), str(r)[:400], backend="auto")
        st, r = m.tool("save_file", {"path": "inbox/", "file": {**fi, "data": base64.b64encode(payload).decode()}})
        R.check("save_file with base64 data (fallback) writes the bytes",
                not is_error(r) and (share / "inbox/up.bin").read_bytes() == payload and "fallback" in
                text_of(r).lower(), str(r)[:300], backend="base64")
        st, r = m.tool("save_file", {"path": "inbox/bad.bin", "file": {**fi, "data": base64.b64encode(b"short").decode()}})
        R.check("fallback refuses size mismatch", is_error(r) and not (share / "inbox/bad.bin").exists(),
                backend="base64")

        R.section("Native file transfer (experimental extension io.modelcontextprotocol/files, MCP 2026-07-28)")
        print("  " + PROV_NOTE)
        n = MCP(t, at, NEW, files={"upload": {}, "download": {}})
        st, r = n.rpc("server/discover")
        ext = (r.get("result") or {}).get("capabilities", {}).get("extensions", {}).get(FILES)
        R.prov("server/discover advertises the files extension with upload", ext == {"upload": {}}, str(r)[:300])
        R.prov("server/discover supports 2026-07-28", NEW in (r.get("result") or {}).get("supportedVersions", []))
        st, r = n.rpc("tools/list")
        R.prov("tools/list carries ttlMs + cacheScope", (r.get("result") or {}).get("cacheScope") == "private")
        st, r = n.tool("get_file", {"path": "report.bin"})
        res = r.get("result") or {}
        dls = (res.get("_meta") or {}).get(FILES, {}).get("downloads", [])
        R.prov("get_file -> native download target, no base64", len(dls) == 1 and not any(
            cc.get("type") == "resource" for cc in res.get("content", [])), str(r)[:400])
        if dls:
            d = dls[0]
            R.prov("target has name/mimeType/size/digest/credentials=omit", d.get("name") == "report.bin" and
                    d.get("size") == len(report_bytes) and d.get("credentials") == "omit" and
                    d.get("digest", {}).get("value") == b64u(hashlib.sha256(report_bytes).digest()))
            R.prov("download URL not repeated in content", d["url"] not in json.dumps(res.get("content")))
            R.prov("download URL is https on this host", d["url"].startswith("https://mcp.tunnaude.com/files/d/"))
            st, h, body = t.req("GET", d["url"])
            R.prov("GET whole file -> 200, exact bytes, strong ETag, no-transform", st == 200 and body == report_bytes
                    and h.get("ETag", "").startswith('"') and "no-transform" in h.get("Cache-Control", ""))
            st, h, body = t.req("GET", d["url"], headers={"Range": "bytes=100-199"})
            R.prov("GET Range -> 206 with Content-Range", st == 206 and body == report_bytes[100:200] and
                    h.get("Content-Range") == f"bytes 100-199/{len(report_bytes)}")
            st, h, body = t.req("GET", d["url"], headers={"Range": f"bytes={len(report_bytes)}-"})
            R.prov("unsatisfiable range -> 416", st == 416)
            st, h, _ = t.req("GET", d["url"], headers={"Authorization": "Bearer nope"})
            R.prov("download URL needs no bearer (credentials: omit)", st == 200)
            (share / "report.bin").write_bytes(report_bytes + b"changed")
            st, _, _ = t.req("GET", d["url"])
            R.prov("file changed after offer -> 410 (never serves a different file)", st == 410)
            (share / "report.bin").write_bytes(report_bytes)
        st, _, _ = t.req("GET", t.public + "/files/d/tnd_dl_guess")
        R.check("unknown download id -> 404", st == 404)

        payload = os.urandom(200_000)
        digest = {"algorithm": "sha-256", "value": b64u(hashlib.sha256(payload).digest())}
        fi = {"id": "file-1", "name": "Q3 report.pdf", "mimeType": "application/pdf", "size": len(payload),
              "digest": digest}
        args = {"path": "inbox/", "file": fi}
        st, r = n.tool("save_file", args)
        res = r.get("result") or {}
        ups = res.get("uploads") or []
        rs = res.get("requestState")
        R.prov("first call -> upload_required with one target + requestState",
                res.get("resultType") == "upload_required" and len(ups) == 1 and bool(rs), str(r)[:400])
        R.prov("nothing written before the bytes arrive", not (share / "inbox/Q3 report.pdf").exists())
        if ups:
            up = ups[0]
            R.prov("target: fileId, https URL on this host, octet-stream, credentials omit",
                    up.get("fileId") == "file-1" and up["url"].startswith("https://mcp.tunnaude.com/files/u/") and
                    up.get("headers") == {"Content-Type": "application/octet-stream"} and up.get("credentials") == "omit")
            st, _, _ = t.req("PUT", up["url"], data=payload[:-1], headers=up["headers"])
            R.prov("wrong-size upload refused", st == 400)
            st, r2 = n.tool("save_file", args)
            up2, rs2 = r2["result"]["uploads"][0], r2["result"]["requestState"]
            st, _, _ = t.req("PUT", up2["url"], data=payload, headers=up2["headers"])
            R.prov("PUT bytes to target -> 2xx", 200 <= st < 300, f"status {st}")
            st, _, _ = t.req("PUT", up2["url"], data=payload, headers=up2["headers"])
            R.prov("target is single-write", st == 404)
            st, r = n.tool("save_file", {**args, "overwrite": True}, request_state=rs2)
            R.prov("second call with changed arguments -> -32602", (r.get("error") or {}).get("code") == -32602,
                    str(r)[:300])
            st, r = n.tool("save_file", args, request_state=rs2)
            R.prov("second call saves the verified file", not is_error(r) and
                    (share / "inbox/Q3 report.pdf").read_bytes() == payload and "native" in text_of(r), str(r)[:300])
            st, r = n.tool("save_file", args, request_state=rs2)
            R.prov("requestState replay -> -32602", (r.get("error") or {}).get("code") == -32602)
            st, r = n.tool("save_file", {"path": "inbox/x.pdf", "file": fi}, request_state=rs)
            R.prov("second call whose upload never arrived -> refused", is_error(r) and not (share / "inbox/x.pdf").exists())
        st, r = n.tool("save_file", {"path": "inbox/inline.bin", "file": {**fi, "data": base64.b64encode(payload).decode()}})
        R.prov("native declared -> inline base64 refused (native has priority)", is_error(r) and
                not (share / "inbox/inline.bin").exists() and "natively" in text_of(r), str(r)[:300])
        odd = MCP(t, at, NEW, files={"upload": {}, "download": {}, "revision": "2099-01-01"})
        st, r = odd.tool("save_file", {"path": "inbox/y.pdf", "file": fi})
        R.check("unknown extension revision -> treated as undeclared (-32021)", (r.get("error") or {}).get(
            "code") == -32021 and st == 400, f"{st} {str(r)[:200]}", backend="auto")
        plain = MCP(t, at, NEW, files=None)
        st, r = plain.tool("get_file", {"path": "pic.png"})
        R.check("2026 call without declaration -> automatic base64 fallback", any(
            cc.get("type") == "resource" for cc in (r.get("result") or {}).get("content", [])), backend="base64")

        R.section("Tokens: refresh rotation, reuse detection, revocation")
        st, t2 = refresh(t, asm, client, rt)
        R.check("refresh -> new pair (rotated)", st == 200 and t2.get("refresh_token") not in (None, rt))
        st, t3 = refresh(t, asm, client, rt)
        R.check("old refresh token reuse -> invalid_grant", st == 400 and t3.get("error") == "invalid_grant")
        st, t4 = refresh(t, asm, client, t2["refresh_token"])
        R.check("reuse kills the whole token family", st == 400)
        st, r = MCP(t, t2["access_token"]).rpc("tools/list")
        R.check("access token of the killed family -> 401", st == 401)
        st, h, _ = t.req("POST", t.resource, js={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                         headers={"Authorization": "Bearer tnd_at_forged", "Accept": "application/json"})
        R.check("forged token -> 401 error=invalid_token", st == 401 and 'error="invalid_token"' in h.get(
            "WWW-Authenticate", ""))
        code, v = login_flow(t, asm, client, password, totp)
        st, tok = exchange(t, asm, client, code, v)
        st, _, _ = t.req("POST", t.public + "/revoke", form={"token": tok["refresh_token"], "client_id": client["client_id"]})
        st2, _ = MCP(t, tok["access_token"]).rpc("tools/list")
        R.check("RFC 7009 revoke of refresh token logs the session out", st == 200 and st2 == 401)

        R.section("Brute-force protection and transport hardening")
        bad_ip = "198.51.100.7"
        _, _, pa = authorize(t, asm, client, pkce()[1], ip=bad_ip)
        for _ in range(4):
            login(t, request_id(pa), "nope", "123456", ip=bad_ip)
        _, _, pb = authorize(t, asm, client, pkce()[1], ip=bad_ip)
        login(t, request_id(pb), "nope", "123456", ip=bad_ip)
        st, _, _ = login(t, request_id(pb), password, totp.next(), ip=bad_ip)
        R.check("5 failures from one IP -> locked even with the right password (429)", st == 429)
        code, v = login_flow(t, asm, client, password, totp, ip="192.0.2.55")
        R.check("other IPs are not locked out", bool(code))
        st, tok = exchange(t, asm, client, code, v)
        st, h, _ = Target(t.public, t.transport, host_header="evil.example").req(
            "POST", t.resource, js={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": f"Bearer {tok['access_token']}", "Accept": "application/json, text/event-stream",
                     "MCP-Protocol-Version": OLD})
        R.check("valid token but foreign Host header -> rejected (DNS-rebinding guard)", st in (400, 403, 421), f"{st}")
        st, _, _ = t.req("GET", t.public + "/mcp/", headers={"Authorization": f"Bearer {tok['access_token']}"})
        R.check("path variants do not reach MCP (/mcp/ -> 404)", st == 404)
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()

    R.section("Read-only instance")
    port2 = free_port()
    cfg2 = home / "config-ro.json"
    write_config(cfg2, public_url="https://mcp.tunnaude.com", root_dir=str(share), password_hash=hash_password(password),
                 read_only=True, bind_port=port2, state_dir="state-ro", log_level="WARNING")
    proc2 = start_server(cfg2, port2, home / "server-ro.log")
    try:
        t2 = Target("https://mcp.tunnaude.com", f"http://127.0.0.1:{port2}", host_header="mcp.tunnaude.com",
                    ip="203.0.113.20")
        asm2 = jbody(t2.req("GET", t2.public + "/.well-known/oauth-authorization-server")[2])
        _, cl2 = register(t2, asm2)
        code, v = login_flow(t2, asm2, cl2, password, None)
        _, tok = exchange(t2, asm2, cl2, code, v)
        st, r = MCP(t2, tok["access_token"]).rpc("tools/list")
        names = {x["name"] for x in r.get("result", {}).get("tools", [])}
        R.check("no write tools exposed", names and not names & {"write_text_file", "save_file", "edit_text_file",
                                                                  "move_path", "delete_path", "create_directory"},
                str(names))
        R.check("get_file still available (downloads only)", "get_file" in names)
        st, r = MCP(t2, tok["access_token"], NEW, files={"download": {}}).rpc("server/discover")
        ext = (r.get("result") or {}).get("capabilities", {}).get("extensions", {}).get(FILES)
        R.check("discover advertises files extension without upload", ext == {}, str(ext))
    finally:
        proc2.terminate()
        proc2.wait(10)

    extra_instances(R, home, share, password)
    refusal_checks(R, home, share, password)
    print("\n" + R.summary())
    if keep or R.bad:
        print(f"(work folder kept for inspection: {tmp})")
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if R.bad else 0


# ----------------------------------------------------------------------------- remote run
def run_remote(origin: str, do_login: bool, mcp_path: str) -> int:
    R = Report()
    t = Target(origin, mcp_path=mcp_path)
    asm = discover(t, R)
    if do_login and asm.get("registration_endpoint"):
        R.section("Sign-in (as Claude would) and one read-only call")
        st, client = register(t, asm)
        R.check("DCR with Claude's callback -> 201", st == 201, str(client))
        verifier, challenge = pkce()
        st, _, body = authorize(t, asm, client, challenge)
        rid = request_id(body)
        R.check("login page reachable", st == 200 and rid is not None, f"{st}")
        pw = getpass.getpass("Tunnaude password: ")
        code = input("Authenticator code (Enter if 2FA is off): ").strip() if b'name=totp' in body else None
        st, h, _ = login(t, rid, pw, code)
        q = parse_qs(urlsplit(h.get("Location", "") if h else "").query)
        if R.check("sign-in accepted", st == 302 and "code" in q, f"status {st}"):
            st, tok = exchange(t, asm, client, q["code"][0], verifier)
            if R.check("token exchange", st == 200, str(tok)):
                m = MCP(t, tok["access_token"], OLD)
                st, r = m.init()
                R.check("MCP initialize (2025-06-18)", st == 200, str(r)[:300])
                st, r = m.tool("list_directory", {"path": "."})
                R.check("list_directory works", st == 200 and not is_error(r), str(r)[:300])
                print("\n" + text_of(r)[:1500])
                st, r = MCP(t, tok["access_token"], NEW, files={"upload": {}, "download": {}}).rpc("server/discover")
                R.check("server/discover answers (2026-07-28)", st == 200 and "result" in r, str(r)[:300])
                t.req("POST", asm.get("revocation_endpoint", origin + "/revoke"),
                      form={"token": tok["refresh_token"], "client_id": client["client_id"]})
                print("  (test session revoked)")
    print("\n" + R.summary())
    return 1 if R.bad else 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remote", metavar="ORIGIN", help="test a deployed server, e.g. https://mcp.tunnaude.com")
    ap.add_argument("--login", action="store_true", help="with --remote: also sign in (asks for password)")
    ap.add_argument("--mcp-path", default="/mcp")
    ap.add_argument("--keep", action="store_true", help="local: keep the temp folder")
    a = ap.parse_args()
    sys.exit(run_remote(a.remote, a.login, a.mcp_path) if a.remote else run_local(a.keep))


if __name__ == "__main__":
    main()
