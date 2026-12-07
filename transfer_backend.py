# SPDX-License-Identifier: Apache-2.0
"""
Tunnaude transfer backends: how a file crosses between Claude and the shared folder.

  Base64Backend   works today everywhere: the bytes ride inside the MCP message (file.data on upload,
                  an embedded resource on download). Limited to max_inline_bytes (default 1 MiB).
  NativeFTBackend out-of-band transfer per the MCP extension io.modelcontextprotocol/files.
                  EXPERIMENTAL, NOT RATIFIED: the extension is a draft (modelcontextprotocol GitHub org,
                  experimental-ext-file-uploads) that Claude's file-transfer beta uses on MCP revision
                  2026-07-28, and Anthropic's docs warn of breaking changes. This implementation follows
                  that wire format as of 2026-12-07 and has been exercised only by selftest.py, i.e.
                  against Tunnaude's own imitation of Claude, never against Claude itself. It WILL need
                  adapting when the spec changes. On claude.ai, custom connectors (like Tunnaude) are not
                  offered native transfer as of 2026-12-07 (see flags.NATIVE_FT_AVAILABLE).
  AutoBackend     the selector, driven by config `native_file_transfer`:
                    auto (default) - per call: native if the call declares the extension, else Base64
                    on             - native only; undeclared calls get error -32021 (testing a known client)
                    off            - Base64 only; the extension is not advertised (escape hatch)

The MCP SDK is imported lazily so verify.py can describe backends without it installed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import flags
from tunnaude_core import (CLIENT_CAPS_META, FILES_EXT, MODERN_REVISION, Config, FileJail, Store, ToolFail,
                           _fmt_size, _safe_name, audit, b64u, sha256_hex)

# Error code for "the call lacks a capability this tool needs". It comes from Anthropic's
# file-transfer docs for the experimental extension (sent with data.requiredCapabilities); it is not a
# Tunnaude invention and not part of a ratified MCP revision.
MISSING_TRANSFER_CAPABILITY = -32021


# --------------------------------------------------------------------------------------
# Per-call declaration + native endpoints (io.modelcontextprotocol/files, experimental)
# --------------------------------------------------------------------------------------

@dataclass
class CallInfo:
    tool: str
    args: dict
    declared: dict            # what THIS call declares for io.modelcontextprotocol/files
    request_state: str | None
    auth: dict | None

    @property
    def native_upload(self) -> bool:
        return isinstance(self.declared.get("upload"), dict)

    @property
    def native_download(self) -> bool:
        return isinstance(self.declared.get("download"), dict)


def declared_file_caps(ctx, enabled: bool) -> dict:
    """Read the extension declaration of one call. Older revisions declare nothing; an unknown
    'revision' field means 'not declared'."""
    if not enabled:
        return {}
    from mcp_types.version import is_version_at_least
    try:
        if not is_version_at_least(getattr(ctx, "protocol_version", "") or "", MODERN_REVISION):
            return {}
    except Exception:  # noqa: BLE001 - unknown version strings compare conservatively
        return {}
    meta = ctx.meta if isinstance(ctx.meta, dict) else {}
    caps = meta.get(CLIENT_CAPS_META) or {}
    settings = ((caps.get("extensions") or {}) if isinstance(caps, dict) else {}).get(FILES_EXT)
    if not isinstance(settings, dict) or "revision" in settings:
        return {}
    return settings


def _canon_json(v: Any) -> Any:
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, dict):
        return {k: _canon_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_canon_json(x) for x in v]
    return v


def call_fingerprint(tool: str, args: dict) -> str:
    return sha256_hex(json.dumps([tool, _canon_json(args)], sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False))


class NativeEndpoints:
    """HTTP side of native transfer: upload targets (/files/u/...), download targets (/files/d/...),
    and the requestState bookkeeping. Wire format per Anthropic's beta docs as of 2026-12-07."""
    def __init__(self, cfg: Config, store: Store, jail: FileJail):
        self.cfg, self.store, self.jail = cfg, store, jail
        self.staging = cfg.state() / "staging"
        self.staging.mkdir(parents=True, exist_ok=True)
        self.purge()

    def purge(self) -> None:
        for p in self.store.purge_transfers():
            try:
                Path(p).unlink(missing_ok=True)
            except OSError:
                pass

    def routes(self) -> list:
        from starlette.routing import Route
        return [Route("/files/u/{tid}", self.receive_upload, methods=["PUT", "POST"]),
                Route("/files/d/{did}", self.serve_download, methods=["GET", "HEAD"])]

    # ---- uploads ---------------------------------------------------------------------
    def upload_request(self, info: CallInfo, files: list[dict]) -> dict:
        """First call of a native upload: answer with upload targets, run nothing yet."""
        self.purge()
        now = int(time.time())
        target_ttl = 30 * 60 if len(files) == 1 else 80 * 60     # >= 20 / 75 minutes
        state_ttl = target_ttl + 40 * 60                          # targets die before the state does
        state = "tnd_rs_" + secrets.token_urlsafe(32)
        uploads, targets = [], []
        for f in files:
            tid = "tnd_up_" + secrets.token_urlsafe(32)
            uploads.append({"fileId": f["id"], "url": f"{self.cfg.origin}/files/u/{tid}",
                            "headers": {"Content-Type": "application/octet-stream"}, "credentials": "omit"})
            targets.append((sha256_hex(tid), f["id"], int(f["size"])))
        self.store.add_upload(sha256_hex(state), info.tool, call_fingerprint(info.tool, info.args), info.auth,
                              now + state_ttl, targets, now + target_ttl)
        audit("upload_requested", tool=info.tool, files=len(files))
        return {"resultType": "upload_required", "content": [], "uploads": uploads, "requestState": state}

    async def receive_upload(self, request):
        from starlette.responses import Response
        th = sha256_hex(request.path_params["tid"])
        target = self.store.claim_target(th)
        if not target:
            return Response(status_code=404)
        expected = int(target["size"])
        cl = request.headers.get("content-length")
        if cl is None or not cl.isdigit() or int(cl) != expected:
            self.store.finish_target(th, False)
            return Response("Content-Length must equal the declared size", status_code=400)
        staged = self.staging / f"{secrets.token_hex(16)}.part"
        digest, received = hashlib.sha256(), 0
        try:
            with open(staged, "wb") as fh:
                async for chunk in request.stream():
                    received += len(chunk)
                    if received > expected:
                        raise ValueError("too many bytes")
                    digest.update(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
            if received != expected:
                raise ValueError("size mismatch")
        except Exception:  # noqa: BLE001
            staged.unlink(missing_ok=True)
            self.store.finish_target(th, False)
            audit("upload_failed", received=received, expected=expected)
            return Response(status_code=400)
        self.store.finish_target(th, True, b64u(digest.digest()), str(staged))
        audit("upload_received", bytes=received)
        return Response(status_code=201)

    def check_upload(self, info: CallInfo, files: list[dict]) -> tuple[str, dict[str, Path]]:
        """Second call of a native upload, steps 1-3: verify requestState, the call and the bytes.
        Returns (state hash, file id -> staged path). Raises MCPError(-32602) or ToolFail. Consumes nothing."""
        from mcp.shared.exceptions import MCPError
        sh = sha256_hex(info.request_state or "")
        st = self.store.get_upload_state(sh)
        if not st or st["used"] or st["expires_at"] < time.time():
            raise MCPError(-32602, "requestState is unknown, expired or already used")
        if (st["tool"] != info.tool or st["fingerprint"] != call_fingerprint(info.tool, info.args)
                or st["client_id"] != (info.auth or {}).get("client_id")):
            raise MCPError(-32602, "requestState does not match this call")
        by_id = {t["file_id"]: t for t in self.store.targets_of(sh)}
        staged: dict[str, Path] = {}
        for f in files:
            if int(f["size"]) == 0:
                continue
            t = by_id.get(f["id"])
            if not t or t["status"] != "done" or not t["staged_path"] or not Path(t["staged_path"]).is_file():
                raise ToolFail(f"The upload of {f.get('name') or f['id']} didn't arrive, so nothing was saved.")
            if Path(t["staged_path"]).stat().st_size != int(f["size"]):
                raise ToolFail("The uploaded file has the wrong size, so nothing was saved.")
            d = f.get("digest")
            if isinstance(d, dict) and d.get("value") and not hmac.compare_digest(str(d["value"]), t["sha256"] or ""):
                raise ToolFail("The uploaded file doesn't match its SHA-256 digest, so nothing was saved.")
            staged[f["id"]] = Path(t["staged_path"])
        return sh, staged

    def consume_upload(self, state_hash: str) -> None:
        """Step 4: mark requestState used in one atomic write, so a duplicate second call can't run twice."""
        from mcp.shared.exceptions import MCPError
        if not self.store.use_upload_state(state_hash):
            raise MCPError(-32602, "requestState was already used")

    # ---- downloads -------------------------------------------------------------------
    def download_target(self, p: Path, info: CallInfo) -> dict:
        self.purge()
        st = p.stat()
        mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        digest = None
        if st.st_size <= 512 * 1024 * 1024:
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            digest = b64u(h.digest())
        rel = self.jail.rel(p)
        etag = '"' + (digest or sha256_hex(f"{rel}:{st.st_size}:{st.st_mtime_ns}"))[:43] + '"'
        did = "tnd_dl_" + secrets.token_urlsafe(32)
        name = _safe_name(p.name)
        self.store.add_download(sha256_hex(did), rel, name, st.st_size, st.st_mtime_ns, mime, etag,
                                (info.auth or {}).get("client_id"))
        target: dict[str, Any] = {"name": name, "mimeType": mime, "size": st.st_size,
                                  "url": f"{self.cfg.origin}/files/d/{did}", "credentials": "omit"}
        if digest:
            target["digest"] = {"algorithm": "sha-256", "value": digest}
        audit("download_offered", path=rel, bytes=st.st_size)
        return target

    async def serve_download(self, request):
        from starlette.responses import Response, StreamingResponse
        rec = self.store.get_download(sha256_hex(request.path_params["did"]))
        if not rec:
            return Response(status_code=404)
        p = (self.jail.root / rec["rel_path"]).resolve(strict=False)
        try:
            st = p.stat()
        except OSError:
            return Response(status_code=410)
        if not self.jail.inside(p) or not p.is_file() or st.st_size != rec["size"] or st.st_mtime_ns != rec["mtime_ns"]:
            return Response("The file changed or moved since the download was offered.", status_code=410)
        size = rec["size"]
        headers = {"Content-Type": rec["mime"], "ETag": rec["etag"], "Accept-Ranges": "bytes",
                   "Cache-Control": "private, no-store, no-transform", "X-Content-Type-Options": "nosniff",
                   "Content-Disposition": f"attachment; filename*=UTF-8''{quote(rec['name'])}"}
        start, end, status = 0, size - 1, 200
        rng = (request.headers.get("range") or "").strip()
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", rng) if rng and size > 0 else None
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            else:  # suffix range: last N bytes
                start = max(0, size - int(m.group(2)))
            if start >= size or start > end:
                return Response(status_code=416, headers={"Content-Range": f"bytes */{size}"})
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        length = max(0, end - start + 1) if size else 0
        headers["Content-Length"] = str(length)
        audit("download_served", path=rec["rel_path"], status=status, bytes=length)
        if request.method == "HEAD":
            return Response(status_code=status, headers=headers)

        def body():
            with open(p, "rb") as fh:
                fh.seek(start)
                left = length
                while left > 0:
                    chunk = fh.read(min(256 * 1024, left))
                    if not chunk:
                        break
                    left -= len(chunk)
                    yield chunk

        return StreamingResponse(body(), status_code=status, headers=headers)




# --------------------------------------------------------------------------------------
# Backends
# --------------------------------------------------------------------------------------

def _check_dest(cfg: Config, jail: FileJail, dest: Path, overwrite: bool, size: int) -> None:
    if dest == jail.root or dest.is_dir():
        raise ToolFail(f"{jail.rel(dest)} is a folder; end the path with '/' to save inside it.")
    if dest.exists() and not overwrite:
        raise ToolFail(f"{jail.rel(dest)} already exists. Pass overwrite=true only if the user wants it replaced.")
    if size > cfg.max_upload_bytes:
        raise ToolFail(f"The file is {_fmt_size(size)}; this server accepts up to {_fmt_size(cfg.max_upload_bytes)}.")


def _missing_capability(direction: str, message: str):
    from mcp.shared.exceptions import MCPError
    return MCPError(MISSING_TRANSFER_CAPABILITY, message,
                    {"requiredCapabilities": {"extensions": {FILES_EXT: {direction: {}}}}})


class TransferBackend:
    name = "base"
    label = "base"

    def deliver(self, info: CallInfo, p: Path) -> dict:          # get_file
        raise NotImplementedError

    def receive(self, info: CallInfo, f: dict, dest: Path, overwrite: bool) -> dict | str:   # save_file
        raise NotImplementedError


class Base64Backend(TransferBackend):
    name = "base64"
    label = "Base64 inline (fallback)"

    def __init__(self, cfg: Config, jail: FileJail):
        self.cfg, self.jail = cfg, jail

    def deliver(self, info: CallInfo, p: Path) -> dict:
        size = p.stat().st_size
        audit("tool", tool="get_file", path=self.jail.rel(p), transport=self.name)
        if size > self.cfg.max_inline_bytes:
            raise ToolFail(f"{self.jail.rel(p)} is {_fmt_size(size)}; the Base64 fallback is limited to "
                           f"{_fmt_size(self.cfg.max_inline_bytes)} and native file transfer isn't available on "
                           "this connection. For text use read_text_file in chunks; for images, read_image.")
        mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        return {"resultType": "complete", "content": [
            {"type": "text", "text": f"{self.jail.rel(p)} ({_fmt_size(size)}, {mime}) returned inline as Base64 "
                                     "(fallback: no native file transfer on this connection)."},
            {"type": "resource", "resource": {"uri": "tunnaude:///" + quote(self.jail.rel(p)), "mimeType": mime,
                                              "blob": base64.b64encode(p.read_bytes()).decode("ascii")}}]}

    def receive(self, info: CallInfo, f: dict, dest: Path, overwrite: bool) -> str:
        size = int(f["size"])
        _check_dest(self.cfg, self.jail, dest, overwrite, size)
        if size == 0:
            if f.get("data") not in (None, ""):
                raise ToolFail("A zero-size file must not carry data.")
            self.jail.atomic_write(dest, b"")
            audit("tool", tool="save_file", path=self.jail.rel(dest), bytes=0)
            return f"Saved empty file {self.jail.rel(dest)}."
        if "data" not in f:
            raise ToolFail("file.data (the file's Base64) is required on this connection.")
        if size > self.cfg.max_inline_bytes:
            raise ToolFail(f"The Base64 fallback is limited to {_fmt_size(self.cfg.max_inline_bytes)}; this file is "
                           f"{_fmt_size(size)}. Copy it into the shared folder by hand instead.")
        try:
            raw = base64.b64decode(str(f["data"]), validate=True)
        except (ValueError, TypeError):
            raise ToolFail("file.data is not valid Base64.")
        if len(raw) != size:
            raise ToolFail(f"file.size says {size} bytes but data decodes to {len(raw)} bytes.")
        d = f.get("digest")
        if isinstance(d, dict) and d.get("value") and not hmac.compare_digest(
                str(d["value"]), b64u(hashlib.sha256(raw).digest())):
            raise ToolFail("The file doesn't match its SHA-256 digest; nothing was saved.")
        self.jail.atomic_write(dest, raw)
        audit("tool", tool="save_file", path=self.jail.rel(dest), bytes=size, transport=self.name)
        return (f"Saved {self.jail.rel(dest)} ({_fmt_size(size)}) from inline Base64 "
                "(fallback: no native file transfer on this connection).")


class NativeFTBackend(TransferBackend):
    name = "native"
    label = "native MCP file transfer (io.modelcontextprotocol/files - experimental, not ratified)"

    def __init__(self, cfg: Config, jail: FileJail, endpoints: NativeEndpoints):
        self.cfg, self.jail, self.endpoints = cfg, jail, endpoints

    def deliver(self, info: CallInfo, p: Path) -> dict:
        audit("tool", tool="get_file", path=self.jail.rel(p), transport=self.name)
        target = self.endpoints.download_target(p, info)
        return {"resultType": "complete",
                "content": [{"type": "text", "text": f"Offering {target['name']} ({_fmt_size(target['size'])}) "
                                                     "for download via native file transfer."}],
                "_meta": {FILES_EXT: {"downloads": [target]}}}

    def receive(self, info: CallInfo, f: dict, dest: Path, overwrite: bool) -> dict | str:
        size = int(f["size"])
        if info.request_state is not None:      # second call: verify state + call first (-32602), then the rest
            state_hash, staged = self.endpoints.check_upload(info, [f])
            _check_dest(self.cfg, self.jail, dest, overwrite, size)
            self.endpoints.consume_upload(state_hash)
            if size == 0:
                self.jail.atomic_write(dest, b"")
            else:
                self.jail.place(staged[f["id"]], dest)
            audit("tool", tool="save_file", path=self.jail.rel(dest), bytes=size, transport=self.name)
            return f"Saved {self.jail.rel(dest)} ({_fmt_size(size)}) via native file transfer."
        _check_dest(self.cfg, self.jail, dest, overwrite, size)
        if size == 0:
            self.jail.atomic_write(dest, b"")
            return f"Saved empty file {self.jail.rel(dest)}."
        return self.endpoints.upload_request(info, [f])    # first call: ask for the bytes, run nothing yet


class AutoBackend:
    """Chooses the backend for each call from config `native_file_transfer` and what the call declares."""

    def __init__(self, cfg: Config, base64_backend: Base64Backend, native_backend: NativeFTBackend):
        self.cfg, self.mode = cfg, cfg.native_file_transfer
        self.base64, self.native = base64_backend, native_backend

    def declared(self, ctx) -> dict:
        return declared_file_caps(ctx, self.mode != "off")

    def for_get(self, info: CallInfo) -> TransferBackend:
        if self.mode == "off":
            return self.base64
        if info.native_download:
            return self.native
        if self.mode == "on":
            raise _missing_capability("download", "This server only transfers files natively "
                                      "(native_file_transfer: on) and this call doesn't declare native download.")
        return self.base64

    def for_save(self, info: CallInfo, f: dict) -> TransferBackend:
        from mcp.shared.exceptions import MCPError
        limit = _fmt_size(self.cfg.max_inline_bytes)
        if info.request_state is not None:
            if self.mode == "off":
                raise MCPError(-32602, "requestState is unknown: native file transfer is off on this server")
            return self.native
        if int(f["size"]) == 0:
            return self.base64
        if "data" in f:
            if self.mode == "on":
                raise ToolFail("This server only takes files natively (native_file_transfer: on). "
                               "Send the file again without 'data'.")
            if info.native_upload:            # auto + native declared: native has priority
                raise ToolFail("This connection supports native file transfer, so Tunnaude doesn't take inline "
                               "Base64 here. Send the file again without 'data'; it will be transferred natively.")
            return self.base64
        if self.mode == "off":
            raise ToolFail(f"Native file transfer is off on this server (native_file_transfer: off). Send the file "
                           f"again with file.data set to its Base64 (max {limit}).")
        if info.native_upload:
            return self.native
        hint = (f" Fallback: call save_file again with file.data set to the file's Base64 (max {limit})."
                if self.mode == "auto" else " This server forces native transfer (native_file_transfer: on).")
        raise _missing_capability("upload", "Native file transfer isn't available on this connection, so the "
                                  "file wasn't sent and nothing was saved." + hint)

    def advertised(self) -> dict | None:
        """Settings to advertise under capabilities.extensions in server/discover (None = don't)."""
        if self.mode == "off":
            return None
        return {} if self.cfg.read_only else {"upload": {}}

    def _today(self) -> str:
        if flags.NATIVE_FT_AVAILABLE:
            return ""
        return (f" As of {flags.CHECKED_ON}, claude.ai does not offer native transfer to custom connectors "
                "such as this one, so on claude.ai you get the Base64 fallback.")

    def describe_get(self) -> str:
        limit = _fmt_size(self.cfg.max_inline_bytes)
        if self.mode == "off":
            return f"The file comes back inline as Base64 (up to {limit}); native transfer is off on this server."
        if self.mode == "on":
            return "Native MCP file transfer only (experimental extension); other calls are refused."
        return ("Transport is picked per call: native MCP file transfer (io.modelcontextprotocol/files, "
                f"experimental) when your client declares it, otherwise inline Base64 up to {limit}." + self._today())

    def describe_save(self) -> str:
        limit = _fmt_size(self.cfg.max_inline_bytes)
        if self.mode == "off":
            return f"Put the file's Base64 in file.data (max {limit}); native transfer is off on this server."
        if self.mode == "on":
            return "Attach the file natively (experimental extension); inline Base64 is refused."
        return ("Attach the file natively when your client supports MCP file transfer; only if a call is rejected "
                f"because native transfer is unavailable, resend with file.data = the file's Base64 (max {limit})."
                + self._today())


def describe_mode(cfg: Config) -> str:
    """One line for verify.py / the serve banner. No MCP SDK needed."""
    limit = _fmt_size(cfg.max_inline_bytes)
    m = cfg.native_file_transfer
    if m == "off":
        return f"off - Base64 only (up to {limit}); extension not advertised"
    if m == "on":
        return "on - native only (experimental extension); undeclared calls refused with -32021"
    return f"auto - per call: native when the client declares {FILES_EXT}, else Base64 up to {limit}"


def claude_ai_today(cfg: Config) -> str:
    if cfg.native_file_transfer == "off":
        return "Base64 fallback (native is off in config)"
    if flags.NATIVE_FT_AVAILABLE:
        return "native when Claude declares it (flags.NATIVE_FT_AVAILABLE = True)"
    return (f"Base64 fallback only (up to {_fmt_size(cfg.max_inline_bytes)}): claude.ai doesn't offer native "
            f"transfer to custom connectors (checked {flags.CHECKED_ON})")


def build_transfer(cfg: Config, store: Store, jail: FileJail) -> tuple[AutoBackend, list]:
    endpoints = NativeEndpoints(cfg, store, jail)
    auto = AutoBackend(cfg, Base64Backend(cfg, jail), NativeFTBackend(cfg, jail, endpoints))
    return auto, (endpoints.routes() if cfg.native_file_transfer != "off" else [])
