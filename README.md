<p align="center"><img src="assets/logo.svg" width="320" alt="Tunnaude logo: a cheerful tuna blowing a bubble with a command prompt"></p>

# Tunnaude

Share **one folder** of your home computer with Claude (claude.ai web, desktop and mobile) as a remote
MCP connector, reached through a Cloudflare Named Tunnel on your own domain (here
`https://mcp.tunnaude.com/mcp`). Nothing is opened on your router.

Repository: https://github.com/PacifAIst/tunnaude · License: Apache 2.0 (see [License](#license))

> **⚠ A domain managed on Cloudflare is REQUIRED for Tunnaude's supported setup.**
>
> Cloudflare Quick Tunnels (free `*.trycloudflare.com` URLs) get a **new random URL every time
> cloudflared restarts**. Claude stores your connector under one fixed URL, so every restart breaks
> the connection and you would have to delete and re-add the connector. (Quick Tunnels also lack SSE,
> but that does not affect Tunnaude, which answers in plain JSON.) `tunnaude.py serve` refuses to
> start on a `*.trycloudflare.com` URL, and `setup` asks you to type `yes` to this warning first.
>
> Buy or transfer a domain (about $10/year) to Cloudflare before starting:
> https://www.cloudflare.com/products/registrar/
>
> **There is no zero-cost path that Tunnaude supports today.** Free stable-URL services exist
> (Tailscale Funnel, ngrok's free dev domain), but Tunnaude has not been tested with them.

```
Claude (Anthropic cloud) ──HTTPS──▶ Cloudflare edge ──Named Tunnel──▶ cloudflared (your PC)
                                                                          │
                                                       http://127.0.0.1:8787  ◀── Tunnaude
                                                         ├─ /.well-known/*   OAuth discovery (RFC 9728 / 8414)
                                                         ├─ /register /authorize /login /token /revoke
                                                         ├─ /mcp             MCP tools (bearer-protected, plain JSON)
                                                         └─ /files/u|d/…     experimental native file transfer
                                                                          │
                                                                   your shared folder
```

## What works today, and what doesn't (checked 7 December 2026)

| Area | Status |
|---|---|
| Connector, OAuth sign-in (password + optional 2FA), all read/write tools | Built to Anthropic's connector docs and passing `selftest.py` against a local imitation of Claude's documented flow. **Not yet run against claude.ai itself**: pressing Connect after `selftest.py --remote --login` passes is the real test |
| File transfer on **claude.ai** | **Base64 fallback only, files ≤ 1 MiB.** claude.ai does not offer native file transfer to custom connectors |
| Native file transfer (`io.modelcontextprotocol/files`) | **Experimental, not ratified.** Implemented to Anthropic's beta docs; tested only against Tunnaude's own imitation of Claude, never against Claude itself |
| Anthropic MCP tunnels instead of Cloudflare | **Not available to personal accounts.** Research preview for Claude Enterprise, by request. Backend written, never run behind a real tunnel |

## Why Tunnaude does its own OAuth (Path A)

Cloudflare provides only reachability and TLS: **no Cloudflare Access application sits on the
hostname.** Claude is strict about the 401 + `WWW-Authenticate: resource_metadata` handshake, the
exact `resource` value, PKCE S256 and a 10-second token endpoint. A single process on a single hostname
lets Tunnaude control every one of those. There is a report on Anthropic's issue tracker
(`anthropics/claude-ai-mcp#410`) of claude.ai failing against Cloudflare Access Managed OAuth during
discovery.

## What's in the box

| File | Purpose |
|---|---|
| `tunnaude.py` | OAuth server, MCP tools, CLI (`setup`, `serve`, `check`, `set-password`, `totp`, `revoke-all`) |
| `tunnaude_core.py` | Config, crypto, SQLite store, file jail, logging (standard library only) |
| `transfer_backend.py` | `Base64Backend`, `NativeFTBackend` (experimental extension), `AutoBackend` (per-call choice) |
| `tunnel_backend.py` | `CloudflareNamedTunnel` (supported), `AnthropicMCPTunnel` (untested) |
| `flags.py` | Dated platform facts: `NATIVE_FT_AVAILABLE`, `ANTHROPIC_TUNNEL_AVAILABLE` (both `False`) |
| `verify.py` | One-screen status: active tunnel backend, transfer backend, any flag that is `True` |
| `selftest.py` | Local end-to-end test (≈120 checks) and `--remote` checks through Cloudflare |
| `sample/snake/` | Four tiny sprites, a runnable snake game and a per-file transfer check |
| `requirements.txt` | Pinned, tested set (MCP Python SDK 2.3.0) |
| `run.ps1` / `run.sh`, `service/`, `cloudflared/` | First run, autostart, tunnel config |
| `config.example.json` | Every setting with its default |
| `PROMPT.md` | What to paste into Claude once connected |
| `LICENSE`, `TRADEMARK.md` | Apache 2.0; the name "Tunnaude" is not licensed |
| `assets/` | The tuna logo (`logo.svg`) and the GitHub social-preview image (`social-preview.png`, 1280×640) |
| `site/` | Static website for tunnaude.com: no build step, no JavaScript ([site/README.md](site/README.md)) |
| `.gitignore` | Keeps `config.json` (password hash, 2FA secret) and `state/` (tokens) out of git |

**Tools Claude gets:** `list_directory`, `directory_tree`, `read_text_file`, `read_image`,
`get_file_info`, `search_files`, `search_text` and `get_file`. Unless the server is read-only, it also
gets `write_text_file`, `edit_text_file`, `create_directory`, `move_path` and `save_file`, plus
`delete_path` if you enable deletion (deleted items go to a recoverable trash). Write tools are marked
destructive, so Claude asks before using them unless you choose *Allow always*.

---

## Step 1: Install and configure (about 5 minutes)

Requirements: Python 3.10 or newer, and your domain already on Cloudflare (see the box above).

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1      # Windows
```
```sh
./run.sh                                                # Linux / macOS
```
The first run creates `.venv`, installs the pinned packages, and runs the **local self-test**, which
must end with `0 failed` (it uses a throw-away folder, not yours). It then starts `setup`:

1. **Domain warning**: type `yes` to continue.
2. **Folder to share**: use a dedicated folder. Claude can read everything inside it, and so can
   anything that talks Claude into it, such as a malicious document. Hidden files (`.name`) are never
   shared.
3. **Public URL**: your hostname on your own domain, e.g. `https://mcp.tunnaude.com`.
   `*.trycloudflare.com` is refused.
4. **Write access** (deletion is off by default), then a **generated password** to store in your
   password manager.
5. **Authenticator code** (recommended).

## Step 2: Create the Named Tunnel

1. Cloudflare dashboard → **Networking → Tunnels → Create a tunnel**, name it `tunnaude`.
2. Pick your OS and run the install command it shows (`cloudflared service install <TOKEN>`) in an
   **administrator** terminal. cloudflared then runs as a service and starts at boot.
3. Open the tunnel → **Routes → Add route → Published application**: subdomain `mcp`, your domain,
   Service URL **`http://127.0.0.1:8787`** (not `localhost`).

The command-line alternative is in `cloudflared/config.yml.example`. Then make sure that:
* **no Access application** and **no redirect rule** applies to the hostname;
* **Bot Fight Mode** isn't challenging Claude: if **Security → Events** shows challenges on the
  hostname, turn it off (Anthropic's servers aren't browsers).

Cloudflare Free/Pro plans reject request bodies over 100 MB; Tunnaude caps uploads at 95 MB.

## Step 3: Verify from outside

```sh
python verify.py                                                 # backends + flags, offline
python selftest.py --remote https://mcp.tunnaude.com             # discovery through Cloudflare
python selftest.py --remote https://mcp.tunnaude.com --login     # + real sign-in, one read-only call
```

## Step 4: Add the connector in Claude

1. **Customize → Connectors** → **+ Add** → **Add custom connector** → URL
   `https://mcp.tunnaude.com/mcp` → **Continue**.
2. Sign-in method **OAuth**, **Automatic registration (DCR)**. Leave any client ID or secret empty.
   → **Add** → **Connect**.
3. Claude's first request gets a `401`; that is how discovery starts. Your **Tunnaude sign-in page**
   then opens: check it says *Returns you to claude.ai*, enter your password and code, click **Allow**.
4. In a chat: **+ → Connectors → Tunnaude** on, then paste `PROMPT.md`.

## Step 5: Keep it running

Windows: `service\install-windows-task.ps1`. Linux: `service/tunnaude.service` (systemd, sandboxed).
macOS: `service/com.tunnaude.server.plist`. If the PC sleeps or is off, Claude can't reach the server.

---

## File transfer

`save_file` and `get_file` pick a backend **per call**, according to `native_file_transfer` in
`config.json`:

| Setting | Behaviour |
|---|---|
| `"auto"` (default) | Native when the call declares `io.modelcontextprotocol/files`, otherwise Base64 (≤ `max_inline_bytes`, 1 MiB). When native is declared, inline Base64 is refused, so native always has priority |
| `"on"` | Native only, for testing against a known-good client. Undeclared calls get an error naming the missing capability (code `-32021`, the code Anthropic's file-transfer docs use) |
| `"off"` | Base64 only. The extension isn't advertised and the `/files/…` endpoints aren't mounted |

**What this means in practice.** The native path is a speculative implementation of an experimental
extension. It follows the wire format in Anthropic's beta docs and the draft spec in the Model Context
Protocol GitHub organization (MCP revision 2026-07-28), and it does not conform to any *ratified* MCP
standard, because none exists yet. It is exercised by `selftest.py` (lines marked `PROV`) against
Tunnaude's own imitation of Claude only. It will require adaptation when a real MCP file-transfer spec
is published, and Anthropic warns of breaking changes. **Until then, claude.ai uses the Base64
fallback (< 1 MiB).** Anthropic's docs currently limit native transfers to connectors added from the
Connectors Directory with approved file hosts, which a personal custom connector is not.

Everyday work doesn't depend on transfers: text goes through `read_text_file` / `write_text_file` /
`edit_text_file`, and pictures through `read_image` (an image block for Claude's vision, not a file
transfer).

## Anthropic MCP tunnels (`tunnel_backend: "anthropic"`, untested)

As documented on 7 December 2026, Anthropic's MCP tunnels are a **research preview for Claude
Enterprise organizations, by request**. They need:
* a tunnel stack inside your network: cloudflared plus Anthropic's `mcp-proxy` container, on Docker or
  Kubernetes, with a CA certificate registered with Anthropic;
* an assigned hostname under `*.tunnel.anthropic.com`, which accepts connections only from Claude, so
  your browser can't open it;
* upstream servers on private IPv4 (RFC 1918) addresses: the proxy can't reach `127.0.0.1`;
* the connector added in **Organization settings → Connectors**, whose dialog has a **Tunnel OAuth
  configuration** option.

The backend adapts Tunnaude to those requirements:
* `bind_host` must be your LAN IPv4;
* `browser_url` (an address your browser can load) serves the sign-in page, while the token and
  registration endpoints stay on the tunnel hostname. This is the "split metadata" pattern from
  Anthropic's tunnel OAuth docs, so the Tunnel OAuth option can stay off;
* no Cloudflare client-IP header is trusted.

The self-test covers this with a simulated tunnel only.

## When these features land

Both seams are already in the code. Activation is one line in `flags.py`, then
`python verify.py && python selftest.py`:

| Event | One-line change | What it changes |
|---|---|---|
| claude.ai offers native file transfer to custom connectors | `NATIVE_FT_AVAILABLE = True` | Tunnaude stops telling Claude and you to expect Base64 on claude.ai. Behaviour needs no change: with `"auto"`, native activates per call as soon as Claude declares it. If the extension's wire format changed, update `NativeFTBackend` / `NativeEndpoints` in `transfer_backend.py` first |
| Anthropic MCP tunnels become available to your account | `ANTHROPIC_TUNNEL_AVAILABLE = True` | `tunnel_backend: "anthropic"` stops warning. Set `public_url` (tunnel hostname), `bind_host` (LAN IP) and `browser_url` in `config.json`; nothing else in the code changes |

## Security model

**Protections:**
* Password (scrypt) plus optional TOTP with replay protection.
* Lockout: 5 failures per IP per 15 minutes, and a global cap of 30 per hour.
* PKCE S256 is mandatory, and DCR accepts only Claude's callback URLs.
* Tokens: 1-hour access tokens stored as hashes. Refresh tokens rotate, and reusing an old one revokes
  the session. Replaying an authorization code revokes everything that code produced.
* File jail: symlinks, `..`, drive letters and hidden files are all blocked.
* The server listens on `127.0.0.1` only, with a Host-header guard against DNS rebinding.
* Single-use transfer URLs, kept out of the logs.
* `state/audit.log` records sign-ins and tool calls.

**Limits:**
* Cloudflare terminates TLS and can technically see the traffic, including the password you type, so
  keep 2FA on.
* Anyone can open the sign-in page. The global lockout means an attacker can block *new* sign-ins for
  up to an hour; already-connected sessions keep working, and restarting Tunnaude clears the lockout.
* Text inside your files can try to instruct Claude, so share only what you'd hand to an assistant.

### Advanced (verify first): allow only Anthropic's egress range

Anthropic's IP address page lists `160.79.104.0/21` as the range Claude's requests come from (checked
7 December 2026). There is one report on Anthropic's issue tracker of traffic not arriving even with
that range allowed, so **confirm the current range in Anthropic's docs and test Connect right after
enabling**. If it breaks, remove the rule. A Cloudflare WAF custom rule (Block) that leaves
`/authorize` and `/login` open to your own browser:
```
(http.host eq "mcp.tunnaude.com"
 and not ip.src in {160.79.104.0/21}
 and not http.request.uri.path in {"/authorize" "/login"})
```
Your own `selftest.py --remote` will be blocked by this rule unless you add your IP.

## Configuration and everyday commands

`config.json` is written by `setup`; every key is in `config.example.json`. Restart after editing.
The ones you're likely to touch: `read_only`, `allow_delete`, `native_file_transfer`
(`auto|on|off`), `max_inline_bytes`, `max_upload_bytes`, `tunnel_backend` (`cloudflare|anthropic`),
`browser_url`, and `allow_loopback_redirects` (for Claude Code).

```sh
python tunnaude.py check           # validate config, show backends, ping the local server
python tunnaude.py set-password    # new password (optionally sign everything out)
python tunnaude.py totp            # enable / rotate / disable 2FA
python tunnaude.py revoke-all      # kill switch: every Claude session signed out instantly
```

## Troubleshooting

| Symptom | Likely cause → fix |
|---|---|
| `serve` exits: *Quick Tunnel… refuses to start* | `public_url` is `*.trycloudflare.com`. Use a hostname on your own domain |
| Claude: *Couldn't reach the MCP server* | Tunnaude or cloudflared not running, a Bot Fight Mode / WAF challenge, or an Access app on the hostname. Run `selftest.py --remote` |
| Cloudflare 502 | Tunnaude isn't running, or the route points to `localhost` instead of `127.0.0.1:8787` |
| Sign-in page says *Unknown client* | `revoke-all` or a reset `state/`. Remove the connector in Claude and add it again |
| *Authorization with the MCP server failed* | Look in `state/audit.log` for `login_ok` then `tokens_issued`. If both are there, report it on `anthropics/claude-ai-mcp` with the `ofid_…` value from the error URL |
| 421 *Invalid Host header* | `public_url` doesn't match the routed hostname |
| Sign-in returns 429 | Lockout: wait 15 minutes (60 for the global limit), or restart Tunnaude |
| `get_file` says the file is too large | Base64 fallback limit (1 MiB). Expected on claude.ai today; copy the file by hand |

## License

Tunnaude is released under the Apache License 2.0. See [LICENSE](LICENSE). The name "Tunnaude" and
its logo are not covered by that license; see [TRADEMARK.md](TRADEMARK.md).
