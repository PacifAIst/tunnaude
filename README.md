### What if you could ask Claude WEB to work with a folder of files on your own computer, using a FREE account? With Tunnaude now you can 🐟

<p align="center">
  <img src="https://raw.githubusercontent.com/PacifAIst/tunnaude/main/assets/tunnaude_linkedin.png" alt="Tunnaude logo: a cheerful tuna blowing a bubble with a command prompt">
</p>

## Tunnaude (tunnel for Claude) - Check our [20-sec YouTube Reel](https://www.youtube.com/watch?v=OzxYhWwnhjU)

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
| Connector, OAuth sign-in (password + optional 2FA), all read/write tools | **Works on claude.ai (web), tested 7 December 2026.** Pressing Connect registered Claude automatically (DCR) and the password sign-in succeeded. Claude then used `directory_tree`, `read_image`, `read_text_file` and `write_text_file` to build the snake sample. That run had 2FA off. 2FA, token refresh and the other tools are so far covered only by `selftest.py`, against a local imitation of Claude |
| Claude plans | Anthropic's docs say every plan can add custom connectors, and the **Free plan allows one**, which is all Tunnaude needs. Directory connectors such as Google Drive don't use up that slot |
| File transfer on **claude.ai** | **Base64 fallback only, files ≤ 1 MiB.** claude.ai does not offer native file transfer to custom connectors |
| Native file transfer (`io.modelcontextprotocol/files`) | **Experimental, not ratified.** Implemented to Anthropic's beta docs; tested only against Tunnaude's own imitation of Claude, never against Claude itself |
| Anthropic MCP tunnels instead of Cloudflare | **Not available to personal accounts.** Research preview for Claude Enterprise, by request. Backend written, never run behind a real tunnel |

## Start here: first-time setup, step by step (about 30 minutes)

Each step says where it happens. The detailed instructions are in Steps 1–6 below.

| # | Where | What you do | You know it worked when |
|---|---|---|---|
| 0 | cloudflare.com | Register a domain at Cloudflare, or move an existing one there (about $10 a year) | The domain shows **Active** in the Cloudflare dashboard |
| 1 | Your PC | Download Tunnaude: `git clone https://github.com/PacifAIst/tunnaude`, or on GitHub click **Code → Download ZIP** and unzip it | You have a `tunnaude` folder containing `tunnaude.py` |
| 2 | Your PC | Run `run.ps1` (Windows) or `run.sh` (Linux/macOS) and answer the setup questions | The window ends with `Uvicorn running on http://127.0.0.1:8787`. **Leave it open: it is the server** |
| 3 | Cloudflare dashboard | Create a tunnel and route `mcp.your-domain.com` to `http://127.0.0.1:8787` | `https://mcp.your-domain.com/mcp` answers with **401 Unauthorized** (the browser may show a blank page). That is correct: nobody has signed in yet |
| 4 | Your PC | `python selftest.py --remote https://mcp.your-domain.com` | It ends with `0 failed` |
| 5 | claude.ai | Add a custom connector with URL `https://mcp.your-domain.com/mcp`, click **Connect**, enter your password | The connector shows as connected |
| 6 | claude.ai chat | Switch Tunnaude on in the chat and try the snake sample | Claude lists your folder, looks at the sprites and writes a game |

Mistakes beginners often make:
* **Saving the password in a text file** inside the Tunnaude folder or the shared folder. Claude can read the shared folder, and `git add -A` in the Tunnaude folder would publish the file. Use a password manager.
* **Closing the server window.** Claude then gets *Couldn't reach the MCP server*. Step 6 below makes Tunnaude start on its own.
* **Testing a hostname you just created.** Some DNS resolvers remember "this name doesn't exist" for up to 30 minutes, so a brand-new `mcp.your-domain.com` can fail on your PC while it already works for Claude. Wait, or check it with another resolver.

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
   shared. For a first test you can share the `sample/snake` folder inside Tunnaude (see Step 5).
3. **Public URL**: your hostname on your own domain, e.g. `https://mcp.your-domain.com`.
   `*.trycloudflare.com` is refused.
4. **Write access** (deletion is off by default), then a **generated password**. Put it in a password
   manager, **not** in a text file in the Tunnaude folder or the shared folder.
5. **Authenticator code** (recommended): scan it with an authenticator app. You can add or change it
   later with `python tunnaude.py totp`.

Setup then starts the server. The window ends with `Uvicorn running on http://127.0.0.1:8787`.
**Leave that window open**: Claude can only reach Tunnaude while it runs. Later, to start it again,
run `run.ps1` / `run.sh` once more (it skips setup), or see Step 6 to make it start by itself.

> **Which `python`?** Tunnaude's packages are installed in the `.venv` folder, not in your system
> Python. Every `python …` command in this README means the `.venv` one: on Windows type
> `.\.venv\Scripts\python.exe` instead of `python`, and on Linux/macOS `.venv/bin/python`. Run
> these commands from the Tunnaude folder, in a second terminal so the server keeps running.

## Step 2: Create the Named Tunnel

1. Cloudflare dashboard → **Networking → Tunnels → Create a tunnel**, name it `tunnaude`.
2. Pick your OS. Cloudflare shows how to install `cloudflared` (on Windows, a download link) and a
   command `cloudflared service install <TOKEN>`. Run that command in an **administrator** terminal
   (Windows: right-click PowerShell → *Run as administrator*). cloudflared then runs as a service and
   starts at boot. The tunnel shows as healthy in the dashboard within a minute.
3. Open the tunnel → **Routes → Add route → Published application**: subdomain `mcp`, your domain,
   Service URL **`http://127.0.0.1:8787`** (not `localhost`). Cloudflare creates the DNS record for
   `mcp.your-domain.com` itself.

The command-line alternative is in `cloudflared/config.yml.example`. Then make sure that:
* **no Access application** and **no redirect rule** applies to the hostname;
* **Bot Fight Mode** isn't challenging Claude: if **Security → Events** shows challenges on the
  hostname, turn it off (Anthropic's servers aren't browsers).

Cloudflare Free/Pro plans reject request bodies over 100 MB; Tunnaude caps uploads at 95 MB.

## Step 3: Verify from outside

```sh
python verify.py                                                 # backends + flags, offline
python selftest.py --remote https://mcp.your-domain.com          # discovery through Cloudflare
python selftest.py --remote https://mcp.your-domain.com --login  # + real sign-in, one read-only call
```
The `--remote` run must end with `0 failed` (13 checks). `--login` asks for your password (and code)
and signs its test session out again when it finishes. If the hostname doesn't resolve yet, see
"Testing a hostname you just created" in *Start here*.

## Step 4: Add the connector in Claude

1. Open your connectors page on claude.ai. Depending on your account it's **Customize → Connectors**
   or a **Plugins** page with a **Connectors** filter. Click **Add** (or **+ Add**) → **Add custom
   connector**.
2. URL `https://mcp.your-domain.com/mcp`, name `Tunnaude` → **Continue**.
3. Sign-in method **OAuth**. OAuth client **Automatic registration (DCR)**, which may be labelled
   *Register automatically*. Leave any client ID or secret empty → **Add** → **Connect**.
4. Claude's first request gets a `401`; that is how discovery starts. Your **Tunnaude sign-in page**
   then opens: check it says *Returns you to claude.ai*, enter your password (and code, if you turned
   2FA on), click **Allow**.
5. In a chat: **+ → Connectors** (or **Plugins**) → turn **Tunnaude** on. Optionally paste `PROMPT.md`,
   which tells Claude what Tunnaude is.

On the Free plan this uses your one custom connector. You can't edit the URL or the sign-in settings
afterwards: to change them, remove the connector and add it again. To see what happened, open
`state/audit.log`: a working connection shows `client_registered … name="Claude"`, `login_ok` and
`tokens_issued`, followed by one `tool` line per tool call.

## Step 5: Try it with the snake sample

1. Make the sample reachable. Either share `sample/snake` itself during setup, or copy the
   `sample/snake` folder into your shared folder.
2. In a chat with Tunnaude switched on, ask:
   *"Read the art files in art/, then generate a snake game that uses them. Save it as my_snake.py."*
   If you copied the folder, write `sample/snake/art/` and `sample/snake/my_snake.py` instead. Use
   a new file name, so the reference `snake.py` stays as it is.
3. Claude looks at the four sprites with `read_image`, writes the game with `write_text_file` (it
   asks first, unless you chose *Allow always*), and tells you how to run it.
4. Run it from the folder that contains `my_snake.py`: `python my_snake.py` (needs Tk 8.6, see
   [sample/snake/README.md](sample/snake/README.md)). Claude can't run programs on your computer,
   so this step is yours.

## Step 6: Keep it running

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
| *Could not resolve host* / the browser can't find `mcp.your-domain.com` right after you created it | Your DNS resolver cached "doesn't exist" from before the record existed (up to 30 minutes). Wait, run `ipconfig /flushdns` on Windows, or check with another resolver. Claude uses its own resolvers and is usually not affected |
| `ModuleNotFoundError: No module named 'mcp'` (or `uvicorn`, `starlette`) | You ran the system `python`. Use the `.venv` one: `.\.venv\Scripts\python.exe` on Windows, `.venv/bin/python` on Linux/macOS |
| Sign-in page says *Unknown client* | `revoke-all` or a reset `state/`. Remove the connector in Claude and add it again |
| *Authorization with the MCP server failed* | Look in `state/audit.log` for `login_ok` then `tokens_issued`. If both are there, report it on `anthropics/claude-ai-mcp` with the `ofid_…` value from the error URL |
| 421 *Invalid Host header* | `public_url` doesn't match the routed hostname |
| Sign-in returns 429 | Lockout: wait 15 minutes (60 for the global limit), or restart Tunnaude |
| `get_file` says the file is too large | Base64 fallback limit (1 MiB). Expected on claude.ai today; copy the file by hand |

## License

Tunnaude is released under the Apache License 2.0. See [LICENSE](LICENSE). The name "Tunnaude" and
its logo are not covered by that license; see [TRADEMARK.md](TRADEMARK.md).
---

<p align="center">Made with ❤️ for the Local AI Community by PacifAIst </br> <a href="https://whydonate.com/en/fundraising/support-100-free-open-source-github-repositories/">
  <img src="assets/button.png" alt="Donate" height="84">
</a> </p>
