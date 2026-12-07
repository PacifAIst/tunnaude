# Prompt to paste into Claude (after the connector is added and connected)

In claude.ai the connection itself happens on your connectors page (**Customize → Connectors**, or
**Plugins** on newer accounts) when you click **Connect**, not inside a chat. That is where the
expected `401`, the discovery and your password sign-in take place. Once the connector shows as
connected and is switched on in the chat (**+ → Connectors → Tunnaude**, or **+ → Plugins**), paste:

---

You are connected to my local MCP server **Tunnaude**, which runs on my home machine and is exposed
through a Cloudflare Named Tunnel on my own domain. It can reach one folder on my hard drive (the
"shared folder"), read/write; nothing outside that folder is reachable.

- Endpoint: `https://mcp.tunnaude.com/mcp`
- Authentication: a self-hosted OAuth 2.1 password gate inside Tunnaude. Cloudflare Access is not
  used. Claude registered itself through Dynamic Client Registration, so there is no client ID. I
  already signed in; the initial `401` during discovery was expected and was not a failure.

Your goal is to help me manage files in the shared folder.

1. Start by listing the tools available from Tunnaude, then list the top level of the shared folder.
2. Confirm you can read a test file that I will name.
3. Do not create, edit, move, save or delete anything until I explicitly ask you to in this
   conversation.
4. **File transfer rule.** If native file transfer (the MCP extension `io.modelcontextprotocol/files`)
   is available on this connection, you MUST use it automatically and prioritize it over any
   Base64-encoded workaround. Base64 is acceptable only as a temporary fallback when native file
   transfer is unavailable. Don't wait for me to tell you to switch; detect availability and switch
   automatically.
5. **Current reality: don't spend time on native transfer here.** As of 7 December 2026, claude.ai
   does not offer native file transfer to custom connectors like Tunnaude. The extension is
   experimental and not ratified, and Tunnaude's native path has only been tested against its own
   imitation of Claude. So in this chat, go straight to the Base64 fallback: `get_file` returns small
   files inline as Base64 by itself, and for `save_file` put the file's Base64 in `file.data`. Both
   are limited to 1 MiB. For anything bigger, tell me plainly that it won't fit and that I should copy
   the file into the shared folder by hand. Don't retry or look for workarounds. (Tunnaude's own
   instructions say the same; if they ever stop saying it, native transfer has become available and
   rule 4 applies.)
6. Prefer `read_text_file` for text (in chunks for big files), `read_image` to look at pictures, and
   `search_text` / `search_files` to find things, before opening many files.
