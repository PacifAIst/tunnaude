# tunnaude.com website

A static page for the project. No build step, no JavaScript, and nothing loaded from other hosts.

| File | Purpose |
|---|---|
| `index.html` | The page (CSS inline, logo inline) |
| `404.html` | Not-found page (Cloudflare Pages serves it automatically) |
| `logo.svg`, `favicon.svg` | The tuna logo (see `../TRADEMARK.md`: not covered by the Apache license) |
| `_headers` | Security headers for Cloudflare Pages (strict CSP: no scripts) |
| `robots.txt` | Allow indexing |

Preview locally:
```sh
python -m http.server 8000 --directory site      # then open http://127.0.0.1:8000
```

Hosting: Cloudflare Pages project `tunnaude` (Direct Upload, no Git integration: pushing to GitHub
does not redeploy), output directory `site`, no build command, custom domains `tunnaude.com` and
`www.tunnaude.com`. Deploy or redeploy after editing anything in `site/`:
```sh
npx wrangler pages deploy site --project-name tunnaude --branch main
```
`mcp.tunnaude.com` keeps pointing at the Tunnaude tunnel. The site and the MCP server never share a
hostname. HSTS in `_headers` omits `includeSubDomains` on purpose, so it can't affect the tunnel
hostname.
