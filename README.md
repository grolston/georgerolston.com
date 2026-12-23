# georgerolston.com

Personal landing page for George Rolston, served by GitHub Pages at
<https://www.georgerolston.com> from the `master` branch (see `CNAME`).

The site is static, with no build step. Edit the files and push to `master` to deploy.

- `index.html` is the landing page: markup, styles, icons, and the script that paints the backdrop, all in one file.
- `tools/` is a set of browser-only utilities, linked from the landing page as "Utilities & Tools".

## Utilities & Tools

Each tool is a plain HTML page under `tools/<name>/` that loads the shared stylesheet and helpers from `tools/assets/`
plus its own script (`tools/assets/<name>.js`). There is no backend: the network tools call public, keyless APIs straight
from the visitor's browser, and each page lists the services it contacts and its limitations.

| Tool | Path | Data sources |
| --- | --- | --- |
| IP Lookup | `tools/ip-lookup/` | ipify, ipquery.io, IPLocate, Shodan InternetDB, rdap.org, DNS blocklists and the Tor exit list over DNS-over-HTTPS, X4BNet VPN ranges |
| WHOIS via RDAP | `tools/whois-rdap/` | rdap.org |
| Reverse DNS | `tools/reverse-dns/` | DNS-over-HTTPS (Cloudflare, Google, Control D) |
| DNSSEC Check | `tools/dnssec-check/` | DNS-over-HTTPS (Google, Cloudflare, Control D, DNS.SB) |
| Resolver Comparison | `tools/resolver-compare/` | DNS-over-HTTPS (Google, Cloudflare, DNS.SB, Control D, AliDNS) |
| Password Generator | `tools/password-generator/` | none (`crypto.getRandomValues`) |
| Linter & Formatter | `tools/formatter/` | none (JSON built in, YAML via the vendored `yaml` library) |

Only services that send CORS headers can be used, because the requests come from the browser. `tools/assets/tools.js`
holds the shared DNS-over-HTTPS client (JSON and RFC 8484 wire format) and the list of resolvers.

## Credits

- Brand icons: [Font Awesome Free](https://fontawesome.com) (CC BY 4.0), inlined as SVG.
- Fonts: Playfair Display, Lora, Space Grotesk and JetBrains Mono (SIL Open Font License), via Google Fonts.
- YAML parsing: [yaml](https://github.com/eemeli/yaml) 2.6.1 (ISC), vendored at `tools/vendor/yaml.mjs`.
