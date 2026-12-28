<img src="assets/logo.svg" width="64" height="64" alt="HTTPSense">

# HTTPSense

Minimal HTTP/HTTPS reverse proxy and auto-discovery hub for PS5 built with Mongoose (`7.24`).

## Why HTTPSense?
On a jailbroken PS5, every web-enabled payload (such as Payload Manager, Dump Forge, GarlicMgr, or Web File Manager) embeds its own standalone HTTP server listening on a different TCP port—typically with no unified index, no HTTPS, no authentication, and no way to look up open ports from OrbisOS userland.

**HTTPSense** solves this with a single lightweight, single-threaded C payload (~375 KB `.elf`) on port `443` (with `8443` fallback) that:
- automatically discovers active HTML payloads on the console,
- exposes them under clean `/<slug>/` subpaths with a sleek PS5-browser-friendly Hub, and
- adds built-in TLS 1.3 (auto-generated self-signed ECDSA P-256 certificate with SAN) and optional authentication.

## Screenshots

### Payload Hub
![HTTPSense Payload Hub](screenshots/hub.png)

### Edit Mode
![HTTPSense Edit Mode](screenshots/edit.png)

### Login Page (Optional)
![HTTPSense Login](screenshots/login.png)

## Features
- **Automatic Payload Discovery**: on startup and on **Refresh** (`/rescan`), scans `127.0.0.1` TCP ports, sends `GET /`, keeps only services returning HTML (`text/html`), inherits `<title>` and `<link rel="icon">` / `/favicon.ico`, and saves them to `/data/httpsense/autodiscovery.conf`. Opening `/` also triggers a non-blocking background `/api/quickscan` over previously discovered and common PS5 web ports.
- **Alphabetical Hub & Layered Configuration**: routes are sorted alphabetically and built by layering `/data/httpsense/overrides.conf` on top of `/data/httpsense/autodiscovery.conf`, so edits survive every refresh.
- **Self-filtering & Self-logs (`/httpsense/`)**: automatically excludes itself from the payload list. Opening `/httpsense/` shows the live **Proxy & Autodiscovery Log** (including accepted and discarded ports) and **Access Log**.
- **Subpath routing + absolute-path fallback**: exposes payloads under `/<slug>/`, using `Referer` and `hs_target` cookie fallback so backend web UIs calling `/api/...` or `/assets/...` work without HTML/JS rewriting.
- **Direct port forwarding (`/proxy/<port>/`)**: forwards any `/proxy/<port>/...` path directly to that TCP port on the console (even if not discovered or listed), with `Referer` and `hs_target` cookie fallback.
- **Edit Mode (`/?edit=1`)**: toggle **Edit** in the Hub to add custom URLs (with optional title and icon URL, auto-discovered if omitted), edit title/slug/icon of any discovered or manual entry, **Hide / Show** entries, or open a payload's raw port directly in a new tab.
- **Icon caching (`/icon/<slug>`)**: fetches and caches each payload's icon in memory, with an inline SVG fallback.
- **Optional authentication (`/login`, disabled by default)**: configured via `/data/httpsense/auth.conf` or `HTTPSENSE_PASS`.
- **Automatic HTTPS (TLS 1.3 built-in)**: listens on port `443` (automatically falling back to `8443` if unavailable). Loads `/data/httpsense/cert.pem` and `key.pem`, or generates a self-signed ECDSA P-256 certificate with X.509 `SubjectAlternativeName` (LAN IP, reverse DNS if available, `localhost`, `127.0.0.1`). Use `-n` or `HTTPSENSE_NO_TLS=1` for plain HTTP.

## Configuration (`/data/httpsense/`)
- **`autodiscovery.conf`**: managed automatically (`name|host|port|base_path|title|icon_path|manual|hidden`).
- **`auth.conf`** (optional):
  ```ini
  user=admin
  pass=changeme
  ```
- **`cert.pem` & `key.pem`** (optional ECDSA P-256): auto-generated if missing.

## CLI Flags & Environment Variables
- `-l <url>` / `HTTPSENSE_LISTEN`: listen URL (default `http://0.0.0.0:443`, fallback `8443`; with `-n` / `HTTPSENSE_NO_TLS=1`, default `http://0.0.0.0:80`, fallback `8080`)
- `-d <dir>`: data directory (default `/data/httpsense`)
- `-c <path>`: autodiscovery file path
- `-a <path>`: auth config path
- `-C <path>` / `-K <path>`: TLS certificate and key paths
- `-n` / `HTTPSENSE_NO_TLS=1`: disable HTTPS and serve plain HTTP
- `HTTPSENSE_SCAN_RANGE`: port scan range (default `1024-10000`)

## Build & Deploy
```bash
make host          # Linux test binary (httpsense-host)
make docker-image  # Build ps5-payload-sdk Docker image (once)
make docker-build  # Build httpsense.elf for PS5
make deploy PS5_HOST=192.168.1.140
```

## License
`HTTPSense` is licensed under the **GNU General Public License v2.0 only (`GPL-2.0-only`)** — see [LICENSE](LICENSE).

- Built with [Mongoose](https://github.com/cesanta/mongoose) (`GPL-2.0-only` or commercial).
- Cross-compiled for PS5 using [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk).
