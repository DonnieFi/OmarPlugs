<div align="center">

<img src="preview.png" width="900" alt="Lanarchy 1.0 Spatial Atlas: 4-tier cascading LAN hierarchy with external edge, core gateway, paired DNS, network infrastructure, and hosts">

# Lanarchy

**Know everything about your home LAN — hosts, local DNS, reverse-proxy routes, network gear, and external edge in one calm Omarchy bar instrument.**

[![Omarchy](https://img.shields.io/badge/Omarchy-4.6.1%2B-7aa2f7?style=flat-square)](https://omarchy.org)
[![Qt](https://img.shields.io/badge/Qt-6.12%2B%20QML-72e0a8?style=flat-square)](https://quickshell.org)
[![Version](https://img.shields.io/badge/version-1.0.0-7aa2f7?style=flat-square)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-a3be8c?style=flat-square)](LICENSE)

The screenshots are recorded Lanarchy views with anonymized host labels, DNS names, and example IP addresses.

Plugin ID: `donnie.homelab-mesh` · Install path: `~/.config/omarchy/plugins/donnie.homelab-mesh/`  
Repository: [DonnieFi/OmarPlugs](https://github.com/DonnieFi/OmarPlugs) · Architecture: [`docs/architecture.md`](docs/architecture.md) · Changelog: [`CHANGELOG.md`](CHANGELOG.md)

</div>

---

## Install

```bash
omarchy plugin add https://github.com/DonnieFi/OmarPlugs --enable
```

Works **immediately with zero configuration**: on first open, Lanarchy passively observes local interfaces, default routes, kernel neighbors, mDNS services, `/etc/hosts`, and system resolvers — strictly read-only, pure Python 3 stdlib, zero pip packages, zero bundled binaries.

---

## Three Views, One Shared Selection

Press `1`, `2`, `3` to move seamlessly between views — selecting a host or DNS resolver carries straight across every view. Press `?` anywhere for the full keyboard map.

### `1 Atlas` — Living Architectural Topology
- **Four-tier cascading hierarchy:**
  - `01 EDGE` — Independent external endpoints (Cloudflare Workers/Tunnels via `cf` CLI, Modal apps, Tailscale Funnel)
  - `02 CORE` — Gateway, **Paired Resolver Instrument** (`resolver-a ── agree · differ ── resolver-b`), and reverse proxy (`Caddy`, `Traefik`, `Nginx Proxy Manager`)
  - `03 NETWORK` — Dedicated tier for Ubiquiti/switch/AP/mesh infrastructure (`U6 Pro`, `USW`, `Lab AP`, etc.)
  - `04 HOSTS` — Named servers, NAS boxes, and workstations, plus an expandable **`Quiet devices`** drawer for IoT, cameras, phones, and randomized-MAC clients
- **60fps Living Architectural Trace:** Smooth cubic Bézier water streams flow only while the panel is open and visible (zero idle CPU when closed). Hover or click any node to trace its exact connected path (`External → Proxy → Network Gear → Host → DNS`) while unrelated nodes quietly recede.
- **Native 24-Theme Omarchy Colorization:** Adapts instantaneously to every Omarchy theme (dark, light, and monochrome) directly through `qs.Commons.Color`, with automated WCAG ≥ 4.5:1 contrast guarantees and shape-first status marks (`●` reachable, `○` observed, `◇` new arrival, `▲` drift/caution, `■` down).

### `2 Hosts & DNS` — Unified Ledger
<div align="center">
<img src="docs/screenshots/ledger-1.0.png" width="880" alt="Lanarchy 1.0 Unified Hosts and DNS Ledger with filters and anonymized host, IP and DNS information">
</div>

- Every host, its local DNS names, resolver agreement status, reverse-proxy routes, latency, and source provenance in one keyboard-navigable tabular view.
- Instant `/` search and live filter chips (`All`, `Attention`, `DNS drift`, `Proxied`, `External`, `Online`, `Offline`).
- Inline expandable **`HostInspectorCard`** and side-by-side **`DnsDiffCard`** (`resolver-a` vs `resolver-b` answers, wildcard indicator, RCODE, record provenance) with read-only shortcuts (`SSH`, `Copy IP`, `Copy DNS`, `Open HTTPS`, and opt-in `Wake` behind `Ui.ConfirmDialog`).

### `3 Sources` — Pluggable Read-Only Connectors
<div align="center">
<img src="docs/screenshots/sources-1.0.png" width="880" alt="Lanarchy 1.0 Sources view showing local network, local DNS, UniFi observations and external connector status">
</div>

- Live health, observation count, capabilities, latency, and safe redacted status for every configured connector.
- Built-in **Setup guide** with copy-paste commands for every supported read-only source.

### Native Light & Dark Theme Support
<div align="center">
<img src="docs/screenshots/atlas-1.0-light.png" width="880" alt="Lanarchy 1.0 Spatial Atlas rendered live on Catppuccin Latte light theme">
</div>

---

## Optional Read-Only Connectors

Lanarchy never embeds credentials in QML, snapshots, or configuration files, and never queries external cloud accounts (Cloudflare, Modal, Tailscale) on default startup. Every optional connector must be explicitly enabled in **`~/.local/state/lanarchy/sources.json`** (for external/overlay connectors, explicit `"enabled": true`); credentials live exclusively in owner-only **`0600`** secret files (verified with `O_NOFOLLOW` and mode checks) or native CLI auth sessions.

| Category | Supported Connectors | Auth / Secret Convention |
|---|---|---|
| **Discovery (default)** | Local interfaces, routes, ARP/NDP neighbors, mDNS, `/etc/hosts`, `resolvectl` | None (zero-config) |
| **DNS** | **Pi-hole v6**, **AdGuard Home**, **Technitium DNS**, pure-Python RFC 1035 prober | `0600` `~/.local/state/lanarchy/{pihole,adguard,technitium}-secrets.json` |
| **Reverse Proxy** | **Caddy** (admin JSON / unix socket / BatchMode SSH), **Traefik**, **Nginx Proxy Manager**, static | Loopback/SSH or `0600` `{traefik,npm}-secrets.json` |
| **Network** | **UniFi Integration API v1** (strictly GET-only, verified/pinned TLS) | `0600` `~/.local/state/lanarchy/unifi-secrets.json` |
| **External Edge** | **Cloudflare** (`cf` CLI — never deprecated `wrangler` — or v4 read-only API), **Modal**, **Tailscale** | `cf auth login` / `0600` `cloudflare-secrets.json` / `0600` `~/.modal.toml` / `tailscale status --json` |

### Example `~/.local/state/lanarchy/sources.json`

The addresses below are documentation placeholders. Replace them and the resolver IDs with your own values before use.

```json
{
  "pihole": [
    { "id": "resolver-a", "name": "resolver-a", "url": "https://192.0.2.7", "resolverIp": "192.0.2.7", "tofu": true },
    { "id": "resolver-b", "name": "resolver-b", "url": "https://192.0.2.11", "resolverIp": "192.0.2.11", "tofu": true }
  ],
  "caddy": [
    { "endpoint": "ssh://user@192.0.2.92", "proxyHostIp": "192.0.2.92" }
  ],
  "unifi": { "url": "https://192.0.2.1" },
  "cloudflare": { "enabled": true, "includeTunnels": true }
}
```

Create the private `0700` state directory and owner-only `0600` secret files (example for Pi-hole v6):

```bash
install -d -m 700 ~/.local/state/lanarchy
install -m 600 /dev/null ~/.local/state/lanarchy/pihole-secrets.json
printf '%s\n' '{"pihole:resolver-a":{"password":"<app-password>"},"pihole:resolver-b":{"password":"<app-password>"}}' > ~/.local/state/lanarchy/pihole-secrets.json
```

For Cloudflare Workers & Tunnels via the `cf` CLI:

```bash
cf auth login
```

---

## Scope & Security Guarantees

- **Strictly read-only LAN memory:** Zero DNS record edits, zero proxy config edits, zero UniFi VLAN/firewall/switch/radio writes, zero Home Assistant entity toggles or automations.
- **Pure Python 3 stdlib:** All collectors in `collectors/` use zero third-party packages, zero compiled binaries, and zero `shell=True`.
- **Fail-closed transport security:** Verified TLS with CA/SHA-256 pinning, credentialed HTTP clients refuse 3xx redirects (preventing token/header leakage and `https → http` downgrades), and recursive metadata redaction strips secrets before anything reaches `snapshot-v3.json` or QML.
- **Omarchy 4.6.1 / Qt 6.12 compliance:** `Ui.BarWidget` + lazy `Ui.KeyboardPanel`, `Commons.ShellIpc`, 100% `Text.PlainText`, zero unqualified `Color.*`, zero `Animation.Infinite` loops, zero symlinks, and strict zero-warning `qmllint` across all 33 QML files.

---

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `1` / `2` / `3` | Switch between **Atlas**, **Hosts & DNS**, and **Sources** |
| `/` | Focus search/filter bar |
| `j` / `k` or Arrows | Navigate hosts, nodes, or connectors |
| `Enter` / `Space` | Inspect selected node or expand row |
| `+` / `-` / `0` | Zoom Atlas in / out / Fit to viewport |
| `r` | Trigger manual refresh |
| `?` | Open keyboard shortcuts sheet |
| `Esc` | Clear active trace / close modal / close panel |

---

## Development & Verification

```bash
# Static Qt 6.12 / Omarchy 4.6.1 checks, i18n JSON, omarchy plugin validate, strict qmllint
bash scripts/validate.sh

# Full Python, JS, QML, 24-theme WCAG contrast, and offscreen Qt test suite (220 tests)
python3 -m unittest discover -s tests
```

See [`docs/architecture.md`](docs/architecture.md) and [`docs/contributing.md`](docs/contributing.md) for module boundaries and contribution guidelines.
