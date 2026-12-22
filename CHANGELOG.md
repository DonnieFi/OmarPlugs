# Changelog

All notable changes to Lanarchy (`donnie.homelab-mesh`) are documented here.
The version in `manifest.json` is the single source of truth.

## 1.0.0 — 2026-12-21

Ground-up rewrite of Lanarchy (`donnie.homelab-mesh`) for **Omarchy 4.6.1** / **Qt 6.12.1**.

- **Architecture & Shell Foundation:** Modular `Ui.BarWidget` (`LanarchyWidget.qml`) and `LanarchyPanel.qml` replacing the legacy 5,136-line `Panel.qml`. Zero unqualified `Color.*`, 100% `Text.PlainText`, strict `qmllint` zero warnings across all 30 QML files, zero infinite animations, and live 24-theme WCAG compliance (dark + light themes).
- **Spatial Atlas (`1 Atlas`):** Deterministic four-band tectonic layout (`atlas/Layout.js`), single-`Shape` orthogonal hairline routing (`atlas/Routing.js`), Paired Resolver Instrument (`resolver-a ── agree · differ ── resolver-b`), Living Architectural Trace, zoom/fit controls, and persistent Inspector Rail.
- **Unified Hosts & DNS Ledger (`2 Hosts & DNS`):** Fixed-column tabular rows, live filter bar (`All`, `Attention`, `DNS Drift`, `Proxied`, `External`, `Online`, `Offline`), inline expandable `HostInspectorCard` & `DnsDiffCard`, separate `ExternalEndpointsSection`, collapsed IoT/unclassified drawer, and confirmation-gated optional Wake (`Ui.ConfirmDialog`).
- **Sources & First-Minute Onboarding (`3 Sources`):** Read-only connector rows, quiet `OnboardingCard`, `SetupGuideSheet` referencing `0600` credential files and `cf` CLI (never deprecated `wrangler`), clean `inventory.default.json` without placeholder localhost Caddy entries, and unified `collectors/__init__.py` public exports.
- **Pluggable Read-Only Collectors (Pure Python 3 stdlib):**
  - Identity & zero-config passive discovery emitting canonical Snapshot v3 (`snapshot-v3.json`).
  - DNS providers: Pi-hole v6, AdGuard Home, Technitium + pure-Python RFC 1035 wire prober & effective-resolution diff engine (`dns_health.py`).
  - Proxy, Network & External providers: Caddy, Traefik (negation/unsupported-matcher aware), Nginx Proxy Manager, UniFi Integration v1 (GET-only, pinned TLS, pagination truncation tracking), Cloudflare (`cf` CLI), Modal (`0600` `~/.modal.toml`), and Tailscale overlay.
  - Incident engine with hysteresis, confirmed recovery, outage suppression, and cadence-aware 24h history (`incidents.py`, `history_v3.py`).
- **Security Hardening:** Zero `shell=True`, redirect refusal on credentialed read-only HTTP clients (prevents header/token leaks and `https→http` downgrades), recursive metadata redaction, fail-closed TLS/TOFU pinning, and `0600` symlink-safe secret reads.
- **Polish & Accessibility:** Focus-trapped `?` `KeymapSheet` modal (guarded from active text inputs), quiet `◇` new-arrival status shape, honest DNS previous → current drift formatting, cross-view shared selection (`1`/`2`/`3`), and transparent/horizontal/vertical bar integration.

## 0.4.3 — 2026-09-20

- curl health and speedtest probes verify TLS (`-s`, not `-sk`) and refuse non-HTTP(S) URLs
- Inventory saves go over stdin to `inventory_cli.py write -` (no `/tmp`, no JSON in argv); stdin/file writes capped at 2 MiB
- `check_http` is scheme-locked to http(s) and reads at most 64 KiB

## 0.4.2 — 2026-09-20

- Authenticated UniFi HTTPS always verifies TLS (inventory `verify: false` is ignored)
- Trust is a user CA (`settings.unifi.ca` / `UNIFI_CA` / `unifi-ca.pem`), an explicit SHA-256 pin, or TOFU pin in `unifi-tls.json`; pin mismatch fails closed
- Credentials are refused over plain HTTP

## 0.4.1 — 2026-09-19

- State dir created/tightened to mode `0700`; UniFi secrets must be a regular owner-only `0600` file (symlink / group-other bits refused)
- UniFi HTTP responses capped at 2 MiB so a hostile endpoint cannot fill the collector
- README UniFi install uses `install -d -m 700` / `install -m 600`
- Root `AGENTS.md` / `CLAUDE.md` removed from the published tree (contributor guide is `docs/contributing.md`)

## 0.4.0 — 2026-09-18

- Runtime state under `$XDG_STATE_HOME/lanarchy` (no more plugin-tree hot-reload storm); shipped starter is `inventory.default.json`
- Collector gate: home-network discover, battery/panel-closed backoff (`gate_lib`)
- Naming / OS badges / new-device arrivals; quieter history events; sparkline batch; discovered-machine telemetry
- Panel map: left-to-right lanes, honest measured traffic, health/mute agreement, in-place rename/remove
- Starter `this-box` enables local telemetry so Flow has real rates on first install
- README / architecture / marketplace `preview.png` refreshed for the 0.4.0 panel (map · list · setup)

## 0.3.13 — 2026-09-17

- Map edges: bottom→top Visio ports, elbows in gutters (no lines through card centres)
- Flow march on every edge with stagger; busy links full pace, quiet/no-rate at 1/10

## 0.3.12 — 2026-09-17

- Resolve plugin dir from install location (marketplace `donnie.homelab-mesh`), not a hardcoded `homelab-mesh` path
- Ship a localhost starter `inventory.json` (lab mesh moved out of the default)
- Refresh marketplace preview and README screenshots

## 0.3.11 — 2026-09-17

- Visio-style orthogonal edges attach to card borders (not through centers)
- **FLOW** / **STATIC** toggle (`a`) for animated traffic; animation actually moves again

## 0.3.10 — 2026-09-17

- Calm traffic: one shared slow pulse, modest width from real link rates only (no aggregate bleed / yellow overlays)

## 0.3.9 — 2026-09-17

- Drop LAN / PROXIES / ALL (ISSUES) toggles — leftovers and demoted cards always show in List; map shows everything except Move-to-LAN demotions

## 0.3.8 — 2026-09-17

- Map traffic as a slow Minard-style march: width from volume, soft under-glow, long pulse (not frantic dashes)

## 0.3.7 — 2026-09-17

- **Move to LAN** demotes a map card into the LAN bucket (cluster + List → LAN); **Show** brings it back
- Removed the separate HIDDEN drawer — LAN is the only hide/show bucket

## 0.3.6 — 2026-09-17

- Map edges hub on the **reverse proxy** (Caddy), not the UniFi router; WAN lines still cross the router bar
- Card colour = status only (fill + rim match) — drop orange “hot RTT” wash that fought green borders
- Hub card labelled `reverse proxy`; no extra dns role needed for overlays

## 0.3.5 — 2026-09-17

- ISSUES off always persists: inventory writes send `settings` even when empty (no stale `mapQuietUp` merge)
- Map hub placement: gateway on the router bar without also drawing Caddy as a left gateway

## 0.3.4 — 2026-09-17

- **HIDDEN** drawer: restore cards one-by-one or Show all (replaces unhide-all chip)
- Stronger map card fill vs border (status wash vs hard rim)
- Zone labels coloured (INTERNAL green / EXTERNAL accent)
- Degraded (yellow) only when a member is actually **down** — up+unknown stays green

## 0.3.3 — 2026-09-17

- Map proportions: ~2⁄3 INTERNAL · router bar · ~1⁄3 EXTERNAL
- Per-service **Hide on map** (`mapHidden`, still probed)
- **ISSUES** quiet mode: auto-hide healthy LAN services on the map while tracking continues (`q`)

## 0.3.2 — 2026-09-17

- Map: three columns — INTERNAL | ROUTER bar | EXTERNAL
- Router bar (gateway) shows live aggregate LAN ↓/↑ traffic; edges bend through it
- External/cloud boxes with `httpReachable` for 401/404 edges
- Packaging: plugin root is the git repo root (marketplace `omarchy plugin add` layout)

## 0.3.1 — 2026-09-17

- Stop grey↔LIVE flicker: keep applying snapshot while the panel is closed (bar chip)
- Don't flash PROBING on refresh when glance data already exists
- Wider STALE window; boot daemon without opening the panel; ignore flock exit-0 restarts

## 0.3.0 — 2026-09-16

- Theme-aware map/list status colours from Omarchy `colors.toml`
- Stronger borders on map cards, pills, and setup rows
- Scrollable Setup / form
- **Search network** (Find hosts): UniFi wired machines + mDNS + ARP
- UniFi OS `macAddress` / `ipAddress` projection; machine vs IoT noise filter
- Reverse-proxy hosts no longer steal the Caddy box MAC in history
- README rewritten to match Omarchy plugin develop guide + Pulse-style docs
- Panel-only screenshots under `docs/screenshots/`

## 0.2.0 — 2026-09-16

- P0–P3 stack: inventory write safety, discover, sparklines, speedtest, talkers, bar health ramp, unknown-neighbor notify
- UniFi collector + castle-socket bar mark

## 0.1.0

- Initial Homelab Mesh / Lanarchy glance panel
