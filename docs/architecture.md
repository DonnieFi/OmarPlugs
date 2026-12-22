# Lanarchy 1.0 Architecture

Lanarchy (`donnie.homelab-mesh`) is a read-only Omarchy 4.6.1 / Qt 6.12 bar widget and spatial LAN atlas built around two hard architectural walls:

1. **Zero UI side-effects:** The QML shell never probes the network directly, never parses `colors.toml`, never stores credentials, and never mutates router/DNS/proxy state.
2. **Pure Python 3 stdlib collector daemon:** Every collector runs strictly out-of-process, emits a validated **Snapshot v3** JSON document atomically to `$XDG_STATE_HOME/lanarchy/snapshot-v3.json`, and isolates every provider fault and timeout.

---

## Directory Structure

```text
LanarchyWidget.qml          Ui.BarWidget root, ShellIpc, daemon supervision, bar readout
LanarchyPanel.qml           Lazy Ui.KeyboardPanel host, header strips, view stack, confirm/keymap modals
LanarchyIcon.qml            Vector castle mark

atlas/
  AtlasView.qml             Spatial Atlas canvas, zoom/Fit, 60fps FrameAnimation water flow, Inspector Rail
  AtlasBackdrop.qml         Omarchy-themed drafting table Canvas (focal pool, crosshair grid, Zen rings, tier guides)
  AtlasNode.qml             Tectonic node card with frosted surface & semantic accent edge
  AtlasLegend.qml           Bottom shape + color + trace legend strip
  ResolverInstrument.qml    Paired resolver verdict formatter (e.g. "resolver-a ── agree · differ ── resolver-b")
  Layout.js                 Deterministic 5-tier layout (Edge, Core, Network Gear, Hosts, Quiet)
  Routing.js                Cubic Bezier water-flow routing, parametric B(t) sampling, Living Trace graph walk

ledger/
  LedgerView.qml            Unified Hosts, DNS & Proxy tabular ledger + collapsed IoT drawer
  LedgerFilters.qml         Live filter chips & search integration
  LedgerRow.qml             Fixed-column keyboard-navigable host row
  ExternalEndpointsSection.qml  Isolated read-only external edge endpoints section

inspector/
  HostInspectorCard.qml     Canonical host identity, IPs, DNS records, proxy routes, sparkline, actions + ConfirmDialog Wake
  DnsDiffCard.qml           Side-by-side paired resolver comparison card
  ResolverInspectorCard.qml Dedicated DNS Resolvers inspector with setup & copy actions
  DetailLine.qml            Compact key/value line helper
  Details.js                Pure label/WoL/route formatting helpers

sources/
  SourcesView.qml           Connector health list, onboarding visibility, setup sheet overlay
  SourceRow.qml             Expandable connector row with safe redacted error codes
  OnboardingCard.qml        Quiet first-minute zero-config card
  SetupGuideSheet.qml       Copy-paste sources.json & 0600 secret-file reference (never recommends wrangler)
  SourcesModel.js           Pure connector normalization & safe error redaction

ui/
  Theme.qml                 Live adapter over qs.Commons.Color + qs.Commons.Style
  Contrast.js               WCAG 2.1 contrast solver (>= 4.5:1 text/marks across all 24 Omarchy themes)
  StatusMark.qml            Shape-first semantic indicators (● ○ ◇ ▲ ■)
  AppNavigation.qml         Top wordmark, 1/2/3 destination tabs, refresh control
  SummaryStrip.qml          Host/record/route/attention counts & freshness readout
  ResolverStrip.qml         Interactive per-resolver header chips & comparison verdict
  HistoryChart.qml          24h latency sparkline renderer
  KeymapSheet.qml           Focus-trapped '?' modal shortcut guide
  EmptyState.qml            Calm waiting/empty/stale state card
  LanarchyReadout.qml       Bar icon & readout text modes (hosts/attention/dns/minimal)
  LanarchyMenu.qml          Bar context menu

model/
  SnapshotStore.qml         Atomic snapshot-v3.json reader + O(1) lookup indices
  CollectorBridge.qml       Gated refresh, daemon lifecycle supervision, clipboard/SSH/HTTPS helpers
  NavigationState.qml       Shared cross-view selection (selectedHostId, selectedDiffId, activeView)
  Normalize.js              Snapshot v3 (and legacy v2 fallback) normalizer
  Search.js                 Unified host/IP/DNS/route search and filter classifier
  Format.js                 Tabular RTT, age, and DNS previous -> current drift formatters

collectors/
  providers.py              Canonical BaseProvider, DnsProvider, ProxyProvider, NetworkProvider, ExternalProvider & Observation dataclasses
  identity.py               Multi-source host identity reconciliation (MAC/IP/mDNS/vendor/randomized-MAC isolation)
  local_net.py              Zero-config passive LocalNetworkProvider & LocalDnsProvider
  pihole_v6.py              Pi-hole v6 read-only API provider (SID lifecycle, fail-closed TLS/TOFU)
  adguard.py                AdGuard Home read-only DNS/DHCP provider
  technitium.py             Technitium DNS read-only zone/DHCP provider
  dns_health.py             Pure-Python RFC 1035 wire prober & effective-resolution cross-resolver diff engine
  caddy.py                  Caddy admin JSON / unix socket / BatchMode SSH route parser
  traefik.py                Traefik router/service parser (boolean & negation-aware)
  npm.py                    Nginx Proxy Manager & StaticProxyProvider parsers
  unifi_v1.py               UniFi Integration API v1 (strictly GET-only, pinned TLS, pagination tracking)
  external.py               Cloudflare (cf CLI / v4 API), Modal (0600 ~/.modal.toml), Tailscale overlay providers
  incidents.py              Hysteresis incident engine with confirmed recovery & outage suppression
  history_v3.py             Cadence-aware 24h latency/availability ring buffer
  config.py                 Non-secret sources.json loader + safe auto-detection
  snapshot.py               Snapshot v3 graph builder, invariant validator, and atomic writer
```

---

## Data Flow

```text
  sources.json (non-secret)  +  0600 *-secrets.json / CLI auth
                     │
                     ▼
        daemon.py (gated by gate_lib.py)
                     │
                     ▼
      collectors.config.build_configured_registry()
       ├── LocalNetworkProvider + LocalDnsProvider
       ├── DnsProvider[]      (Pi-hole v6 / AdGuard / Technitium)
       ├── ProxyProvider[]    (Caddy / Traefik / NPM / Static)
       ├── NetworkProvider[]  (UniFi Integration v1 — GET-only)
       └── ExternalProvider[] (Cloudflare cf CLI / Modal / Tailscale)
                     │
                     ▼
     collectors.identity + collectors.dns_health + collectors.snapshot
       • Canonical host reconciliation & randomized-MAC isolation
       • Effective DNS resolution & cross-resolver drift detection
       • Strict graph validation (validate_snapshot_v3)
                     │
                     ▼  (atomic write, mode 0600 in 0700 state dir)
      $XDG_STATE_HOME/lanarchy/snapshot-v3.json
                     │
                     ▼  (FileView watch)
     model/SnapshotStore.qml ──▶ 1 Atlas / 2 Hosts & DNS / 3 Sources
```

---

## Security & Performance Invariants

- **Zero background UI work when closed:** `LanarchyPanel.qml` uses lazy `Ui.KeyboardPanel.content`, `AtlasView`'s `FrameAnimation` runs strictly when `visible && panelOpen && !empty`, and `SnapshotStore`'s freshness timer stops whenever the panel closes.
- **Zero secret persistence in QML or snapshots:** Secret files require regular non-symlink owner-only `0600` permissions; credential-bearing HTTP clients install a custom `HTTPRedirectHandler` that refuses 3xx redirects; errors map to allowlisted codes; metadata redaction is recursive.
- **Validation pipeline (`scripts/validate.sh`):**
  1. Static Qt 6.12 / Omarchy 4.6.1 checks (zero unqualified `Color.*`, zero bare `qs` imports, zero `colors.toml` parsers, zero `Animation.Infinite`, 100% `Text.PlainText`, zero symlinks).
  2. `i18n/*.json` schema validation.
  3. `omarchy plugin validate .`.
  4. Single-pass strict `qmllint` with zero warnings across every QML file.
