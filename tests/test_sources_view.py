"""Tests for Phase 8 Sources view, onboarding, clean defaults, and collector exports."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
FIXTURE = ROOT / "fixtures/snapshot_v3_demo.json"
SOURCES = ROOT / "sources"
UI = Path("/usr/share/omarchy/shell/Ui")
RUNNER = Path("/usr/lib/qt6/bin/qmltestrunner")

from inventory_lib import load_inventory, normalize_inventory


def _run_js(script: str) -> dict:
    runtime = shutil.which("qjs") or shutil.which("node")
    if not runtime:
        raise unittest.SkipTest("Neither qjs nor node available to run JS unit tests")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "driver.js"
        path.write_text(script, encoding="utf-8")
        proc = subprocess.run([runtime, str(path)], capture_output=True, text=True)
        if proc.returncode:
            raise AssertionError(proc.stderr)
    return json.loads(proc.stdout.strip())


def _load_js(rel_path: str) -> str:
    src = (ROOT / rel_path).read_text(encoding="utf-8")
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith(".pragma"))


def _print_result_js() -> str:
    return (
        'if (typeof console !== "undefined") console.log(JSON.stringify(result)); '
        'else print(JSON.stringify(result));\n'
    )


def _snapshot(coverage: list[dict], *, hosts=None, records=None, routes=None,
              resolvers=None, external_endpoints=None) -> dict:
    return {
        "schemaVersion": 3,
        "meta": {
            "schemaVersion": 3,
            "revision": 7,
            "collectedAt": "2026-12-21T15:00:00Z",
            "durationMs": 42,
            "cadenceSec": 30,
            "networkScope": {
                "name": "lan",
                "gatewayIp": "192.168.1.1",
                "gatewayHostId": "",
                "localHostId": "",
                "localHostname": "kiritsuke",
                "searchDomains": ["lan"],
                "subnets": ["192.168.1.0/24"],
            },
        },
        "coverage": coverage,
        "hosts": hosts or [],
        "interfaces": [],
        "addresses": [],
        "resolvers": resolvers or [],
        "records": records or [],
        "dnsDiffs": [],
        "routes": routes or [],
        "edges": [],
        "incidents": [],
        "history": {"windowHours": 24, "rttSeries": {}, "byteRateSeries": {}},
        "externalEndpoints": external_endpoints or [],
        "summary": {
            "hostsTotal": len(hosts or []),
            "hostsOnline": 0,
            "hostsSeenRecently": 0,
            "hostsUnknown": 0,
            "hostsOffline": 0,
            "hostsAttention": 0,
            "dnsRecordsTotal": len(records or []),
            "dnsDiffCount": 0,
            "routesTotal": len(routes or []),
            "externalEndpointsTotal": len(external_endpoints or []),
            "incidentsCount": 0,
            "resolversHealthy": len(resolvers or []),
            "resolversTotal": len(resolvers or []),
            "sourcesTotal": len(coverage),
            "sourcesHealthy": sum(1 for c in coverage if c.get("status") == "ok"),
            "sourcesDegraded": sum(1 for c in coverage if c.get("status") not in ("ok", "disabled", "unconfigured")),
            "overallStatus": "attention",
        },
    }


class TestSourcesModelJs(unittest.TestCase):
    def test_demo_fixture_rows_counts_and_onboarding_logic(self) -> None:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        driver = _load_js("sources/SourcesModel.js") + f"""
const fixture = {json.dumps(fixture)};
const rows = buildSourceRows(
    fixture.coverage, fixture.hosts, fixture.records, fixture.routes,
    fixture.externalEndpoints || [], fixture.resolvers || []
);
const byId = {{}};
for (const r of rows) byId[r.id] = r;
const local = byId["local:network"];
const suji = byId["pihole:suji"];
const caddy = byId["caddy:yanagiba"];
const result = {{
    rowCount: rows.length,
    localKind: local.kindLabel,
    localStatusMark: local.statusMark,
    localHosts: local.counts.hosts,
    localSummary: local.countSummary,
    localCaps: local.capabilitiesText,
    sujiName: suji.name,
    sujiRecords: suji.counts.records,
    sujiResolvers: suji.counts.resolvers,
    sujiLatency: suji.latencyMs,
    caddyRoutes: caddy.counts.routes,
    demoShow: shouldShowOnboarding(fixture.coverage),
    emptyShow: shouldShowOnboarding([]),
    localOnlyShow: shouldShowOnboarding([
        {{sourceId: "local:network", providerKind: "network", status: "ok"}}
    ]),
    disabledOnlyShow: shouldShowOnboarding([
        {{sourceId: "local:network", providerKind: "network", status: "ok"}},
        {{sourceId: "modal:main", providerKind: "external", status: "disabled"}}
    ]),
    optionalOkShow: shouldShowOnboarding([
        {{sourceId: "local:network", providerKind: "network", status: "ok"}},
        {{sourceId: "pihole:suji", providerKind: "dns", status: "ok"}}
    ]),
    optionalFailedShow: shouldShowOnboarding([
        {{sourceId: "local:network", providerKind: "network", status: "ok"}},
        {{sourceId: "caddy:yanagiba", providerKind: "proxy", status: "unreachable"}}
    ]),
    optionalUnconfiguredShow: shouldShowOnboarding([
        {{sourceId: "unifi:home", providerKind: "network", status: "unconfigured"}}
    ])
}};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertEqual(out["rowCount"], 4)
        self.assertEqual(out["localKind"], "Network")
        self.assertEqual(out["localStatusMark"], "reachable")
        self.assertEqual(out["localHosts"], 13)
        self.assertIn("13 hosts", out["localSummary"])
        self.assertIn("interfaces", out["localCaps"])
        self.assertEqual(out["sujiName"], "Pi-hole · suji")
        self.assertEqual(out["sujiRecords"], 11)
        self.assertEqual(out["sujiResolvers"], 1)
        self.assertEqual(out["sujiLatency"], 1.4)
        self.assertEqual(out["caddyRoutes"], 3)
        self.assertFalse(out["demoShow"])
        self.assertTrue(out["emptyShow"])
        self.assertTrue(out["localOnlyShow"])
        self.assertTrue(out["disabledOnlyShow"])
        self.assertFalse(out["optionalOkShow"])
        self.assertFalse(out["optionalFailedShow"])
        self.assertTrue(out["optionalUnconfiguredShow"])

    def test_all_statuses_safe_error_redaction_and_counts(self) -> None:
        driver = _load_js("sources/SourcesModel.js") + """
const coverage = [
    {sourceId: "pihole:suji", providerKind: "dns", status: "ok", observationCount: 4, capabilities: ["dns_hosts"], error: null},
    {sourceId: "adguard:main", providerKind: "dns", status: "partial", observationCount: 2, error: "timeout"},
    {sourceId: "technitium:dns", providerKind: "dns", status: "stale", observationCount: 1, error: "ProviderTimeout"},
    {sourceId: "caddy:edge", providerKind: "proxy", status: "unreachable", observationCount: 0, error: "ssh: stderr token=AKIA1234567890SECRET"},
    {sourceId: "unifi:home", providerKind: "network", status: "auth_failed", observationCount: 0, error: "Bearer SUPERSECRETTOKEN"},
    {sourceId: "cloudflare:main", providerKind: "external", status: "disabled", observationCount: 0, error: "No mode-0600 token configured"},
    {sourceId: "modal:main", providerKind: "external", status: "unconfigured", observationCount: 0, error: null},
    {sourceId: "mystery:one", providerKind: "external", status: "rate_limited", observationCount: 9, error: "rate limited in 30s"}
];
const hosts = [
    {id: "h1", sourceIds: ["unifi:home"]},
    {id: "h2", sourceIds: ["unifi:home", "local:network"]}
];
const records = [
    {id: "r1", sourceId: "pihole:suji"}, {id: "r2", sourceId: "pihole:suji"},
    {id: "r3", sourceId: "adguard:main"}
];
const routes = [{id: "rt1", sourceId: "caddy:edge"}];
const endpoints = [
    {endpointId: "e1", sourceId: "cloudflare:main"},
    {endpointId: "e2", sourceId: "cloudflare:main"}
];
const rows = buildSourceRows(coverage, hosts, records, routes, endpoints, []);
const byId = {};
for (const r of rows) byId[r.id] = r;
const result = {
    marks: rows.map(r => r.statusMark),
    unifiHosts: byId["unifi:home"].counts.hosts,
    piholeRecords: byId["pihole:suji"].counts.records,
    caddyRoutes: byId["caddy:edge"].counts.routes,
    cfEndpoints: byId["cloudflare:main"].counts.endpoints,
    cfSummary: byId["cloudflare:main"].countSummary,
    caddyError: byId["caddy:edge"].safeError,
    unifiError: byId["unifi:home"].safeError,
    cfError: byId["cloudflare:main"].safeError,
    adguardError: byId["adguard:main"].safeError,
    technitiumError: byId["technitium:dns"].safeError,
    mysteryError: byId["mystery:one"].safeError,
    directNewline: safeErrorCode("line one\\nline two", "unreachable"),
    directUrl: safeErrorCode("http://user:pass@host/secret", "unreachable"),
    directPath: safeErrorCode("/etc/shadow", "unreachable"),
    directCode: safeErrorCode("ssh_probe_failed", "unreachable")
};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertEqual(out["marks"], [
            "reachable", "degraded", "degraded", "down",
            "down", "muted", "muted", "degraded",
        ])
        self.assertEqual(out["unifiHosts"], 2)
        self.assertEqual(out["piholeRecords"], 2)
        self.assertEqual(out["caddyRoutes"], 1)
        self.assertEqual(out["cfEndpoints"], 2)
        self.assertIn("2 endpoints", out["cfSummary"])
        self.assertEqual(out["caddyError"], "ProviderUnreachable")
        self.assertEqual(out["unifiError"], "ProviderAuthError")
        self.assertEqual(out["cfError"], "ProviderDisabled")
        self.assertEqual(out["adguardError"], "timeout")
        self.assertEqual(out["technitiumError"], "ProviderTimeout")
        self.assertEqual(out["mysteryError"], "ProviderRateLimit")
        for key in ("caddyError", "unifiError", "cfError"):
            self.assertNotIn("SECRET", out[key].upper())
            self.assertNotIn("AKIA", out[key])
            self.assertNotIn("stderr", out[key])
        self.assertEqual(out["directNewline"], "ProviderUnreachable")
        self.assertEqual(out["directUrl"], "ProviderUnreachable")
        self.assertEqual(out["directPath"], "ProviderUnreachable")
        self.assertEqual(out["directCode"], "ssh_probe_failed")

    def test_setup_guides_show_cf_cli_and_never_recommend_wrangler(self) -> None:
        guide = (SOURCES / "SetupGuideSheet.qml").read_text(encoding="utf-8")
        onboard = (SOURCES / "OnboardingCard.qml").read_text(encoding="utf-8")
        lowered = guide.lower()
        self.assertIn("cf -q workers list", guide)
        self.assertIn("cf -q tunnels list --is-deleted=false", guide)
        self.assertIn("cf auth login", guide)
        self.assertNotIn("wrangler", lowered)
        for phrase in ("0600", "pihole-secrets.json", "adguard-secrets.json",
                       "technitium-secrets.json", "unifi-secrets.json",
                       "traefik-secrets.json", "npm-secrets.json",
                       "cloudflare-secrets.json", "~/.modal.toml",
                       "tailscale status --json", "127.0.0.1:2019/config/",
                       "ssh -o BatchMode=yes", "modal app list --json",
                       "GET-only", "Read-only"):
            self.assertIn(phrase, guide)
        for label in ("Pi-hole v6", "AdGuard Home", "Technitium DNS", "Caddy",
                      "Traefik", "Nginx Proxy Manager", "UniFi Integration v1",
                      "Cloudflare cf CLI", "Modal", "Tailscale"):
            self.assertIn(label, onboard)
            self.assertIn(label, guide)


class TestSourcesStaticSurface(unittest.TestCase):
    def test_components_exist_and_obey_readonly_ui_rules(self) -> None:
        for name in ("SourcesView.qml", "SourceRow.qml", "OnboardingCard.qml",
                     "SetupGuideSheet.qml", "SourcesModel.js"):
            self.assertTrue((SOURCES / name).is_file(), name)
        guide = (SOURCES / "SetupGuideSheet.qml").read_text(encoding="utf-8")
        self.assertNotIn("wrangler", guide.lower())
        for forbidden in ("TextInput", "TextField", "TextEdit", "MouseArea {", "onAccepted"):
            # MouseArea is allowed for backdrop/close; only forbid secret inputs.
            if forbidden == "MouseArea {":
                continue
            self.assertNotIn(forbidden, guide)
        for name in ("SourcesView.qml", "SourceRow.qml", "OnboardingCard.qml"):
            raw = (SOURCES / name).read_text(encoding="utf-8")
            self.assertNotIn("wrangler", raw.lower())
        view = (SOURCES / "SourcesView.qml").read_text(encoding="utf-8")
        self.assertIn("LanarchyUi.EmptyState", view)
        self.assertIn("OnboardingCard", view)
        self.assertIn("SetupGuideSheet", view)
        row = (SOURCES / "SourceRow.qml").read_text(encoding="utf-8")
        self.assertIn("StatusMark", row)
        self.assertIn("safeError", row)
        self.assertIn("expanded", row)


class TestCleanDefaults(unittest.TestCase):
    def test_inventory_default_is_honest_and_safe(self) -> None:
        raw_text = (ROOT / "inventory.default.json").read_text(encoding="utf-8")
        data = json.loads(raw_text)
        self.assertEqual(data["schemaVersion"], 2)
        self.assertIsInstance(data["nodes"], list)
        serialized = raw_text.lower()
        for stale in ("caddy-health", "omotenashi", "bernie-api", "bernie.lan",
                      "127.0.0.1", "localhost", "caddy", "wrangler"):
            self.assertNotIn(stale, serialized)
        for node in data["nodes"]:
            self.assertNotEqual(node.get("type"), "proxy")
            self.assertNotIn("url", node)
        loaded = load_inventory(ROOT / "inventory.default.json")
        self.assertEqual(loaded["nodes"], [])
        self.assertEqual(normalize_inventory(data)["nodes"], [])


class TestCollectorExports(unittest.TestCase):
    def test_public_exports_merged_without_cycles(self) -> None:
        import collectors
        from collectors import adguard, caddy, dns_health, external, history_v3, incidents
        from collectors import npm, pihole_v6, technitium, traefik, unifi_v1

        self.assertEqual(len(collectors.__all__), len(set(collectors.__all__)))
        for name in collectors.__all__:
            self.assertTrue(hasattr(collectors, name), f"missing export {name}")

        expected = {
            "PiholeV6Provider", "PiholeInstanceConfig", "build_pihole_providers",
            "load_pihole_secret", "AdGuardHomeProvider", "AdGuardConfig",
            "TechnitiumDnsProvider", "TechnitiumConfig", "query_resolver",
            "compute_dns_diffs", "CaddyProxyProvider", "extract_caddy_routes",
            "TraefikProxyProvider", "extract_traefik_routes", "NpmProxyProvider",
            "StaticProxyProvider", "UniFiNetworkProvider", "UniFiDnsProvider",
            "create_unifi_v1_providers", "CloudflareExternalProvider",
            "ModalExternalProvider", "TailscaleOverlayProvider", "TailscaleProvider",
            "load_history_v3", "ingest_snapshot_telemetry", "export_snapshot_history",
            "IncidentPolicy", "evaluate_incidents", "load_incidents_state",
            "ProviderRegistry", "ObservationBatch",
        }
        self.assertTrue(expected <= set(collectors.__all__))
        for name in expected:
            self.assertTrue(hasattr(collectors, name), name)

        self.assertIs(collectors.PiholeV6Provider, pihole_v6.PiholeV6Provider)
        self.assertIs(collectors.AdGuardHomeProvider, adguard.AdGuardHomeProvider)
        self.assertIs(collectors.TechnitiumDnsProvider, technitium.TechnitiumDnsProvider)
        self.assertIs(collectors.query_resolver, dns_health.query_resolver)
        self.assertIs(collectors.CaddyProxyProvider, caddy.CaddyProxyProvider)
        self.assertIs(collectors.TraefikProxyProvider, traefik.TraefikProxyProvider)
        self.assertIs(collectors.NpmProxyProvider, npm.NpmProxyProvider)
        self.assertIs(collectors.UniFiDnsProvider, unifi_v1.UniFiDnsProvider)
        self.assertIs(collectors.CloudflareExternalProvider, external.CloudflareExternalProvider)
        self.assertIs(collectors.ModalExternalProvider, external.ModalExternalProvider)
        self.assertIs(collectors.TailscaleOverlayProvider, external.TailscaleOverlayProvider)
        self.assertIs(collectors.TailscaleProvider, external.TailscaleOverlayProvider)
        self.assertIs(collectors.load_history_v3, history_v3.load_history_v3)
        self.assertIs(collectors.evaluate_incidents, incidents.evaluate_incidents)

        # Importing each submodule in a fresh interpreter must not cycle.
        for module in ("collectors.pihole_v6", "collectors.external",
                       "collectors.incidents", "collectors.history_v3",
                       "collectors.unifi_v1", "collectors.adguard"):
            proc = subprocess.run(
                [shutil.which("python3") or "python3", "-c", f"import {module}"],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)


class TestSourcesQmlRendering(unittest.TestCase):
    @unittest.skipUnless(UI.is_dir() and RUNNER.exists(), "Requires Omarchy and QtTest")
    def test_sources_view_renders_fixture_and_statuses_offscreen(self) -> None:
        if not FIXTURE.is_file():
            self.skipTest("demo fixture unavailable")
        try:
            from tests.test_qml_shell import write_modules
        except ImportError:
            from test_qml_shell import write_modules  # type: ignore

        local_only = _json_fixture(_snapshot([
            {
                "sourceId": "local:network",
                "providerKind": "network",
                "status": "ok",
                "observedAt": "2026-12-21T15:00:00Z",
                "capabilities": ["interfaces", "neighbors", "mdns", "ptr"],
                "observationCount": 22,
                "error": None,
            },
        ], hosts=[{"id": "host:local", "sourceIds": ["local:network"], "presence": "online"}]))

        all_statuses = _json_fixture(_snapshot(
            [
                {
                    "sourceId": "pihole:suji", "providerKind": "dns", "status": "ok",
                    "observedAt": "2026-12-21T15:00:00Z",
                    "capabilities": ["dns_hosts", "dhcp_leases"], "observationCount": 4,
                    "error": None,
                },
                {
                    "sourceId": "adguard:main", "providerKind": "dns", "status": "partial",
                    "observedAt": "2026-12-21T14:59:00Z",
                    "capabilities": ["dns_rewrites"], "observationCount": 1,
                    "error": "timeout",
                },
                {
                    "sourceId": "technitium:dns", "providerKind": "dns", "status": "stale",
                    "observedAt": "2026-12-21T14:55:00Z",
                    "capabilities": ["dns_zones"], "observationCount": 1,
                    "error": "ProviderTimeout",
                },
                {
                    "sourceId": "caddy:yanagiba", "providerKind": "proxy", "status": "unreachable",
                    "observedAt": "2026-12-21T14:58:00Z",
                    "capabilities": ["http_routes"], "observationCount": 0,
                    "error": "ssh: stderr token=AKIA1234567890SECRET",
                },
                {
                    "sourceId": "unifi:home", "providerKind": "network", "status": "auth_failed",
                    "observedAt": "2026-12-21T14:58:00Z",
                    "capabilities": ["clients", "devices"], "observationCount": 0,
                    "error": "Bearer SUPERSECRETTOKEN",
                },
                {
                    "sourceId": "cloudflare:main", "providerKind": "external", "status": "disabled",
                    "observedAt": "2026-12-21T14:58:00Z",
                    "capabilities": ["workers_discovery"], "observationCount": 0,
                    "error": "No mode-0600 token configured",
                },
                {
                    "sourceId": "modal:main", "providerKind": "external", "status": "unconfigured",
                    "observedAt": "2026-12-21T14:58:00Z",
                    "capabilities": ["apps_discovery"], "observationCount": 0,
                    "error": None,
                },
                {
                    "sourceId": "local:network", "providerKind": "network", "status": "ok",
                    "observedAt": "2026-12-21T15:00:00Z",
                    "capabilities": ["interfaces", "neighbors"], "observationCount": 7,
                    "error": None,
                },
            ],
            hosts=[
                {"id": "host:one", "sourceIds": ["unifi:home"], "presence": "online"},
                {"id": "host:two", "sourceIds": ["unifi:home", "local:network"], "presence": "online"},
            ],
            records=[
                {"id": "rec:1", "owner": "one.lan", "type": "A", "value": "192.168.1.20",
                 "sourceId": "pihole:suji", "origin": "configured", "scope": "lan"},
            ],
            routes=[
                {"id": "route:1", "hostPatterns": ["one.lan"], "sourceId": "caddy:yanagiba",
                 "provenance": "configured"},
            ],
            resolvers=[
                {
                    "id": "resolver:192.168.1.5", "name": "adguard", "address": "192.168.1.5",
                    "port": 53, "status": "ok", "rttMs": 2.5, "sourceId": "adguard:main",
                    "contributingSourceIds": ["adguard:main"],
                },
            ],
        ))

        empty_snapshot = _json_fixture(_snapshot([]))

        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            write_modules(tmp)
            for pattern in ("*.qml", "*/*.qml", "*/*.js"):
                for source in ROOT.glob(pattern):
                    dest = tmp / "plugin" / source.relative_to(ROOT)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(source, dest)
            case = tmp / "tst_sources.qml"
            template = (TESTS / "tst_sources.qml.in").read_text(encoding="utf-8")
            case.write_text(
                template
                .replace('"FIXTURE"', json.dumps(FIXTURE.read_text(encoding="utf-8")))
                .replace('"LOCAL_ONLY"', json.dumps(local_only))
                .replace('"ALL_STATUSES"', json.dumps(all_statuses))
                .replace('"EMPTY_SNAPSHOT"', json.dumps(empty_snapshot)),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [str(RUNNER), "-input", str(case), "-import", str(tmp)],
                env=dict(os.environ, QT_QPA_PLATFORM="offscreen",
                         QT_QUICK_BACKEND="software"),
                capture_output=True, text=True, timeout=25,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


def _json_fixture(payload: dict) -> str:
    return json.dumps(payload, separators=(",", ":"))


if __name__ == "__main__":
    unittest.main()
