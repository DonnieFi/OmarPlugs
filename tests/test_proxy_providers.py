"""Unit tests for reverse-proxy providers: Caddy, Traefik, NPM, and Static."""
from __future__ import annotations

import ast
import http.server
import inspect
import json
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from collectors.caddy import (
    CaddyProxyProvider,
    attach_routes_to_hosts,
    extract_caddy_routes,
    match_host_pattern,
    parse_upstream_dial,
    resolve_dns_name_to_ips,
    route_covered_by_dns,
)
from collectors.npm import (
    NpmProxyProvider,
    StaticProxyProvider,
    extract_npm_routes,
    extract_static_routes,
)
from collectors.providers import (
    DnsRecord,
    NeighborObservation,
    ObservationBatch,
    ProviderRegistry,
    ProxyProvider,
    ProxyRoute,
    utc_now_iso,
)
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3
from collectors.traefik import (
    TraefikProxyProvider,
    extract_traefik_routes,
    parse_traefik_rule,
)

FORBIDDEN_MUTATION_PREFIXES = (
    "write",
    "set_",
    "update",
    "delete",
    "create",
    "mutate",
    "apply",
    "push",
    "patch",
    "post",
    "put",
    "modify",
    "edit",
    "save",
)


class TestCaddyWildcardsAndRoutes(unittest.TestCase):
    def test_single_label_rfc4592_wildcard_matching(self) -> None:
        self.assertTrue(match_host_pattern("*.lan", "git.lan"))
        self.assertTrue(match_host_pattern("*.LAN.", "Git.Lan."))
        self.assertFalse(match_host_pattern("*.lan", "a.b.lan"))
        self.assertFalse(match_host_pattern("*.lan", "lan"))
        self.assertFalse(match_host_pattern("*.lan", ".lan"))
        self.assertTrue(match_host_pattern("git.lan", "git.lan."))
        self.assertFalse(match_host_pattern("git.lan", "sub.git.lan"))
        self.assertFalse(match_host_pattern("{env.DOMAIN}", "git.lan"))
        self.assertFalse(match_host_pattern("*.lan", "{http.request.host}"))

    def test_parse_upstream_dial_variants(self) -> None:
        u1 = parse_upstream_dial("192.168.1.30:2283")
        self.assertEqual((u1.host, u1.port, u1.scheme), ("192.168.1.30", 2283, None))

        u2 = parse_upstream_dial("[fd00::10]:8096")
        self.assertEqual((u2.host, u2.port), ("fd00::10", 8096))

        u3 = parse_upstream_dial("https://grafana.lan:3000")
        self.assertEqual((u3.host, u3.port, u3.scheme), ("grafana.lan", 3000, "https"))

        u4 = parse_upstream_dial("unix//run/app.sock")
        self.assertEqual((u4.host, u4.port, u4.scheme), (None, None, "unix"))

    def test_nested_subroute_wildcard_narrowing_and_placeholders(self) -> None:
        caddy_cfg = {
            "apps": {
                "http": {
                    "servers": {
                        "srv0": {
                            "listen": [":443"],
                            "routes": [
                                {
                                    "match": [{"host": ["*.lan"]}],
                                    "handle": [
                                        {
                                            "handler": "subroute",
                                            "routes": [
                                                {
                                                    "match": [{"host": ["git.lan"], "path": ["/api/*"]}],
                                                    "handle": [
                                                        {
                                                            "handler": "reverse_proxy",
                                                            "upstreams": [{"dial": "192.168.1.64:3000"}],
                                                        }
                                                    ],
                                                },
                                                {
                                                    # Multi-label host CANNOT match single-label *.lan
                                                    "match": [{"host": ["a.b.lan"]}],
                                                    "handle": [
                                                        {
                                                            "handler": "reverse_proxy",
                                                            "upstreams": [{"dial": "192.168.1.99:8080"}],
                                                        }
                                                    ],
                                                },
                                                {
                                                    # Inherited wildcard fallback route
                                                    "handle": [
                                                        {
                                                            "handler": "reverse_proxy",
                                                            "upstreams": [{"dial": "192.168.1.10:8080"}],
                                                        }
                                                    ],
                                                },
                                            ],
                                        }
                                    ],
                                },
                                {
                                    "match": [{"host": ["immich.lan", "photos.lan"]}],
                                    "handle": [
                                        {
                                            "handler": "subroute",
                                            "routes": [
                                                {
                                                    "handle": [
                                                        {
                                                            "handler": "reverse_proxy",
                                                            "transport": {"protocol": "http", "tls": {}},
                                                            "upstreams": [{"dial": "grafana.lan:2283"}],
                                                        }
                                                    ]
                                                }
                                            ],
                                        }
                                    ],
                                },
                                {
                                    "match": [{"host": ["{env.DOMAIN}"]}],
                                    "handle": [
                                        {
                                            "handler": "reverse_proxy",
                                            "upstreams": [{"dial": "192.168.1.50:8080"}],
                                        }
                                    ],
                                },
                                {
                                    "match": [{"host": ["dyn.lan"]}],
                                    "handle": [
                                        {
                                            "handler": "reverse_proxy",
                                            "dynamic_upstreams": {"source": "a", "name": "backend.lan"},
                                        }
                                    ],
                                },
                                {
                                    "match": [{"host": ["varup.lan"]}],
                                    "handle": [
                                        {
                                            "handler": "reverse_proxy",
                                            "upstreams": [{"dial": "{http.vars.backend}:9000"}],
                                        }
                                    ],
                                },
                            ],
                        }
                    }
                }
            }
        }

        routes = extract_caddy_routes(caddy_cfg, proxy_host_ip="192.168.1.10", observed_at="2026-12-21T10:00:00Z")
        by_hosts = {r.host_patterns: r for r in routes}

        # Narrowed *.lan + git.lan -> git.lan with path /api/*
        self.assertIn(("git.lan",), by_hosts)
        git_route = by_hosts[("git.lan",)]
        self.assertEqual(git_route.path_patterns, ("/api/*",))
        self.assertEqual(git_route.upstreams[0].host, "192.168.1.64")
        self.assertEqual(git_route.upstreams[0].port, 3000)
        self.assertIsNone(git_route.unresolved)

        # Multi-label a.b.lan rejected under *.lan (single-label RFC 4592!)
        self.assertNotIn(("a.b.lan",), by_hosts)

        # Wildcard catch-all preserved as *.lan
        self.assertIn(("*.lan",), by_hosts)

        # Multi-host site block with TLS transport scheme
        self.assertIn(("immich.lan", "photos.lan"), by_hosts)
        self.assertEqual(by_hosts[("immich.lan", "photos.lan")].upstreams[0].scheme, "https")

        # Placeholder host NEVER emits fake hostname
        placeholder_routes = [r for r in routes if r.unresolved and "placeholder_host" in r.unresolved]
        self.assertEqual(len(placeholder_routes), 1)
        self.assertEqual(placeholder_routes[0].host_patterns, ())
        for r in routes:
            for hp in r.host_patterns:
                self.assertNotIn("{", hp)

        # Dynamic upstream and placeholder upstream marked unresolved
        self.assertIn("dynamic_upstreams", by_hosts[("dyn.lan",)].unresolved or "")
        self.assertEqual(by_hosts[("dyn.lan",)].upstreams, ())
        self.assertIn("placeholder_upstream", by_hosts[("varup.lan",)].unresolved or "")
        self.assertEqual(by_hosts[("varup.lan",)].upstreams, ())

    def test_attach_routes_to_hosts_ip_dns_cname_and_wildcard_guard(self) -> None:
        ts = "2026-12-21T10:00:00Z"
        hosts = [
            {"id": "host:caddy", "displayName": "caddy", "primaryIp": "192.168.1.10", "dnsNames": ["caddy.lan"]},
            {"id": "host:immich", "displayName": "immich", "primaryIp": "192.168.1.30", "dnsNames": ["immich-box.lan"]},
            {"id": "host:grafana", "displayName": "grafana", "primaryIp": "192.168.1.21", "dnsNames": ["metrics.lan"]},
        ]
        records = [
            DnsRecord(owner="*.lan", record_type="A", value="192.168.1.10", source_id="pihole:suji", observed_at=ts),
            DnsRecord(owner="grafana.lan", record_type="CNAME", value="metrics.lan", source_id="pihole:suji", observed_at=ts),
            DnsRecord(owner="metrics.lan", record_type="A", value="192.168.1.21", source_id="pihole:suji", observed_at=ts),
        ]
        routes = [
            ProxyRoute(
                route_id="r1",
                source_id="proxy:caddy",
                observed_at=ts,
                host_patterns=("immich.lan", "photos.lan"),
                upstreams=(parse_upstream_dial("192.168.1.30:2283"),),
                proxy_host_ip="192.168.1.10",
            ),
            ProxyRoute(
                route_id="r2",
                source_id="proxy:caddy",
                observed_at=ts,
                host_patterns=("grafana.lan",),
                upstreams=(parse_upstream_dial("grafana.lan:3000"),),
                proxy_host_ip="192.168.1.10",
            ),
            ProxyRoute(
                route_id="r3",
                source_id="proxy:caddy",
                observed_at=ts,
                host_patterns=("*.lan",),
                upstreams=(parse_upstream_dial("192.168.1.30:8080"),),
                proxy_host_ip="192.168.1.10",
            ),
            ProxyRoute(
                route_id="r4",
                source_id="proxy:caddy",
                observed_at=ts,
                host_patterns=("ghost.lan",),
                upstreams=(parse_upstream_dial("192.168.1.250:9999"),),
                proxy_host_ip="192.168.1.10",
            ),
        ]

        attached = attach_routes_to_hosts(routes, hosts, records)
        svcs = attached["servicesByHostId"]
        # Services attach to backend hosts, NEVER the Caddy edge host
        self.assertNotIn("host:caddy", svcs)
        self.assertEqual([s["name"] for s in svcs["host:immich"]], ["immich.lan", "photos.lan"])
        self.assertEqual([s["name"] for s in svcs["host:grafana"]], ["grafana.lan"])
        # Wildcard *.lan never creates a synthetic service on host:immich
        self.assertNotIn("*.lan", [s["name"] for s in svcs["host:immich"]])
        # Unresolved backend reported cleanly
        self.assertEqual(len(attached["unresolvedBackends"]), 1)
        self.assertEqual(attached["unresolvedBackends"][0]["dial"], "192.168.1.250:9999")
        # RFC 4592 wildcard DNS coverage
        self.assertTrue(route_covered_by_dns("immich.lan", records))
        self.assertFalse(route_covered_by_dns("a.b.lan", records))


    def test_caddy_matcher_not_unsupported_skips_unresolved_services(self) -> None:
        cfg = {
            "apps": {
                "http": {
                    "servers": {
                        "srv0": {
                            "routes": [
                                {
                                    "match": [{"not": [{"host": ["blocked.lan"]}]}],
                                    "handle": [
                                        {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.30:8080"}]}
                                    ],
                                },
                                {
                                    "match": [{"host": ["app.lan"], "method": ["GET"]}],
                                    "handle": [
                                        {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.30:8080"}]}
                                    ],
                                },
                            ]
                        }
                    }
                }
            }
        }
        routes = extract_caddy_routes(cfg)
        self.assertEqual(len(routes), 2)
        self.assertTrue(all(r.unresolved for r in routes))
        joined = " ".join(r.unresolved or "" for r in routes)
        self.assertIn("negated_matcher: not", joined)
        self.assertIn("unsupported_matcher: method", joined)

        hosts = [
            {"id": "host:app", "displayName": "app", "primaryIp": "192.168.1.30", "dnsNames": ["app.lan"]},
        ]
        attached = attach_routes_to_hosts(routes, hosts)
        self.assertNotIn("host:app", attached["servicesByHostId"])
        self.assertEqual(attached["unresolvedBackends"], [])

        # Placeholder-host route with concrete upstream must not materialize services
        placeholder_route = extract_caddy_routes(
            {
                "apps": {
                    "http": {
                        "servers": {
                            "srv0": {
                                "routes": [
                                    {
                                        "match": [{"host": ["{env.DOMAIN}"]}],
                                        "handle": [
                                            {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.30:8080"}]}
                                        ],
                                    }
                                ]
                            }
                        }
                    }
                }
            }
        )
        attached_ph = attach_routes_to_hosts(placeholder_route, hosts)
        self.assertEqual(attached_ph["servicesByHostId"], {})

    def test_caddy_placeholder_url_and_dns_scope_filtering(self) -> None:
        u = parse_upstream_dial("http://{env.HOST}:8080")
        self.assertIsNone(u.host)
        self.assertIn("{env.HOST}", u.dial)
        u2 = parse_upstream_dial("https://grafana.lan:3000")
        self.assertEqual(u2.host, "grafana.lan")

        ts = "2026-12-21T10:00:00Z"
        overlay_records = [
            DnsRecord(owner="git.lan", record_type="A", value="192.168.1.50", source_id="ts", observed_at=ts, scope="overlay"),
            {"owner": "docs.lan", "type": "A", "value": "192.168.1.51", "scope": "overlay"},
        ]
        lan_records = [
            DnsRecord(owner="git.lan", record_type="A", value="192.168.1.50", source_id="lan", observed_at=ts, scope="lan"),
        ]
        self.assertEqual(resolve_dns_name_to_ips("git.lan", overlay_records), [])
        self.assertFalse(route_covered_by_dns("git.lan", overlay_records))
        self.assertFalse(route_covered_by_dns("docs.lan", overlay_records))
        self.assertEqual(resolve_dns_name_to_ips("git.lan", overlay_records, scope="overlay"), ["192.168.1.50"])
        self.assertTrue(route_covered_by_dns("docs.lan", overlay_records, scope="overlay"))
        self.assertEqual(resolve_dns_name_to_ips("git.lan", lan_records), ["192.168.1.50"])
        self.assertTrue(route_covered_by_dns("git.lan", lan_records))

    def test_caddy_honest_ssh_probe(self) -> None:
        seen: list[list[str]] = []

        def failing_runner(args: list[str], _timeout: float):
            seen.append(args)
            return 1, "", "ssh: permission denied"

        prov_bad = CaddyProxyProvider(endpoint="ssh://red@caddy.lan", runner=failing_runner)
        probe_bad = prov_bad.probe()
        self.assertFalse(probe_bad["available"])
        self.assertEqual(probe_bad["error"], "ssh_probe_failed")
        self.assertEqual(seen[0][0], "ssh")
        self.assertEqual(seen[0][-1], "true")
        self.assertIn("BatchMode=yes", seen[0])

        prov_ok = CaddyProxyProvider(
            endpoint="ssh://red@caddy.lan",
            runner=lambda _args, _timeout: (0, "", ""),
        )
        self.assertTrue(prov_ok.probe()["available"])


class TestCaddyTransports(unittest.TestCase):
    def test_refuses_non_loopback_plain_http_by_default(self) -> None:
        called = False

        def fake_get(_url: str, _timeout: float):
            nonlocal called
            called = True
            return 200, {}, b"{}"

        prov = CaddyProxyProvider(endpoint="http://192.168.1.10:2019", http_getter=fake_get)
        probe = prov.probe()
        self.assertFalse(probe["available"])
        self.assertIn("Refusing non-loopback", probe["error"])

        batch = prov.collect()
        self.assertEqual(batch.status, "disabled")
        self.assertTrue(batch.metadata.get("transportRefused"))
        self.assertFalse(called)

        # Explicit override works AND flags warning
        prov_override = CaddyProxyProvider(
            endpoint="http://192.168.1.10:2019",
            allow_non_loopback_http=True,
            fetch_upstreams_health=False,
            http_getter=fake_get,
        )
        batch_ok = prov_override.collect()
        self.assertEqual(batch_ok.status, "ok")
        self.assertTrue(called)
        self.assertIn("insecure_non_loopback_http_override", batch_ok.capabilities)
        self.assertTrue(batch_ok.metadata["securityWarnings"])

    def test_loopback_http_health_and_cve_advisory(self) -> None:
        cfg_bytes = json.dumps(
            {
                "apps": {
                    "http": {
                        "servers": {
                            "srv0": {
                                "routes": [
                                    {
                                        "match": [{"host": ["git.lan"]}],
                                        "handle": [
                                            {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.64:3000"}]}
                                        ],
                                    }
                                ]
                            }
                        }
                    }
                }
            }
        ).encode("utf-8")
        upstreams_bytes = json.dumps([{"address": "192.168.1.64:3000", "num_requests": 5, "fails": 0}]).encode("utf-8")

        def fake_get(url: str, _timeout: float):
            if url.endswith("/config/"):
                return 200, {"server": "Caddy/2.10.2"}, cfg_bytes
            if url.endswith("/reverse_proxy/upstreams"):
                return 200, {}, upstreams_bytes
            return 404, {}, b""

        prov = CaddyProxyProvider(endpoint="http://127.0.0.1:2019", http_getter=fake_get)
        batch = prov.collect()
        self.assertEqual(batch.status, "ok")
        self.assertEqual(len(batch.observations), 1)
        self.assertEqual(batch.metadata["upstreamHealth"]["192.168.1.64:3000"]["numRequests"], 5)
        self.assertTrue(any("CVE-2026-27589" in w for w in batch.metadata["securityWarnings"]))

    def test_file_and_batchmode_ssh_transports(self) -> None:
        sample = {
            "apps": {
                "http": {
                    "servers": {
                        "srv0": {
                            "routes": [
                                {
                                    "match": [{"host": ["notes.lan"]}],
                                    "handle": [
                                        {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.40:8080"}]}
                                    ],
                                }
                            ]
                        }
                    }
                }
            }
        }
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "caddy.json"
            f.write_text(json.dumps(sample), encoding="utf-8")
            prov = CaddyProxyProvider(endpoint=f"file://{f}")
            batch = prov.collect()
            self.assertEqual(batch.status, "ok")
            self.assertEqual(batch.observations[0].host_patterns, ("notes.lan",))

        seen_args: list[list[str]] = []

        def fake_runner(args: list[str], _timeout: float):
            seen_args.append(args)
            return 0, json.dumps(sample), ""

        ssh_prov = CaddyProxyProvider(
            endpoint="ssh://red@caddy.lan",
            ssh_export_path="/etc/caddy/config.json",
            runner=fake_runner,
        )
        ssh_batch = ssh_prov.collect()
        self.assertEqual(ssh_batch.status, "ok")
        self.assertEqual(seen_args[0][0], "ssh")
        self.assertIn("BatchMode=yes", seen_args[0])
        self.assertIn("cat -- /etc/caddy/config.json", seen_args[0][-1])

    def test_live_unix_socket_transport(self) -> None:
        sample = {
            "apps": {
                "http": {
                    "servers": {
                        "srv0": {
                            "routes": [
                                {
                                    "match": [{"host": ["uds.lan"]}],
                                    "handle": [
                                        {"handler": "reverse_proxy", "upstreams": [{"dial": "192.168.1.55:8000"}]}
                                    ],
                                }
                            ]
                        }
                    }
                }
            }
        }

        class _UnixHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/config/":
                    body = json.dumps(sample).encode("utf-8")
                elif self.path == "/reverse_proxy/upstreams":
                    body = json.dumps([{"address": "192.168.1.55:8000", "num_requests": 2, "fails": 0}]).encode("utf-8")
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        class _UnixHTTPServer(socketserver.UnixStreamServer):
            allow_reuse_address = True

            def get_request(self):
                sock, _addr = super().get_request()
                return sock, ("unix", 0)

        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "caddy.sock")
            srv = _UnixHTTPServer(sock_path, _UnixHandler)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                prov = CaddyProxyProvider(endpoint=f"unix://{sock_path}")
                self.assertTrue(prov.probe()["available"])
                batch = prov.collect()
                self.assertEqual(batch.status, "ok")
                self.assertEqual(len(batch.observations), 1)
                self.assertEqual(batch.observations[0].host_patterns, ("uds.lan",))
                self.assertEqual(batch.metadata["upstreamHealth"]["192.168.1.55:8000"]["numRequests"], 2)
            finally:
                srv.shutdown()
                srv.server_close()


class TestTraefikNpmAndStaticProviders(unittest.TestCase):
    def test_traefik_rule_parsing_and_service_resolution(self) -> None:
        r1 = parse_traefik_rule("Host(`a.lan`, `b.lan`) && PathPrefix(`/api`)")
        self.assertEqual(r1["hosts"], ("a.lan", "b.lan"))
        self.assertEqual(r1["paths"], ("/api",))

        r2 = parse_traefik_rule("Host(`one.lan`) || Host(`two.lan`)")
        self.assertEqual(r2["hosts"], ("one.lan", "two.lan"))

        r3 = parse_traefik_rule("HostRegexp(`^(foo|bar)\\.lan$`) && Path(`/health`)")
        self.assertEqual(r3["hosts"], ())
        self.assertEqual(r3["hostRegexps"], ("^(foo|bar)\\.lan$",))
        self.assertEqual(r3["paths"], ("/health",))

        routers = [
            {
                "name": "immich@docker",
                "rule": "Host(`immich.lan`, `photos.lan`)",
                "service": "immich@docker",
                "provider": "docker",
                "status": "enabled",
            },
            {
                "name": "api@internal",
                "rule": "PathPrefix(`/api`)",
                "service": "api@internal",
                "provider": "internal",
                "status": "enabled",
            },
            {
                "name": "disabled-r@file",
                "rule": "Host(`old.lan`)",
                "service": "old@file",
                "provider": "file",
                "status": "disabled",
            },
            {
                "name": "canary@file",
                "rule": "Host(`app.lan`) && PathPrefix(`/v2`)",
                "service": "app-weighted@file",
                "provider": "file",
                "status": "enabled",
            },
            {
                "name": "regex-r@file",
                "rule": "HostRegexp(`^(a|b)\\.lan$`)",
                "service": "missing@file",
                "provider": "file",
                "status": "enabled",
            },
        ]
        services = [
            {
                "name": "immich@docker",
                "provider": "docker",
                "loadBalancer": {"servers": [{"url": "http://192.168.1.30:2283"}]},
            },
            {
                "name": "app-weighted@file",
                "provider": "file",
                "weighted": {"services": [{"name": "app-a@file", "weight": 80}, {"name": "app-b@file", "weight": 20}]},
            },
            {
                "name": "app-a@file",
                "provider": "file",
                "loadBalancer": {"servers": [{"url": "http://192.168.1.41:8080"}]},
            },
            {
                "name": "app-b@file",
                "provider": "file",
                "loadBalancer": {"servers": [{"url": "https://192.168.1.42"}]},
            },
        ]

        routes = extract_traefik_routes(routers, services, proxy_host_ip="192.168.1.11")
        # Skips @internal and disabled
        self.assertEqual(len(routes), 3)
        by_hosts = {r.host_patterns: r for r in routes}
        self.assertEqual(by_hosts[("immich.lan", "photos.lan")].upstreams[0].host, "192.168.1.30")
        self.assertEqual(by_hosts[("immich.lan", "photos.lan")].upstreams[0].port, 2283)
        self.assertEqual(len(by_hosts[("app.lan",)].upstreams), 2)
        self.assertEqual(by_hosts[("app.lan",)].upstreams[1].port, 443)
        self.assertIn("host_regexp", by_hosts[()].unresolved or "")
        self.assertIn("missing_service", by_hosts[()].unresolved or "")

        # Full provider collect with mode-0600 bearer auth on loopback
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "traefik-secrets.json"
            sec.write_text('{"token":"topsecret"}', encoding="utf-8")
            sec.chmod(0o600)
            captured_headers: list[dict[str, str]] = []

            def fake_getter(url: str, headers: dict[str, str], _timeout: float):
                captured_headers.append(dict(headers))
                if url.endswith("/routers"):
                    return routers
                return services

            prov = TraefikProxyProvider(
                url="http://127.0.0.1:8080",
                secrets_path=sec,
                json_getter=fake_getter,
            )
            batch = prov.collect()
            self.assertEqual(batch.status, "ok")
            self.assertEqual(len(batch.observations), 3)
            self.assertEqual(captured_headers[0]["Authorization"], "Bearer topsecret")

            # Refuses non-loopback plain HTTP when auth is configured
            bad_prov = TraefikProxyProvider(
                url="http://192.168.1.11:8080",
                secrets_path=sec,
                json_getter=fake_getter,
            )
            self.assertEqual(bad_prov.collect().status, "disabled")

    def test_traefik_rule_negation_unsupported_and_regexp_context(self) -> None:
        neg = parse_traefik_rule("!Host(`secret.lan`)")
        self.assertEqual(neg["hosts"], ())
        self.assertIn("secret.lan", neg["negatedHosts"])

        double_neg = parse_traefik_rule("!(Host(`a.lan`) || Host(`b.lan`))")
        self.assertEqual(double_neg["hosts"], ())
        self.assertEqual(set(double_neg["negatedHosts"]), {"a.lan", "b.lan"})

        regex_rule = r"Host(`app.lan`) && HostRegexp(`^.+\.lan$`)"
        and_regex = parse_traefik_rule(regex_rule)
        self.assertEqual(and_regex["hosts"], ("app.lan",))
        self.assertEqual(and_regex["hostRegexps"], (r"^.+\.lan$",))

        or_regex = parse_traefik_rule(r"Host(`app.lan`) || HostRegexp(`^.+\.lan$`)")
        self.assertEqual(or_regex["hosts"], ("app.lan",))
        self.assertEqual(or_regex["hostRegexps"], (r"^.+\.lan$",))

        services = [
            {"name": "svc@file", "provider": "file", "loadBalancer": {"servers": [{"url": "http://192.168.1.40:8080"}]}}
        ]
        cases = [
            ("negated-r@file", "!Host(`secret.lan`)", (), "negated_host"),
            ("and-regex@file", regex_rule, ("app.lan",), "host_regexp"),
            ("or-regex@file", r"Host(`app.lan`) || HostRegexp(`^.+\.lan$`)", ("app.lan",), "host_regexp"),
            ("clientip@file", "Host(`app.lan`) && ClientIP(`10.0.0.0/8`)", ("app.lan",), "unsupported_matcher: ClientIP"),
            ("header@file", "Host(`app.lan`) && Header(`X-Test`, `1`)", ("app.lan",), "unsupported_matcher: Header"),
            ("query@file", "Host(`app.lan`) && Query(`a`, `b`)", ("app.lan",), "unsupported_matcher: Query"),
            ("method@file", "Host(`app.lan`) && Method(`GET`)", ("app.lan",), "unsupported_matcher: Method"),
            ("pathregexp@file", "Host(`app.lan`) && PathRegexp(`^/x`)", ("app.lan",), "unsupported_matcher: PathRegexp"),
            ("headerregexp@file", "Host(`app.lan`) && HeaderRegexp(`X`, `^y`)", ("app.lan",), "unsupported_matcher: HeaderRegexp"),
        ]
        for name, rule, expected_hosts, expected_reason in cases:
            router = {"name": name, "rule": rule, "service": "svc@file", "provider": "file", "status": "enabled"}
            routes = extract_traefik_routes([router], services)
            self.assertEqual(len(routes), 1, name)
            self.assertEqual(routes[0].host_patterns, expected_hosts, name)
            self.assertIn(expected_reason, routes[0].unresolved or "", name)
            self.assertIn(f"router {name}", routes[0].unresolved or "", name)

    def test_npm_proxy_hosts_parsing_and_disabled_handling(self) -> None:
        payload = [
            {
                "id": 1,
                "domain_names": ["jellyfin.lan", "tv.lan"],
                "forward_scheme": "http",
                "forward_host": "192.168.1.20",
                "forward_port": 8096,
                "enabled": 1,
                "locations": [
                    {
                        "path": "/metrics",
                        "forward_scheme": "http",
                        "forward_host": "192.168.1.20",
                        "forward_port": 9090,
                    }
                ],
            },
            {
                "id": 2,
                "domain_names": ["retired.lan"],
                "forward_scheme": "https",
                "forward_host": "192.168.1.99",
                "forward_port": 443,
                "enabled": 0,
            },
        ]

        routes, stats = extract_npm_routes(payload, proxy_host_ip="192.168.1.12")
        self.assertEqual(stats["disabledSkipped"], 1)
        self.assertEqual(len(routes), 2)  # primary + /metrics location
        self.assertEqual(routes[0].host_patterns, ("jellyfin.lan", "tv.lan"))
        self.assertEqual(routes[0].upstreams[0].dial, "192.168.1.20:8096")
        self.assertEqual(routes[1].path_patterns, ("/metrics",))
        self.assertEqual(routes[1].upstreams[0].port, 9090)

        routes_all, stats_all = extract_npm_routes(payload, include_disabled=True)
        self.assertEqual(stats_all["disabledSkipped"], 0)
        self.assertEqual(len(routes_all), 3)
        self.assertEqual(routes_all[-1].unresolved, "disabled")
        self.assertFalse(stats_all["hostStates"]["route:npm:2"])

        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "npm.json"
            sec.write_text('{"token":"jwt-secret"}', encoding="utf-8")
            sec.chmod(0o600)
            prov = NpmProxyProvider(
                url="https://npm.lan",
                secrets_path=sec,
                json_getter=lambda _u, _h, _t: payload,
            )
            batch = prov.collect()
            self.assertEqual(batch.status, "ok")
            self.assertEqual(len(batch.observations), 2)

            # World-readable secrets file rejected -> disabled cleanly
            open_sec = Path(td) / "open.json"
            open_sec.write_text('{"token":"leak"}', encoding="utf-8")
            open_sec.chmod(0o644)
            prov_bad = NpmProxyProvider(url="https://npm.lan", secrets_path=open_sec)
            self.assertEqual(prov_bad.collect().status, "disabled")

    def test_static_proxy_provider_and_snapshot_v3_compatibility(self) -> None:
        static_doc = {
            "proxyHostIp": "192.168.1.10",
            "routes": [
                {"hosts": ["ha.lan"], "target": "http://192.168.1.178:8123"},
                {"hosts": ["off.lan"], "target": "192.168.1.50:80", "enabled": False},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "routes.json"
            cfg_file.write_text(json.dumps(static_doc), encoding="utf-8")

            prov = StaticProxyProvider(config_path=cfg_file)
            batch = prov.collect()
            self.assertEqual(batch.status, "ok")
            self.assertEqual(len(batch.observations), 1)
            self.assertEqual(batch.observations[0].host_patterns, ("ha.lan",))
            self.assertEqual(batch.observations[0].upstreams[0].host, "192.168.1.178")
            self.assertEqual(batch.observations[0].upstreams[0].port, 8123)

            missing = StaticProxyProvider(config_path=Path(td) / "missing.json")
            self.assertEqual(missing.collect().status, "disabled")

        # Verify all ProxyProviders integrate cleanly into ProviderRegistry + Snapshot v3
        ts = utc_now_iso()
        net_batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=ts,
            finished_at=ts,
            status="ok",
            observations=(
                NeighborObservation(ip="192.168.1.10", mac="18:c0:4d:00:00:10", interface="eth0", states=("REACHABLE",), source_id="local:network", observed_at=ts),
                NeighborObservation(ip="192.168.1.178", mac="dc:a6:32:00:00:78", interface="eth0", states=("REACHABLE",), source_id="local:network", observed_at=ts),
            ),
        )
        reg = ProviderRegistry()
        reg.register(StaticProxyProvider(routes_data=static_doc))
        proxy_batches = reg.collect_all(kinds=("proxy",))
        snap = build_snapshot_v3([net_batch, *proxy_batches])
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(snap["summary"]["routesTotal"], 1)
        ha_host = next(h for h in snap["hosts"] if h["primaryIp"] == "192.168.1.178")
        self.assertTrue(any(s["name"] == "ha.lan" and s["serviceType"] == "proxy_vhost" for s in ha_host["services"]))

    def test_static_proxy_placeholder_dynamic_and_npm_missing_domains(self) -> None:
        routes = extract_static_routes(
            {
                "routes": [
                    {"hosts": ["ph.lan"], "target": "http://{env.HOST}:8080"},
                    {"hosts": ["dyn.lan"], "dynamic_upstreams": {"source": "x"}},
                    {"hosts": ["ph2.lan"], "upstreams": [{"host": "{http.vars.backend}", "port": 9000}]},
                ]
            }
        )
        by_hosts = {r.host_patterns: r for r in routes}
        self.assertIn("placeholder_upstream", by_hosts[("ph.lan",)].unresolved or "")
        self.assertEqual(by_hosts[("ph.lan",)].upstreams, ())
        self.assertIn("dynamic_upstreams", by_hosts[("dyn.lan",)].unresolved or "")
        self.assertEqual(by_hosts[("dyn.lan",)].upstreams, ())
        self.assertIn("placeholder_upstream", by_hosts[("ph2.lan",)].unresolved or "")

        npm_routes, stats = extract_npm_routes(
            [
                {
                    "id": 7,
                    "domain_names": [],
                    "forward_scheme": "http",
                    "forward_host": "192.168.1.20",
                    "forward_port": 8080,
                },
                {
                    "id": 8,
                    "domain_names": ["ph.lan"],
                    "forward_scheme": "http",
                    "forward_host": "{env.HOST}",
                    "forward_port": 8080,
                },
            ]
        )
        self.assertEqual(stats["disabledSkipped"], 0)
        by_id = {r.route_id: r for r in npm_routes}
        self.assertIn("missing_domains", by_id["route:npm:7"].unresolved or "")
        self.assertIn("placeholder_upstream", by_id["route:npm:8"].unresolved or "")

    def test_proxy_providers_zero_write_methods_and_no_http_mutations(self) -> None:
        for cls in (CaddyProxyProvider, TraefikProxyProvider, NpmProxyProvider, StaticProxyProvider):
            self.assertTrue(issubclass(cls, ProxyProvider))
            for name, _member in inspect.getmembers(cls):
                if name.startswith("_"):
                    continue
                low = name.lower()
                for prefix in FORBIDDEN_MUTATION_PREFIXES:
                    self.assertFalse(
                        low.startswith(prefix),
                        f"{cls.__name__}.{name} violates read-only contract",
                    )

        collectors_dir = Path(__file__).resolve().parent.parent / "collectors"
        for fname in ("caddy.py", "traefik.py", "npm.py"):
            tree = ast.parse((collectors_dir / fname).read_text(encoding="utf-8"), filename=fname)
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "method":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.assertEqual(node.value.value.upper(), "GET", f"{fname} uses non-GET HTTP method")


if __name__ == "__main__":
    unittest.main()
