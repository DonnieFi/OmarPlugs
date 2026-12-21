"""Unit tests for collectors.external (ExternalProvider, Cloudflare cf CLI, Modal, Tailscale)."""
from __future__ import annotations

import ast
import inspect
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from collectors.external import (
    CloudflareExternalProvider,
    ExternalEndpoint,
    ExternalObservationBatch,
    ExternalProvider,
    ModalExternalProvider,
    TailscaleOverlayProvider,
    TailscaleProvider,
    collect_external_endpoints,
    find_cf_binary,
    inspect_modal_toml_profile,
    parse_cf_pages_output,
    parse_cf_tunnels_output,
    parse_cf_workers_output,
    parse_modal_apps_output,
    parse_tailscale_status,
)
from collectors.providers import (
    BaseProvider,
    NeighborObservation,
    NetworkProvider,
    ObservationBatch,
    utc_now_iso,
)
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3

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


class _StubFlyIoProvider(ExternalProvider):
    """Demonstrates how future cloud providers (Fly.io, Railway, Vercel) slot in trivially."""

    @property
    def source_id(self) -> str:
        return "external:fly"

    def collect(self) -> ExternalObservationBatch:
        ts = utc_now_iso()
        return ExternalObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=ts,
            finished_at=ts,
            status="ok",
            capabilities=("apps_discovery", "read_only"),
            observations=(
                ExternalEndpoint(
                    id="fly:app:lanarchy-relay",
                    name="lanarchy-relay",
                    provider="fly",
                    kind="app",
                    url="https://lanarchy-relay.fly.dev",
                    status="started",
                    region="sjc",
                    updatedAt=ts,
                    sourceId=self.source_id,
                ),
            ),
        )


class _CrashingExternalProvider(ExternalProvider):
    @property
    def source_id(self) -> str:
        return "external:broken"

    def collect(self) -> ExternalObservationBatch:
        raise RuntimeError("boom")


class TestExternalContract(unittest.TestCase):
    def test_external_endpoint_and_batch_contract(self) -> None:
        ep = ExternalEndpoint(
            id="cf:worker:edge-api",
            name="edge-api",
            provider="cloudflare",
            kind="worker",
            url="https://edge-api.example.workers.dev",
            status="active",
            region="global",
            updatedAt="2026-12-21T09:00:00Z",
            sourceId="external:cloudflare",
            metadata={"usageModel": "standard", "api_token": "MUST_BE_REDACTED", "secretKey": "NOPE"},
        )
        d = ep.to_dict()
        self.assertEqual(d["id"], "cf:worker:edge-api")
        self.assertEqual(d["kind"], "worker")
        self.assertEqual(d["sourceId"], "external:cloudflare")
        self.assertEqual(d["updatedAt"], "2026-12-21T09:00:00Z")
        # Secret keys stripped from serialized metadata
        self.assertNotIn("api_token", d["metadata"])
        self.assertNotIn("secretKey", d["metadata"])
        self.assertEqual(d["metadata"]["usageModel"], "standard")

        with self.assertRaises(ValueError):
            ExternalEndpoint(id="x", name="y", provider="z", kind="invalid_kind")

        fly = _StubFlyIoProvider()
        self.assertIsInstance(fly, BaseProvider)
        self.assertEqual(fly.provider_kind, "external")
        batch = fly.collect()
        self.assertIsInstance(batch, ObservationBatch)
        self.assertEqual(batch.to_coverage_dict()["providerKind"], "external")
        self.assertEqual(len(batch.endpoints), 1)

        endpoints, batches = collect_external_endpoints([fly, _CrashingExternalProvider()])
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(len(batches), 2)
        self.assertEqual(batches[0].status, "ok")
        self.assertEqual(batches[1].status, "unreachable")


class TestCloudflareExternalProvider(unittest.TestCase):
    def test_find_cf_binary_discovers_mise_install(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            cf_bin = home / ".local/share/mise/installs/npm-cf/1.0.0-beta.12/node_modules/.bin/cf"
            cf_bin.parent.mkdir(parents=True)
            cf_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            cf_bin.chmod(0o755)
            found = find_cf_binary(home_dir=home, which_fn=lambda _name: None)
            self.assertEqual(found, str(cf_bin))

    def test_cf_cli_json_banner_table_and_retired_worker_auto_disappears(self) -> None:
        invocations: list[list[str]] = []

        banner_workers_poll1 = (
            "\x1b[33m🍊☁️  cf · v1.0.0-beta.12\x1b[0m\n"
            "────────────────────────\n"
            + json.dumps(
                {
                    "result": [
                        {
                            "id": "w-omotenashi",
                            "name": "omotenashi",
                            "updated_on": "2026-11-01T00:00:00Z",
                            "subdomain": {"enabled": True, "name": "redlab"},
                        },
                        {
                            "id": "w-gateway",
                            "name": "edge-gw",
                            "updated_on": "2026-12-20T12:00:00Z",
                            "routes": [{"pattern": "gw.example.com/*"}],
                        },
                    ]
                }
            )
        )
        # Second poll: retired worker 'omotenashi' is gone!
        workers_poll2 = json.dumps(
            [
                {
                    "id": "w-gateway",
                    "name": "edge-gw",
                    "updated_on": "2026-12-21T12:00:00Z",
                    "routes": [{"pattern": "gw.example.com/*"}],
                }
            ]
        )
        tunnels_json = json.dumps(
            {
                "result": [
                    {
                        "id": "tun-abc-123",
                        "name": "homelab-ingress",
                        "status": "healthy",
                        "conns_active_at": "2026-12-21T10:00:00Z",
                        "connections": [{"colo_name": "SJC"}, {"colo_name": "LAX"}],
                    },
                    {
                        "id": "tun-old-999",
                        "name": "deleted-tunnel",
                        "status": "down",
                        "deleted_at": "2026-12-01T00:00:00Z",
                    },
                ]
            }
        )

        poll_counter = {"n": 0}

        def fake_runner(args: list[str], _timeout: float):
            invocations.append(args)
            # NEVER invoke deprecated wrangler!
            self.assertNotIn("wrangler", " ".join(args).lower())
            if "workers" in args:
                poll_counter["n"] += 1
                return 0, (banner_workers_poll1 if poll_counter["n"] == 1 else workers_poll2), ""
            if "tunnels" in args:
                return 0, tunnels_json, ""
            return 1, "", "unexpected command"

        with tempfile.TemporaryDirectory() as td:
            fake_cf = Path(td) / "cf"
            fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_cf.chmod(0o755)

            prov = CloudflareExternalProvider(cf_binary=fake_cf, runner=fake_runner)
            b1 = prov.collect()
            self.assertEqual(b1.status, "ok")
            names1 = [ep.name for ep in b1.endpoints]
            self.assertEqual(names1, ["omotenashi", "edge-gw", "homelab-ingress"])
            # Deleted tunnel excluded
            self.assertNotIn("deleted-tunnel", names1)
            omo = next(ep for ep in b1.endpoints if ep.name == "omotenashi")
            self.assertEqual(omo.url, "https://omotenashi.redlab.workers.dev")
            tun = next(ep for ep in b1.endpoints if ep.kind == "tunnel")
            self.assertEqual(tun.region, "SJC,LAX")
            self.assertEqual(tun.status, "healthy")

            # Poll 2: retired worker disappears automatically!
            b2 = prov.collect()
            self.assertEqual(b2.status, "ok")
            names2 = [ep.name for ep in b2.endpoints]
            self.assertNotIn("omotenashi", names2)
            self.assertEqual(names2, ["edge-gw", "homelab-ingress"])

        # Verify ASCII table parsing fallback as well
        table_text = (
            "NAME        ID          UPDATED_ON\n"
            "table-wkr   w-tbl-1     2026-12-21T01:00:00Z\n"
        )
        tbl_eps = parse_cf_workers_output(table_text, workers_subdomain="myacct")
        self.assertEqual(len(tbl_eps), 1)
        self.assertEqual(tbl_eps[0].name, "table-wkr")
        self.assertEqual(tbl_eps[0].url, "https://table-wkr.myacct.workers.dev")

        pages_eps = parse_cf_pages_output([{"name": "docs-site", "subdomain": "docs-site.pages.dev"}])
        self.assertEqual(pages_eps[0].kind, "app")
        self.assertEqual(pages_eps[0].url, "https://docs-site.pages.dev")

    def test_cf_missing_cli_graceful_disabled_and_0600_api_fallback(self) -> None:
        old_tok = os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        old_acc = os.environ.pop("CLOUDFLARE_ACCOUNT_ID", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                missing_sec = home / "cf-secrets.json"
                prov_off = CloudflareExternalProvider(
                    secrets_path=missing_sec,
                    home_dir=home,
                    which_fn=lambda _name: None,
                )
                self.assertFalse(prov_off.probe()["available"])
                self.assertEqual(prov_off.collect().status, "disabled")

                # World-readable secrets rejected
                open_sec = home / "open-cf.json"
                open_sec.write_text('{"apiToken":"tok","accountId":"acc123"}', encoding="utf-8")
                open_sec.chmod(0o644)
                prov_open = CloudflareExternalProvider(
                    secrets_path=open_sec,
                    home_dir=home,
                    which_fn=lambda _name: None,
                )
                self.assertEqual(prov_open.collect().status, "disabled")

                # Mode-0600 secrets enable read-only v4 API fallback
                good_sec = home / "good-cf.json"
                good_sec.write_text('{"apiToken":"cf-ro-token","accountId":"acc123"}', encoding="utf-8")
                good_sec.chmod(0o600)
                seen_urls: list[str] = []

                def fake_api(url: str, headers: dict[str, str], _timeout: float):
                    self.assertEqual(headers["Authorization"], "Bearer cf-ro-token")
                    seen_urls.append(url)
                    if url.endswith("/workers/subdomain"):
                        return {"result": {"subdomain": "homelab"}}
                    if url.endswith("/workers/scripts"):
                        return {"result": [{"id": "api-worker", "modified_on": "2026-12-21T00:00:00Z"}]}
                    if "/cfd_tunnel" in url:
                        return {"result": [{"id": "t1", "name": "edge-tun", "status": "healthy"}]}
                    return {"result": []}

                prov_api = CloudflareExternalProvider(
                    secrets_path=good_sec,
                    home_dir=home,
                    which_fn=lambda _name: None,
                    api_getter=fake_api,
                )
                batch = prov_api.collect()
                self.assertEqual(batch.status, "ok")
                self.assertEqual(batch.metadata["mode"], "cf_api")
                self.assertEqual([e.name for e in batch.endpoints], ["api-worker", "edge-tun"])
                self.assertEqual(batch.endpoints[0].url, "https://api-worker.homelab.workers.dev")
                self.assertTrue(any("/accounts/acc123/workers/scripts" in u for u in seen_urls))
                self.assertTrue(any("/accounts/acc123/cfd_tunnel?is_deleted=false" in u for u in seen_urls))
        finally:
            if old_tok is not None:
                os.environ["CLOUDFLARE_API_TOKEN"] = old_tok
            if old_acc is not None:
                os.environ["CLOUDFLARE_ACCOUNT_ID"] = old_acc


class TestModalExternalProvider(unittest.TestCase):
    def test_modal_json_parsing_toml_redaction_and_missing_cli(self) -> None:
        modal_json = json.dumps(
            [
                {
                    "App ID": "ap-12345",
                    "Description": "whisper-transcriber",
                    "State": "deployed",
                    "Tasks": 2,
                    "Created at": "2026-12-20T08:00:00Z",
                    "Stopped at": "",
                    "URL": "https://red--whisper-transcriber.modal.run",
                },
                {
                    "App ID": "ap-99999",
                    "Description": "retired-job",
                    "State": "stopped",
                    "Tasks": 0,
                    "Stopped at": "2026-12-10T00:00:00Z",
                },
            ]
        )

        eps, skipped = parse_modal_apps_output(modal_json)
        self.assertEqual(skipped, 1)
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0].id, "modal:ap-12345")
        self.assertEqual(eps[0].name, "whisper-transcriber")
        self.assertEqual(eps[0].kind, "app")
        self.assertEqual(eps[0].status, "deployed")
        self.assertEqual(eps[0].url, "https://red--whisper-transcriber.modal.run")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            toml_file = home / ".modal.toml"
            toml_file.write_text(
                '[prod]\n'
                'active = true\n'
                'environment = "main"\n'
                'token_id = "ak-SUPERSECRETID"\n'
                'token_secret = "as-SUPERSECRETVAL"\n',
                encoding="utf-8",
            )

            # Profile inspection NEVER exposes tokens!
            prof = inspect_modal_toml_profile(toml_file)
            self.assertTrue(prof["present"])
            self.assertEqual(prof["activeProfile"], "prod")
            self.assertEqual(prof["environment"], "main")
            self.assertNotIn("SUPERSECRET", json.dumps(prof))

            # Missing modal binary -> gracefully disabled, zero token leakage
            prov_missing = ModalExternalProvider(home_dir=home, which_fn=lambda _n: None)
            self.assertFalse(prov_missing.probe()["available"])
            b_missing = prov_missing.collect()
            self.assertEqual(b_missing.status, "disabled")
            self.assertNotIn("SUPERSECRET", json.dumps(b_missing.to_dict()))
            self.assertNotIn("SUPERSECRET", json.dumps(b_missing.metadata))

            # Installed modal binary -> invokes `modal app list --json -e main`
            fake_modal = home / "modal"
            fake_modal.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_modal.chmod(0o755)
            seen_cmds: list[list[str]] = []

            def fake_runner(args: list[str], _timeout: float):
                seen_cmds.append(args)
                return 0, modal_json, ""

            prov_ok = ModalExternalProvider(
                modal_binary=fake_modal,
                modal_toml_path=toml_file,
                runner=fake_runner,
            )
            b_ok = prov_ok.collect()
            self.assertEqual(b_ok.status, "ok")
            self.assertEqual(seen_cmds[0][1:], ["app", "list", "--json", "-e", "main"])
            self.assertEqual(len(b_ok.endpoints), 1)
            self.assertNotIn("SUPERSECRET", json.dumps(b_ok.to_dict()))
            self.assertNotIn("SUPERSECRET", json.dumps(b_ok.metadata))


class TestTailscaleOverlayProvider(unittest.TestCase):
    def test_tailscale_overlay_isolation_never_pollutes_physical_lan_counts(self) -> None:
        self.assertIs(TailscaleProvider, TailscaleOverlayProvider)
        self.assertTrue(issubclass(TailscaleOverlayProvider, NetworkProvider))

        ts_payload = {
            "BackendState": "Running",
            "CurrentTailnet": {"Name": "red.ts.net", "MagicDNSSuffix": "tail1234.ts.net"},
            "Self": {
                "ID": "self-1",
                "HostName": "omarchy",
                "DNSName": "omarchy.tail1234.ts.net.",
                "OS": "linux",
                "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
                "Online": True,
                "Active": True,
            },
            "Peer": {
                "nodekey:aaa": {
                    "ID": "peer-1",
                    "HostName": "nas",
                    "DNSName": "nas.tail1234.ts.net.",
                    "OS": "linux",
                    "TailscaleIPs": ["100.64.0.20"],
                    "Online": True,
                    "Active": True,
                    "LastHandshake": "2026-12-21T10:00:00Z",
                    "Relay": "sjc",
                    "CapMap": {"https://tailscale.com/cap/funnel": []},
                },
                "nodekey:bbb": {
                    "ID": "peer-2",
                    "HostName": "travel-laptop",
                    "DNSName": "travel-laptop.tail1234.ts.net.",
                    "OS": "macOS",
                    "TailscaleIPs": ["100.64.0.30"],
                    "Online": False,
                    "Active": False,
                    "LastSeen": "2026-12-20T18:00:00Z",
                },
            },
        }

        with tempfile.TemporaryDirectory() as td:
            fake_ts = Path(td) / "tailscale"
            fake_ts.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_ts.chmod(0o755)

            prov = TailscaleOverlayProvider(
                tailscale_binary=fake_ts,
                runner=lambda _args, _t: (0, json.dumps(ts_payload), ""),
            )
            ts_batch = prov.collect()
            self.assertEqual(ts_batch.status, "ok")
            self.assertEqual(ts_batch.metadata["overlayOnlineCount"], 2)
            self.assertEqual(ts_batch.metadata["overlayTotalCount"], 3)

            # All emitted ClientObservations & DnsRecordObservations are scope="overlay"
            clients = [o for o in ts_batch.observations if o.kind == "client"]
            dns_recs = [o for o in ts_batch.observations if o.kind == "dns_record"]
            self.assertEqual(len(clients), 3)
            self.assertTrue(all(c.scope == "overlay" for c in clients))
            # NEVER sets connected=True/False so LAN online/offline counts stay pure
            self.assertTrue(all(c.connected is None for c in clients))
            self.assertTrue(all(r.scope == "overlay" for r in dns_recs))
            self.assertEqual(len(dns_recs), 4)  # self IPv4+IPv6 + 2 peers

            # Funnel peer classified as kind="funnel"
            ep_by_name = {e["name"]: e for e in ts_batch.metadata["overlayEndpoints"]}
            self.assertEqual(ep_by_name["nas"]["kind"], "funnel")
            self.assertEqual(ep_by_name["travel-laptop"]["kind"], "overlay")

            # Verify end-to-end Snapshot v3: physical LAN online/offline counts UNCHANGED!
            now = utc_now_iso()
            lan_batch = ObservationBatch(
                source_id="local:network",
                provider_kind="network",
                started_at=now,
                finished_at=now,
                status="ok",
                observations=(
                    NeighborObservation(
                        ip="192.168.1.1",
                        mac="1c:6a:1b:18:b4:d9",
                        interface="eth0",
                        states=("REACHABLE",),
                        is_gateway=True,
                        source_id="local:network",
                        observed_at=now,
                    ),
                ),
            )
            snap_lan_only = build_snapshot_v3([lan_batch])
            snap_with_ts = build_snapshot_v3([lan_batch, ts_batch])
            self.assertEqual(validate_snapshot_v3(snap_with_ts), [])
            # Physical LAN online count must NOT be inflated by Tailscale Online:true!
            self.assertEqual(snap_with_ts["summary"]["hostsOnline"], snap_lan_only["summary"]["hostsOnline"])
            # Offline count must NOT be inflated by Tailscale Online:false!
            self.assertEqual(snap_with_ts["summary"]["hostsOffline"], 0)

        # Missing CLI -> disabled cleanly
        off_prov = TailscaleOverlayProvider(which_fn=lambda _n: None)
        self.assertEqual(off_prov.collect().status, "disabled")

        # Stopped / NeedsLogin backend states handled honestly
        with tempfile.TemporaryDirectory() as td:
            fake_ts = Path(td) / "tailscale"
            fake_ts.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_ts.chmod(0o755)
            stopped = TailscaleOverlayProvider(
                tailscale_binary=fake_ts,
                runner=lambda _a, _t: (0, '{"BackendState":"Stopped"}', ""),
            )
            self.assertEqual(stopped.collect().status, "disabled")
            login = TailscaleOverlayProvider(
                tailscale_binary=fake_ts,
                runner=lambda _a, _t: (0, '{"BackendState":"NeedsLogin"}', ""),
            )
            self.assertEqual(login.collect().status, "auth_failed")

    def test_cf_cli_auth_error_maps_to_auth_failed(self) -> None:
        old_tok = os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        old_acc = os.environ.pop("CLOUDFLARE_ACCOUNT_ID", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                fake_cf = home / "cf"
                fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_cf.chmod(0o755)
                prov = CloudflareExternalProvider(
                    cf_binary=fake_cf,
                    secrets_path=home / "no-secrets.json",
                    runner=lambda _a, _t: (1, "", "Error: Not logged in. Run `cf auth login`."),
                )
                batch = prov.collect()
                self.assertEqual(batch.status, "auth_failed")
        finally:
            if old_tok is not None:
                os.environ["CLOUDFLARE_API_TOKEN"] = old_tok
            if old_acc is not None:
                os.environ["CLOUDFLARE_ACCOUNT_ID"] = old_acc


class TestPhase3GlobalInvariants(unittest.TestCase):
    def test_zero_write_methods_stdlib_only_and_no_wrangler_across_phase3_files(self) -> None:
        for cls in (ExternalProvider, CloudflareExternalProvider, ModalExternalProvider, TailscaleOverlayProvider):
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
        allowed_internal = {"collectors", "plugin_paths"}
        stdlib_names = set(sys.stdlib_module_names)
        phase3_files = ("caddy.py", "traefik.py", "npm.py", "unifi_v1.py", "external.py")

        for fname in phase3_files:
            src = (collectors_dir / fname).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=fname)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(top, stdlib_names | allowed_internal, f"{fname} imports {alias.name!r}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".", 1)[0]
                    self.assertIn(top, stdlib_names | allowed_internal, f"{fname} imports {node.module!r}")
                elif isinstance(node, ast.keyword) and node.arg == "method":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.assertEqual(node.value.value.upper(), "GET", f"{fname} uses non-GET HTTP method")

        # Verify external.py never executes or references 'wrangler' in any string literal outside docstrings
        ext_tree = ast.parse((collectors_dir / "external.py").read_text(encoding="utf-8"), filename="external.py")
        docstring_nodes: set[int] = set()
        for node in ast.walk(ext_tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                    docstring_nodes.add(id(node.body[0].value))
        for node in ast.walk(ext_tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstring_nodes:
                self.assertNotIn("wrangler", node.value.lower(), "external.py must NEVER use deprecated wrangler!")


if __name__ == "__main__":
    unittest.main()
