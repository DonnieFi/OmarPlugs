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
    ExternalEndpointObservation,
    NeighborObservation,
    NetworkProvider,
    ObservationBatch,
    ProviderRegistry,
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

    def collect(self) -> ObservationBatch:
        ts = utc_now_iso()
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=ts,
            finished_at=ts,
            status="ok",
            capabilities=("apps_discovery", "read_only"),
            observations=(
                ExternalEndpointObservation(
                    endpoint_id="fly:app:lanarchy-relay",
                    source_id=self.source_id,
                    platform="fly",
                    observed_at=ts,
                    kind="app",
                    hostname="lanarchy-relay.fly.dev",
                    url="https://lanarchy-relay.fly.dev",
                    status="started",
                    provenance="observed",
                ),
            ),
        )


class _CrashingExternalProvider(ExternalProvider):
    @property
    def source_id(self) -> str:
        return "external:broken"

    def collect(self) -> ObservationBatch:
        raise RuntimeError("boom")


class TestExternalContract(unittest.TestCase):
    def test_external_endpoint_and_batch_contract(self) -> None:
        ep = ExternalEndpointObservation(
            endpoint_id="cf:worker:edge-api",
            source_id="external:cloudflare",
            platform="cloudflare",
            observed_at="2026-12-21T09:00:00Z",
            kind="worker",
            hostname="edge-api.example.workers.dev",
            url="https://edge-api.example.workers.dev",
            status="active",
            provenance="observed",
        )
        d = ep.to_dict()
        self.assertEqual(d["observationKind"], "external_endpoint")
        self.assertEqual(d["id"], "cf:worker:edge-api")
        self.assertEqual(d["platform"], "cloudflare")
        self.assertEqual(d["kind"], "worker")
        self.assertEqual(d["hostname"], "edge-api.example.workers.dev")
        self.assertEqual(d["sourceId"], "external:cloudflare")
        self.assertEqual(d["observedAt"], "2026-12-21T09:00:00Z")
        self.assertEqual(d["provenance"], "observed")

        with self.assertRaises(ValueError):
            ExternalEndpointObservation(
                endpoint_id="x", source_id="s", platform="p", observed_at="t", provenance="bogus"
            )

        fly = _StubFlyIoProvider()
        self.assertIsInstance(fly, BaseProvider)
        self.assertEqual(fly.provider_kind, "external")
        batch = fly.collect()
        self.assertIsInstance(batch, ObservationBatch)
        self.assertEqual(batch.to_coverage_dict()["providerKind"], "external")
        self.assertEqual(len(batch.observations), 1)

        endpoints, batches = collect_external_endpoints([fly, _CrashingExternalProvider()])
        self.assertEqual(len(endpoints), 1)
        self.assertIsInstance(endpoints[0], ExternalEndpointObservation)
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

    def test_cf_natural_version_sort_table_empty_cells_and_route_urls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            for version in ("1.9.0", "1.10.0"):
                cf_bin = home / f".local/share/mise/installs/npm-cf/{version}/node_modules/.bin/cf"
                cf_bin.parent.mkdir(parents=True)
                cf_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                cf_bin.chmod(0o755)
            found = find_cf_binary(home_dir=home, which_fn=lambda _name: None)
            self.assertEqual(
                found,
                str(home / ".local/share/mise/installs/npm-cf/1.10.0/node_modules/.bin/cf"),
            )

        box_table = (
            "│ NAME │ ID │ UPDATED_ON │\n"
            "│ wkr-box │ │ 2026-12-21T01:00:00Z │\n"
        )
        eps = parse_cf_workers_output(box_table)
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0].endpoint_id, "cf:worker:wkr-box")
        self.assertEqual(eps[0].observed_at, "2026-12-21T01:00:00Z")

        route_eps = parse_cf_workers_output(
            [{"id": "w-route", "name": "route-worker", "routes": ["https://gw.example.com/*"]}]
        )
        self.assertEqual(route_eps[0].url, "https://gw.example.com")
        self.assertEqual(route_eps[0].hostname, "gw.example.com")

    def test_cf_account_id_is_url_quoted(self) -> None:
        old_tok = os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        old_acc = os.environ.pop("CLOUDFLARE_ACCOUNT_ID", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                sec = home / "cf-secrets.json"
                sec.write_text('{"apiToken":"tok","accountId":"acc/123"}', encoding="utf-8")
                sec.chmod(0o600)
                seen: list[str] = []

                def fake_api(url: str, _headers: dict[str, str], _timeout: float):
                    seen.append(url)
                    if url.endswith("/workers/subdomain"):
                        return {"result": {"subdomain": "homelab"}}
                    return {"result": []}

                prov = CloudflareExternalProvider(
                    secrets_path=sec,
                    home_dir=home,
                    which_fn=lambda _name: None,
                    api_getter=fake_api,
                )
                self.assertEqual(prov.collect().status, "ok")
                self.assertTrue(any("/accounts/acc%2F123/workers/scripts" in u for u in seen), seen)
        finally:
            if old_tok is not None:
                os.environ["CLOUDFLARE_API_TOKEN"] = old_tok
            if old_acc is not None:
                os.environ["CLOUDFLARE_ACCOUNT_ID"] = old_acc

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
            eps1 = [o for o in b1.observations if isinstance(o, ExternalEndpointObservation)]
            ids1 = [ep.endpoint_id for ep in eps1]
            self.assertEqual(ids1, ["cf:worker:w-omotenashi", "cf:worker:w-gateway", "cf:tunnel:tun-abc-123"])
            # Deleted tunnel excluded
            self.assertNotIn("cf:tunnel:tun-old-999", ids1)
            omo = next(ep for ep in eps1 if ep.endpoint_id == "cf:worker:w-omotenashi")
            self.assertEqual(omo.url, "https://omotenashi.redlab.workers.dev")
            self.assertEqual(omo.hostname, "omotenashi.redlab.workers.dev")
            self.assertEqual(omo.platform, "cloudflare")
            self.assertEqual(omo.kind, "worker")
            self.assertEqual(omo.provenance, "observed")
            tun = next(ep for ep in eps1 if ep.kind == "tunnel")
            self.assertEqual(tun.endpoint_id, "cf:tunnel:tun-abc-123")
            self.assertEqual(tun.status, "healthy")

            # Poll 2: retired worker disappears automatically!
            b2 = prov.collect()
            self.assertEqual(b2.status, "ok")
            ids2 = [o.endpoint_id for o in b2.observations if isinstance(o, ExternalEndpointObservation)]
            self.assertNotIn("cf:worker:w-omotenashi", ids2)
            self.assertEqual(ids2, ["cf:worker:w-gateway", "cf:tunnel:tun-abc-123"])

        # Verify ASCII table parsing fallback as well
        table_text = (
            "NAME        ID          UPDATED_ON\n"
            "table-wkr   w-tbl-1     2026-12-21T01:00:00Z\n"
        )
        tbl_eps = parse_cf_workers_output(table_text, workers_subdomain="myacct")
        self.assertEqual(len(tbl_eps), 1)
        self.assertEqual(tbl_eps[0].endpoint_id, "cf:worker:w-tbl-1")
        self.assertEqual(tbl_eps[0].url, "https://table-wkr.myacct.workers.dev")
        self.assertEqual(tbl_eps[0].hostname, "table-wkr.myacct.workers.dev")

        pages_eps = parse_cf_pages_output([{"name": "docs-site", "subdomain": "docs-site.pages.dev"}])
        self.assertEqual(pages_eps[0].kind, "app")
        self.assertEqual(pages_eps[0].url, "https://docs-site.pages.dev")
        self.assertEqual(pages_eps[0].hostname, "docs-site.pages.dev")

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
                eps = [o for o in batch.observations if isinstance(o, ExternalEndpointObservation)]
                self.assertEqual(
                    [e.endpoint_id for e in eps],
                    ["cf:worker:api-worker", "cf:tunnel:t1"],
                )
                self.assertEqual(eps[0].url, "https://api-worker.homelab.workers.dev")
                self.assertEqual(eps[0].account, "acc123")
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
        self.assertEqual(eps[0].endpoint_id, "modal:ap-12345")
        self.assertEqual(eps[0].platform, "modal")
        self.assertEqual(eps[0].kind, "app")
        self.assertEqual(eps[0].status, "deployed")
        self.assertEqual(eps[0].url, "https://red--whisper-transcriber.modal.run")
        self.assertEqual(eps[0].hostname, "red--whisper-transcriber.modal.run")
        self.assertEqual(eps[0].provenance, "observed")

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
            toml_file.chmod(0o600)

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
            self.assertNotIn("SUPERSECRET", json.dumps(dict(b_missing.metadata)))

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
            self.assertEqual(len(b_ok.observations), 1)
            self.assertIsInstance(b_ok.observations[0], ExternalEndpointObservation)
            self.assertEqual(b_ok.observations[0].endpoint_id, "modal:ap-12345")
            self.assertNotIn("SUPERSECRET", json.dumps(b_ok.to_dict()))
            self.assertNotIn("SUPERSECRET", json.dumps(dict(b_ok.metadata)))


    def test_modal_toml_requires_0600_regular_owner_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            toml_file = home / ".modal.toml"
            toml_file.write_text(
                '[prod]\nactive = true\nenvironment = "main"\ntoken_secret = "SECRET"\n',
                encoding="utf-8",
            )
            toml_file.chmod(0o644)
            self.assertFalse(inspect_modal_toml_profile(toml_file)["present"])

            toml_file.chmod(0o600)
            self.assertTrue(inspect_modal_toml_profile(toml_file)["present"])

            link = home / "link.toml"
            link.symlink_to(toml_file)
            self.assertFalse(inspect_modal_toml_profile(link)["present"])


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

            # Funnel peer classified as kind="funnel" and emitted as external endpoints
            ext_eps = [o for o in ts_batch.observations if isinstance(o, ExternalEndpointObservation)]
            self.assertEqual(len(ext_eps), 3)
            self.assertTrue(all(e.platform == "tailscale" and e.provenance == "observed" for e in ext_eps))
            ep_by_host = {e.hostname: e for e in ext_eps}
            self.assertEqual(ep_by_host["nas.tail1234.ts.net"].kind, "funnel")
            self.assertEqual(ep_by_host["travel-laptop.tail1234.ts.net"].kind, "overlay")
            self.assertEqual(ep_by_host["nas.tail1234.ts.net"].status, "online")
            self.assertEqual(ep_by_host["travel-laptop.tail1234.ts.net"].status, "offline")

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


class TestExternalRegistrySnapshotIntegration(unittest.TestCase):
    def test_cloudflare_modal_tailscale_through_registry_and_snapshot(self) -> None:
        old_tok = os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        old_acc = os.environ.pop("CLOUDFLARE_ACCOUNT_ID", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                fake_cf = home / "cf"
                fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_cf.chmod(0o755)
                fake_modal = home / "modal"
                fake_modal.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_modal.chmod(0o755)
                fake_ts = home / "tailscale"
                fake_ts.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_ts.chmod(0o755)

                cf = CloudflareExternalProvider(
                    cf_binary=fake_cf,
                    secrets_path=home / "missing-secrets.json",
                    runner=lambda args, _t: (
                        0,
                        json.dumps(
                            [
                                {"id": "w-1", "name": "edge", "updated_on": "2026-12-21T00:00:00Z"}
                            ]
                        )
                        if "workers" in args
                        else json.dumps(
                            {"result": [{"id": "t-1", "name": "ingress", "status": "healthy"}]}
                        ),
                        "",
                    ),
                )
                modal = ModalExternalProvider(
                    modal_binary=fake_modal,
                    runner=lambda _a, _t: (
                        0,
                        json.dumps(
                            [
                                {
                                    "App ID": "ap-1",
                                    "Description": "relay",
                                    "State": "deployed",
                                    "URL": "https://relay.modal.run",
                                }
                            ]
                        ),
                        "",
                    ),
                )
                ts_payload = {
                    "BackendState": "Running",
                    "Self": {
                        "ID": "self-1",
                        "HostName": "omarchy",
                        "DNSName": "omarchy.tail1234.ts.net.",
                        "TailscaleIPs": ["100.64.0.10"],
                        "Online": True,
                    },
                }
                ts = TailscaleOverlayProvider(
                    tailscale_binary=fake_ts,
                    runner=lambda _a, _t: (0, json.dumps(ts_payload), ""),
                )

                reg = ProviderRegistry()
                reg.register(cf)
                reg.register(modal)
                reg.register(ts)
                batches = reg.collect_all()
                statuses = {b.source_id: b.status for b in batches}
                self.assertEqual(statuses["external:cloudflare"], "ok")
                self.assertEqual(statuses["external:modal"], "ok")
                self.assertEqual(statuses["overlay:tailscale"], "ok")
                for batch in batches:
                    for obs in batch.observations:
                        if isinstance(obs, ExternalEndpointObservation):
                            self.assertEqual(obs.source_id, batch.source_id)

                snap = build_snapshot_v3(batches)
                self.assertEqual(validate_snapshot_v3(snap), [])
                platforms = {e["platform"] for e in snap["externalEndpoints"]}
                self.assertTrue({"cloudflare", "modal", "tailscale"} <= platforms)
                hosts = {e["hostname"] for e in snap["externalEndpoints"]}
                self.assertIn("omarchy.tail1234.ts.net", hosts)
                self.assertIn("relay.modal.run", hosts)
                ids = {e["endpointId"] for e in snap["externalEndpoints"]}
                self.assertIn("cf:worker:w-1", ids)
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
