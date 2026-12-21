"""Unit tests for collectors.providers (read-only provider contracts & registry)."""
from __future__ import annotations

import ast
import inspect
import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from threading import Event
from unittest.mock import patch

from collectors import ExternalProvider, ExternalEndpointObservation
from pathlib import Path

from collectors.local_net import LocalDnsProvider, LocalNetworkProvider
from collectors.providers import (
    BaseProvider,
    ClientObservation,
    DhcpLease,
    DnsProvider,
    DnsRecord,
    InterfaceObservation,
    MdnsObservation,
    NeighborObservation,
    NetworkProvider,
    ObservationBatch,
    ProviderRegistry,
    ProxyProvider,
    ProxyRoute,
    ProxyUpstream,
    ResolverStatus,
    VALID_PROVIDER_STATUSES,
    utc_now_iso,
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


class _StubDnsProvider(DnsProvider):
    def __init__(self, sid: str = "dns:stub", status: str = "ok") -> None:
        self._sid = sid
        self._status = status

    @property
    def source_id(self) -> str:
        return self._sid

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("dns_hosts", "dhcp_leases", "resolver_status")

    def collect(self) -> ObservationBatch:
        ts = utc_now_iso()
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=ts,
            finished_at=ts,
            status=self._status,
            capabilities=self.capabilities,
            observations=(
                DnsRecord(
                    owner="deba.lan",
                    record_type="A",
                    value="192.168.1.176",
                    source_id=self.source_id,
                    observed_at=ts,
                ),
                DhcpLease(
                    ip="192.168.1.176",
                    mac="18:c0:4d:69:2e:a6",
                    hostname="deba",
                    source_id=self.source_id,
                    observed_at=ts,
                ),
                ResolverStatus(
                    resolver_id="resolver:192.168.1.7",
                    address="192.168.1.7",
                    name="suji",
                    source_id=self.source_id,
                    observed_at=ts,
                ),
            ),
        )


class _StubProxyProvider(ProxyProvider):
    @property
    def source_id(self) -> str:
        return "proxy:caddy"

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("http_routes",)

    def collect(self) -> ObservationBatch:
        ts = utc_now_iso()
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=ts,
            finished_at=ts,
            status="ok",
            capabilities=self.capabilities,
            observations=(
                ProxyRoute(
                    route_id="route:git.lan",
                    source_id=self.source_id,
                    observed_at=ts,
                    host_patterns=("git.lan",),
                    path_patterns=("/",),
                    upstreams=(ProxyUpstream(dial="192.168.1.64:3000", host="192.168.1.64", port=3000),),
                    proxy_host_ip="192.168.1.10",
                ),
            ),
        )


class _FailingNetworkProvider(NetworkProvider):
    @property
    def source_id(self) -> str:
        return "net:failing"

    def probe(self) -> dict:
        raise RuntimeError("socket permission denied")

    def collect(self) -> ObservationBatch:
        raise ConnectionError("controller timed out")


class TestProvidersContract(unittest.TestCase):
    def test_external_contract(self):
        endpoint = ExternalEndpointObservation("one", "edge", "worker", utc_now_iso(),
                                               kind="function", upstreams=("api.lan:80",))

        class Edge(ExternalProvider):
            source_id = "edge"

            def collect(self):
                ts = utc_now_iso()
                return ObservationBatch("edge", self.provider_kind, ts, ts, "ok", observations=(endpoint,))

        registry = ProviderRegistry()
        registry.register(Edge())
        batch, = registry.collect_all(kinds=["external"])
        self.assertEqual(batch.to_dict()["observations"][0]["kind"], "function")
        with self.assertRaises(FrozenInstanceError):
            endpoint.status = "down"

    def test_reject_foreign_batches_and_suppress_credentials(self):
        registry = ProviderRegistry()
        provider = _StubDnsProvider()
        registry.register(provider)
        good = provider.collect()
        for bad in (replace(good, source_id="other"), replace(good, provider_kind="proxy"),
                    replace(good, observations=(replace(good.observations[0], source_id="other"),))):
            with patch.object(provider, "collect", return_value=bad):
                batch, = registry.collect_all()
                self.assertEqual((batch.status, batch.observations), ("unreachable", ()))
        secret = "Authorization: Bearer secret\nTraceback"
        with patch.object(provider, "collect", side_effect=RuntimeError(secret)):
            batch, = registry.collect_all()
            self.assertEqual(batch.to_coverage_dict()["error"], "RuntimeError")
        with patch.object(provider, "collect", return_value=replace(good, error=secret)):
            self.assertNotIn("secret", registry.collect_all()[0].error)

    def test_deadline_preserves_healthy_sibling(self):
        registry = ProviderRegistry()
        slow = _StubDnsProvider()
        registry.register(slow)
        registry.register(_StubProxyProvider())
        stop = Event()
        try:
            with patch.object(slow, "collect", side_effect=lambda: stop.wait(2)):
                failed, healthy = registry.collect_all(timeout_s=0.08)
                self.assertEqual(failed.error, "ProviderTimeout")
                self.assertEqual(healthy.status, "ok")
        finally:
            stop.set()

    def test_zero_write_or_mutation_methods_on_provider_contracts(self) -> None:
        provider_classes = (
            BaseProvider,
            DnsProvider,
            ProxyProvider,
            NetworkProvider,
            ExternalProvider,
            LocalNetworkProvider,
            LocalDnsProvider,
            ProviderRegistry,
        )
        for cls in provider_classes:
            for name, _member in inspect.getmembers(cls):
                if name.startswith("_"):
                    continue
                low = name.lower()
                for forbidden in FORBIDDEN_MUTATION_PREFIXES:
                    self.assertFalse(
                        low.startswith(forbidden),
                        f"{cls.__name__}.{name} violates read-only contract (prefix {forbidden!r})",
                    )

    def test_provider_kind_defaults(self) -> None:
        self.assertEqual(_StubDnsProvider().provider_kind, "dns")
        self.assertEqual(_StubProxyProvider().provider_kind, "proxy")
        self.assertEqual(_FailingNetworkProvider().provider_kind, "network")

    def test_observation_batch_validates_status_and_kind(self) -> None:
        ts = utc_now_iso()
        for status in VALID_PROVIDER_STATUSES:
            batch = ObservationBatch(
                source_id="test:src",
                provider_kind="dns",
                started_at=ts,
                finished_at=ts,
                status=status,
            )
            cov = batch.to_coverage_dict()
            self.assertEqual(cov["status"], status)
            self.assertEqual(cov["sourceId"], "test:src")
            self.assertEqual(cov["providerKind"], "dns")

        with self.assertRaises(ValueError):
            ObservationBatch("test:src", "dns", ts, ts, "invented_status")

        with self.assertRaises(ValueError):
            ObservationBatch("test:src", "invalid_kind", ts, ts, "ok")

    def test_observation_dataclasses_serialize_cleanly(self) -> None:
        ts = utc_now_iso()
        obs_list = [
            DnsRecord(owner="a.lan", record_type="A", value="192.168.1.2", source_id="s", observed_at=ts),
            DhcpLease(ip="192.168.1.2", mac="aa:bb:cc:dd:ee:ff", source_id="s", observed_at=ts),
            ResolverStatus(resolver_id="r:1", address="192.168.1.7", source_id="s", observed_at=ts),
            ProxyRoute(route_id="rt:1", source_id="s", observed_at=ts, host_patterns=("a.lan",)),
            NeighborObservation(ip="192.168.1.2", interface="wlp2s0", states=("REACHABLE",), source_id="s", observed_at=ts),
            InterfaceObservation(name="wlp2s0", host_name="box", source_id="s", observed_at=ts, link_speed_mbit=866.7, rx_bytes_per_sec=1200.0),
            ClientObservation(source_id="s", observed_at=ts, name="box", ip="192.168.1.2"),
            MdnsObservation(
                service_type="_ssh._tcp",
                instance_name="box",
                host_target="box.local",
                addresses=("192.168.1.2",),
                port=22,
                txt={},
                interface="wlp2s0",
                domain="local",
                source_id="s",
                observed_at=ts,
            ),
        ]
        for obs in obs_list:
            d = obs.to_dict()
            self.assertEqual(d["sourceId"], "s")
            self.assertEqual(d["observedAt"], ts)
            self.assertIn(d["provenance"], ("observed", "configured", "derived"))
            self.assertTrue(d["kind"])

        with self.assertRaises(ValueError):
            DnsRecord(owner="a.lan", record_type="A", value="1.2.3.4", source_id="s", observed_at=ts, provenance="guessed")

    def test_registry_register_filter_and_fault_isolation(self) -> None:
        reg = ProviderRegistry()
        dns = _StubDnsProvider()
        proxy = _StubProxyProvider()
        failing = _FailingNetworkProvider()

        reg.register(dns)
        reg.register(proxy)
        reg.register(failing)
        self.assertEqual(len(reg), 3)
        self.assertIn("dns:stub", reg)
        self.assertEqual(len(reg.by_kind("dns")), 1)
        self.assertEqual(len(reg.by_kind("proxy")), 1)
        self.assertEqual(len(reg.by_kind("network")), 1)

        with self.assertRaises(ValueError):
            reg.register(dns)  # duplicate source_id rejected unless replace=True

        reg.register(_StubDnsProvider(status="partial"), replace=True)
        self.assertEqual(len(reg), 3)

        probes = reg.probe_all()
        self.assertTrue(probes["dns:stub"]["available"])
        self.assertFalse(probes["net:failing"]["available"])
        self.assertIn("RuntimeError", probes["net:failing"]["error"])

        batches = reg.collect_all()
        self.assertEqual(len(batches), 3)
        by_id = {b.source_id: b for b in batches}
        self.assertEqual(by_id["dns:stub"].status, "partial")
        self.assertEqual(by_id["proxy:caddy"].status, "ok")
        self.assertEqual(by_id["net:failing"].status, "unreachable")
        self.assertIn("ConnectionError", by_id["net:failing"].error or "")

        removed = reg.unregister("net:failing")
        self.assertIs(removed, failing)
        self.assertEqual(len(reg), 2)

    def test_collectors_use_pure_python_stdlib_only(self) -> None:
        collectors_dir = Path(__file__).resolve().parent.parent / "collectors"
        allowed_internal = {"collectors", "plugin_paths"}
        stdlib_names = set(sys.stdlib_module_names)
        for py_file in sorted(collectors_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(
                            top,
                            stdlib_names | allowed_internal,
                            f"{py_file.name} imports non-stdlib module {alias.name!r}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".", 1)[0]
                    self.assertIn(
                        top,
                        stdlib_names | allowed_internal,
                        f"{py_file.name} imports non-stdlib module {node.module!r}",
                    )


if __name__ == "__main__":
    unittest.main()
