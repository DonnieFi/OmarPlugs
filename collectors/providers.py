"""Extensible read-only provider contracts and registry for Lanarchy 1.0.

All providers are strictly read-only observers. No provider protocol, base
class, or registry exposes configuration mutation or write operations.

Provider families:
  - DnsProvider:     local DNS records, DHCP leases, resolver health/status
                     (e.g. /etc/hosts, resolvectl, Pi-hole v6, AdGuard Home,
                     Technitium, UniFi DNS policies).
  - ProxyProvider:   reverse-proxy virtual hosts and upstream dials
                     (e.g. Caddy, Traefik, Nginx Proxy Manager, HAProxy).
  - NetworkProvider: local interfaces, L2 neighbors, controller clients,
                     mDNS/DNS-SD advertisements, overlay peers.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Literal, Union

ProviderKind = Literal["dns", "proxy", "network"]
ProviderStatus = Literal[
    "ok",
    "partial",
    "auth_failed",
    "unreachable",
    "rate_limited",
    "stale",
    "disabled",
]
Provenance = Literal["observed", "configured", "derived"]
RecordOrigin = Literal[
    "configured",
    "static_lease",
    "active_lease",
    "learned",
    "mdns",
    "hosts_file",
]

VALID_PROVIDER_KINDS: frozenset[str] = frozenset({"dns", "proxy", "network"})
VALID_PROVIDER_STATUSES: frozenset[str] = frozenset(
    {"ok", "partial", "auth_failed", "unreachable", "rate_limited", "stale", "disabled"}
)
VALID_PROVENANCES: frozenset[str] = frozenset({"observed", "configured", "derived"})
VALID_RECORD_ORIGINS: frozenset[str] = frozenset(
    {"configured", "static_lease", "active_lease", "learned", "mdns", "hosts_file"}
)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_provenance(value: str) -> None:
    if value not in VALID_PROVENANCES:
        raise ValueError(f"invalid provenance {value!r}; expected one of {sorted(VALID_PROVENANCES)}")


# ---------------------------------------------------------------------------
# Normalized read-only observation models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DnsRecordObservation:
    """A single normalized DNS record from a read-only DNS/hosts source."""

    owner: str
    record_type: str
    value: str
    source_id: str
    observed_at: str
    origin: str = "configured"
    ttl: int | None = None
    enabled: bool = True
    scope: str = "lan"
    provenance: str = "configured"
    record_id: str | None = None

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)
        if self.origin not in VALID_RECORD_ORIGINS:
            raise ValueError(f"invalid record origin {self.origin!r}")

    @property
    def kind(self) -> str:
        return "dns_record"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "recordId": self.record_id,
            "owner": self.owner,
            "type": self.record_type,
            "value": self.value,
            "ttl": self.ttl,
            "enabled": self.enabled,
            "origin": self.origin,
            "scope": self.scope,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class DhcpLeaseObservation:
    """An active or static DHCP lease observed from a DNS/DHCP or router provider."""

    ip: str
    source_id: str
    observed_at: str
    mac: str | None = None
    hostname: str | None = None
    is_static: bool = False
    expires_at: str | None = None
    client_id: str | None = None
    domain: str | None = None
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "dhcp_lease"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "isStatic": self.is_static,
            "expiresAt": self.expires_at,
            "clientId": self.client_id,
            "domain": self.domain,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class ResolverStatusObservation:
    """Health, configuration, and telemetry of an independent DNS resolver."""

    resolver_id: str
    address: str
    source_id: str
    observed_at: str
    name: str | None = None
    port: int = 53
    interface: str | None = None
    is_current: bool = False
    accessible: bool | None = None
    status: str = "ok"
    rtt_ms: float | None = None
    blocking: str | None = None
    record_count: int | None = None
    search_domains: tuple[str, ...] = ()
    mdns_enabled: bool | None = None
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "resolver_status"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "id": self.resolver_id,
            "name": self.name,
            "address": self.address,
            "port": self.port,
            "interface": self.interface,
            "isCurrent": self.is_current,
            "accessible": self.accessible,
            "status": self.status,
            "rttMs": self.rtt_ms,
            "blocking": self.blocking,
            "recordCount": self.record_count,
            "searchDomains": list(self.search_domains),
            "mdnsEnabled": self.mdns_enabled,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class ProxyUpstream:
    """A single upstream target dial configured on a reverse-proxy route."""

    dial: str
    host: str | None = None
    port: int | None = None
    scheme: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dial": self.dial,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
        }


@dataclass(frozen=True)
class ProxyRouteObservation:
    """A normalized reverse-proxy route mapping host/path patterns to upstream dials."""

    route_id: str
    source_id: str
    observed_at: str
    host_patterns: tuple[str, ...] = ()
    path_patterns: tuple[str, ...] = ()
    upstreams: tuple[ProxyUpstream, ...] = ()
    proxy_host_ip: str | None = None
    unresolved: str | None = None
    provenance: str = "configured"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "proxy_route"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "id": self.route_id,
            "hostPatterns": list(self.host_patterns),
            "pathPatterns": list(self.path_patterns),
            "upstreams": [u.to_dict() for u in self.upstreams],
            "proxyHostIp": self.proxy_host_ip,
            "unresolved": self.unresolved,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class NeighborObservation:
    """An L2/L3 neighbor table entry (ARP / NDP) with explicit array state."""

    ip: str
    interface: str
    states: tuple[str, ...]
    source_id: str
    observed_at: str
    mac: str | None = None
    is_gateway: bool = False
    hostname: str | None = None
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "neighbor"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ip": self.ip,
            "mac": self.mac,
            "interface": self.interface,
            "states": list(self.states),
            "isGateway": self.is_gateway,
            "hostname": self.hostname,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class InterfaceObservation:
    """A host network interface with strict separation of link speed vs byte rate.

    Unit honesty:
      - ``link_speed_mbit`` is the negotiated link rate in Mbit/s (or None).
      - ``rx_bytes_per_sec`` / ``tx_bytes_per_sec`` are measured byte rates in B/s.
      They are never conflated or stored in the same field.
    """

    name: str
    host_name: str
    source_id: str
    observed_at: str
    mac: str | None = None
    operstate: str = "unknown"
    is_virtual: bool = False
    is_wireless: bool | None = None
    link_speed_mbit: float | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_bytes_per_sec: float | None = None
    tx_bytes_per_sec: float | None = None
    addresses: tuple[dict[str, Any], ...] = ()
    default_gateway: str | None = None
    is_local_host: bool = True
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "interface"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "hostName": self.host_name,
            "mac": self.mac,
            "operstate": self.operstate,
            "isVirtual": self.is_virtual,
            "isWireless": self.is_wireless,
            "linkSpeedMbit": self.link_speed_mbit,
            "rxBytes": self.rx_bytes,
            "txBytes": self.tx_bytes,
            "rxBytesPerSec": self.rx_bytes_per_sec,
            "txBytesPerSec": self.tx_bytes_per_sec,
            "addresses": [dict(a) for a in self.addresses],
            "defaultGateway": self.default_gateway,
            "isLocalHost": self.is_local_host,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class ClientObservation:
    """A client or device observation from a controller, DNS server, or overlay."""

    source_id: str
    observed_at: str
    client_id: str | None = None
    name: str | None = None
    hostname: str | None = None
    ip: str | None = None
    mac: str | None = None
    connected: bool | None = None
    is_gateway: bool = False
    device_kind: str | None = None
    vendor: str | None = None
    os_name: str | None = None
    uplink_id: str | None = None
    last_seen: str | None = None
    last_query: str | None = None
    scope: str = "lan"
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "client"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "clientId": self.client_id,
            "name": self.name,
            "hostname": self.hostname,
            "ip": self.ip,
            "mac": self.mac,
            "connected": self.connected,
            "isGateway": self.is_gateway,
            "deviceKind": self.device_kind,
            "vendor": self.vendor,
            "osName": self.os_name,
            "uplinkId": self.uplink_id,
            "lastSeen": self.last_seen,
            "lastQuery": self.last_query,
            "scope": self.scope,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class MdnsObservation:
    """A deduplicated, resolved mDNS/DNS-SD service advertisement."""

    service_type: str
    instance_name: str
    host_target: str | None
    addresses: tuple[str, ...]
    port: int | None
    txt: dict[str, str]
    interface: str
    domain: str
    source_id: str
    observed_at: str
    mac: str | None = None
    provenance: str = "observed"

    def __post_init__(self) -> None:
        _validate_provenance(self.provenance)

    @property
    def kind(self) -> str:
        return "mdns"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "serviceType": self.service_type,
            "instanceName": self.instance_name,
            "hostTarget": self.host_target,
            "addresses": list(self.addresses),
            "port": self.port,
            "txt": dict(self.txt),
            "interface": self.interface,
            "domain": self.domain,
            "mac": self.mac,
            "sourceId": self.source_id,
            "observedAt": self.observed_at,
            "provenance": self.provenance,
        }


# Concise aliases matching architectural spec names
DnsRecord = DnsRecordObservation
DhcpLease = DhcpLeaseObservation
ResolverStatus = ResolverStatusObservation
ProxyRoute = ProxyRouteObservation

Observation = Union[
    DnsRecordObservation,
    DhcpLeaseObservation,
    ResolverStatusObservation,
    ProxyRouteObservation,
    NeighborObservation,
    InterfaceObservation,
    ClientObservation,
    MdnsObservation,
]


@dataclass(frozen=True)
class ObservationBatch:
    """Immutable result emitted by one read-only provider execution."""

    source_id: str
    provider_kind: str
    started_at: str
    finished_at: str
    status: str
    capabilities: tuple[str, ...] = ()
    error: str | None = None
    observations: tuple[Observation, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.provider_kind not in VALID_PROVIDER_KINDS:
            raise ValueError(
                f"invalid provider_kind {self.provider_kind!r}; expected one of {sorted(VALID_PROVIDER_KINDS)}"
            )
        if self.status not in VALID_PROVIDER_STATUSES:
            raise ValueError(
                f"invalid status {self.status!r}; expected one of {sorted(VALID_PROVIDER_STATUSES)}"
            )

    def to_coverage_dict(self) -> dict[str, Any]:
        """Serialize source health and capability coverage for Snapshot v3."""
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "status": self.status,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "observedAt": self.finished_at,
            "capabilities": list(self.capabilities),
            "observationCount": len(self.observations),
            "error": self.error,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "status": self.status,
            "capabilities": list(self.capabilities),
            "error": self.error,
            "observations": [obs.to_dict() for obs in self.observations],
        }


# ---------------------------------------------------------------------------
# Read-only provider contracts (ABCs)
# ---------------------------------------------------------------------------


class BaseProvider(ABC):
    """Strictly read-only observation provider base contract.

    Subclasses must NEVER perform configuration writes, DNS mutations, proxy
    reloads, or destructive actions.
    """

    @property
    @abstractmethod
    def source_id(self) -> str:
        """Unique stable identifier for this provider instance (e.g. 'local:network')."""

    @property
    @abstractmethod
    def provider_kind(self) -> ProviderKind:
        """Category of observations emitted ('dns', 'proxy', or 'network')."""

    @property
    def capabilities(self) -> tuple[str, ...]:
        """Static or discovered read-only capability names."""
        return ()

    def probe(self) -> dict[str, Any]:
        """Cheap read-only reachability/capability check. Must never mutate state."""
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": True,
            "capabilities": list(self.capabilities),
        }

    @abstractmethod
    def collect(self) -> ObservationBatch:
        """Perform one read-only collection pass and return an ObservationBatch."""


class DnsProvider(BaseProvider, ABC):
    """Read-only DNS provider contract.

    Emits normalized DnsRecord, DhcpLease, and ResolverStatus observations.
    """

    @property
    def provider_kind(self) -> ProviderKind:
        return "dns"


class ProxyProvider(BaseProvider, ABC):
    """Read-only reverse-proxy provider contract.

    Emits normalized ProxyRoute observations mapping host/path patterns to
    upstream dials.
    """

    @property
    def provider_kind(self) -> ProviderKind:
        return "proxy"


class NetworkProvider(BaseProvider, ABC):
    """Read-only network observation provider contract.

    Emits normalized NeighborObservation, InterfaceObservation,
    ClientObservation, and MdnsObservation items.
    """

    @property
    def provider_kind(self) -> ProviderKind:
        return "network"


# ---------------------------------------------------------------------------
# Provider registry
# ---------------------------------------------------------------------------


class ProviderRegistry:
    """Registry that manages independent read-only providers with fault isolation."""

    def __init__(self) -> None:
        self._providers: dict[str, BaseProvider] = {}

    def register(self, provider: BaseProvider, *, replace: bool = False) -> None:
        if not isinstance(provider, BaseProvider):
            raise TypeError(f"provider must subclass BaseProvider, got {type(provider).__name__}")
        sid = str(provider.source_id or "").strip()
        if not sid:
            raise ValueError("provider.source_id must be a non-empty string")
        if provider.provider_kind not in VALID_PROVIDER_KINDS:
            raise ValueError(f"unsupported provider_kind {provider.provider_kind!r}")
        if sid in self._providers and not replace:
            raise ValueError(f"provider {sid!r} is already registered")
        self._providers[sid] = provider

    def unregister(self, source_id: str) -> BaseProvider | None:
        return self._providers.pop(source_id, None)

    def get(self, source_id: str) -> BaseProvider | None:
        return self._providers.get(source_id)

    def list(self, kind: str | None = None) -> list[BaseProvider]:
        if kind is None:
            return list(self._providers.values())
        if kind not in VALID_PROVIDER_KINDS:
            raise ValueError(f"invalid provider kind {kind!r}")
        return [p for p in self._providers.values() if p.provider_kind == kind]

    def by_kind(self, kind: str) -> list[BaseProvider]:
        return self.list(kind=kind)

    def __len__(self) -> int:
        return len(self._providers)

    def __contains__(self, source_id: object) -> bool:
        return source_id in self._providers

    def probe_all(self, *, kinds: Iterable[str] | None = None) -> dict[str, dict[str, Any]]:
        allowed = set(kinds) if kinds is not None else None
        results: dict[str, dict[str, Any]] = {}
        for sid, provider in self._providers.items():
            if allowed is not None and provider.provider_kind not in allowed:
                continue
            try:
                results[sid] = dict(provider.probe())
            except Exception as exc:
                results[sid] = {
                    "sourceId": sid,
                    "providerKind": provider.provider_kind,
                    "available": False,
                    "capabilities": list(provider.capabilities),
                    "error": f"{type(exc).__name__}: {exc}"[:240],
                }
        return results

    def collect_all(self, *, kinds: Iterable[str] | None = None) -> list[ObservationBatch]:
        """Run every registered provider independently.

        One failing provider never blocks or invalidates other providers: any
        unexpected exception is captured as an 'unreachable' ObservationBatch.
        """
        allowed = set(kinds) if kinds is not None else None
        batches: list[ObservationBatch] = []
        for sid, provider in self._providers.items():
            if allowed is not None and provider.provider_kind not in allowed:
                continue
            started = utc_now_iso()
            try:
                batch = provider.collect()
                if not isinstance(batch, ObservationBatch):
                    raise TypeError(
                        f"provider {sid!r} returned {type(batch).__name__} instead of ObservationBatch"
                    )
                batches.append(batch)
            except Exception as exc:
                batches.append(
                    ObservationBatch(
                        source_id=sid,
                        provider_kind=provider.provider_kind,
                        started_at=started,
                        finished_at=utc_now_iso(),
                        status="unreachable",
                        capabilities=provider.capabilities,
                        error=f"{type(exc).__name__}: {exc}"[:240],
                        observations=(),
                    )
                )
        return batches
