"""Lanarchy 1.0 read-only collector package.

Pure Python 3 standard library only — zero third-party dependencies, zero
compiled binaries, strictly read-only network observation.
"""
from __future__ import annotations

from collectors.providers import (
    BaseProvider,
    ClientObservation,
    DhcpLease,
    DhcpLeaseObservation,
    DnsProvider,
    DnsRecord,
    DnsRecordObservation,
    ExternalEndpoint,
    ExternalEndpointObservation,
    ExternalProvider,
    InterfaceObservation,
    MdnsObservation,
    NeighborObservation,
    NetworkProvider,
    Observation,
    ObservationBatch,
    ProviderRegistry,
    ProxyProvider,
    ProxyRoute,
    ProxyRouteObservation,
    ProxyUpstream,
    ResolverStatus,
    ResolverStatusObservation,
)

__all__ = [
    "BaseProvider",
    "ClientObservation",
    "DhcpLease",
    "DhcpLeaseObservation",
    "DnsProvider",
    "DnsRecord",
    "DnsRecordObservation",
    "ExternalEndpoint",
    "ExternalEndpointObservation",
    "ExternalProvider",
    "InterfaceObservation",
    "MdnsObservation",
    "NeighborObservation",
    "NetworkProvider",
    "Observation",
    "ObservationBatch",
    "ProviderRegistry",
    "ProxyProvider",
    "ProxyRoute",
    "ProxyRouteObservation",
    "ProxyUpstream",
    "ResolverStatus",
    "ResolverStatusObservation",
]
