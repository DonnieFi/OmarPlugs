"""Independent pure-Python DNS resolver prober and cross-resolver diff engine.

Pure Python 3 standard library only — zero external binaries (does not require
``dig``) and zero dependence on ``socket.getaddrinfo()`` (which hides which
resolver actually answered).

Provides:
  1. RFC 1035 wire-format DNS packet encoder/decoder + UDP/TCP direct resolver
     prober ``query_resolver(server_ip, qname, qtype='A', port=53, timeout_s=1.5)``
     measuring independent latency, RCODE (NOERROR/NXDOMAIN/SERVFAIL/REFUSED),
     and actual canonical answer sets against any resolver (e.g. suji, aka).
  2. Effective-resolution ``compute_dns_diffs(...)`` engine:
     - Computes effective answers per ``(owner_fqdn, resolver/source)`` following
       exact A/AAAA, CNAME chains (max depth 8, loop detection), and RFC 4592
       single-label wildcards (``*.lan`` matches ``git.lan``, NOT ``a.b.lan``).
     - Excludes ``enabled=False`` records from effective answers while retaining
       them as configured-disabled.
     - Separates effective drift / ``DNS_CONFLICT`` (error/warn) from
       structural-only drift / ``SOURCE_DRIFT`` (info).
     - Detects ``DNS_DANGLING_A_AAAA`` (only inside managed local subnets,
       never firing for known-but-offline hosts), ``DNS_DANGLING_CNAME``, and
       ``CNAME_CONFLICT``.
     - Enforces a stale-source circuit breaker: if a resolver/source status is
       not ``ok``/``partial``, pauses comparison and emits ZERO spurious drift.
     - Emits Snapshot v3 ``dnsDiffs[]`` entries, actionable ``incidents[]``,
       and Astra 6.3 paired-resolver summaries (``suji ── 46 agree · 2 differ ── aka``).
"""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from collectors.identity import normalize_fqdn, normalize_ip, sanitize_plain_text
from collectors.providers import (
    ClientObservation,
    DhcpLeaseObservation,
    DnsRecordObservation,
    NeighborObservation,
    ObservationBatch,
    ProxyRouteObservation,
    ResolverStatusObservation,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# RFC 1035 DNS wire constants & codec
# ---------------------------------------------------------------------------

QTYPE_MAP: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "ANY": 255,
}
QTYPE_NAMES: dict[int, str] = {v: k for k, v in QTYPE_MAP.items()}

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}

QCLASS_IN = 1
MAX_DNS_POINTER_JUMPS = 64
MAX_CNAME_DEPTH = 8
MAX_UDP_PACKET_BYTES = 4096
HEALTHY_SOURCE_STATUSES: frozenset[str] = frozenset({"ok", "partial"})


class DnsWireError(ValueError):
    """Raised when a DNS wire-format packet cannot be encoded or decoded safely."""


@dataclass(frozen=True)
class DnsWireRecord:
    """One decoded DNS resource record from a wire-format response."""

    name: str
    rtype: str
    rclass: int
    ttl: int
    value: str
    section: str = "answer"  # "answer" | "authority" | "additional"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.rtype,
            "class": self.rclass,
            "ttl": self.ttl,
            "value": self.value,
            "section": self.section,
        }


@dataclass(frozen=True)
class DnsWireResponse:
    """Decoded RFC 1035 DNS response packet."""

    txid: int
    rcode: int
    rcode_name: str
    aa: bool
    truncated: bool
    rd: bool
    ra: bool
    questions: tuple[tuple[str, str], ...]
    answers: tuple[DnsWireRecord, ...]
    authorities: tuple[DnsWireRecord, ...] = ()
    additionals: tuple[DnsWireRecord, ...] = ()


@dataclass(frozen=True)
class DnsQueryResult:
    """Direct independent query outcome against a specific DNS resolver."""

    server_ip: str
    port: int
    qname: str
    qtype: str
    ok: bool
    status: str  # "ok" | "timeout" | "unreachable" | "malformed"
    rcode: int | None
    rcode_name: str | None
    answers: tuple[str, ...]
    records: tuple[DnsWireRecord, ...]
    rtt_ms: float | None
    transport: str = "udp"
    truncated: bool = False
    error: str | None = None
    observed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "serverIp": self.server_ip,
            "port": self.port,
            "qname": self.qname,
            "qtype": self.qtype,
            "ok": self.ok,
            "status": self.status,
            "rcode": self.rcode,
            "rcodeName": self.rcode_name,
            "answers": list(self.answers),
            "records": [r.to_dict() for r in self.records],
            "rttMs": self.rtt_ms,
            "transport": self.transport,
            "truncated": self.truncated,
            "error": self.error,
            "observedAt": self.observed_at,
        }


def encode_dns_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 uncompressed length-prefixed labels."""
    raw = str(name or "").strip()
    if raw in ("", "."):
        return b"\x00"
    fqdn = normalize_fqdn(raw)
    if not fqdn:
        raise DnsWireError(f"invalid DNS query name: {name!r}")
    out = bytearray()
    for label in fqdn.split("."):
        encoded = label.encode("ascii")
        if not (1 <= len(encoded) <= 63):
            raise DnsWireError(f"DNS label length out of range (1..63): {label!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    if len(out) > 255:
        raise DnsWireError(f"encoded DNS name exceeds 255 bytes: {fqdn!r}")
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with compression-pointer and loop protection."""
    length = len(packet)
    if offset < 0 or offset >= length:
        raise DnsWireError("DNS name offset out of bounds")

    labels: list[str] = []
    pos = offset
    end_offset: int | None = None
    visited_pointers: set[int] = set()
    jumps = 0

    while True:
        if pos >= length:
            raise DnsWireError("truncated DNS name in packet")
        tag = packet[pos]
        if tag == 0:
            if end_offset is None:
                end_offset = pos + 1
            break
        if (tag & 0xC0) == 0xC0:
            if pos + 1 >= length:
                raise DnsWireError("truncated DNS compression pointer")
            ptr = ((tag & 0x3F) << 8) | packet[pos + 1]
            if ptr >= length:
                raise DnsWireError(f"DNS compression pointer out of bounds: {ptr}")
            if ptr in visited_pointers:
                raise DnsWireError(f"DNS compression pointer loop at offset {ptr}")
            visited_pointers.add(ptr)
            jumps += 1
            if jumps > MAX_DNS_POINTER_JUMPS:
                raise DnsWireError("DNS compression pointer jump limit exceeded")
            if end_offset is None:
                end_offset = pos + 2
            pos = ptr
            continue
        if (tag & 0xC0) != 0:
            raise DnsWireError(f"invalid DNS label type bits: 0x{tag:02x}")
        label_end = pos + 1 + tag
        if label_end > length:
            raise DnsWireError("truncated DNS label in packet")
        labels.append(packet[pos + 1 : label_end].decode("ascii", errors="replace"))
        pos = label_end
        if len(labels) > 128:
            raise DnsWireError("DNS name exceeds maximum label count")

    raw_name = ".".join(labels)
    canonical = normalize_fqdn(raw_name) or raw_name.lower()
    return canonical, (end_offset if end_offset is not None else pos + 1)


def _resolve_qtype_code(qtype: str | int) -> tuple[int, str]:
    if isinstance(qtype, int):
        if not (0 <= qtype <= 65535):
            raise DnsWireError(f"invalid numeric QTYPE: {qtype}")
        return qtype, QTYPE_NAMES.get(qtype, f"TYPE{qtype}")
    name = str(qtype or "A").strip().upper()
    if name in QTYPE_MAP:
        return QTYPE_MAP[name], name
    if name.startswith("TYPE") and name[4:].isdigit():
        code = int(name[4:])
        return code, name
    raise DnsWireError(f"unsupported QTYPE: {qtype!r}")


def build_dns_query(
    qname: str,
    qtype: str | int = "A",
    *,
    txid: int | None = None,
    rd: bool = True,
) -> tuple[int, bytes]:
    """Build a standard RFC 1035 DNS query packet and return ``(txid, packet_bytes)``."""
    query_id = secrets.randbits(16) if txid is None else (int(txid) & 0xFFFF)
    qtype_code, _ = _resolve_qtype_code(qtype)
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype_code, QCLASS_IN)
    return query_id, header + question


def _decode_rdata(packet: bytes, rtype_code: int, rdata_offset: int, rdlength: int) -> str:
    rdata = packet[rdata_offset : rdata_offset + rdlength]
    if rtype_code == 1 and rdlength == 4:  # A
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype_code == 28 and rdlength == 16:  # AAAA
        return str(ipaddress.IPv6Address(rdata))
    if rtype_code in (2, 5, 12):  # NS, CNAME, PTR
        target, _ = decode_dns_name(packet, rdata_offset)
        return target
    if rtype_code == 16:  # TXT
        pos = 0
        chunks: list[str] = []
        while pos < rdlength:
            slen = rdata[pos]
            pos += 1
            end = min(rdlength, pos + slen)
            chunks.append(rdata[pos:end].decode("utf-8", errors="replace"))
            pos = end
        return sanitize_plain_text("".join(chunks))
    if rtype_code == 15 and rdlength >= 3:  # MX
        pref = struct.unpack("!H", rdata[:2])[0]
        exchange, _ = decode_dns_name(packet, rdata_offset + 2)
        return f"{pref} {exchange}"
    if rtype_code == 33 and rdlength >= 7:  # SRV
        prio, weight, port = struct.unpack("!HHH", rdata[:6])
        target, _ = decode_dns_name(packet, rdata_offset + 6)
        return f"{prio} {weight} {port} {target}"
    return rdata.hex()


def parse_dns_response(packet: bytes, *, expected_txid: int | None = None) -> DnsWireResponse:
    """Parse an RFC 1035 DNS response packet safely."""
    if len(packet) < 12:
        raise DnsWireError(f"DNS response too short ({len(packet)} bytes)")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        raise DnsWireError(f"DNS TXID mismatch: expected 0x{expected_txid:04x}, got 0x{txid:04x}")
    qr = (flags >> 15) & 0x1
    if qr != 1:
        raise DnsWireError("DNS packet is not a response (QR=0)")

    aa = bool((flags >> 10) & 0x1)
    truncated = bool((flags >> 9) & 0x1)
    rd = bool((flags >> 8) & 0x1)
    ra = bool((flags >> 7) & 0x1)
    rcode = flags & 0x0F
    rcode_name = RCODE_NAMES.get(rcode, f"RCODE_{rcode}")

    offset = 12
    questions: list[tuple[str, str]] = []
    for _ in range(qdcount):
        qname, offset = decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise DnsWireError("truncated DNS question section")
        qtype_code, _qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        questions.append((qname, QTYPE_NAMES.get(qtype_code, f"TYPE{qtype_code}")))

    def _read_rrs(count: int, section: str) -> list[DnsWireRecord]:
        nonlocal offset
        out: list[DnsWireRecord] = []
        for _ in range(count):
            name, offset = decode_dns_name(packet, offset)
            if offset + 10 > len(packet):
                raise DnsWireError(f"truncated DNS {section} RR header")
            rtype_code, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            if offset + rdlength > len(packet):
                raise DnsWireError(f"truncated DNS {section} RDATA")
            rtype_name = QTYPE_NAMES.get(rtype_code, f"TYPE{rtype_code}")
            # Skip EDNS0 OPT pseudo-records (type 41) in additional section
            if rtype_code != 41:
                value = _decode_rdata(packet, rtype_code, offset, rdlength)
                out.append(
                    DnsWireRecord(
                        name=name,
                        rtype=rtype_name,
                        rclass=rclass,
                        ttl=ttl,
                        value=value,
                        section=section,
                    )
                )
            offset += rdlength
        return out

    answers = _read_rrs(ancount, "answer")
    authorities = _read_rrs(nscount, "authority")
    additionals = _read_rrs(arcount, "additional")

    return DnsWireResponse(
        txid=txid,
        rcode=rcode,
        rcode_name=rcode_name,
        aa=aa,
        truncated=truncated,
        rd=rd,
        ra=ra,
        questions=tuple(questions),
        answers=tuple(answers),
        authorities=tuple(authorities),
        additionals=tuple(additionals),
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("TCP DNS peer closed connection before full message arrived")
        buf.extend(chunk)
    return bytes(buf)


def _send_udp_query(server_ip: str, port: int, packet: bytes, txid: int, timeout_s: float) -> bytes:
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    deadline = time.monotonic() + timeout_s
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_s)
        sock.connect((server_ip, port))
        sock.sendall(packet)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("UDP DNS query timed out")
            sock.settimeout(remaining)
            data = sock.recv(MAX_UDP_PACKET_BYTES)
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == txid:
                return data


def _send_tcp_query(server_ip: str, port: int, packet: bytes, timeout_s: float) -> bytes:
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        sock.connect((server_ip, port))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length_prefix = _recv_exact(sock, 2)
        msg_len = struct.unpack("!H", length_prefix)[0]
        if msg_len < 12:
            raise DnsWireError(f"TCP DNS response length too small: {msg_len}")
        return _recv_exact(sock, msg_len)


def query_resolver(
    server_ip: str,
    qname: str,
    qtype: str = "A",
    port: int = 53,
    timeout_s: float = 1.5,
    *,
    use_tcp: bool = False,
    fallback_tcp: bool = True,
) -> DnsQueryResult:
    """Directly query one DNS resolver over UDP (with optional TCP fallback) or TCP.

    Measures independent round-trip latency and captures RCODE and canonical
    answers without invoking external tools or ``getaddrinfo()``.
    """
    ts = utc_now_iso()
    nip = normalize_ip(server_ip)
    target_ip = nip.ip if nip else sanitize_plain_text(server_ip)
    qtype_code, qtype_name = _resolve_qtype_code(qtype)
    norm_qname = normalize_fqdn(qname) or sanitize_plain_text(qname)
    txid, packet = build_dns_query(norm_qname, qtype_code)

    transport = "tcp" if use_tcp else "udp"
    t0 = time.perf_counter()
    try:
        if use_tcp:
            raw_resp = _send_tcp_query(target_ip, int(port), packet, float(timeout_s))
            parsed = parse_dns_response(raw_resp, expected_txid=txid)
        else:
            raw_resp = _send_udp_query(target_ip, int(port), packet, txid, float(timeout_s))
            parsed = parse_dns_response(raw_resp, expected_txid=txid)
            if parsed.truncated and fallback_tcp:
                transport = "tcp"
                raw_resp = _send_tcp_query(target_ip, int(port), packet, float(timeout_s))
                parsed = parse_dns_response(raw_resp, expected_txid=txid)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except (socket.timeout, TimeoutError) as exc:
        return DnsQueryResult(
            server_ip=target_ip,
            port=int(port),
            qname=norm_qname,
            qtype=qtype_name,
            ok=False,
            status="timeout",
            rcode=None,
            rcode_name=None,
            answers=(),
            records=(),
            rtt_ms=None,
            transport=transport,
            error=f"timeout after {timeout_s}s: {exc}"[:200],
            observed_at=ts,
        )
    except DnsWireError as exc:
        return DnsQueryResult(
            server_ip=target_ip,
            port=int(port),
            qname=norm_qname,
            qtype=qtype_name,
            ok=False,
            status="malformed",
            rcode=None,
            rcode_name=None,
            answers=(),
            records=(),
            rtt_ms=None,
            transport=transport,
            error=str(exc)[:200],
            observed_at=ts,
        )
    except (OSError, EOFError) as exc:
        return DnsQueryResult(
            server_ip=target_ip,
            port=int(port),
            qname=norm_qname,
            qtype=qtype_name,
            ok=False,
            status="unreachable",
            rcode=None,
            rcode_name=None,
            answers=(),
            records=(),
            rtt_ms=None,
            transport=transport,
            error=f"{type(exc).__name__}: {exc}"[:200],
            observed_at=ts,
        )

    # Extract canonical answer values matching requested qtype (or all answers if ANY)
    matching = [
        rr.value
        for rr in parsed.answers
        if qtype_name == "ANY" or rr.rtype == qtype_name
    ]
    if not matching and qtype_name != "CNAME":
        # Preserve CNAME target if resolver returned only a CNAME without glue
        matching = [rr.value for rr in parsed.answers if rr.rtype == "CNAME"]
    canonical_answers = tuple(sorted(set(matching)))

    return DnsQueryResult(
        server_ip=target_ip,
        port=int(port),
        qname=norm_qname,
        qtype=qtype_name,
        ok=True,
        status="ok",
        rcode=parsed.rcode,
        rcode_name=parsed.rcode_name,
        answers=canonical_answers,
        records=parsed.answers,
        rtt_ms=rtt_ms,
        transport=transport,
        truncated=parsed.truncated,
        error=None,
        observed_at=ts,
    )


def probe_resolver_health(
    server_ip: str,
    *,
    port: int = 53,
    qname: str = "localhost",
    qtype: str = "A",
    timeout_s: float = 1.5,
    resolver_id: str | None = None,
    name: str | None = None,
    source_id: str = "dns:probe",
) -> tuple[ResolverStatusObservation, DnsQueryResult]:
    """Directly probe one resolver and emit an independent ResolverStatusObservation."""
    res = query_resolver(server_ip, qname, qtype=qtype, port=port, timeout_s=timeout_s)
    rid = resolver_id or f"resolver:{res.server_ip}"
    if not res.ok:
        status = "unreachable"
        accessible = False
    elif res.rcode_name in ("SERVFAIL", "REFUSED"):
        status = "partial"
        accessible = True
    else:
        status = "ok"
        accessible = True
    obs = ResolverStatusObservation(
        resolver_id=rid,
        address=res.server_ip,
        source_id=source_id,
        observed_at=res.observed_at,
        name=name,
        port=int(port),
        accessible=accessible,
        status=status,
        rtt_ms=res.rtt_ms,
        provenance="observed",
    )
    return obs, res


def probe_resolvers_parallel(
    resolvers: Iterable[dict[str, Any] | ResolverStatusObservation],
    *,
    qname: str = "localhost",
    qtype: str = "A",
    timeout_s: float = 1.5,
    source_id: str = "dns:probe",
) -> list[tuple[ResolverStatusObservation, DnsQueryResult]]:
    """Independently probe multiple resolvers in parallel (e.g. suji & aka)."""
    targets: list[tuple[str, int, str | None, str | None]] = []
    for item in resolvers:
        if isinstance(item, ResolverStatusObservation):
            targets.append((item.address, item.port, item.resolver_id, item.name))
        elif isinstance(item, dict) and item.get("address"):
            targets.append(
                (
                    str(item["address"]),
                    int(item.get("port") or 53),
                    str(item.get("id") or "") or None,
                    str(item.get("name") or "") or None,
                )
            )
    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        futures = [
            pool.submit(
                probe_resolver_health,
                addr,
                port=port,
                qname=qname,
                qtype=qtype,
                timeout_s=timeout_s,
                resolver_id=rid,
                name=rname,
                source_id=source_id,
            )
            for addr, port, rid, rname in targets
        ]
        return [f.result() for f in futures]


# ---------------------------------------------------------------------------
# Effective DNS resolution & cross-resolver dns_diff engine
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _NormRecord:
    owner: str
    rtype: str
    value: str
    source_id: str
    enabled: bool
    origin: str
    scope: str
    ttl: int | None
    record_id: str | None = None


@dataclass(frozen=True)
class _NormResolver:
    resolver_id: str
    name: str
    address: str
    source_id: str
    status: str
    rtt_ms: float | None
    accessible: bool | None


@dataclass(frozen=True)
class EffectiveResolution:
    """Effective resolved answer set for one ``(owner_fqdn, source_id)``."""

    owner: str
    source_id: str
    answers: tuple[str, ...]
    cname_chain: tuple[str, ...] = ()
    via_wildcard: str | None = None
    direct_types: tuple[str, ...] = ()
    disabled_only: bool = False
    cname_conflict: str | None = None  # "coexists_with_address" | "multiple_cnames" | "cname_loop" | "max_depth"
    dangling_cname_target: str | None = None


@dataclass(frozen=True)
class DnsDiffReport:
    """Result of ``compute_dns_diffs(...)`` ready for Snapshot v3 & Astra 6.3 UI."""

    diffs: list[dict[str, Any]]
    incidents: list[dict[str, Any]]
    pair_summary: dict[str, Any] | None
    pairs: list[dict[str, Any]]
    paused: bool
    pause_reason: str | None
    agree_count: int
    differ_count: int
    structural_diff_count: int
    evaluated_names: tuple[str, ...]
    observed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "diffs": list(self.diffs),
            "incidents": list(self.incidents),
            "pairSummary": dict(self.pair_summary) if self.pair_summary is not None else None,
            "pairs": list(self.pairs),
            "paused": self.paused,
            "pauseReason": self.pause_reason,
            "agreeCount": self.agree_count,
            "differCount": self.differ_count,
            "structuralDiffCount": self.structural_diff_count,
            "evaluatedCount": len(self.evaluated_names),
            "observedAt": self.observed_at,
        }


def match_single_label_wildcard(fqdn: str, wildcard_owners: Iterable[str]) -> str | None:
    """RFC 4592 single-label wildcard match.

    ``*.lan`` matches ``git.lan`` (exactly one leftmost label), and NEVER
    matches ``a.b.lan`` or the apex ``lan``.
    """
    norm = normalize_fqdn(fqdn)
    if not norm or "." not in norm or norm.startswith("*."):
        return None
    _leftmost, suffix = norm.split(".", 1)
    candidate = f"*.{suffix}"
    wc_set = wildcard_owners if isinstance(wildcard_owners, (set, frozenset)) else set(wildcard_owners)
    return candidate if candidate in wc_set else None


def _normalize_records(records: Iterable[dict[str, Any] | DnsRecordObservation]) -> list[_NormRecord]:
    out: list[_NormRecord] = []
    for item in records:
        if isinstance(item, DnsRecordObservation):
            owner = normalize_fqdn(item.owner)
            rtype = item.record_type.strip().upper()
            raw_val = item.value
            source_id = item.source_id
            enabled = bool(item.enabled)
            origin = item.origin
            scope = item.scope
            ttl = item.ttl
            rec_id = item.record_id
        elif isinstance(item, dict):
            owner = normalize_fqdn(item.get("owner"))
            rtype = str(item.get("type") or item.get("record_type") or "").strip().upper()
            raw_val = item.get("value")
            source_id = sanitize_plain_text(item.get("sourceId") or item.get("source_id"))
            enabled = bool(item.get("enabled", True))
            origin = sanitize_plain_text(item.get("origin") or "configured")
            scope = sanitize_plain_text(item.get("scope") or "lan")
            ttl = item.get("ttl")
            rec_id = sanitize_plain_text(item.get("id") or item.get("recordId")) or None
        else:
            continue

        if not owner or not rtype or not source_id:
            continue
        if rtype in ("A", "AAAA"):
            nip = normalize_ip(raw_val)
            if nip is None:
                continue
            val = nip.ip
        elif rtype == "CNAME":
            fq = normalize_fqdn(raw_val)
            if not fq:
                continue
            val = fq
        else:
            val = sanitize_plain_text(raw_val)
            if not val:
                continue
        out.append(
            _NormRecord(
                owner=owner,
                rtype=rtype,
                value=val,
                source_id=source_id,
                enabled=enabled,
                origin=origin,
                scope=scope,
                ttl=int(ttl) if isinstance(ttl, (int, float)) else None,
                record_id=rec_id,
            )
        )
    return out


def _normalize_source_statuses(
    source_statuses: Mapping[str, str] | Iterable[dict[str, Any] | ObservationBatch] | None,
) -> dict[str, str]:
    out: dict[str, str] = {}
    if source_statuses is None:
        return out
    if isinstance(source_statuses, Mapping):
        for k, v in source_statuses.items():
            sid = sanitize_plain_text(k)
            if sid:
                out[sid] = sanitize_plain_text(v).lower()
        return out
    for item in source_statuses:
        if isinstance(item, ObservationBatch):
            out[item.source_id] = item.status.lower()
        elif isinstance(item, dict):
            sid = sanitize_plain_text(item.get("sourceId") or item.get("source_id"))
            st = sanitize_plain_text(item.get("status")).lower()
            if sid and st:
                out[sid] = st
    return out


def _normalize_resolvers(
    resolvers: Iterable[dict[str, Any] | ResolverStatusObservation],
    statuses: dict[str, str],
) -> list[_NormResolver]:
    out: list[_NormResolver] = []
    seen_ids: set[str] = set()
    for item in resolvers:
        if isinstance(item, ResolverStatusObservation):
            rid = item.resolver_id or f"resolver:{item.address}"
            addr = item.address
            name = sanitize_plain_text(item.name) or addr
            sid = item.source_id
            r_status = sanitize_plain_text(item.status).lower() or "ok"
            rtt = item.rtt_ms
            accessible = item.accessible
        elif isinstance(item, dict):
            addr = sanitize_plain_text(item.get("address"))
            rid = sanitize_plain_text(item.get("id") or item.get("resolver_id")) or f"resolver:{addr}"
            name = sanitize_plain_text(item.get("name")) or addr or rid
            sid = sanitize_plain_text(item.get("sourceId") or item.get("source_id")) or rid
            r_status = sanitize_plain_text(item.get("status")).lower() or "ok"
            rtt_raw = item.get("rttMs") if "rttMs" in item else item.get("rtt_ms")
            rtt = float(rtt_raw) if isinstance(rtt_raw, (int, float)) else None
            accessible = item.get("accessible")
        else:
            continue

        if rid in seen_ids:
            continue
        seen_ids.add(rid)
        # Effective status combines resolver status + provider coverage status
        src_status = statuses.get(sid)
        eff_status = r_status
        if src_status and src_status not in HEALTHY_SOURCE_STATUSES:
            eff_status = src_status
        elif accessible is False and eff_status in HEALTHY_SOURCE_STATUSES:
            eff_status = "unreachable"
        out.append(
            _NormResolver(
                resolver_id=rid,
                name=name,
                address=addr,
                source_id=sid,
                status=eff_status,
                rtt_ms=rtt,
                accessible=accessible,
            )
        )
    return out


def _collect_known_owned_ips_and_subnets(
    hosts: Iterable[dict[str, Any]] | None,
    resolvers: Iterable[_NormResolver],
    *,
    leases: Iterable[dict[str, Any] | DhcpLeaseObservation] | None = None,
    neighbors: Iterable[dict[str, Any] | NeighborObservation] | None = None,
    clients: Iterable[dict[str, Any] | ClientObservation] | None = None,
    addresses: Iterable[dict[str, Any]] | None = None,
    managed_subnets: Iterable[str] | None = None,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Build set of ALL owned IPs (including known-but-offline hosts!) and managed subnets."""
    owned_ips: set[str] = set()
    explicit_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    seen_nets: set[str] = set()

    def _add_net(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
        s = str(net)
        if s not in seen_nets:
            seen_nets.add(s)
            explicit_nets.append(net)

    for raw_net in managed_subnets or ():
        try:
            _add_net(ipaddress.ip_network(str(raw_net).strip(), strict=False))
        except ValueError:
            continue

    def _register_ip(raw_ip: Any, prefix_len: int | None = None) -> None:
        nip = normalize_ip(raw_ip)
        if nip is None or not nip.is_lan_eligible:
            return
        owned_ips.add(nip.ip)
        if prefix_len is not None and nip.scope == "lan":
            try:
                _add_net(ipaddress.ip_interface(f"{nip.ip}/{int(prefix_len)}").network)
            except (ValueError, TypeError):
                pass

    for res in resolvers:
        _register_ip(res.address)

    for host in hosts or ():
        if not isinstance(host, dict):
            continue
        _register_ip(host.get("primaryIp"))
        for aid in host.get("addressIds") or ():
            s = str(aid or "")
            if s.startswith("addr:"):
                _register_ip(s[5:])
            else:
                _register_ip(s)
        for a in host.get("addresses") or ():
            if isinstance(a, dict):
                _register_ip(a.get("ip"), a.get("prefixLen"))
            else:
                _register_ip(a)

    for addr in addresses or ():
        if isinstance(addr, dict):
            _register_ip(addr.get("ip"), addr.get("prefixLen"))

    for lease in leases or ():
        if isinstance(lease, DhcpLeaseObservation):
            _register_ip(lease.ip)
        elif isinstance(lease, dict):
            _register_ip(lease.get("ip"))

    for neigh in neighbors or ():
        if isinstance(neigh, NeighborObservation):
            _register_ip(neigh.ip)
        elif isinstance(neigh, dict):
            _register_ip(neigh.get("ip") or neigh.get("dst"))

    for cli in clients or ():
        if isinstance(cli, ClientObservation):
            _register_ip(cli.ip)
        elif isinstance(cli, dict):
            _register_ip(cli.get("ip"))

    # If no explicit prefixlen/managed_subnets were provided, infer conservative
    # /24 (RFC1918 IPv4) or /64 (ULA IPv6) managed subnets from observed LAN IPs.
    if not explicit_nets:
        for ip_str in sorted(owned_ips):
            nip = normalize_ip(ip_str)
            if nip is None or nip.scope != "lan":
                continue
            plen = 24 if nip.family == "ipv4" else 64
            try:
                _add_net(ipaddress.ip_interface(f"{nip.ip}/{plen}").network)
            except ValueError:
                continue

    return owned_ips, explicit_nets


def _ip_in_subnets(ip_str: str, subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in subnets:
        if net.version == ip_obj.version and ip_obj in net:
            return True
    return False


def resolve_effective_owner(
    owner: str,
    source_id: str,
    source_records: list[_NormRecord],
    *,
    local_zones: set[str] | None = None,
    external_resolver: Callable[[str], Iterable[str]] | None = None,
) -> EffectiveResolution:
    """Resolve one ``(owner, source_id)`` to its effective IP answer set.

    Rules:
      - Excludes ``enabled=False`` records from effective answers.
      - Checks exact match first; only falls back to RFC 4592 single-label
        wildcard when no active exact record exists at that owner.
      - Follows CNAME chains up to ``MAX_CNAME_DEPTH`` (8), detecting loops,
        multiple CNAMEs at one owner, and CNAME+A/AAAA coexistence.
    """
    norm_owner = normalize_fqdn(owner) or owner
    active_by_owner: dict[str, list[_NormRecord]] = {}
    disabled_owners: set[str] = set()
    wildcard_owners: set[str] = set()

    for rec in source_records:
        if not rec.enabled:
            disabled_owners.add(rec.owner)
            continue
        active_by_owner.setdefault(rec.owner, []).append(rec)
        if rec.owner.startswith("*."):
            wildcard_owners.add(rec.owner)

    cur = norm_owner
    visited: set[str] = {cur}
    chain: list[str] = []
    via_wildcard: str | None = None
    direct_types: tuple[str, ...] = ()
    cname_conflict: str | None = None
    dangling_cname_target: str | None = None
    answers: set[str] = set()

    for step in range(MAX_CNAME_DEPTH + 1):
        recs = active_by_owner.get(cur)
        if recs is None:
            wc = match_single_label_wildcard(cur, wildcard_owners)
            if wc is not None:
                recs = active_by_owner.get(wc, [])
                if step == 0:
                    via_wildcard = wc

        if not recs:
            if chain:
                # Followed CNAME chain to `cur`, which has no local record on this source.
                is_local_target = False
                if local_zones:
                    for z in local_zones:
                        if cur == z or cur.endswith(f".{z}"):
                            is_local_target = True
                            break
                if external_resolver is not None and not is_local_target:
                    try:
                        ext = [ip for ip in external_resolver(cur) if normalize_ip(ip)]
                    except Exception:
                        ext = []
                    if ext:
                        answers.update(normalize_ip(ip).ip for ip in ext if normalize_ip(ip))  # type: ignore[union-attr]
                    else:
                        dangling_cname_target = cur
                else:
                    dangling_cname_target = cur
            break

        if step == 0 and via_wildcard is None:
            direct_types = tuple(sorted({r.rtype for r in recs}))

        cnames = [r for r in recs if r.rtype == "CNAME"]
        addr_recs = [r for r in recs if r.rtype in ("A", "AAAA")]
        other_non_cname = [r for r in recs if r.rtype != "CNAME"]

        if cnames:
            distinct_targets = sorted({r.value for r in cnames})
            if other_non_cname:
                cname_conflict = "coexists_with_address"
                answers.update(r.value for r in addr_recs)
                break
            if len(distinct_targets) > 1:
                cname_conflict = "multiple_cnames"
                break
            target = distinct_targets[0]
            if target in visited:
                cname_conflict = "cname_loop"
                chain.append(target)
                break
            if len(chain) >= MAX_CNAME_DEPTH:
                cname_conflict = "max_depth"
                chain.append(target)
                break
            visited.add(target)
            chain.append(target)
            cur = target
            continue

        answers.update(r.value for r in addr_recs)
        break

    disabled_only = (norm_owner in disabled_owners) and (norm_owner not in active_by_owner)
    return EffectiveResolution(
        owner=norm_owner,
        source_id=source_id,
        answers=tuple(sorted(answers)),
        cname_chain=tuple(chain),
        via_wildcard=via_wildcard,
        direct_types=direct_types,
        disabled_only=disabled_only,
        cname_conflict=cname_conflict,
        dangling_cname_target=dangling_cname_target,
    )


def _format_pair_summary_text(
    left: _NormResolver,
    right: _NormResolver,
    *,
    paused: bool,
    pause_reason: str | None,
    agree_count: int,
    differ_count: int,
) -> str:
    if paused:
        reason = pause_reason or "comparison paused"
        return f"{left.name} ── comparison paused ({reason}) ── {right.name}"
    if differ_count > 0:
        return f"{left.name} ── {agree_count} agree · {differ_count} differ ── {right.name}"
    return f"{left.name} ── {agree_count} agree ── {right.name}"


def compute_dns_diffs(
    records: Iterable[dict[str, Any] | DnsRecordObservation],
    resolvers: Iterable[dict[str, Any] | ResolverStatusObservation],
    hosts: Iterable[dict[str, Any]] | None,
    source_statuses: Mapping[str, str] | Iterable[dict[str, Any] | ObservationBatch] | None,
    proxy_routes: Iterable[dict[str, Any] | ProxyRouteObservation] | None = None,
    *,
    observed_at: str | None = None,
    leases: Iterable[dict[str, Any] | DhcpLeaseObservation] | None = None,
    neighbors: Iterable[dict[str, Any] | NeighborObservation] | None = None,
    clients: Iterable[dict[str, Any] | ClientObservation] | None = None,
    addresses: Iterable[dict[str, Any]] | None = None,
    managed_subnets: Iterable[str] | None = None,
    external_resolver: Callable[[str], Iterable[str]] | None = None,
) -> DnsDiffReport:
    """Compute effective cross-resolver DNS diffs, dangling checks, and paired summaries."""
    ts = observed_at or utc_now_iso()
    norm_records = _normalize_records(records)
    statuses = _normalize_source_statuses(source_statuses)
    norm_resolvers = _normalize_resolvers(resolvers, statuses)

    # Synthesize resolver descriptors from record sourceIds if caller passed no explicit resolvers.
    if not norm_resolvers:
        seen_sids: list[str] = []
        for rec in norm_records:
            if rec.source_id not in seen_sids:
                seen_sids.append(rec.source_id)
        for sid in seen_sids:
            short_name = sid.split(":", 1)[-1]
            st = statuses.get(sid, "ok")
            norm_resolvers.append(
                _NormResolver(
                    resolver_id=f"resolver:{short_name}",
                    name=short_name,
                    address=short_name,
                    source_id=sid,
                    status=st,
                    rtt_ms=None,
                    accessible=(st in HEALTHY_SOURCE_STATUSES),
                )
            )

    healthy_resolvers = [r for r in norm_resolvers if r.status in HEALTHY_SOURCE_STATUSES]
    unhealthy_resolvers = [r for r in norm_resolvers if r.status not in HEALTHY_SOURCE_STATUSES]

    # Stale-source circuit breaker: if any compared resolver/source is unhealthy,
    # pause cross-resolver comparison so outages never generate spurious drift.
    comparison_paused = bool(unhealthy_resolvers) and len(norm_resolvers) >= 2
    pause_reason: str | None = None
    if comparison_paused:
        parts = [f"{r.name} {r.status}" for r in unhealthy_resolvers]
        pause_reason = ", ".join(parts)

    # Group records by source_id
    records_by_source: dict[str, list[_NormRecord]] = {}
    local_zones: set[str] = set()
    for rec in norm_records:
        records_by_source.setdefault(rec.source_id, []).append(rec)
        if rec.scope == "lan" and "." in rec.owner:
            suffix = rec.owner.split(".", 1)[1]
            if suffix:
                local_zones.add(suffix)

    # Candidate names to evaluate:
    # - Every non-wildcard owner configured on any healthy source
    # - Every non-wildcard hostPattern from proxy_routes (for wildcard coverage checks)
    # - Wildcard owners themselves only if they differ directly across sources
    candidate_names: set[str] = set()
    wildcard_names: set[str] = set()
    active_sources = {r.source_id for r in healthy_resolvers}
    for rec in norm_records:
        if rec.source_id not in active_sources:
            continue
        if rec.owner.startswith("*."):
            wildcard_names.add(rec.owner)
        else:
            candidate_names.add(rec.owner)

    for route in proxy_routes or ():
        patterns: Iterable[str] = ()
        if isinstance(route, ProxyRouteObservation):
            patterns = route.host_patterns
        elif isinstance(route, dict):
            patterns = route.get("hostPatterns") or route.get("host_patterns") or ()
        for pat in patterns:
            fq = normalize_fqdn(pat)
            if fq and not fq.startswith("*."):
                candidate_names.add(fq)

    # Include wildcard owners as evaluated names only when comparing across sources
    # and no concrete names already capture them, or to detect *.lan target drift.
    evaluated_list = sorted(candidate_names | wildcard_names)

    # Effective resolution matrix: owner -> {resolver_id: EffectiveResolution}
    effective: dict[str, dict[str, EffectiveResolution]] = {}
    for owner in evaluated_list:
        per_res: dict[str, EffectiveResolution] = {}
        for res in healthy_resolvers:
            per_res[res.resolver_id] = resolve_effective_owner(
                owner,
                res.source_id,
                records_by_source.get(res.source_id, []),
                local_zones=local_zones,
                external_resolver=external_resolver,
            )
        effective[owner] = per_res

    # Ownership & managed-subnet inventory for dangling A/AAAA detection
    net_status = statuses.get("local:network")
    network_inventory_healthy = net_status is None or net_status in HEALTHY_SOURCE_STATUSES
    owned_ips, subnets = _collect_known_owned_ips_and_subnets(
        hosts,
        norm_resolvers,
        leases=leases,
        neighbors=neighbors,
        clients=clients,
        addresses=addresses,
        managed_subnets=managed_subnets,
    )

    diffs: list[dict[str, Any]] = []
    incidents: list[dict[str, Any]] = []
    agree_count = 0
    differ_count = 0
    structural_diff_count = 0

    def _resolver_snapshot_map(owner: str) -> dict[str, dict[str, Any]]:
        out_map: dict[str, dict[str, Any]] = {}
        per = effective.get(owner, {})
        for res in norm_resolvers:
            eff = per.get(res.resolver_id)
            out_map[res.resolver_id] = {
                "name": res.name,
                "sourceId": res.source_id,
                "answers": list(eff.answers) if eff is not None else [],
                "viaWildcard": eff.via_wildcard if eff is not None else None,
                "cnameChain": list(eff.cname_chain) if eff is not None else [],
                "disabledOnly": eff.disabled_only if eff is not None else False,
                "status": res.status,
            }
        return out_map

    def _emit_diff(
        *,
        owner: str,
        kind: str,
        anomaly_kind: str,
        severity: str,
        summary: str,
        diff_id: str | None = None,
        incident_title: str | None = None,
        confidence: float = 0.9,
    ) -> None:
        did = diff_id or f"diff:{owner}"
        res_map = _resolver_snapshot_map(owner)
        diffs.append(
            {
                "id": did,
                "owner": owner,
                "kind": kind,
                "anomalyKind": anomaly_kind,
                "severity": severity,
                "summary": summary,
                "resolvers": res_map,
                "sourceId": "dns:diff",
                "observedAt": ts,
                "provenance": "derived",
            }
        )
        if severity in ("warn", "error"):
            incidents.append(
                {
                    "id": f"inc:{kind.replace('_', '-')}-{owner}",
                    "kind": anomaly_kind,
                    "severity": severity,
                    "confidence": confidence,
                    "state": "open",
                    "title": incident_title or summary,
                    "detail": summary,
                    "subjects": [did],
                    "firstSeen": ts,
                    "lastSeen": ts,
                    "sourceId": "dns:diff",
                    "observedAt": ts,
                    "provenance": "derived",
                }
            )

    for owner in evaluated_list:
        per = effective[owner]
        if not per:
            continue
        res_list = [r for r in healthy_resolvers if r.resolver_id in per]

        # 1. CNAME conflict / loop detection (single-source structural RFC violation)
        cname_conflicts = [
            (r, per[r.resolver_id])
            for r in res_list
            if per[r.resolver_id].cname_conflict is not None
        ]
        if cname_conflicts:
            detail_parts = []
            for r, eff in cname_conflicts:
                reason = eff.cname_conflict
                if reason == "cname_loop":
                    chain_txt = " -> ".join((owner, *eff.cname_chain))
                    detail_parts.append(f"{r.name} has CNAME loop ({chain_txt})")
                elif reason == "coexists_with_address":
                    detail_parts.append(f"{r.name} mixes CNAME with A/AAAA at {owner}")
                elif reason == "multiple_cnames":
                    detail_parts.append(f"{r.name} defines multiple CNAME targets at {owner}")
                else:
                    detail_parts.append(f"{r.name} exceeded CNAME chain depth ({MAX_CNAME_DEPTH})")
            _emit_diff(
                owner=owner,
                kind="cname_conflict",
                anomaly_kind="CNAME_CONFLICT",
                severity="error",
                summary="; ".join(detail_parts),
                incident_title=f"CNAME conflict on {owner}",
                confidence=0.98,
            )
            if not comparison_paused and len(res_list) >= 2:
                differ_count += 1
            continue

        # 2. Dangling CNAME detection
        dangling_cnames = [
            (r, per[r.resolver_id])
            for r in res_list
            if per[r.resolver_id].dangling_cname_target is not None
        ]
        if dangling_cnames:
            parts = [
                f"{r.name} CNAME {owner} -> {eff.dangling_cname_target} has no target record"
                for r, eff in dangling_cnames
            ]
            _emit_diff(
                owner=owner,
                kind="dangling_cname",
                anomaly_kind="DNS_DANGLING_CNAME",
                severity="warn",
                summary="; ".join(parts),
                incident_title=f"Dangling CNAME {owner}",
                confidence=0.9,
            )
            if not comparison_paused and len(res_list) >= 2:
                answer_sets = {per[r.resolver_id].answers for r in res_list}
                if len(answer_sets) > 1:
                    differ_count += 1
                else:
                    agree_count += 1
            continue

        # 3. Dangling A/AAAA check (only inside managed local subnets, never for known-offline hosts)
        dangling_by_resolver: list[tuple[_NormResolver, list[str]]] = []
        if network_inventory_healthy and subnets:
            for r in res_list:
                eff = per[r.resolver_id]
                if eff.via_wildcard is not None:
                    # Wildcard targets are evaluated on the wildcard owner itself, not duplicated N times.
                    continue
                unowned = [
                    ip
                    for ip in eff.answers
                    if _ip_in_subnets(ip, subnets) and ip not in owned_ips
                ]
                if unowned:
                    dangling_by_resolver.append((r, unowned))

        # 4. Cross-resolver comparison (strictly gated by stale-source circuit breaker!)
        answer_sets = {per[r.resolver_id].answers for r in res_list}
        non_empty_sets = {a for a in answer_sets if a}

        if dangling_by_resolver:
            dangling_names = ", ".join(r.name for r, _ in dangling_by_resolver)
            dangling_ips = sorted({ip for _, ips in dangling_by_resolver for ip in ips})
            absent_names = [
                r.name for r in res_list if not per[r.resolver_id].answers
            ]
            if not comparison_paused and absent_names:
                summary = (
                    f"{dangling_names} points {owner} to {', '.join(dangling_ips)} "
                    f"with no known host owner; absent on {', '.join(absent_names)}"
                )
            else:
                summary = (
                    f"{dangling_names} points {owner} to {', '.join(dangling_ips)} "
                    f"with no known host owner"
                )
            _emit_diff(
                owner=owner,
                kind="dangling_a",
                anomaly_kind="DNS_DANGLING_A_AAAA",
                severity="warn",
                summary=summary,
                incident_title=f"Dangling A record {owner} -> {', '.join(dangling_ips)}",
                confidence=0.9,
            )
            if not comparison_paused and len(res_list) >= 2:
                if len(answer_sets) > 1:
                    differ_count += 1
                else:
                    agree_count += 1
            # If another healthy resolver ALSO returns a DIFFERENT non-empty answer,
            # report the effective conflict too so split-brain isn't masked.
            if not comparison_paused and len(non_empty_sets) > 1:
                parts = [
                    f"{r.name} answers {', '.join(per[r.resolver_id].answers) or 'NXDOMAIN'}"
                    for r in res_list
                ]
                _emit_diff(
                    owner=owner,
                    kind="effective_drift",
                    anomaly_kind="DNS_CONFLICT",
                    severity="error",
                    summary="; ".join(parts),
                    diff_id=f"diff:conflict:{owner}",
                    incident_title=f"DNS conflict on {owner}",
                    confidence=0.95,
                )
            continue

        if comparison_paused or len(res_list) < 2:
            continue

        # All compared resolvers are healthy and >= 2 resolvers exist.
        if len(answer_sets) > 1:
            differ_count += 1
            if len(non_empty_sets) > 1:
                # Distinct non-empty answers -> hard DNS_CONFLICT (error)
                desc = []
                for r in res_list:
                    eff = per[r.resolver_id]
                    if eff.answers:
                        via = f" (via {eff.via_wildcard})" if eff.via_wildcard else ""
                        desc.append(f"{r.name} answers {', '.join(eff.answers)}{via}")
                    elif eff.disabled_only:
                        desc.append(f"{r.name} has record disabled")
                    else:
                        desc.append(f"{r.name} has no record (NXDOMAIN)")
                _emit_diff(
                    owner=owner,
                    kind="effective_drift",
                    anomaly_kind="DNS_CONFLICT",
                    severity="error",
                    summary=" while ".join(desc) if len(desc) == 2 else "; ".join(desc),
                    incident_title=f"DNS conflict on {owner}",
                    confidence=0.95,
                )
            else:
                # Present on one side, absent/disabled on the other -> SOURCE_DRIFT (warn)
                desc = []
                for r in res_list:
                    eff = per[r.resolver_id]
                    if eff.answers:
                        via = f" (via {eff.via_wildcard})" if eff.via_wildcard else ""
                        desc.append(f"{r.name} answers {', '.join(eff.answers)}{via}")
                    elif eff.disabled_only:
                        desc.append(f"{r.name} has record disabled")
                    else:
                        desc.append(f"{r.name} has no record (NXDOMAIN)")
                _emit_diff(
                    owner=owner,
                    kind="effective_drift",
                    anomaly_kind="SOURCE_DRIFT",
                    severity="warn",
                    summary=" while ".join(desc) if len(desc) == 2 else "; ".join(desc),
                    incident_title=f"Resolver drift on {owner}",
                    confidence=0.95,
                )
            continue

        # Identical effective answers!
        only_answer = next(iter(answer_sets))
        if not only_answer:
            # Both resolvers have disabled-only / no effective answer -> neither agree nor differ
            continue

        agree_count += 1

        # Check structural-only differences (explicit record vs wildcard, or CNAME vs direct A)
        structural_sigs = {
            (
                per[r.resolver_id].via_wildcard is not None,
                bool(per[r.resolver_id].cname_chain),
            )
            for r in res_list
        }
        if len(structural_sigs) > 1:
            structural_diff_count += 1
            parts = []
            for r in res_list:
                eff = per[r.resolver_id]
                if eff.via_wildcard:
                    parts.append(f"{r.name} via wildcard {eff.via_wildcard}")
                elif eff.cname_chain:
                    parts.append(f"{r.name} via CNAME -> {' -> '.join(eff.cname_chain)}")
                else:
                    parts.append(f"{r.name} via explicit {'/'.join(eff.direct_types) or 'record'}")
            _emit_diff(
                owner=owner,
                kind="structural_drift",
                anomaly_kind="SOURCE_DRIFT",
                severity="info",
                summary=(
                    f"{owner} resolves identically to {', '.join(only_answer)} "
                    f"({'; '.join(parts)})"
                ),
                confidence=0.8,
            )

    # Build Astra 6.3 paired resolver summaries
    pairs: list[dict[str, Any]] = []
    for i in range(len(norm_resolvers)):
        for j in range(i + 1, len(norm_resolvers)):
            left = norm_resolvers[i]
            right = norm_resolvers[j]
            pair_unhealthy = [r for r in (left, right) if r.status not in HEALTHY_SOURCE_STATUSES]
            pair_paused = bool(pair_unhealthy)
            pair_reason = ", ".join(f"{r.name} {r.status}" for r in pair_unhealthy) if pair_paused else None

            p_agree = 0
            p_differ = 0
            p_struct = 0
            if not pair_paused:
                for owner in evaluated_list:
                    le = effective[owner].get(left.resolver_id)
                    re_ = effective[owner].get(right.resolver_id)
                    if le is None or re_ is None:
                        continue
                    if le.cname_conflict or re_.cname_conflict:
                        p_differ += 1
                        continue
                    if le.answers != re_.answers:
                        p_differ += 1
                    elif le.answers:
                        p_agree += 1
                        if (le.via_wildcard is not None, bool(le.cname_chain)) != (
                            re_.via_wildcard is not None,
                            bool(re_.cname_chain),
                        ):
                            p_struct += 1

            pairs.append(
                {
                    "left": {
                        "id": left.resolver_id,
                        "name": left.name,
                        "address": left.address,
                        "rttMs": left.rtt_ms,
                        "status": left.status,
                    },
                    "right": {
                        "id": right.resolver_id,
                        "name": right.name,
                        "address": right.address,
                        "rttMs": right.rtt_ms,
                        "status": right.status,
                    },
                    "status": "paused" if pair_paused else "compared",
                    "paused": pair_paused,
                    "pauseReason": pair_reason,
                    "agreeCount": p_agree,
                    "differCount": p_differ,
                    "structuralDiffCount": p_struct,
                    "evaluatedCount": 0 if pair_paused else (p_agree + p_differ),
                    "summaryText": _format_pair_summary_text(
                        left,
                        right,
                        paused=pair_paused,
                        pause_reason=pair_reason,
                        agree_count=p_agree,
                        differ_count=p_differ,
                    ),
                }
            )

    return DnsDiffReport(
        diffs=diffs,
        incidents=incidents,
        pair_summary=pairs[0] if pairs else None,
        pairs=pairs,
        paused=comparison_paused,
        pause_reason=pause_reason,
        agree_count=agree_count,
        differ_count=differ_count,
        structural_diff_count=structural_diff_count,
        evaluated_names=tuple(evaluated_list),
        observed_at=ts,
    )
