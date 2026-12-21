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
       exact A/AAAA and CNAME chains (max depth 8, loop detection). Wildcard
       matching implements a project single-label policy (``*.lan`` matches
       ``git.lan``, NOT ``a.b.lan`` or the apex) rather than full RFC 4592
       closest-encloser synthesis.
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
import math
import secrets
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from collectors.identity import normalize_fqdn, normalize_ip, normalize_mac, sanitize_plain_text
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
MAX_DNS_NAME_WIRE_LEN = 255
MAX_CNAME_DEPTH = 8
MAX_UDP_PACKET_BYTES = 4096
MAX_TCP_PACKET_BYTES = 65535
# Only an "ok" source is sufficient evidence for cross-resolver comparison.
# "partial" means at least one collection endpoint failed or coverage is unknown.
HEALTHY_SOURCE_STATUSES: frozenset[str] = frozenset({"ok"})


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
    if len(out) > MAX_DNS_NAME_WIRE_LEN:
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
    expanded_wire_len = 1  # terminating root octet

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
            if ptr >= length or ptr < 12:
                raise DnsWireError(f"invalid DNS compression pointer target: {ptr}")
            if ptr >= pos:
                raise DnsWireError(f"invalid forward/self DNS compression pointer at offset {pos}")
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
        expanded_wire_len += 1 + tag
        if expanded_wire_len > MAX_DNS_NAME_WIRE_LEN:
            raise DnsWireError("expanded DNS name exceeds 255 wire octets")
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
        if 0 <= code <= 65535:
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
    rdata_end = rdata_offset + rdlength
    if rdata_end > len(packet):
        raise DnsWireError("DNS RDATA extends past packet end")
    rdata = packet[rdata_offset:rdata_end]
    if rtype_code == 1:  # A
        if rdlength != 4:
            raise DnsWireError(f"invalid A RDATA length: {rdlength}")
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype_code == 28:  # AAAA
        if rdlength != 16:
            raise DnsWireError(f"invalid AAAA RDATA length: {rdlength}")
        return str(ipaddress.IPv6Address(rdata))
    if rtype_code in (2, 5, 12):  # NS, CNAME, PTR
        target, name_end = decode_dns_name(packet, rdata_offset)
        if name_end != rdata_end:
            raise DnsWireError("DNS name RDATA boundary mismatch")
        return target
    if rtype_code == 16:  # TXT
        pos = rdata_offset
        chunks: list[str] = []
        while pos < rdata_end:
            slen = packet[pos]
            pos += 1
            if pos + slen > rdata_end:
                raise DnsWireError("TXT chunk exceeds remaining RDATA")
            chunks.append(packet[pos : pos + slen].decode("utf-8", errors="replace"))
            pos += slen
        if pos != rdata_end:
            raise DnsWireError("TXT RDATA boundary mismatch")
        return sanitize_plain_text("".join(chunks))
    if rtype_code == 15:  # MX
        if rdlength < 3:
            raise DnsWireError("MX RDATA too short")
        pref = struct.unpack("!H", packet[rdata_offset : rdata_offset + 2])[0]
        exchange, name_end = decode_dns_name(packet, rdata_offset + 2)
        if name_end != rdata_end:
            raise DnsWireError("MX exchange name exceeds RDATA boundary")
        return f"{pref} {exchange}"
    if rtype_code == 33:  # SRV
        if rdlength < 7:
            raise DnsWireError("SRV RDATA too short")
        prio, weight, port = struct.unpack("!HHH", packet[rdata_offset : rdata_offset + 6])
        target, name_end = decode_dns_name(packet, rdata_offset + 6)
        if name_end != rdata_end:
            raise DnsWireError("SRV target name exceeds RDATA boundary")
        return f"{prio} {weight} {port} {target}"
    if rtype_code == 6:  # SOA
        mname, pos = decode_dns_name(packet, rdata_offset)
        if pos > rdata_end:
            raise DnsWireError("SOA mname exceeds RDATA boundary")
        rname, pos = decode_dns_name(packet, pos)
        if pos + 20 != rdata_end:
            raise DnsWireError("SOA RDATA length mismatch")
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", packet[pos : pos + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    return rdata.hex()


def _parse_dns_prefix(
    packet: bytes,
    *,
    expected_txid: int | None = None,
    expected_question: tuple[str, str | int] | None = None,
    expected_qclass: int | None = None,
    expected_opcode: int | None = None,
) -> tuple[dict[str, Any], list[tuple[str, int, int]], int]:
    if len(packet) < 12:
        raise DnsWireError(f"DNS response too short ({len(packet)} bytes)")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        raise DnsWireError(f"DNS TXID mismatch: expected 0x{expected_txid:04x}, got 0x{txid:04x}")
    qr = (flags >> 15) & 0x1
    if qr != 1:
        raise DnsWireError("DNS packet is not a response (QR=0)")
    opcode = (flags >> 11) & 0x0F
    if expected_opcode is not None and opcode != expected_opcode:
        raise DnsWireError(f"DNS response opcode mismatch: expected {expected_opcode}, got {opcode}")

    aa = bool((flags >> 10) & 0x1)
    truncated = bool((flags >> 9) & 0x1)
    rd = bool((flags >> 8) & 0x1)
    ra = bool((flags >> 7) & 0x1)
    rcode = flags & 0x0F
    rcode_name = RCODE_NAMES.get(rcode, f"RCODE_{rcode}")

    offset = 12
    qcodes: list[tuple[str, int, int]] = []
    for _ in range(qdcount):
        qname, offset = decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise DnsWireError("truncated DNS question section")
        qtype_code, qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        qcodes.append((qname, qtype_code, qclass))

    if expected_question is not None:
        exp_name_raw, exp_type = expected_question
        exp_name = normalize_fqdn(exp_name_raw) or str(exp_name_raw).strip().lower().rstrip(".")
        if isinstance(exp_type, int):
            exp_type_code = exp_type
        else:
            code, _ = _resolve_qtype_code(exp_type)
            exp_type_code = code
        if len(qcodes) != 1:
            raise DnsWireError("DNS response question count does not match query")
        qn, qt, qc = qcodes[0]
        if qn != exp_name or qt != exp_type_code:
            raise DnsWireError("DNS response question does not match submitted query")
        effective_qclass = QCLASS_IN if expected_qclass is None else expected_qclass
        if qc != effective_qclass:
            raise DnsWireError("DNS response question class does not match IN query")

    header = {
        "txid": txid,
        "aa": aa,
        "truncated": truncated,
        "rd": rd,
        "ra": ra,
        "rcode": rcode,
        "rcode_name": rcode_name,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "opcode": opcode,
        "qdcount": qdcount,
    }
    return header, qcodes, offset


def parse_dns_response(
    packet: bytes,
    *,
    expected_txid: int | None = None,
    expected_question: tuple[str, str | int] | None = None,
    expected_qclass: int | None = None,
    expected_opcode: int | None = None,
) -> DnsWireResponse:
    """Parse an RFC 1035 DNS response packet safely."""
    header, qcodes, offset = _parse_dns_prefix(
        packet,
        expected_txid=expected_txid,
        expected_question=expected_question,
        expected_qclass=expected_qclass,
        expected_opcode=expected_opcode,
    )
    questions = tuple(
        (qname, QTYPE_NAMES.get(qtype_code, f"TYPE{qtype_code}"))
        for qname, qtype_code, _qclass in qcodes
    )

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

    answers = _read_rrs(int(header["ancount"]), "answer")
    authorities = _read_rrs(int(header["nscount"]), "authority")
    additionals = _read_rrs(int(header["arcount"]), "additional")

    return DnsWireResponse(
        txid=int(header["txid"]),
        rcode=int(header["rcode"]),
        rcode_name=str(header["rcode_name"]),
        aa=bool(header["aa"]),
        truncated=bool(header["truncated"]),
        rd=bool(header["rd"]),
        ra=bool(header["ra"]),
        questions=questions,
        answers=tuple(answers),
        authorities=tuple(authorities),
        additionals=tuple(additionals),
    )


def _recv_exact(sock: socket.socket, n: int, *, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("DNS TCP receive deadline exceeded")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(n - len(buf))
        except InterruptedError:
            continue
        if not chunk:
            raise EOFError("TCP DNS peer closed connection before full message arrived")
        buf.extend(chunk)
    return bytes(buf)


def _send_udp_query(
    server_ip: str,
    port: int,
    packet: bytes,
    txid: int,
    timeout_s: float,
    *,
    deadline: float | None = None,
) -> bytes:
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    end = deadline if deadline is not None else time.monotonic() + timeout_s
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("UDP DNS query timed out")
        sock.settimeout(remaining)
        sock.connect((server_ip, port))
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("UDP DNS query timed out")
        sock.settimeout(remaining)
        sock.sendall(packet)
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("UDP DNS query timed out")
            sock.settimeout(remaining)
            data = sock.recv(MAX_UDP_PACKET_BYTES)
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == txid:
                return data


def _send_tcp_query(
    server_ip: str,
    port: int,
    packet: bytes,
    timeout_s: float,
    *,
    deadline: float | None = None,
) -> bytes:
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    end = deadline if deadline is not None else time.monotonic() + timeout_s
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("TCP DNS query timed out")
        sock.settimeout(remaining)
        sock.connect((server_ip, port))
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("TCP DNS query timed out")
        sock.settimeout(remaining)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length_prefix = _recv_exact(sock, 2, deadline=end)
        msg_len = struct.unpack("!H", length_prefix)[0]
        if msg_len < 12:
            raise DnsWireError(f"TCP DNS response length too small: {msg_len}")
        if msg_len > MAX_TCP_PACKET_BYTES:
            raise DnsWireError(f"TCP DNS response length too large: {msg_len}")
        return _recv_exact(sock, msg_len, deadline=end)


def _extract_reachable_answers(
    parsed: DnsWireResponse,
    qname: str,
    qtype_name: str,
) -> tuple[tuple[str, ...], tuple[DnsWireRecord, ...]]:
    in_answers = [rr for rr in parsed.answers if rr.rclass == QCLASS_IN]
    cname_targets: dict[str, list[str]] = {}
    for rr in in_answers:
        if rr.rtype == "CNAME":
            owner = normalize_fqdn(rr.name) or rr.name.lower()
            target = normalize_fqdn(rr.value) or rr.value.lower()
            cname_targets.setdefault(owner, []).append(target)

    reachable: set[str] = set()
    stack = [normalize_fqdn(qname) or qname.lower()]
    steps = 0
    while stack and steps < 256:
        steps += 1
        cur = stack.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for target in cname_targets.get(cur, []):
            if target not in reachable:
                stack.append(target)

    def _reachable_records() -> list[DnsWireRecord]:
        return [
            rr
            for rr in in_answers
            if (normalize_fqdn(rr.name) or rr.name.lower()) in reachable
        ]

    reachable_recs = _reachable_records()
    if qtype_name == "ANY":
        matching = [rr.value for rr in reachable_recs]
    else:
        matching = [rr.value for rr in reachable_recs if rr.rtype == qtype_name]
        if not matching and qtype_name != "CNAME":
            # Preserve CNAME target if resolver returned only a CNAME without glue.
            matching = [rr.value for rr in reachable_recs if rr.rtype == "CNAME"]
    return tuple(sorted(set(matching))), tuple(reachable_recs)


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
    transport = "tcp" if use_tcp else "udp"

    try:
        port_num = int(port)
    except (TypeError, ValueError):
        port_num = 0
    timeout_val = float(timeout_s) if isinstance(timeout_s, (int, float)) else 0.0
    if (
        nip is None
        or not (1 <= port_num <= 65535)
        or not math.isfinite(timeout_val)
        or timeout_val <= 0
    ):
        return DnsQueryResult(
            server_ip=target_ip,
            port=port_num,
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
            error="invalid resolver IP address, port, or timeout",
            observed_at=ts,
        )

    txid, packet = build_dns_query(norm_qname, qtype_code)
    deadline = time.monotonic() + timeout_val
    expected_question = (norm_qname, qtype_code)
    t0 = time.perf_counter()
    try:
        if use_tcp:
            raw_resp = _send_tcp_query(target_ip, port_num, packet, timeout_val, deadline=deadline)
            parsed = parse_dns_response(
                raw_resp,
                expected_txid=txid,
                expected_question=expected_question,
                expected_qclass=QCLASS_IN,
                expected_opcode=0,
            )
        else:
            raw_resp = _send_udp_query(target_ip, port_num, packet, txid, timeout_val, deadline=deadline)
            header, qcodes, _off = _parse_dns_prefix(
                raw_resp,
                expected_txid=txid,
                expected_question=expected_question,
                expected_qclass=QCLASS_IN,
                expected_opcode=0,
            )
            if header["truncated"]:
                if fallback_tcp:
                    transport = "tcp"
                    tcp_resp = _send_tcp_query(target_ip, port_num, packet, timeout_val, deadline=deadline)
                    parsed = parse_dns_response(
                        tcp_resp,
                        expected_txid=txid,
                        expected_question=expected_question,
                        expected_qclass=QCLASS_IN,
                        expected_opcode=0,
                    )
                else:
                    try:
                        parsed = parse_dns_response(
                            raw_resp,
                            expected_txid=txid,
                            expected_question=expected_question,
                            expected_qclass=QCLASS_IN,
                            expected_opcode=0,
                        )
                    except DnsWireError:
                        parsed = DnsWireResponse(
                            txid=txid,
                            rcode=int(header["rcode"]),
                            rcode_name=str(header["rcode_name"]),
                            aa=bool(header["aa"]),
                            truncated=True,
                            rd=bool(header["rd"]),
                            ra=bool(header["ra"]),
                            questions=tuple(
                                (qname, QTYPE_NAMES.get(qt, f"TYPE{qt}"))
                                for qname, qt, _qc in qcodes
                            ),
                            answers=(),
                        )
            else:
                parsed = parse_dns_response(
                    raw_resp,
                    expected_txid=txid,
                    expected_question=expected_question,
                    expected_qclass=QCLASS_IN,
                    expected_opcode=0,
                )
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except (socket.timeout, TimeoutError) as exc:
        return DnsQueryResult(
            server_ip=target_ip,
            port=port_num,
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
            port=port_num,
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
            port=port_num,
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

    canonical_answers, reachable_records = _extract_reachable_answers(parsed, norm_qname, qtype_name)

    return DnsQueryResult(
        server_ip=target_ip,
        port=port_num,
        qname=norm_qname,
        qtype=qtype_name,
        ok=True,
        status="ok",
        rcode=parsed.rcode,
        rcode_name=parsed.rcode_name,
        answers=canonical_answers,
        records=reachable_records,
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
    port: int = 53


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
    """Project single-label wildcard policy (not full RFC 4592 synthesis).

    ``*.lan`` matches ``git.lan`` (exactly one leftmost label), and NEVER
    matches ``a.b.lan`` or the apex ``lan``.  Full RFC 4592 closest-encloser
    synthesis can span multiple missing labels; this project deliberately uses
    the stricter single-label rule.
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
        if origin in ("learned", "mdns"):
            # Inventory/learned names and mDNS ads are identity evidence, not
            # authoritative forward-DNS answers.
            continue
        if rtype in ("A", "AAAA"):
            raw_text = sanitize_plain_text(raw_val)
            if raw_text.upper() == rtype:
                # AdGuard literal "A"/"AAAA" upstream-resolution exception marker.
                val = rtype
            else:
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
    source_statuses: Mapping[str, Any] | Iterable[dict[str, Any] | ObservationBatch] | None,
) -> dict[str, str]:
    out: dict[str, str] = {}

    def _effective_status(raw_status: Any, metadata: Any = None, coverage: Any = None) -> str:
        st = sanitize_plain_text(raw_status).lower()
        if st == "partial":
            cov = coverage
            if cov is None and isinstance(metadata, Mapping):
                cov = metadata.get("dnsRecordCoverage")
            if isinstance(cov, Mapping) and cov.get("complete") is True:
                # Partial only because of non-DNS endpoints (e.g. stats); DNS
                # record coverage is complete and validated, so comparison is safe.
                return "ok"
            # Partial with unknown/incomplete DNS coverage stays unhealthy and pauses.
            return "partial"
        return st

    if source_statuses is None:
        return out
    if isinstance(source_statuses, Mapping):
        for k, v in source_statuses.items():
            sid = sanitize_plain_text(k)
            if not sid:
                continue
            if isinstance(v, dict):
                st = _effective_status(
                    v.get("status"),
                    v.get("metadata"),
                    v.get("dnsRecordCoverage") or v.get("coverage"),
                )
            else:
                st = _effective_status(v)
            if st:
                out[sid] = st
        return out
    for item in source_statuses:
        if isinstance(item, ObservationBatch):
            sid = sanitize_plain_text(item.source_id)
            if sid:
                out[sid] = _effective_status(item.status, item.metadata)
        elif isinstance(item, dict):
            sid = sanitize_plain_text(item.get("sourceId") or item.get("source_id"))
            if sid:
                st = _effective_status(
                    item.get("status"),
                    item.get("metadata"),
                    item.get("dnsRecordCoverage") or item.get("coverage"),
                )
                if st:
                    out[sid] = st
    return out


def _normalize_resolvers(
    resolvers: Iterable[dict[str, Any] | ResolverStatusObservation],
    statuses: dict[str, str],
    *,
    record_counts: Mapping[str, int] | None = None,
) -> list[_NormResolver]:
    counts = record_counts or {}
    grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}

    for item in resolvers:
        if isinstance(item, ResolverStatusObservation):
            addr_raw = item.address
            port_raw: Any = item.port
            explicit_rid = item.resolver_id
            name = sanitize_plain_text(item.name) or sanitize_plain_text(addr_raw)
            sid = sanitize_plain_text(item.source_id)
            r_status = sanitize_plain_text(item.status).lower() or "ok"
            rtt = item.rtt_ms
            accessible = item.accessible
        elif isinstance(item, dict):
            addr_raw = sanitize_plain_text(item.get("address"))
            port_raw = item.get("port") if item.get("port") is not None else 53
            explicit_rid = sanitize_plain_text(item.get("id") or item.get("resolver_id"))
            name = sanitize_plain_text(item.get("name")) or sanitize_plain_text(addr_raw)
            sid = sanitize_plain_text(item.get("sourceId") or item.get("source_id"))
            r_status = sanitize_plain_text(item.get("status")).lower() or "ok"
            rtt_raw = item.get("rttMs") if "rttMs" in item else item.get("rtt_ms")
            rtt = float(rtt_raw) if isinstance(rtt_raw, (int, float)) and not isinstance(rtt_raw, bool) else None
            accessible = item.get("accessible")
        else:
            continue

        nip = normalize_ip(addr_raw)
        canon_addr = nip.ip if nip else sanitize_plain_text(addr_raw)
        if not canon_addr:
            continue
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            port = 53
        if not (1 <= port <= 65535):
            port = 53
        rid = explicit_rid or resolver_id_for_address_port(canon_addr, port)
        if not sid:
            sid = rid

        src_status = statuses.get(sid)
        eff_status = r_status
        if src_status and src_status not in HEALTHY_SOURCE_STATUSES:
            eff_status = src_status
        elif src_status == "ok" and eff_status == "partial":
            # Source DNS-record coverage was validated as complete; a resolver
            # partial marker from a non-DNS endpoint failure does not pause DNS diffs.
            eff_status = "ok"
        if accessible is False and eff_status in HEALTHY_SOURCE_STATUSES:
            eff_status = "unreachable"

        grouped.setdefault((canon_addr, port), []).append(
            {
                "rid": rid,
                "name": name or canon_addr,
                "address": canon_addr,
                "source_id": sid,
                "status": eff_status,
                "rtt_ms": rtt,
                "accessible": accessible,
                "port": port,
            }
        )

    def _endpoint_sort_key(key: tuple[str, int]) -> tuple[Any, ...]:
        addr, port = key
        try:
            ip_obj = ipaddress.ip_address(addr)
            return (ip_obj.version, int(ip_obj), port, addr)
        except ValueError:
            return (99, 0, port, addr.lower())

    def _candidate_rank(cand: dict[str, Any]) -> tuple[Any, ...]:
        sid = str(cand["source_id"])
        has_records = 1 if counts.get(sid, 0) > 0 else 0
        discovery_or_probe = 0 if (sid.startswith("local:") or sid.startswith("dns:")) else 1
        return (
            -has_records,
            -discovery_or_probe,
            sid,
            str(cand["rid"]),
            str(cand["name"]),
            str(cand["status"]),
            cand["port"],
        )

    status_priority = {
        "unreachable": 0,
        "auth_failed": 1,
        "rate_limited": 2,
        "stale": 3,
        "disabled": 4,
        "partial": 5,
        "ok": 6,
    }

    out: list[_NormResolver] = []
    used_ids: set[str] = set()
    for key in sorted(grouped, key=_endpoint_sort_key):
        candidates = grouped[key]
        # Deterministic authoritative source selection independent of input order.
        authoritative = sorted(candidates, key=_candidate_rank)[0]
        # Any unhealthy observation for the endpoint makes the endpoint unhealthy.
        worst_status = sorted(
            (c["status"] for c in candidates),
            key=lambda st: (status_priority.get(str(st), 7), str(st)),
        )[0]
        final_status = worst_status if worst_status not in HEALTHY_SOURCE_STATUSES else authoritative["status"]
        if final_status not in HEALTHY_SOURCE_STATUSES and authoritative["status"] in HEALTHY_SOURCE_STATUSES:
            final_status = worst_status
        rid = str(authoritative["rid"])
        base_rid = rid
        suffix = 2
        # Resolver IDs must be unique even when callers supplied duplicate legacy IDs.
        while rid in used_ids:
            if suffix == 2 and authoritative["port"] != 53:
                rid = f"{base_rid}:{authoritative['port']}"
            else:
                rid = f"{base_rid}#{suffix}"
            suffix += 1
        used_ids.add(rid)

        names = sorted(
            (
                str(c["name"])
                for c in candidates
                if c["name"] and str(c["name"]) != str(c["address"])
            ),
            key=lambda n: (0 if not str(n).startswith("192.") and ":" not in str(n) else 1, str(n)),
        )
        chosen_name = names[0] if names else str(authoritative["name"])
        rtt_candidates = [float(c["rtt_ms"]) for c in candidates if isinstance(c["rtt_ms"], float)]
        rtt = min(rtt_candidates) if rtt_candidates else authoritative["rtt_ms"]
        access_values = [c["accessible"] for c in candidates if c["accessible"] is not None]
        accessible = False if any(a is False for a in access_values) else (True if any(a is True for a in access_values) else None)
        out.append(
            _NormResolver(
                resolver_id=rid,
                name=chosen_name or str(authoritative["address"]),
                address=str(authoritative["address"]),
                source_id=str(authoritative["source_id"]),
                status=str(final_status),
                rtt_ms=rtt,
                accessible=accessible,
                port=int(authoritative["port"]),
            )
        )
    return out


def resolver_id_for_address_port(address: str, port: int = 53) -> str:
    nip = normalize_ip(address)
    canonical = nip.ip if nip else (sanitize_plain_text(address) or str(address))
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        port_num = 53
    if port_num == 53:
        return f"resolver:{canonical}"
    if ":" in canonical and not canonical.startswith("["):
        canonical = f"[{canonical}]"
    return f"resolver:{canonical}:{port_num}"


def _parse_iso_timestamp(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    raw = sanitize_plain_text(value)
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _neighbor_is_resolved_owner(neigh: dict[str, Any] | NeighborObservation) -> bool:
    if isinstance(neigh, NeighborObservation):
        raw_states: Iterable[Any] = neigh.states
        mac_raw = neigh.mac
    elif isinstance(neigh, dict):
        raw_states = neigh.get("states") or (neigh.get("state") if isinstance(neigh.get("state"), (list, tuple, str)) else ())
        mac_raw = neigh.get("mac")
    else:
        return False
    if isinstance(raw_states, str):
        states = {raw_states.strip().upper()}
    else:
        states = {str(st).strip().upper() for st in raw_states if str(st).strip()}
    if any(st in ("FAILED", "INCOMPLETE") for st in states):
        return False
    # A resolved MAC is required; failed/incomplete entries often have none.
    return normalize_mac(mac_raw) is not None


def _collect_known_owned_ips_and_subnets(
    hosts: Iterable[dict[str, Any]] | None,
    resolvers: Iterable[_NormResolver],
    *,
    leases: Iterable[dict[str, Any] | DhcpLeaseObservation] | None = None,
    neighbors: Iterable[dict[str, Any] | NeighborObservation] | None = None,
    clients: Iterable[dict[str, Any] | ClientObservation] | None = None,
    addresses: Iterable[dict[str, Any]] | None = None,
    managed_subnets: Iterable[str] | None = None,
    reference_time: str | None = None,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Build owned IPs (including known-but-offline hosts) and managed subnets.

    Resolver addresses alone never establish a managed subnet.  Unresolved
    neighbor entries and expired dynamic leases do not establish ownership.
    """
    owned_ips: set[str] = set()
    inferred_candidates: set[str] = set()
    explicit_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    seen_nets: set[str] = set()
    ref_dt = _parse_iso_timestamp(reference_time) if reference_time else None
    if ref_dt is None:
        ref_dt = datetime.now(timezone.utc)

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

    def _register_ip(
        raw_ip: Any,
        prefix_len: int | None = None,
        *,
        infer_subnet: bool = True,
    ) -> None:
        nip = normalize_ip(raw_ip)
        if nip is None or not nip.is_lan_eligible:
            return
        owned_ips.add(nip.ip)
        if infer_subnet:
            inferred_candidates.add(nip.ip)
        if prefix_len is not None and nip.scope == "lan":
            try:
                _add_net(ipaddress.ip_interface(f"{nip.ip}/{int(prefix_len)}").network)
            except (ValueError, TypeError):
                pass

    for res in resolvers:
        # Resolver addresses may be owned IPs, but never establish a LAN prefix.
        _register_ip(res.address, infer_subnet=False)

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
            ip_raw = lease.ip
            is_static = lease.is_static
            expires_raw = lease.expires_at
        elif isinstance(lease, dict):
            ip_raw = lease.get("ip")
            is_static = bool(lease.get("isStatic", lease.get("is_static", False)))
            expires_raw = lease.get("expiresAt") or lease.get("expires_at")
        else:
            continue
        if not is_static and expires_raw:
            exp_dt = _parse_iso_timestamp(expires_raw)
            if exp_dt is not None and exp_dt <= ref_dt:
                continue
        _register_ip(ip_raw)

    for neigh in neighbors or ():
        if not _neighbor_is_resolved_owner(neigh):
            continue
        if isinstance(neigh, NeighborObservation):
            ip_raw = neigh.ip
        else:
            ip_raw = neigh.get("ip") or neigh.get("dst")
        _register_ip(ip_raw, infer_subnet=False)

    for cli in clients or ():
        if isinstance(cli, ClientObservation):
            _register_ip(cli.ip)
        elif isinstance(cli, dict):
            _register_ip(cli.get("ip"))

    if not explicit_nets and inferred_candidates:
        for ip_str in sorted(inferred_candidates):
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


def _is_upstream_exception(rec: _NormRecord) -> bool:
    return rec.rtype in ("A", "AAAA") and str(rec.value).strip().upper() == rec.rtype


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
      - Checks exact match first; only falls back to the project single-label
        wildcard policy (not full RFC 4592 synthesis) when no active exact
        record exists at that owner.
      - Follows CNAME chains up to ``MAX_CNAME_DEPTH`` (8), detecting loops,
        multiple CNAMEs at one owner, and CNAME+A/AAAA coexistence.
      - Upstream-resolution exception markers block wildcard fallback without
        contributing a local address answer.
    """
    norm_owner = normalize_fqdn(owner) or owner
    active_by_owner: dict[str, list[_NormRecord]] = {}
    disabled_owners: set[str] = set()
    wildcard_owners: set[str] = set()

    for rec in source_records:
        if rec.origin in ("learned", "mdns"):
            continue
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
                if is_local_target:
                    # Local zone absence is authoritative on this source.
                    dangling_cname_target = cur
                elif external_resolver is not None:
                    try:
                        ext = [ip for ip in external_resolver(cur) if normalize_ip(ip)]
                    except Exception:
                        ext = []
                    if ext:
                        answers.update(normalize_ip(ip).ip for ip in ext if normalize_ip(ip))  # type: ignore[union-attr]
                    # Empty/failed external resolution is an unknown state, not proof of dangling.
            break

        if step == 0 and via_wildcard is None:
            direct_types = tuple(sorted({r.rtype for r in recs}))

        cnames = [r for r in recs if r.rtype == "CNAME"]
        exception_recs = [r for r in recs if _is_upstream_exception(r)]
        addr_recs = [r for r in recs if r.rtype in ("A", "AAAA") and not _is_upstream_exception(r)]
        other_non_cname = [r for r in recs if r.rtype != "CNAME" and not _is_upstream_exception(r)]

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

        if not addr_recs and not exception_recs:
            answers.update(r.value for r in addr_recs)
            break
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
    record_counts: dict[str, int] = {}
    for rec in norm_records:
        record_counts[rec.source_id] = record_counts.get(rec.source_id, 0) + 1
    norm_resolvers = _normalize_resolvers(resolvers, statuses, record_counts=record_counts)

    # Synthesize resolver descriptors from record sourceIds if caller passed no explicit resolvers.
    if not norm_resolvers:
        seen_sids: list[str] = sorted({rec.source_id for rec in norm_records})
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

    # Ownership & managed-subnet inventory for dangling A/AAAA detection.
    # Missing network coverage is NOT treated as healthy inventory.
    hosts_list = list(hosts or ())
    leases_list = list(leases or ())
    clients_list = list(clients or ())
    addresses_list = list(addresses or ())
    net_status = statuses.get("local:network")
    # Missing network coverage is never treated as healthy inventory, and
    # empty/dummy lists or expired-only leases do not establish an inventory.
    network_inventory_healthy = net_status in HEALTHY_SOURCE_STATUSES
    reference_dt = _parse_iso_timestamp(ts) or datetime.now(timezone.utc)
    inventory_ips: set[str] = set()

    def _has_inv_ip(raw: Any) -> None:
        nip = normalize_ip(raw)
        if nip is not None and nip.is_lan_eligible:
            inventory_ips.add(nip.ip)

    for host in hosts_list:
        if not isinstance(host, dict):
            continue
        _has_inv_ip(host.get("primaryIp"))
        for aid in host.get("addressIds") or ():
            s_aid = str(aid or "")
            _has_inv_ip(s_aid[5:] if s_aid.startswith("addr:") else s_aid)
        for a in host.get("addresses") or ():
            _has_inv_ip(a.get("ip") if isinstance(a, dict) else a)
    for addr in addresses_list:
        if isinstance(addr, dict):
            _has_inv_ip(addr.get("ip"))
    for cli in clients_list:
        if isinstance(cli, ClientObservation):
            _has_inv_ip(cli.ip)
        elif isinstance(cli, dict):
            _has_inv_ip(cli.get("ip"))
    for lease in leases_list:
        if isinstance(lease, DhcpLeaseObservation):
            is_static_l = lease.is_static
            expires_l: Any = lease.expires_at
            ip_l: Any = lease.ip
        elif isinstance(lease, dict):
            is_static_l = bool(lease.get("isStatic", lease.get("is_static", False)))
            expires_l = lease.get("expiresAt") or lease.get("expires_at")
            ip_l = lease.get("ip")
        else:
            continue
        if not is_static_l and expires_l:
            exp_dt = _parse_iso_timestamp(expires_l)
            if exp_dt is not None and exp_dt <= reference_dt:
                continue
        _has_inv_ip(ip_l)
    has_network_inventory = bool(inventory_ips)
    owned_ips, subnets = _collect_known_owned_ips_and_subnets(
        hosts_list,
        norm_resolvers,
        leases=leases_list,
        neighbors=neighbors,
        clients=clients_list,
        addresses=addresses_list,
        managed_subnets=managed_subnets,
        reference_time=ts,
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
                "port": res.port,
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
        comparison_mode = "structural" if kind == "structural_drift" else "effective"
        record_type = "CNAME" if anomaly_kind in ("CNAME_CONFLICT", "DNS_DANGLING_CNAME") else "A"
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
                "recordType": record_type,
                "comparisonMode": comparison_mode,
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
        if comparison_paused:
            # Pause all comparison/dangling assertions while any source is unhealthy.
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
        if network_inventory_healthy and has_network_inventory and subnets:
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
            pair_paused = bool(pair_unhealthy) or comparison_paused
            if pair_unhealthy:
                pair_reason = ", ".join(f"{r.name} {r.status}" for r in pair_unhealthy)
            else:
                pair_reason = pause_reason if pair_paused else None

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
