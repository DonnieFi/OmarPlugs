"""Unit tests for collectors.dns_health (pure-Python DNS wire codec, prober, and dns_diff engine)."""
from __future__ import annotations

import ipaddress
import json
import socket
import struct
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from collectors.dns_health import (
    DnsWireError,
    build_dns_query,
    compute_dns_diffs,
    decode_dns_name,
    encode_dns_name,
    match_single_label_wildcard,
    parse_dns_response,
    probe_resolvers_parallel,
    query_resolver,
)
from collectors.providers import DnsRecordObservation, ObservationBatch, ResolverStatusObservation
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3


def _build_mock_dns_response(
    query_packet: bytes,
    *,
    rcode: int = 0,
    tc: bool = False,
    answers: list[tuple[str, int, int, bytes]] | None = None,
) -> bytes:
    """Build a valid RFC 1035 response packet using name compression pointers."""
    txid = struct.unpack("!H", query_packet[:2])[0]
    qname, q_end = decode_dns_name(query_packet, 12)
    question_bytes = query_packet[12 : q_end + 4]
    ans_list = answers or []
    flags = 0x8180 | (0x0200 if tc else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(ans_list), 0, 0)
    out = bytearray(header + question_bytes)
    for rr_name, rtype, ttl, rdata in ans_list:
        if rr_name == qname:
            # Compression pointer directly to offset 12 (the question name)
            out.extend(struct.pack("!H", 0xC00C))
        else:
            out.extend(encode_dns_name(rr_name))
        out.extend(struct.pack("!HHIH", rtype, 1, ttl, len(rdata)))
        out.extend(rdata)
    return bytes(out)


class _LoopbackDnsServer:
    """Ephemeral loopback UDP + optional TCP mock DNS responder for read-only tests."""

    def __init__(self, responder) -> None:
        self._responder = responder
        self._stop = threading.Event()
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind(("127.0.0.1", 0))
        self.udp_sock.settimeout(0.1)
        self.port = self.udp_sock.getsockname()[1]

        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind(("127.0.0.1", self.port))
        self.tcp_sock.listen(8)
        self.tcp_sock.settimeout(0.1)

        self._udp_thread = threading.Thread(target=self._serve_udp, daemon=True)
        self._tcp_thread = threading.Thread(target=self._serve_tcp, daemon=True)

    def start(self) -> "_LoopbackDnsServer":
        self._udp_thread.start()
        self._tcp_thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        self._udp_thread.join(timeout=1.0)
        self._tcp_thread.join(timeout=1.0)
        self.udp_sock.close()
        self.tcp_sock.close()

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.udp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = self._responder(data, "udp")
            if resp is not None:
                self.udp_sock.sendto(resp, addr)

    def _serve_tcp(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    continue
                length = struct.unpack("!H", hdr)[0]
                data = conn.recv(length)
                resp = self._responder(data, "tcp")
                if resp is not None:
                    conn.sendall(struct.pack("!H", len(resp)) + resp)


class TestDnsWireCodecAndProber(unittest.TestCase):
    def test_encode_decode_name_and_pointer_loop_protection(self) -> None:
        encoded = encode_dns_name("Deba.LAN.")
        self.assertEqual(encoded, b"\x04deba\x03lan\x00")
        name, next_off = decode_dns_name(encoded, 0)
        self.assertEqual(name, "deba.lan")
        self.assertEqual(next_off, len(encoded))

        # Malicious self-referential compression pointer loop MUST raise DnsWireError
        loop_pkt = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(DnsWireError):
            decode_dns_name(loop_pkt, 12)

        # Out-of-bounds pointer MUST raise DnsWireError
        oob_pkt = b"\x00" * 12 + b"\xc0\xff"
        with self.assertRaises(DnsWireError):
            decode_dns_name(oob_pkt, 12)

    def test_build_query_and_parse_multiple_rr_types(self) -> None:
        txid, query = build_dns_query("files.lan", "A", txid=0x4242)
        self.assertEqual(txid, 0x4242)

        # Build synthetic response with CNAME -> A + AAAA + TXT + MX + SRV
        cname_rdata = encode_dns_name("deba.lan")
        a_rdata = socket.inet_pton(socket.AF_INET, "192.168.1.176")
        aaaa_rdata = ipaddress.IPv6Address("fd2f:f244:af36:9a81::176").packed
        txt_rdata = b"\x05v=1.0\x04test"
        mx_rdata = struct.pack("!H", 10) + encode_dns_name("mail.lan")
        srv_rdata = struct.pack("!HHH", 10, 5, 8080) + encode_dns_name("deba.lan")

        resp_bytes = _build_mock_dns_response(
            query,
            answers=[
                ("files.lan", 5, 300, cname_rdata),
                ("deba.lan", 1, 300, a_rdata),
                ("deba.lan", 28, 300, aaaa_rdata),
                ("deba.lan", 16, 60, txt_rdata),
                ("lan", 15, 300, mx_rdata),
                ("_http._tcp.lan", 33, 120, srv_rdata),
            ],
        )
        parsed = parse_dns_response(resp_bytes, expected_txid=0x4242)
        self.assertEqual(parsed.rcode_name, "NOERROR")
        self.assertEqual(len(parsed.answers), 6)
        by_type = {rr.rtype: rr.value for rr in parsed.answers}
        self.assertEqual(by_type["CNAME"], "deba.lan")
        self.assertEqual(by_type["A"], "192.168.1.176")
        self.assertEqual(by_type["AAAA"], "fd2f:f244:af36:9a81::176")
        self.assertEqual(by_type["TXT"], "v=1.0test")
        self.assertEqual(by_type["MX"], "10 mail.lan")
        self.assertEqual(by_type["SRV"], "10 5 8080 deba.lan")

        # TXID mismatch rejected
        with self.assertRaises(DnsWireError):
            parse_dns_response(resp_bytes, expected_txid=0x9999)

    def test_live_loopback_udp_tcp_fallback_rcodes_and_parallel_probe(self) -> None:
        def responder(pkt: bytes, transport: str) -> bytes | None:
            qname, q_end = decode_dns_name(pkt, 12)
            qtype = struct.unpack("!H", pkt[q_end : q_end + 2])[0]
            if qname == "timeout.lan":
                return None  # silence -> timeout
            if qname == "missing.lan":
                return _build_mock_dns_response(pkt, rcode=3)  # NXDOMAIN
            if qname == "broken.lan":
                return _build_mock_dns_response(pkt, rcode=2)  # SERVFAIL
            if qname == "refused.lan":
                return _build_mock_dns_response(pkt, rcode=5)  # REFUSED
            if qname == "big.lan" and transport == "udp":
                # Force TC=1 truncation over UDP to verify transparent TCP fallback
                return _build_mock_dns_response(pkt, rcode=0, tc=True)
            if qname == "big.lan" and transport == "tcp":
                return _build_mock_dns_response(
                    pkt,
                    answers=[("big.lan", 1, 60, socket.inet_pton(socket.AF_INET, "192.168.1.99"))],
                )
            if qtype == 28:
                return _build_mock_dns_response(
                    pkt,
                    answers=[(qname, 28, 300, ipaddress.IPv6Address("fd2f::7").packed)],
                )
            return _build_mock_dns_response(
                pkt,
                answers=[(qname, 1, 300, socket.inet_pton(socket.AF_INET, "192.168.1.176"))],
            )

        srv = _LoopbackDnsServer(responder).start()
        try:
            r_a = query_resolver("127.0.0.1", "deba.lan", "A", port=srv.port, timeout_s=1.0)
            self.assertTrue(r_a.ok)
            self.assertEqual(r_a.rcode_name, "NOERROR")
            self.assertEqual(r_a.answers, ("192.168.1.176",))
            self.assertIsNotNone(r_a.rtt_ms)
            self.assertEqual(r_a.transport, "udp")

            r_aaaa = query_resolver("127.0.0.1", "suji.lan", "AAAA", port=srv.port, timeout_s=1.0)
            self.assertEqual(r_aaaa.answers, ("fd2f::7",))

            r_nx = query_resolver("127.0.0.1", "missing.lan", "A", port=srv.port, timeout_s=1.0)
            self.assertTrue(r_nx.ok)
            self.assertEqual(r_nx.rcode_name, "NXDOMAIN")
            self.assertEqual(r_nx.answers, ())

            self.assertEqual(query_resolver("127.0.0.1", "broken.lan", "A", port=srv.port).rcode_name, "SERVFAIL")
            self.assertEqual(query_resolver("127.0.0.1", "refused.lan", "A", port=srv.port).rcode_name, "REFUSED")

            # TC=1 over UDP transparently falls back to TCP
            r_big = query_resolver("127.0.0.1", "big.lan", "A", port=srv.port, timeout_s=1.0)
            self.assertTrue(r_big.ok)
            self.assertEqual(r_big.transport, "tcp")
            self.assertEqual(r_big.answers, ("192.168.1.99",))

            # Direct TCP query
            r_tcp = query_resolver("127.0.0.1", "deba.lan", "A", port=srv.port, use_tcp=True)
            self.assertTrue(r_tcp.ok)
            self.assertEqual(r_tcp.transport, "tcp")
            self.assertEqual(r_tcp.answers, ("192.168.1.176",))

            # Timeout returns structured status="timeout"
            r_to = query_resolver("127.0.0.1", "timeout.lan", "A", port=srv.port, timeout_s=0.15)
            self.assertFalse(r_to.ok)
            self.assertEqual(r_to.status, "timeout")

            # Parallel independent probe across two resolver entries
            probed = probe_resolvers_parallel(
                [
                    {"id": "resolver:suji", "name": "suji", "address": "127.0.0.1", "port": srv.port},
                    {"id": "resolver:aka", "name": "aka", "address": "127.0.0.1", "port": srv.port},
                ],
                qname="deba.lan",
            )
            self.assertEqual(len(probed), 2)
            self.assertTrue(all(obs.status == "ok" and obs.rtt_ms is not None for obs, _res in probed))
        finally:
            srv.close()

    def test_malformed_rdata_question_mismatch_soa_and_expanded_name(self) -> None:
        txid, query = build_dns_query("x.lan", "A", txid=0x1234)
        a_rdata = socket.inet_pton(socket.AF_INET, "192.168.1.20")
        aaaa_rdata = ipaddress.IPv6Address("fd2f::20").packed

        # Malformed RDATA must be rejected rather than hex-tolerated/truncated.
        for answers in (
            [("x.lan", 1, 60, a_rdata[:3])],
            [("x.lan", 28, 60, aaaa_rdata[:3])],
            [("x.lan", 16, 60, b"\x05abc")],
            [("x.lan", 5, 60, encode_dns_name("target.lan") + b"\x00")],
            [("x.lan", 6, 60, encode_dns_name("ns.lan") + encode_dns_name("host.lan") + b"\x00" * 16)],
        ):
            pkt = _build_mock_dns_response(query, answers=answers)
            with self.assertRaises(DnsWireError):
                parse_dns_response(pkt, expected_txid=txid)

        # Valid SOA decodes both names + five unsigned 32-bit values.
        soa_rdata = (
            encode_dns_name("ns.lan")
            + encode_dns_name("host.lan")
            + struct.pack("!IIIII", 2026122101, 3600, 600, 604800, 60)
        )
        soa_pkt = _build_mock_dns_response(query, answers=[("x.lan", 6, 300, soa_rdata)])
        parsed = parse_dns_response(soa_pkt, expected_txid=txid)
        self.assertEqual(parsed.answers[0].rtype, "SOA")
        self.assertEqual(parsed.answers[0].value, "ns.lan host.lan 2026122101 3600 600 604800 60")

        # Expanded name >255 wire octets is rejected.
        oversized = b"\x00" * 12 + b"".join(b"\x3f" + b"a" * 63 for _ in range(5)) + b"\x00"
        with self.assertRaises(DnsWireError):
            decode_dns_name(oversized, 12)

        # Response containing a different question (same TXID) is rejected.
        def build_response(
            pkt: bytes,
            *,
            qname_override: str | None = None,
            qtype_override: int | None = None,
            answer_owner: str | None = None,
            answer_class: int = 1,
        ) -> bytes:
            resp_id = struct.unpack("!H", pkt[:2])[0]
            actual_qname, q_end = decode_dns_name(pkt, 12)
            actual_qtype = struct.unpack("!H", pkt[q_end : q_end + 2])[0]
            qn = qname_override or actual_qname
            qt = qtype_override if qtype_override is not None else actual_qtype
            owner = answer_owner or qn
            header = struct.pack("!HHHHHH", resp_id, 0x8180, 1, 1, 0, 0)
            question = encode_dns_name(qn) + struct.pack("!HH", qt, 1)
            rdata = socket.inet_pton(socket.AF_INET, "192.168.1.20")
            answer = encode_dns_name(owner) + struct.pack("!HHIH", 1, answer_class, 60, 4) + rdata
            return header + question + answer

        def responder(pkt: bytes, transport: str) -> bytes:
            qname_orig, q_end = decode_dns_name(pkt, 12)
            if qname_orig == "mismatch.lan":
                return build_response(pkt, qname_override="other.lan")
            if qname_orig == "unrelated.lan":
                return build_response(pkt, answer_owner="other.lan")
            if qname_orig == "nonin.lan":
                return build_response(pkt, answer_class=3)
            if qname_orig == "trunc.lan" and transport == "udp":
                resp_id = struct.unpack("!H", pkt[:2])[0]
                qbytes = pkt[12 : q_end + 4]
                # TC=1 with an incomplete final RR body that must trigger TCP fallback.
                return (
                    struct.pack("!HHHHHH", resp_id, 0x8380, 1, 1, 0, 0)
                    + qbytes
                    + b"\xc0\x0c\x00\x01\x00\x01\x00\x00"
                )
            if qname_orig == "trunc.lan" and transport == "tcp":
                return _build_mock_dns_response(
                    pkt,
                    answers=[("trunc.lan", 1, 60, socket.inet_pton(socket.AF_INET, "192.168.1.99"))],
                )
            return _build_mock_dns_response(pkt, answers=[(qname_orig, 1, 60, a_rdata)])

        srv = _LoopbackDnsServer(responder).start()
        try:
            r_mis = query_resolver("127.0.0.1", "mismatch.lan", "A", port=srv.port, timeout_s=0.5)
            self.assertFalse(r_mis.ok)
            self.assertEqual(r_mis.status, "malformed")
            r_unrel = query_resolver("127.0.0.1", "unrelated.lan", "A", port=srv.port, timeout_s=0.5)
            self.assertTrue(r_unrel.ok)
            self.assertEqual(r_unrel.answers, ())
            r_nonin = query_resolver("127.0.0.1", "nonin.lan", "A", port=srv.port, timeout_s=0.5)
            self.assertTrue(r_nonin.ok)
            self.assertEqual(r_nonin.answers, ())
            r_trunc = query_resolver("127.0.0.1", "trunc.lan", "A", port=srv.port, timeout_s=1.0)
            self.assertTrue(r_trunc.ok)
            self.assertEqual(r_trunc.transport, "tcp")
            self.assertEqual(r_trunc.answers, ("192.168.1.99",))
        finally:
            srv.close()

        # Non-numeric resolver hosts and invalid ports are rejected without getaddrinfo.
        r_bad_ip = query_resolver("localhost", "x.lan", "A", timeout_s=0.2)
        self.assertFalse(r_bad_ip.ok)
        self.assertEqual(r_bad_ip.status, "malformed")
        r_bad_port = query_resolver("127.0.0.1", "x.lan", "A", port=0, timeout_s=0.2)
        self.assertFalse(r_bad_port.ok)

    def test_tcp_absolute_deadline_bounds_slow_trickle(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(0.5)
                    try:
                        hdr = conn.recv(2)
                        if len(hdr) == 2:
                            ln = struct.unpack("!H", hdr)[0]
                            conn.recv(ln)
                    except OSError:
                        pass
                    try:
                        conn.sendall(struct.pack("!H", 100))
                        for _ in range(20):
                            if stop.is_set():
                                break
                            conn.sendall(b"\x00")
                            time.sleep(0.08)
                    except OSError:
                        pass
            except OSError:
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            t0 = time.monotonic()
            result = query_resolver("127.0.0.1", "slow.lan", "A", port=port, timeout_s=0.3, use_tcp=True)
            elapsed = time.monotonic() - t0
            self.assertFalse(result.ok)
            self.assertEqual(result.status, "timeout")
            self.assertLess(elapsed, 1.0)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=1.0)


class TestComputeDnsDiffs(unittest.TestCase):
    def _base_resolvers(self, aka_status: str = "ok") -> list[dict[str, Any]]:
        return [
            {
                "id": "resolver:192.168.1.7",
                "name": "suji",
                "address": "192.168.1.7",
                "sourceId": "pihole:suji",
                "status": "ok",
                "rttMs": 1.2,
                "accessible": True,
            },
            {
                "id": "resolver:192.168.1.11",
                "name": "aka",
                "address": "192.168.1.11",
                "sourceId": "pihole:aka",
                "status": aka_status,
                "rttMs": 1.5 if aka_status == "ok" else None,
                "accessible": aka_status == "ok",
            },
        ]

    def _base_hosts(self) -> list[dict[str, Any]]:
        return [
            {"id": "host:caddy", "displayName": "yanagiba", "primaryIp": "192.168.1.10", "presence": "online"},
            {"id": "host:deba", "displayName": "deba", "primaryIp": "192.168.1.176", "presence": "online"},
            {"id": "host:petty", "displayName": "petty", "primaryIp": "192.168.1.177", "presence": "offline"},
            {"id": "host:nas", "displayName": "nas", "primaryIp": "192.168.1.20", "presence": "seen_recently"},
            {"id": "host:nas2", "displayName": "nas2", "primaryIp": "192.168.1.21", "presence": "online"},
        ]

    def test_exact_agreement_and_ttl_difference_never_triggers_drift(self) -> None:
        records = [
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "ttl": 60, "sourceId": "pihole:suji"},
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "ttl": 3600, "sourceId": "pihole:aka"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
        )
        self.assertEqual(report.diffs, [])
        self.assertEqual(report.agree_count, 1)
        self.assertEqual(report.differ_count, 0)
        self.assertIsNotNone(report.pair_summary)
        self.assertEqual(report.pair_summary["summaryText"], "suji ── 1 agree ── aka")

    def test_effective_conflict_and_missing_record_astra_summary(self) -> None:
        records = []
        hosts = list(self._base_hosts())
        # 46 agreeing names
        for idx in range(1, 47):
            ip = f"192.168.1.{100 + idx}"
            hosts.append({"id": f"host:h{idx}", "displayName": f"h{idx}", "primaryIp": ip, "presence": "online"})
            records.append({"owner": f"h{idx}.lan", "type": "A", "value": ip, "sourceId": "pihole:suji"})
            records.append({"owner": f"h{idx}.lan", "type": "A", "value": ip, "sourceId": "pihole:aka"})

        # 2 differing names: one hard conflict (nas.lan), one missing on aka (media.lan)
        records.extend(
            [
                {"owner": "nas.lan", "type": "A", "value": "192.168.1.20", "sourceId": "pihole:suji"},
                {"owner": "nas.lan", "type": "A", "value": "192.168.1.21", "sourceId": "pihole:aka"},
                {"owner": "media.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            ]
        )

        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            hosts,
            {"pihole:suji": "ok", "pihole:aka": "ok"},
        )
        self.assertEqual(report.agree_count, 46)
        self.assertEqual(report.differ_count, 2)
        self.assertEqual(report.pair_summary["summaryText"], "suji ── 46 agree · 2 differ ── aka")

        by_owner = {d["owner"]: d for d in report.diffs}
        self.assertEqual(by_owner["nas.lan"]["kind"], "effective_drift")
        self.assertEqual(by_owner["nas.lan"]["anomalyKind"], "DNS_CONFLICT")
        self.assertEqual(by_owner["nas.lan"]["severity"], "error")

        self.assertEqual(by_owner["media.lan"]["kind"], "effective_drift")
        self.assertEqual(by_owner["media.lan"]["anomalyKind"], "SOURCE_DRIFT")
        self.assertEqual(by_owner["media.lan"]["severity"], "warn")

    def test_structural_only_wildcard_vs_explicit_is_info_and_single_label_boundary(self) -> None:
        # RFC 4592 single-label wildcard check
        self.assertEqual(match_single_label_wildcard("git.lan", {"*.lan"}), "*.lan")
        self.assertIsNone(match_single_label_wildcard("foo.bar.lan", {"*.lan"}))
        self.assertIsNone(match_single_label_wildcard("lan", {"*.lan"}))

        records = [
            # Both have *.lan -> caddy (192.168.1.10)
            {"owner": "*.lan", "type": "A", "value": "192.168.1.10", "sourceId": "pihole:suji"},
            {"owner": "*.lan", "type": "A", "value": "192.168.1.10", "sourceId": "pihole:aka"},
            # suji also has explicit git.lan -> 192.168.1.10 (identical effective answer -> structural_drift info!)
            {"owner": "git.lan", "type": "A", "value": "192.168.1.10", "sourceId": "pihole:suji"},
            # suji has foo.bar.lan -> 192.168.1.10; aka's *.lan MUST NOT match 2-label foo.bar.lan -> effective drift!
            {"owner": "foo.bar.lan", "type": "A", "value": "192.168.1.10", "sourceId": "pihole:suji"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
            proxy_routes=[{"hostPatterns": ["files.lan"]}],
        )
        by_owner = {d["owner"]: d for d in report.diffs}

        # git.lan: identical effective answer, explicit vs *.lan -> structural_drift (info), NOT error/warn
        self.assertIn("git.lan", by_owner)
        self.assertEqual(by_owner["git.lan"]["kind"], "structural_drift")
        self.assertEqual(by_owner["git.lan"]["anomalyKind"], "SOURCE_DRIFT")
        self.assertEqual(by_owner["git.lan"]["severity"], "info")
        self.assertEqual(by_owner["git.lan"]["resolvers"]["resolver:192.168.1.11"]["viaWildcard"], "*.lan")

        # files.lan (from proxy_routes): both resolve via *.lan identically -> zero diff!
        self.assertNotIn("files.lan", by_owner)

        # foo.bar.lan: NOT matched by aka's *.lan -> genuine effective_drift (warn)!
        self.assertIn("foo.bar.lan", by_owner)
        self.assertEqual(by_owner["foo.bar.lan"]["kind"], "effective_drift")
        self.assertEqual(by_owner["foo.bar.lan"]["severity"], "warn")
        self.assertEqual(by_owner["foo.bar.lan"]["resolvers"]["resolver:192.168.1.11"]["answers"], [])

    def test_disabled_records_excluded_from_effective_answers(self) -> None:
        records = [
            {"owner": "nas.lan", "type": "A", "value": "192.168.1.20", "enabled": True, "sourceId": "pihole:suji"},
            {"owner": "nas.lan", "type": "A", "value": "192.168.1.20", "enabled": False, "sourceId": "pihole:aka"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
        )
        self.assertEqual(len(report.diffs), 1)
        diff = report.diffs[0]
        self.assertEqual(diff["kind"], "effective_drift")
        self.assertEqual(diff["resolvers"]["resolver:192.168.1.7"]["answers"], ["192.168.1.20"])
        self.assertEqual(diff["resolvers"]["resolver:192.168.1.11"]["answers"], [])
        self.assertTrue(diff["resolvers"]["resolver:192.168.1.11"]["disabledOnly"])

    def test_cname_chains_loop_coexistence_and_dangling_cname(self) -> None:
        records = [
            # Valid 2-hop CNAME chain agreeing across resolvers
            {"owner": "app.lan", "type": "CNAME", "value": "web.lan", "sourceId": "pihole:suji"},
            {"owner": "web.lan", "type": "CNAME", "value": "deba.lan", "sourceId": "pihole:suji"},
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            {"owner": "app.lan", "type": "CNAME", "value": "web.lan", "sourceId": "pihole:aka"},
            {"owner": "web.lan", "type": "CNAME", "value": "deba.lan", "sourceId": "pihole:aka"},
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:aka"},
            # CNAME loop on suji: loop1 -> loop2 -> loop1
            {"owner": "loop1.lan", "type": "CNAME", "value": "loop2.lan", "sourceId": "pihole:suji"},
            {"owner": "loop2.lan", "type": "CNAME", "value": "loop1.lan", "sourceId": "pihole:suji"},
            # CNAME + A coexistence at same owner -> CNAME_CONFLICT
            {"owner": "mixed.lan", "type": "CNAME", "value": "deba.lan", "sourceId": "pihole:suji"},
            {"owner": "mixed.lan", "type": "A", "value": "192.168.1.20", "sourceId": "pihole:suji"},
            # Dangling CNAME pointing to missing local target
            {"owner": "ghost.lan", "type": "CNAME", "value": "nowhere.lan", "sourceId": "pihole:suji"},
            # External CNAME resolved via external_resolver -> NOT dangling!
            {"owner": "ext.lan", "type": "CNAME", "value": "example.com", "sourceId": "pihole:suji"},
            {"owner": "ext.lan", "type": "CNAME", "value": "example.com", "sourceId": "pihole:aka"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
            external_resolver=lambda name: ["93.184.216.34"] if name == "example.com" else [],
        )
        by_owner = {d["owner"]: d for d in report.diffs}
        self.assertNotIn("app.lan", by_owner)
        self.assertNotIn("ext.lan", by_owner)
        self.assertEqual(by_owner["loop1.lan"]["anomalyKind"], "CNAME_CONFLICT")
        self.assertEqual(by_owner["loop1.lan"]["severity"], "error")
        self.assertEqual(by_owner["mixed.lan"]["anomalyKind"], "CNAME_CONFLICT")
        self.assertEqual(by_owner["mixed.lan"]["severity"], "error")
        self.assertEqual(by_owner["ghost.lan"]["anomalyKind"], "DNS_DANGLING_CNAME")
        self.assertEqual(by_owner["ghost.lan"]["severity"], "warn")

    def test_cname_max_depth_8_allowed_and_9_flagged_plus_dual_stack_and_lease_ownership(self) -> None:
        # 8-hop CNAME chain (h0 -> h1 -> ... -> h8 -> 192.168.1.176) resolves cleanly
        recs_8 = [
            {"owner": f"h{i}.lan", "type": "CNAME", "value": f"h{i + 1}.lan", "sourceId": "pihole:suji"}
            for i in range(8)
        ] + [{"owner": "h8.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"}]
        # 9-hop chain (d0 -> d1 -> ... -> d9 -> 192.168.1.176) triggers max_depth CNAME_CONFLICT
        recs_9 = [
            {"owner": f"d{i}.lan", "type": "CNAME", "value": f"d{i + 1}.lan", "sourceId": "pihole:suji"}
            for i in range(9)
        ] + [{"owner": "d9.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"}]
        # Lease-owned IP 192.168.1.245 must NOT trigger DNS_DANGLING_A_AAAA
        recs_lease = [
            {"owner": "leased.lan", "type": "A", "value": "192.168.1.245", "sourceId": "pihole:suji"},
            {"owner": "leased.lan", "type": "A", "value": "192.168.1.245", "sourceId": "pihole:aka"},
        ]
        # Dual-stack conflict: suji has A+AAAA while aka has only A
        recs_ds = [
            {"owner": "dual.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            {"owner": "dual.lan", "type": "AAAA", "value": "fd2f::176", "sourceId": "pihole:suji"},
            {"owner": "dual.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:aka"},
        ]

        report = compute_dns_diffs(
            recs_8 + recs_9 + recs_lease + recs_ds,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
            leases=[{"ip": "192.168.1.245", "hostname": "leased"}],
            managed_subnets=["192.168.1.0/24"],
        )
        by_owner = {d["owner"]: d for d in report.diffs}
        self.assertNotIn("leased.lan", by_owner)
        self.assertEqual(by_owner["d0.lan"]["anomalyKind"], "CNAME_CONFLICT")
        self.assertEqual(by_owner["d0.lan"]["severity"], "error")
        # h0.lan resolved cleanly on suji (no CNAME_CONFLICT)
        self.assertNotEqual(by_owner["h0.lan"]["anomalyKind"], "CNAME_CONFLICT")
        self.assertEqual(by_owner["h0.lan"]["resolvers"]["resolver:192.168.1.7"]["answers"], ["192.168.1.176"])
        self.assertEqual(by_owner["dual.lan"]["anomalyKind"], "DNS_CONFLICT")
        self.assertEqual(by_owner["dual.lan"]["severity"], "error")

    def test_dangling_a_suppressed_when_local_network_source_unhealthy(self) -> None:
        records = [
            {"owner": "oldbox.lan", "type": "A", "value": "192.168.1.250", "sourceId": "pihole:suji"},
            {"owner": "oldbox.lan", "type": "A", "value": "192.168.1.250", "sourceId": "pihole:aka"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok", "local:network": "unreachable"},
            managed_subnets=["192.168.1.0/24"],
        )
        self.assertEqual(report.diffs, [])

    def test_dangling_a_never_fires_for_known_offline_host_or_external_ip(self) -> None:
        records = [
            # petty.lan points to 192.168.1.177 which is a KNOWN host currently offline -> NEVER dangling!
            {"owner": "petty.lan", "type": "A", "value": "192.168.1.177", "sourceId": "pihole:suji"},
            {"owner": "petty.lan", "type": "A", "value": "192.168.1.177", "sourceId": "pihole:aka"},
            # oldbox.lan points to 192.168.1.250 in managed subnet 192.168.1.0/24 with NO owner -> dangling_a!
            {"owner": "oldbox.lan", "type": "A", "value": "192.168.1.250", "sourceId": "pihole:suji"},
            # external.lan points to 1.1.1.1 outside managed local subnets -> NEVER dangling_a!
            {"owner": "external.lan", "type": "A", "value": "1.1.1.1", "sourceId": "pihole:suji"},
            {"owner": "external.lan", "type": "A", "value": "1.1.1.1", "sourceId": "pihole:aka"},
        ]
        report = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok", "local:network": "ok"},
            managed_subnets=["192.168.1.0/24"],
        )
        by_owner = {d["owner"]: d for d in report.diffs}
        self.assertNotIn("petty.lan", by_owner)
        self.assertNotIn("external.lan", by_owner)
        self.assertIn("oldbox.lan", by_owner)
        self.assertEqual(by_owner["oldbox.lan"]["kind"], "dangling_a")
        self.assertEqual(by_owner["oldbox.lan"]["anomalyKind"], "DNS_DANGLING_A_AAAA")
        self.assertIn("absent on aka", by_owner["oldbox.lan"]["summary"])

    def test_stale_source_circuit_breaker_pauses_comparison_and_suppresses_drift(self) -> None:
        records = [
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            {"owner": "media.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            # aka is unreachable so it returned zero records!
        ]
        for bad_status in ("unreachable", "auth_failed", "rate_limited", "stale"):
            report = compute_dns_diffs(
                records,
                self._base_resolvers(aka_status=bad_status),
                self._base_hosts(),
                {"pihole:suji": "ok", "pihole:aka": bad_status},
            )
            self.assertTrue(report.paused, f"expected paused when aka is {bad_status}")
            self.assertEqual(report.diffs, [], f"expected ZERO spurious drift when aka is {bad_status}")
            self.assertEqual(report.differ_count, 0)
            self.assertTrue(report.pair_summary["paused"])
            self.assertIn("comparison paused", report.pair_summary["summaryText"])

    def test_snapshot_v3_compatibility_with_computed_diffs(self) -> None:
        ts = "2026-12-21T15:00:00Z"
        records = [
            DnsRecordObservation(owner="deba.lan", record_type="A", value="192.168.1.176", source_id="pihole:suji", observed_at=ts),
            DnsRecordObservation(owner="deba.lan", record_type="A", value="192.168.1.176", source_id="pihole:aka", observed_at=ts),
            DnsRecordObservation(owner="media.lan", record_type="A", value="192.168.1.176", source_id="pihole:suji", observed_at=ts),
            DnsRecordObservation(owner="oldbox.lan", record_type="A", value="192.168.1.250", source_id="pihole:suji", observed_at=ts),
        ]
        resolvers = [
            ResolverStatusObservation(resolver_id="resolver:192.168.1.7", address="192.168.1.7", name="suji", source_id="pihole:suji", observed_at=ts),
            ResolverStatusObservation(resolver_id="resolver:192.168.1.11", address="192.168.1.11", name="aka", source_id="pihole:aka", observed_at=ts),
        ]
        report = compute_dns_diffs(
            records,
            resolvers,
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
            observed_at=ts,
            managed_subnets=["192.168.1.0/24"],
        )
        resolver_batches = [
            ObservationBatch(
                source_id=r.source_id,
                provider_kind="dns",
                started_at=ts,
                finished_at=ts,
                status="ok",
                observations=[r],
            )
            for r in resolvers
        ]
        snap = build_snapshot_v3(resolver_batches, collected_at=ts, dns_diffs=report.diffs, incidents=report.incidents)
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(snap["summary"]["dnsDiffCount"], 2)
        self.assertEqual(snap["summary"]["incidentsCount"], 2)

        # Compare shape against fixtures/snapshot_v3_demo.json dnsDiffs entries
        demo_path = Path(__file__).resolve().parent.parent / "fixtures" / "snapshot_v3_demo.json"
        demo = json.loads(demo_path.read_text(encoding="utf-8"))
        required_diff_keys = set(demo["dnsDiffs"][0].keys())
        for diff in report.diffs:
            self.assertTrue(required_diff_keys.issubset(diff.keys()), f"missing keys: {required_diff_keys - set(diff.keys())}")


    def test_partial_coverage_pauses_but_stats_only_batch_complete_can_compare(self) -> None:
        records = [
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:aka"},
        ]
        paused = compute_dns_diffs(
            records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "partial"},
        )
        self.assertTrue(paused.paused)
        self.assertEqual(paused.diffs, [])

        ts = "2026-12-21T15:00:00Z"
        stats_only_batch = ObservationBatch(
            source_id="pihole:aka",
            provider_kind="dns",
            started_at=ts,
            finished_at=ts,
            status="partial",
            metadata={"dnsRecordCoverage": {"complete": True, "failedEndpoints": [], "validated": True}},
        )
        resolvers = self._base_resolvers()
        resolvers[1]["status"] = "partial"
        ok = compute_dns_diffs(
            records,
            resolvers,
            self._base_hosts(),
            [{"sourceId": "pihole:suji", "status": "ok"}, stats_only_batch],
        )
        self.assertFalse(ok.paused)
        self.assertEqual(ok.agree_count, 1)
        self.assertEqual(ok.diffs, [])

    def test_same_address_ports_and_provider_order_are_order_independent(self) -> None:
        records = [
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:suji"},
            {"owner": "deba.lan", "type": "A", "value": "192.168.1.176", "sourceId": "pihole:aka"},
        ]
        local = {"id": "resolver:192.168.1.7", "name": "local-dns", "address": "192.168.1.7", "port": 53, "sourceId": "local:dns", "status": "ok"}
        suji = {"id": "resolver:192.168.1.7", "name": "suji", "address": "192.168.1.7", "port": 53, "sourceId": "pihole:suji", "status": "ok"}
        aka = {"id": "resolver:192.168.1.11", "name": "aka", "address": "192.168.1.11", "port": 53, "sourceId": "pihole:aka", "status": "ok"}
        statuses = {"local:dns": "ok", "pihole:suji": "ok", "pihole:aka": "ok"}
        for order in ([suji, local, aka], [local, suji, aka]):
            report = compute_dns_diffs(records, order, self._base_hosts(), statuses)
            self.assertFalse(report.paused)
            self.assertEqual(report.agree_count, 1)
            self.assertEqual(report.differ_count, 0)
            self.assertEqual(report.diffs, [])

        port_records = [
            {"owner": "nas.lan", "type": "A", "value": "192.168.1.20", "sourceId": "pihole:portA"},
            {"owner": "nas.lan", "type": "A", "value": "192.168.1.21", "sourceId": "pihole:portB"},
        ]
        r_a = {"id": "resolver:192.168.1.7", "name": "a", "address": "192.168.1.7", "port": 5353, "sourceId": "pihole:portA", "status": "ok"}
        r_b = {"id": "resolver:192.168.1.7", "name": "b", "address": "192.168.1.7", "port": 5354, "sourceId": "pihole:portB", "status": "ok"}
        report_ports = compute_dns_diffs(
            port_records, [r_a, r_b], None, {"pihole:portA": "ok", "pihole:portB": "ok"}
        )
        self.assertEqual(report_ports.differ_count, 1)
        diff = next(d for d in report_ports.diffs if d["owner"] == "nas.lan")
        self.assertEqual(len(diff["resolvers"]), 2)
        self.assertEqual(
            sorted(tuple(v["answers"]) for v in diff["resolvers"].values()),
            [("192.168.1.20",), ("192.168.1.21",)],
        )

    def test_learned_records_and_unresolved_external_cnames_do_not_emit_incidents(self) -> None:
        learned = [
            {"owner": "homeassistant.lan", "type": "A", "value": "192.168.1.178", "sourceId": "pihole:suji", "origin": "learned"},
        ]
        report = compute_dns_diffs(
            learned,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok", "local:network": "ok"},
        )
        self.assertEqual(report.diffs, [])
        self.assertEqual(report.incidents, [])

        ext_records = [
            {"owner": "ext.lan", "type": "CNAME", "value": "example.com", "sourceId": "pihole:suji"},
            {"owner": "ext.lan", "type": "CNAME", "value": "example.com", "sourceId": "pihole:aka"},
        ]
        no_resolver = compute_dns_diffs(
            ext_records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
        )
        self.assertEqual(no_resolver.diffs, [])

        def broken_external(name: str):
            raise RuntimeError("lookup failed")

        raised = compute_dns_diffs(
            ext_records,
            self._base_resolvers(),
            self._base_hosts(),
            {"pihole:suji": "ok", "pihole:aka": "ok"},
            external_resolver=broken_external,
        )
        self.assertEqual(raised.diffs, [])

    def test_dangling_requires_network_coverage_and_ignores_unresolved_or_expired_evidence(self) -> None:
        records = [
            {"owner": "oldbox.lan", "type": "A", "value": "192.168.1.250", "sourceId": "pihole:suji"},
            {"owner": "oldbox.lan", "type": "A", "value": "192.168.1.250", "sourceId": "pihole:aka"},
        ]
        base_status = {"pihole:suji": "ok", "pihole:aka": "ok"}

        missing_status = compute_dns_diffs(
            records, self._base_resolvers(), self._base_hosts(), base_status,
            managed_subnets=["192.168.1.0/24"],
        )
        self.assertEqual(missing_status.diffs, [])
        no_inventory = compute_dns_diffs(
            records, self._base_resolvers(), None, {**base_status, "local:network": "ok"},
            managed_subnets=["192.168.1.0/24"],
        )
        self.assertEqual(no_inventory.diffs, [])
        resolver_only_subnet = compute_dns_diffs(
            records,
            self._base_resolvers(),
            [{"id": "host:other", "primaryIp": "10.0.0.5"}],
            {**base_status, "local:network": "ok"},
        )
        self.assertEqual(resolver_only_subnet.diffs, [])

        hosts = [{"id": "host:other", "primaryIp": "192.168.1.20"}]
        unresolved = compute_dns_diffs(
            records,
            self._base_resolvers(),
            hosts,
            {**base_status, "local:network": "ok"},
            managed_subnets=["192.168.1.0/24"],
            neighbors=[
                {"ip": "192.168.1.250", "states": ["FAILED"]},
                {"ip": "192.168.1.250", "states": ["INCOMPLETE"]},
            ],
        )
        by_owner = {d["owner"]: d for d in unresolved.diffs}
        self.assertIn("oldbox.lan", by_owner)
        self.assertEqual(by_owner["oldbox.lan"]["anomalyKind"], "DNS_DANGLING_A_AAAA")

        expired = compute_dns_diffs(
            records,
            self._base_resolvers(),
            hosts,
            {**base_status, "local:network": "ok"},
            observed_at="2026-12-21T15:00:00Z",
            managed_subnets=["192.168.1.0/24"],
            leases=[{"ip": "192.168.1.250", "isStatic": False, "expiresAt": "2020-01-01T00:00:00Z"}],
        )
        self.assertIn("oldbox.lan", {d["owner"] for d in expired.diffs})
        active_lease = compute_dns_diffs(
            records,
            self._base_resolvers(),
            hosts,
            {**base_status, "local:network": "ok"},
            observed_at="2026-12-21T15:00:00Z",
            managed_subnets=["192.168.1.0/24"],
            leases=[{"ip": "192.168.1.250", "isStatic": False, "expiresAt": "2030-01-01T00:00:00Z"}],
        )
        self.assertEqual(active_lease.diffs, [])
        resolved_neighbor = compute_dns_diffs(
            records,
            self._base_resolvers(),
            hosts,
            {**base_status, "local:network": "ok"},
            managed_subnets=["192.168.1.0/24"],
            neighbors=[{"ip": "192.168.1.250", "mac": "aa:bb:cc:dd:ee:ff", "states": ["REACHABLE"]}],
        )
        self.assertEqual(resolved_neighbor.diffs, [])

    def test_wildcard_docstring_states_project_policy(self) -> None:
        from collectors import dns_health

        self.assertIn("not full RFC 4592", dns_health.match_single_label_wildcard.__doc__ or "")


if __name__ == "__main__":
    unittest.main()
