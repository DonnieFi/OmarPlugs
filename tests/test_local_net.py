"""Unit tests for collectors.local_net (zero-config local parsers & providers)."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from collectors.local_net import (
    LocalDnsProvider,
    LocalNetworkProvider,
    parse_avahi_browse,
    parse_etc_hosts,
    parse_ip_link_and_addr,
    parse_ip_neigh,
    parse_proc_net_dev,
    parse_resolv_conf,
    parse_resolvectl_status,
    parse_sysfs_speed_mbit,
    ping_host_with_fallback,
)

TS = "2026-12-21T15:00:00Z"

SAMPLE_LINK_JSON = json.dumps(
    [
        {"ifname": "lo", "operstate": "UNKNOWN", "link_type": "loopback", "address": "00:00:00:00:00:00"},
        {"ifname": "docker0", "operstate": "DOWN", "link_type": "ether", "address": "02:42:ac:11:00:01"},
        {"ifname": "enp1s0f0", "operstate": "DOWN", "link_type": "ether", "address": "c4:ef:bb:5a:92:73"},
        {"ifname": "wlp2s0", "operstate": "UP", "link_type": "ether", "address": "8c:3b:4a:5b:1a:04"},
    ]
)

SAMPLE_ADDR_JSON = json.dumps(
    [
        {
            "ifname": "wlp2s0",
            "addr_info": [
                {"family": "inet", "local": "192.168.1.64", "prefixlen": 24, "scope": "global"},
                {"family": "inet6", "local": "fd2f:f244:af36:9a81::64", "prefixlen": 64, "scope": "global", "temporary": True},
                {"family": "inet6", "local": "fe80::2953:8336:f44d:124d", "prefixlen": 64, "scope": "link"},
            ],
        }
    ]
)

SAMPLE_ROUTE_JSON = json.dumps(
    [{"dst": "default", "gateway": "192.168.1.1", "dev": "wlp2s0", "prefsrc": "192.168.1.64"}]
)

SAMPLE_PROC_NET_DEV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 16303840 90877 0 0 0 0 0 0 16303840 90877 0 0 0 0 0 0
wlp2s0: 2000000 1000 0 0 0 0 0 0 1000000 500 0 0 0 0 0 0
"""

SAMPLE_NEIGH_JSON = json.dumps(
    [
        {"dst": "192.168.1.1", "dev": "wlp2s0", "lladdr": "d8:b3:70:18:b4:da", "state": ["REACHABLE"]},
        {"dst": "192.168.1.177", "dev": "wlp2s0", "lladdr": "ec:8e:b5:77:66:a9", "state": ["STALE"]},
        {"dst": "192.168.1.250", "dev": "wlp2s0", "state": ["FAILED"]},
        {"dst": "172.17.0.2", "dev": "docker0", "lladdr": "02:42:ac:11:00:02", "state": ["REACHABLE"]},
        {"dst": "fe80::1", "dev": "wlp2s0", "lladdr": "d8:b3:70:18:b4:da", "state": ["REACHABLE"]},
        {"dst": "169.254.1.5", "dev": "wlp2s0", "lladdr": "aa:bb:cc:dd:ee:11", "state": ["STALE"]},
    ]
)

SAMPLE_RESOLVECTL_JSON = json.dumps(
    [
        {
            "fallbackServers": [{"addressString": "9.9.9.9", "address": [9, 9, 9, 9], "family": 2, "port": 53}],
            "mDNS": "no",
        },
        {
            "ifname": "docker0",
            "servers": [{"addressString": "172.17.0.1", "address": [172, 17, 0, 1], "family": 2, "port": 53}],
            "mDNS": "no",
        },
        {
            "ifname": "wlp2s0",
            "defaultRoute": True,
            "currentServer": {"addressString": "192.168.1.7", "address": [192, 168, 1, 7], "family": 2, "port": 53, "accessible": True},
            "servers": [
                {"addressString": "192.168.1.7", "address": [192, 168, 1, 7], "family": 2, "port": 53, "accessible": True},
                {"addressString": "192.168.1.11", "address": [192, 168, 1, 11], "family": 2, "port": 53, "accessible": True},
            ],
            "searchDomains": [{"name": "lan", "routeOnly": False}],
            "mDNS": "yes",
        },
    ]
)

SAMPLE_AVAHI = "\n".join(
    [
        r"+;wlp2s0;IPv4;Home;_home-assistant._tcp;local",
        r"=;wlp2s0;IPv6;Home;_home-assistant._tcp;local;6629267fc2f647008399c0436301d814.local;192.168.1.178;8123;\"location_name=Home\" \"uuid=6629267fc2f647008399c0436301d814\"",
        r"=;wlp2s0;IPv4;Home;_home-assistant._tcp;local;6629267fc2f647008399c0436301d814.local;192.168.1.178;8123;\"location_name=Home\" \"uuid=6629267fc2f647008399c0436301d814\"",
        r"=;wlp2s0;IPv6;iPad\032\04010\041;_companion-link._tcp;local;iPad-10.local;fd2f:f244:af36:9a81::239;64743;\"rpMac=1\"",
        r"=;wlp2s0;IPv4;iPad\032\04010\041;_companion-link._tcp;local;iPad-10.local;192.168.1.239;64743;\"rpMac=1\"",
        r"=;docker0;IPv4;container;_http._tcp;local;container.local;172.17.0.2;80;\"\"",
        r"-;wlp2s0;IPv4;Gone;_http._tcp;local",
    ]
).replace(r'\"', '"')


class TestLocalNetParsers(unittest.TestCase):
    def test_proc_net_dev_and_unit_honest_interface_parsing(self) -> None:
        counters = parse_proc_net_dev(SAMPLE_PROC_NET_DEV)
        self.assertEqual(counters["wlp2s0"]["rx_bytes"], 2_000_000)
        self.assertEqual(counters["wlp2s0"]["tx_bytes"], 1_000_000)

        self.assertIsNone(parse_sysfs_speed_mbit("-1"))
        self.assertIsNone(parse_sysfs_speed_mbit("0"))
        self.assertEqual(parse_sysfs_speed_mbit("2500"), 2500.0)

        prev = {"wlp2s0": {"rx_bytes": 1_000_000, "tx_bytes": 500_000, "ts_epoch": 100.0}}
        ifaces, _next, route = parse_ip_link_and_addr(
            SAMPLE_LINK_JSON,
            SAMPLE_ADDR_JSON,
            route_json=SAMPLE_ROUTE_JSON,
            proc_net_dev=SAMPLE_PROC_NET_DEV,
            speeds_mbit={"wlp2s0": 866.7, "enp1s0f0": -1.0},
            wireless_ifaces={"wlp2s0"},
            prev_counters=prev,
            now_epoch=110.0,
            hostname="kiritsuke",
            observed_at=TS,
        )
        self.assertEqual(route["gateway"], "192.168.1.1")
        by_name = {i.name: i for i in ifaces}
        self.assertTrue(by_name["lo"].is_virtual)
        self.assertTrue(by_name["docker0"].is_virtual)
        self.assertIsNone(by_name["enp1s0f0"].link_speed_mbit)

        wifi = by_name["wlp2s0"]
        # Strict separation of Mbit/s link speed vs bytes/sec rate!
        self.assertEqual(wifi.link_speed_mbit, 866.7)
        self.assertEqual(wifi.rx_bytes_per_sec, 100_000.0)
        self.assertEqual(wifi.tx_bytes_per_sec, 50_000.0)
        self.assertTrue(wifi.is_wireless)
        temp_v6 = next(a for a in wifi.addresses if a["family"] == "ipv6" and a["scope"] == "lan")
        self.assertTrue(temp_v6["temporary"])

    def test_ip_neigh_array_state_and_filtering(self) -> None:
        obs = parse_ip_neigh(SAMPLE_NEIGH_JSON, gateway_ip="192.168.1.1", observed_at=TS)
        ips = [o.ip for o in obs]
        self.assertIn("192.168.1.1", ips)
        self.assertIn("192.168.1.177", ips)
        self.assertIn("192.168.1.250", ips)
        self.assertNotIn("172.17.0.2", ips)   # docker0 excluded
        self.assertNotIn("fe80::1", ips)       # link-local excluded
        self.assertNotIn("169.254.1.5", ips)   # IPv4 link-local excluded

        by_ip = {o.ip: o for o in obs}
        self.assertTrue(by_ip["192.168.1.1"].is_gateway)
        self.assertEqual(by_ip["192.168.1.1"].states, ("REACHABLE",))
        self.assertEqual(by_ip["192.168.1.177"].states, ("STALE",))
        self.assertEqual(by_ip["192.168.1.250"].states, ("FAILED",))

    def test_etc_hosts_parser_skips_loopback_keeps_static(self) -> None:
        text = """
        # Comment
        127.0.0.1 localhost localhost.localdomain
        ::1 ip6-localhost
        192.168.1.176 deba.lan deba  # primary NAS
        fd2f:f244:af36:9a81::176 deba.lan
        169.254.1.1 linklocal.lan
        """
        recs = parse_etc_hosts(text, observed_at=TS)
        tuples = {(r.owner, r.record_type, r.value, r.origin) for r in recs}
        self.assertEqual(
            tuples,
            {
                ("deba.lan", "A", "192.168.1.176", "hosts_file"),
                ("deba", "A", "192.168.1.176", "hosts_file"),
                ("deba.lan", "AAAA", "fd2f:f244:af36:9a81::176", "hosts_file"),
            },
        )

    def test_resolvectl_json_and_resolv_conf_fallback(self) -> None:
        resolvers = parse_resolvectl_status(SAMPLE_RESOLVECTL_JSON, observed_at=TS)
        self.assertEqual([r.address for r in resolvers], ["192.168.1.7", "192.168.1.11"])
        self.assertTrue(resolvers[0].is_current)
        self.assertFalse(resolvers[1].is_current)
        self.assertEqual(resolvers[0].search_domains, ("lan",))
        self.assertTrue(resolvers[0].mdns_enabled)

        # Fallback to /etc/resolv.conf
        conf_res = parse_resolv_conf(
            "search lan home.arpa\nnameserver 127.0.0.53\nnameserver 192.168.1.7\nnameserver 192.168.1.11\n",
            observed_at=TS,
        )
        self.assertEqual([r.address for r in conf_res], ["192.168.1.7", "192.168.1.11"])
        self.assertEqual(conf_res[0].search_domains, ("lan", "home.arpa"))

    def test_avahi_browse_parser_dedup_unescape_and_txt(self) -> None:
        obs = parse_avahi_browse(SAMPLE_AVAHI, observed_at=TS)
        # Only 2 unique resolved services (docker0 excluded, + and - ignored, IPv4/IPv6 merged)
        self.assertEqual(len(obs), 2)
        ha = next(o for o in obs if o.service_type == "_home-assistant._tcp")
        self.assertEqual(ha.addresses, ("192.168.1.178",))
        self.assertEqual(ha.txt["location_name"], "Home")
        self.assertEqual(ha.txt["uuid"], "6629267fc2f647008399c0436301d814")

        ipad = next(o for o in obs if o.service_type == "_companion-link._tcp")
        self.assertEqual(ipad.instance_name, "iPad (10)")
        self.assertEqual(ipad.addresses, ("192.168.1.239", "fd2f:f244:af36:9a81::239"))

    def test_auto_host_ping_fallback_and_icmp_never_offline(self) -> None:
        calls: list[str] = []

        def fake_pinger(target: str):
            calls.append(target)
            if target == "petty.local":
                return "unknown", None, None
            if target == "192.168.1.177":
                return "up", 1.25, 64
            return "inconclusive", None, None

        # DNS unresolved -> falls back to IP and succeeds
        res = ping_host_with_fallback("petty.local", "192.168.1.177", pinger=fake_pinger)
        self.assertEqual(calls, ["petty.local", "192.168.1.177"])
        self.assertTrue(res["usedFallback"])
        self.assertEqual(res["target"], "192.168.1.177")
        self.assertEqual(res["status"], "reachable")
        self.assertEqual(res["rttMs"], 1.25)
        self.assertEqual(res["presenceSignal"], "icmp_reply")

        # ICMP timeout returns inconclusive, NEVER offline
        timeout_res = ping_host_with_fallback("quiet.lan", "192.168.1.222", pinger=lambda _t: ("inconclusive", None, None))
        self.assertEqual(timeout_res["status"], "inconclusive")
        self.assertIsNone(timeout_res["reachable"])
        self.assertEqual(timeout_res["presenceSignal"], "icmp_timeout")

    def test_local_providers_collect_with_mocked_system_and_fallback(self) -> None:
        def fake_run(args: list[str], _timeout: float):
            if args[:3] == ["ip", "-j", "link"]:
                return 0, SAMPLE_LINK_JSON, ""
            if args[:3] == ["ip", "-j", "addr"]:
                return 0, SAMPLE_ADDR_JSON, ""
            if args[:3] == ["ip", "-j", "route"]:
                return 0, SAMPLE_ROUTE_JSON, ""
            if args[:3] == ["ip", "-j", "neigh"]:
                return 0, SAMPLE_NEIGH_JSON, ""
            if args[0] == "avahi-browse":
                return 0, SAMPLE_AVAHI, ""
            if args[0] == "resolvectl":
                return 127, "", "not installed"
            return 1, "", ""

        def fake_read(path: Path) -> str:
            if path == Path("/proc/net/dev"):
                return SAMPLE_PROC_NET_DEV
            if path == Path("/etc/hosts"):
                return "127.0.0.1 localhost\n192.168.1.176 deba.lan\n"
            if path == Path("/etc/resolv.conf"):
                return "search lan\nnameserver 192.168.1.7\n"
            return ""

        net_prov = LocalNetworkProvider(
            run=fake_run,
            read_file=fake_read,
            hostname_fn=lambda: "kiritsuke",
            ptr_lookup_fn=lambda ips: {"192.168.1.1": "redultra.lan"},
        )
        dns_prov = LocalDnsProvider(
            run=fake_run,
            read_file=fake_read,
            ptr_lookup_fn=lambda ips: {"192.168.1.7": "suji.lan"},
        )

        net_batch = net_prov.collect()
        dns_batch = dns_prov.collect()
        self.assertEqual(net_batch.status, "ok")
        self.assertEqual(dns_batch.status, "ok")
        self.assertTrue(dns_batch.metadata["usedResolvConfFallback"])
        res_obs = [o for o in dns_batch.observations if o.kind == "resolver_status"]
        self.assertEqual(len(res_obs), 1)
        self.assertEqual(res_obs[0].name, "suji")


if __name__ == "__main__":
    unittest.main()
