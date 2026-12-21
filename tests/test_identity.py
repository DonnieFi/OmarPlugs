"""Unit tests for collectors.identity (canonical host identity, junk demotion, MACs, presence)."""
from __future__ import annotations

import unittest

from collectors.identity import (
    evaluate_presence,
    extract_mdns_friendly_name,
    is_ha_uuid_hostname,
    is_isp_ptr,
    is_junk_or_placeholder_name,
    is_randomized_mac,
    is_virtual_interface,
    lookup_mac_vendor,
    normalize_fqdn,
    normalize_ip,
    normalize_mac,
    resolve_identities,
    sanitize_plain_text,
    select_display_name,
    unescape_mdns_text,
)
from collectors.providers import (
    ClientObservation,
    InterfaceObservation,
    MdnsObservation,
    NeighborObservation,
    ObservationBatch,
)

TS = "2026-12-21T15:00:00Z"


class TestNormalizationPrimitives(unittest.TestCase):
    def test_fqdn_normalization(self) -> None:
        self.assertEqual(normalize_fqdn("Deba.LAN."), "deba.lan")
        self.assertEqual(normalize_fqdn("*.LAN."), "*.lan")
        self.assertEqual(normalize_fqdn("_home-assistant._tcp.local."), "_home-assistant._tcp.local")
        self.assertEqual(normalize_fqdn("café.lan."), "xn--caf-dma.lan")
        self.assertIsNone(normalize_fqdn(""))
        self.assertIsNone(normalize_fqdn("bad host name"))
        self.assertIsNone(normalize_fqdn("bad..label.lan"))

    def test_ip_normalization_and_scope_filtering(self) -> None:
        v4 = normalize_ip("192.168.1.176")
        self.assertIsNotNone(v4)
        self.assertEqual(v4.ip, "192.168.1.176")
        self.assertEqual(v4.family, "ipv4")
        self.assertEqual(v4.scope, "lan")
        self.assertTrue(v4.is_lan_eligible)

        # RFC 5952 compression
        v6 = normalize_ip("FD2F:F244:AF36:9A81:0000:0000:0000:0064")
        self.assertIsNotNone(v6)
        self.assertEqual(v6.ip, "fd2f:f244:af36:9a81::64")
        self.assertEqual(v6.family, "ipv6")
        self.assertTrue(v6.is_lan_eligible)

        # Link-local, multicast, loopback, unspecified, broadcast must NOT be LAN-eligible
        for excluded in (
            "fe80::2953:8336:f44d:124d%wlp2s0",
            "169.254.12.34",
            "224.0.0.251",
            "ff02::1",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "255.255.255.255",
        ):
            nip = normalize_ip(excluded)
            self.assertIsNotNone(nip, f"expected valid IP parse for {excluded}")
            self.assertFalse(nip.is_lan_eligible, f"{excluded} must be excluded from physical LAN inventory")

        # Tailscale / CGNAT overlay
        ts_ip = normalize_ip("100.64.0.10")
        self.assertIsNotNone(ts_ip)
        self.assertEqual(ts_ip.scope, "overlay")
        self.assertTrue(ts_ip.is_lan_eligible)

    def test_mac_normalization_and_rejection(self) -> None:
        self.assertEqual(normalize_mac("DC:A6:32:15:EE:AE"), "dc:a6:32:15:ee:ae")
        self.assertEqual(normalize_mac("dc-a6-32-15-ee-ae"), "dc:a6:32:15:ee:ae")
        self.assertEqual(normalize_mac("d8132a384a98"), "d8:13:2a:38:4a:98")

        # Reject all-zero, all-FF, and multicast MACs (LSB of first octet = 1)
        self.assertIsNone(normalize_mac("00:00:00:00:00:00"))
        self.assertIsNone(normalize_mac("ff:ff:ff:ff:ff:ff"))
        self.assertIsNone(normalize_mac("01:00:5e:00:00:fb"))  # IPv4 multicast
        self.assertIsNone(normalize_mac("33:33:00:00:00:01"))  # IPv6 multicast
        self.assertIsNone(normalize_mac("not-a-mac"))

    def test_randomized_mac_never_guesses_vendor(self) -> None:
        # Second hex digit in {'2','6','a','e'} -> locally administered unicast
        for rand_mac in ("02:aa:bb:cc:dd:ee", "16:aa:bb:cc:dd:ee", "da:a6:32:15:ee:ae", "1e:6a:1b:18:b4:da"):
            self.assertTrue(is_randomized_mac(rand_mac), f"{rand_mac} must be detected as randomized")
            self.assertIsNone(lookup_mac_vendor(rand_mac), f"must NEVER guess vendor for {rand_mac}")

        # Globally administered MACs
        self.assertFalse(is_randomized_mac("dc:a6:32:15:ee:ae"))
        self.assertEqual(lookup_mac_vendor("dc:a6:32:15:ee:ae"), "Raspberry Pi")
        self.assertEqual(lookup_mac_vendor("d8:b3:70:11:22:33"), "Ubiquiti")

    def test_virtual_interface_filtering(self) -> None:
        for virt in (
            "lo",
            "docker0",
            "br-9a1b2c3d",
            "veth42a1b",
            "virbr0",
            "podman0",
            "cni0",
            "tun0",
            "tap1",
            "wg0",
            "tailscale0",
        ):
            self.assertTrue(is_virtual_interface(virt), f"{virt} must be classified virtual")

        for phys in ("enp1s0f0", "eth0", "wlp2s0", "wlan0", "eno1"):
            self.assertFalse(is_virtual_interface(phys), f"{phys} must be physical")


class TestJunkDemotionAndUnescape(unittest.TestCase):
    def test_mdns_unescape_and_plaintext_sanitization(self) -> None:
        self.assertEqual(unescape_mdns_text(r"iPad\032\04010\041"), "iPad (10)")
        self.assertEqual(
            unescape_mdns_text(r"HP\032DeskJet\0323700\032series\032\091E99DE7\093"),
            "HP DeskJet 3700 series [E99DE7]",
        )
        self.assertEqual(unescape_mdns_text(r"RINCON_000E58C7C30401400\064Calla\039s"), "RINCON_000E58C7C30401400@Calla's")
        self.assertEqual(unescape_mdns_text(r"aka\032\091dc\058a6\05832\05815\058ee\058ae\093"), "aka [dc:a6:32:15:ee:ae]")
        # Multi-byte UTF-8 curly apostrophe (E2 80 99 = 226 128 153)
        self.assertEqual(unescape_mdns_text(r"Donnie\226\128\153s\032iPhone"), "Donnie’s iPhone")
        # Control characters stripped for Text.PlainText safety
        self.assertEqual(sanitize_plain_text("hello\x00\x07\x1bworld\n\tfoo"), "helloworld foo")

    def test_ha_32hex_uuid_and_junk_names_demoted(self) -> None:
        self.assertTrue(is_ha_uuid_hostname("6629267fc2f647008399c0436301d814.local"))
        self.assertTrue(is_ha_uuid_hostname("6629267fc2f647008399c0436301d814"))
        self.assertFalse(is_ha_uuid_hostname("deba.local"))
        self.assertTrue(is_isp_ptr("c-24-1-2-3.hsd1.isp.net"))

        for junk in (
            "6629267fc2f647008399c0436301d814.local",
            "4630f37c-80ff-152e-89cd-7a5f91b3a05a.local",
            "Android_ddef1f611e354665b07cc09eaa982762.local",
            "Android_VGA41JID.local",
            "HP84A93EE99DE7.local",
            "5c53de3b-esphome",
            "UNIX?",
            "unknown device",
            "—",
            "192.168.1.50",
            "dc:a6:32:15:ee:ae",
            "c-24-1-2-3.hsd1.isp.net",
            "CiA5bSdRE809RxXZ34IC2nlt9COlpzoM2Xj0mgqM/+SEmBIQfJuhSibnfyIx5yl",
        ):
            self.assertTrue(is_junk_or_placeholder_name(junk), f"{junk!r} must be demoted")

        for good in ("deba", "aka", "suji", "kiritsuke", "redUltra", "Living Room TV", "iPad (10)", "Home Assistant · Home"):
            self.assertFalse(is_junk_or_placeholder_name(good), f"{good!r} must NOT be demoted")

    def test_extract_mdns_friendly_name_ha_and_sonos_and_cast(self) -> None:
        ha = MdnsObservation(
            service_type="_home-assistant._tcp",
            instance_name="Home",
            host_target="6629267fc2f647008399c0436301d814.local",
            addresses=("192.168.1.178",),
            port=8123,
            txt={"location_name": "Home", "uuid": "6629267fc2f647008399c0436301d814"},
            interface="wlp2s0",
            domain="local",
            source_id="local:network",
            observed_at=TS,
        )
        name, rank = extract_mdns_friendly_name(ha)
        self.assertEqual(name, "Home Assistant · Home")
        self.assertGreaterEqual(rank, 95)

        sonos = MdnsObservation(
            service_type="_sonos._tcp",
            instance_name="RINCON_000E58C7C30401400@Calla's",
            host_target="sonos-000e58c7c304.local",
            addresses=("192.168.1.158",),
            port=1443,
            txt={},
            interface="wlp2s0",
            domain="local",
            source_id="local:network",
            observed_at=TS,
        )
        sname, _ = extract_mdns_friendly_name(sonos)
        self.assertEqual(sname, "Calla's")

    def test_strict_display_name_priority_ladder(self) -> None:
        # 1. User alias wins over everything
        self.assertEqual(
            select_display_name(
                user_alias="MyNAS",
                verified_hostnames=["deba"],
                local_dns_names=["deba.lan"],
                mdns_friendly_names=[("Deba Share", 80)],
                vendor="Gigabyte",
                primary_ip="192.168.1.176",
                primary_mac="18:c0:4d:69:2e:a6",
            ),
            ("MyNAS", "user_alias"),
        )
        # 2. Verified hostname beats local DNS
        self.assertEqual(
            select_display_name(
                verified_hostnames=["kiritsuke"],
                local_dns_names=["other.lan"],
                primary_ip="192.168.1.64",
            ),
            ("kiritsuke", "verified_hostname"),
        )
        # 3. Reliable local DNS beats mDNS friendly
        self.assertEqual(
            select_display_name(
                local_dns_names=["homeassistant.lan"],
                mdns_friendly_names=[("Home Assistant · Home", 100)],
                primary_ip="192.168.1.178",
            ),
            ("homeassistant", "local_dns"),
        )
        # 4. Sanitized mDNS friendly beats vendor+IP
        self.assertEqual(
            select_display_name(
                mdns_friendly_names=[("Home Assistant · Home", 100)],
                vendor="Raspberry Pi",
                primary_ip="192.168.1.178",
            ),
            ("Home Assistant · Home", "mdns_friendly"),
        )
        # 5. Verified vendor + IP (non-randomized MAC only)
        self.assertEqual(
            select_display_name(
                vendor="Ubiquiti",
                randomized_mac=False,
                primary_ip="192.168.1.50",
            ),
            ("Ubiquiti 192.168.1.50", "vendor_ip"),
        )
        # 5b. Randomized MAC MUST skip vendor + IP and fall through to full IP
        self.assertEqual(
            select_display_name(
                vendor="Ubiquiti",
                randomized_mac=True,
                primary_ip="192.168.1.50",
            ),
            ("192.168.1.50", "ip"),
        )
        # 6. Full IP when no names or vendor
        self.assertEqual(
            select_display_name(
                verified_hostnames=["UNIX?", "unknown device", "—"],
                primary_ip="192.168.1.244",
                primary_mac="02:aa:bb:cc:dd:ee",
            ),
            ("192.168.1.244", "ip"),
        )
        # 7. Full MAC ultimate fallback
        self.assertEqual(
            select_display_name(primary_mac="dc:a6:32:15:ee:ae"),
            ("dc:a6:32:15:ee:ae", "mac"),
        )


class TestPresenceAndIdentityResolution(unittest.TestCase):
    def test_honest_presence_rules(self) -> None:
        # ICMP timeout NEVER marks offline
        self.assertEqual(evaluate_presence([{"signal": "icmp_timeout"}]), "unknown")
        # Neighbor STALE NEVER marks offline -> seen_recently
        self.assertEqual(evaluate_presence([{"signal": "neighbor_stale"}]), "seen_recently")
        # STALE + ICMP timeout -> seen_recently
        self.assertEqual(
            evaluate_presence([{"signal": "neighbor_stale"}, {"signal": "icmp_timeout"}]),
            "seen_recently",
        )
        # Single passive neighbor FAILED -> unknown, NOT offline
        self.assertEqual(evaluate_presence([{"signal": "neighbor_failed_once"}]), "unknown")
        # Strong positive -> online
        self.assertEqual(evaluate_presence([{"signal": "neighbor_reachable"}]), "online")
        # Capable negative without positive -> offline
        self.assertEqual(evaluate_presence([{"signal": "capable_source_absent"}]), "offline")
        # Strong positive overrides negative
        self.assertEqual(
            evaluate_presence([{"signal": "capable_source_absent"}, {"signal": "unifi_connected"}]),
            "online",
        )

    def test_randomized_mac_concurrent_online_never_merged_or_suggested(self) -> None:
        batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=TS,
            finished_at=TS,
            status="ok",
            observations=(
                NeighborObservation(ip="192.168.1.201", mac="0e:11:22:33:44:01", interface="wlp2s0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
                NeighborObservation(ip="192.168.1.202", mac="0e:11:22:33:44:02", interface="wlp2s0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
                MdnsObservation(
                    service_type="_companion-link._tcp", instance_name="Alice's iPad",
                    host_target="alices-ipad.local", addresses=("192.168.1.201",), port=64743, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
                MdnsObservation(
                    service_type="_companion-link._tcp", instance_name="Alice's iPad",
                    host_target="alices-ipad.local", addresses=("192.168.1.202",), port=64743, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
            ),
        )
        res = resolve_identities([batch], now_iso=TS)
        self.assertEqual(len(res.hosts), 2)
        for h in res.hosts:
            self.assertTrue(h["randomizedMac"])
            self.assertIsNone(h["vendor"])
            self.assertEqual(h["presence"], "online")
            self.assertEqual(h["mergeSuggestions"], [], "concurrently online randomized MACs must NEVER suggest merge")

    def test_randomized_mac_non_concurrent_suggests_conservative_merge(self) -> None:
        batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=TS,
            finished_at=TS,
            status="ok",
            observations=(
                NeighborObservation(ip="192.168.1.201", mac="0e:11:22:33:44:01", interface="wlp2s0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
                NeighborObservation(ip="192.168.1.202", mac="0e:11:22:33:44:02", interface="wlp2s0", states=("STALE",), source_id="local:network", observed_at=TS),
                MdnsObservation(
                    service_type="_companion-link._tcp", instance_name="Alice's iPad",
                    host_target="alices-ipad.local", addresses=("192.168.1.201",), port=64743, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
                MdnsObservation(
                    service_type="_companion-link._tcp", instance_name="Alice's iPad",
                    host_target="alices-ipad.local", addresses=("192.168.1.202",), port=64743, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
            ),
        )
        res = resolve_identities([batch], now_iso=TS)
        self.assertEqual(len(res.hosts), 2, "must not auto-merge randomized MACs")
        self.assertEqual(len(res.hosts[0]["mergeSuggestions"]), 1)
        self.assertEqual(len(res.hosts[1]["mergeSuggestions"]), 1)

    def test_ha_uuid_demotion_and_virtual_interface_exclusion_end_to_end(self) -> None:
        batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=TS,
            finished_at=TS,
            status="ok",
            observations=(
                InterfaceObservation(
                    name="docker0", host_name="kiritsuke", source_id="local:network", observed_at=TS,
                    mac="02:42:ac:11:00:01", operstate="up", is_virtual=True,
                    addresses=({"ip": "172.17.0.1", "family": "ipv4", "prefixLen": 16, "scope": "lan", "temporary": False},),
                ),
                InterfaceObservation(
                    name="wlp2s0", host_name="kiritsuke", source_id="local:network", observed_at=TS,
                    mac="8c:3b:4a:5b:1a:04", operstate="up", is_virtual=False,
                    addresses=(
                        {"ip": "192.168.1.64", "family": "ipv4", "prefixLen": 24, "scope": "lan", "temporary": False},
                        {"ip": "fe80::1", "family": "ipv6", "prefixLen": 64, "scope": "link_local", "temporary": False},
                    ),
                ),
                NeighborObservation(ip="172.17.0.2", mac="02:42:ac:11:00:02", interface="docker0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
                MdnsObservation(
                    service_type="_home-assistant._tcp", instance_name="Home",
                    host_target="6629267fc2f647008399c0436301d814.local", addresses=("192.168.1.178",),
                    port=8123, txt={"location_name": "Home", "uuid": "6629267fc2f647008399c0436301d814"},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
                MdnsObservation(
                    service_type="_esphomebuilder._tcp", instance_name="esphome-builder-ussg04q",
                    host_target="esphome-builder-ussg04q.local", addresses=("192.168.1.178",),
                    port=6052, txt={"friendly_name": "5c53de3b-esphome", "ha_addon": "1"},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                ),
            ),
        )
        res = resolve_identities([batch], now_iso=TS)
        # Only kiritsuke + Home Assistant; docker0 and docker0 neighbor excluded!
        self.assertEqual(len(res.hosts), 2)
        self.assertTrue(all(not i["isVirtual"] for i in res.interfaces))
        self.assertTrue(all(not a["ip"].startswith("fe80:") for a in res.addresses))
        ha_host = next(h for h in res.hosts if h["primaryIp"] == "192.168.1.178")
        self.assertEqual(ha_host["displayName"], "Home Assistant · Home")
        demoted = [a["value"] for a in ha_host["aliases"] if a["demoted"]]
        self.assertIn("6629267fc2f647008399c0436301d814.local", demoted)

    def test_multihomed_workstation_consolidation_and_ip_conflict(self) -> None:
        batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=TS,
            finished_at=TS,
            status="ok",
            observations=(
                MdnsObservation(
                    service_type="_workstation._tcp", instance_name="aka [dc:a6:32:15:ee:ae]",
                    host_target="aka.local", addresses=("192.168.1.11",), port=9, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                    mac="dc:a6:32:15:ee:ae",
                ),
                MdnsObservation(
                    service_type="_workstation._tcp", instance_name="aka [dc:a6:32:15:ee:af]",
                    host_target="aka.local", addresses=("192.168.1.12",), port=9, txt={},
                    interface="wlp2s0", domain="local", source_id="local:network", observed_at=TS,
                    mac="dc:a6:32:15:ee:af",
                ),
                # IP conflict: two distinct MACs claiming 192.168.1.99
                NeighborObservation(ip="192.168.1.99", mac="18:c0:4d:00:00:01", interface="wlp2s0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
                NeighborObservation(ip="192.168.1.99", mac="18:c0:4d:00:00:02", interface="wlp2s0", states=("REACHABLE",), source_id="local:network", observed_at=TS),
            ),
        )
        res = resolve_identities([batch], now_iso=TS)
        aka_hosts = [h for h in res.hosts if h["displayName"] == "aka"]
        self.assertEqual(len(aka_hosts), 1)
        self.assertEqual(len(aka_hosts[0]["interfaceIds"]), 2)
        self.assertIn("multi-homed", aka_hosts[0]["badges"])
        # Conflict detected and NOT merged
        self.assertEqual(len(res.conflicts), 1)
        self.assertEqual(res.conflicts[0]["ip"], "192.168.1.99")
        conflict_hosts = [h for h in res.hosts if h["primaryIp"] == "192.168.1.99"]
        self.assertEqual(len(conflict_hosts), 2)


if __name__ == "__main__":
    unittest.main()
