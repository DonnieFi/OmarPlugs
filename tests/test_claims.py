"""Cross-provider identity, freshness and address-ownership regressions."""
import unittest
from dataclasses import replace
from itertools import permutations

from collectors import (ClientObservation, DhcpLeaseObservation, InterfaceObservation,
                        MdnsObservation, NeighborObservation, ObservationBatch)
from collectors.identity import resolve_identities
from collectors.local_net import parse_avahi_browse

TS = "2026-12-21T15:00:00Z"
IP = "10.0.0.1"
MAC = "dc:a6:32:00:00:01"
OTHER = "b8:27:eb:00:00:01"
NEIGH = NeighborObservation(IP, "eth0", ("REACHABLE",), "net", TS, MAC)
AD = MdnsObservation("_workstation._tcp", "UNIX?", "desk.local", (IP,), 9, {}, "eth0", "local", "net", TS)


def batch(*items, source="net", kind="network", status="ok"):
    return ObservationBatch(source, kind, TS, TS, status, observations=items)


def resolve(*items):
    return resolve_identities([batch(*items)], now_iso=TS)


class Ownership(unittest.TestCase):
    def test_competing_clients_leases_and_mdns(self):
        for other in (ClientObservation("net", TS, ip=IP, mac=OTHER),
                      DhcpLeaseObservation(IP, "net", TS, OTHER, is_static=True),
                      replace(AD, mac=OTHER)):
            with self.subTest(other=other):
                result = resolve(NEIGH, other, other, AD)
                self.assertEqual(len(result.hosts), 2)
                self.assertNotIn(IP, result.host_by_ip)
                self.assertEqual(len({a["id"] for a in result.addresses}), 2)
                conflict, = result.conflicts
                self.assertEqual(set(conflict["hostIds"]), {h["id"] for h in result.hosts})

    def test_three_macs_and_repeat_do_not_duplicate_conflict_or_hosts(self):
        neighbors = [replace(NEIGH, mac=m) for m in (MAC, OTHER, "00:11:22:33:44:55")]
        for order in permutations(neighbors):
            result = resolve(*order, *order)
            self.assertEqual(len(result.hosts), 3)
            self.assertNotIn(IP, result.host_by_ip)
            conflict, = result.conflicts
            self.assertEqual(len(conflict["macs"]), 3)

    def test_grouped_avahi_cannot_bridge_randomized_hosts(self):
        ips = (IP, "10.0.0.2")
        ads = parse_avahi_browse("\n".join(
            f"=;eth0;IPv4;Phone;_http._tcp;local;phone.local;{ip};80;" for ip in ips))
        result = resolve(*(replace(NEIGH, ip=ip, mac=f"02:11:22:33:44:0{i}")
                           for i, ip in enumerate(ips)), *ads)
        self.assertEqual(len(set(result.host_by_ip.values())), 2)
        self.assertEqual(len(result.addresses), 2)
        self.assertFalse(result.conflicts)
        for host in result.hosts:
            self.assertEqual(host["addressIds"], ["addr:" + host["primaryIp"]])
            self.assertEqual(len(host["services"]), 1)

    def test_switching_active_or_removing_nic_keeps_local_id(self):
        a = InterfaceObservation("eth0", "desk", "net", TS, MAC, operstate="up")
        b = replace(a, name="wlan0", mac=OTHER, operstate="down")
        first = resolve(a, b)
        second = resolve(replace(b, operstate="up"), replace(a, operstate="down"))
        self.assertEqual(first.local_host_id, second.local_host_id)
        self.assertEqual(first.local_host_id, resolve(b).local_host_id)

    def test_shared_vendor_or_nonadjacent_oui_and_hostname_are_insufficient(self):
        for mac in (OTHER, "dc:a6:32:ff:00:01"):
            result = resolve(replace(AD, mac=MAC), replace(AD, addresses=("10.0.0.2",), mac=mac))
            self.assertEqual(len(result.hosts), 2)
            for host in result.hosts:
                self.assertNotEqual(host["services"][0]["name"].lower(), "unix?")

    def test_controller_labels_and_freshness(self):
        old = "2025-12-21T15:00:00Z"
        client = ClientObservation("net", TS, ip=IP, mac=MAC, device_kind="laptop")
        self.assertEqual(resolve(client).hosts[0]["role"], "workstation")
        for item in (replace(client, connected=True, last_seen=old), replace(client, last_query=old),
                     DhcpLeaseObservation(IP, "net", TS, MAC, expires_at=old)):
            self.assertEqual(resolve(item).hosts[0]["presence"], "unknown")
        self.assertEqual(resolve(replace(client, last_query=TS)).hosts[0]["presence"], "seen_recently")
        self.assertEqual(resolve(replace(client, last_seen=TS)).hosts[0]["presence"], "seen_recently")
