"""Regression coverage for passive collection and legacy ping fallback."""
import json
import socket
import sys
import time
import unittest
from threading import Event
from unittest.mock import patch

import probe
from collectors import local_net as net
from tests.test_local_net import SAMPLE_LINK_JSON, SAMPLE_PROC_NET_DEV


class CollectionLimits(unittest.TestCase):
    def test_ptr_deadline_keeps_completed_names_without_global_changes(self):
        stop = Event()

        def resolve(ip):
            if ip.endswith("2"):
                stop.wait(2)
            return "desk.lan", [], []

        try:
            with patch.object(socket, "setdefaulttimeout") as mutate:
                start = time.monotonic()
                found = net.reverse_dns_batch(["10.0.0.1", "10.0.0.2"], resolver=resolve, timeout_s=0.08)
                self.assertLess(time.monotonic() - start, 0.8)
                self.assertEqual(found, {"10.0.0.1": "desk.lan"})
                mutate.assert_not_called()
        finally:
            stop.set()

    def test_command_limits_both_pipes_and_runtime(self):
        for fd in (1, 2):
            rc, out, err = net._default_run(
                [sys.executable, "-c", f"import os; os.write({fd}, b'x'*100000)"], max_output_bytes=64
            )
            self.assertNotEqual(rc, 0)
            self.assertLessEqual(max(len(out), len(err)), 64)
        self.assertEqual(net._default_run([sys.executable, "-c", "import time; time.sleep(5)"], 0.05)[0], 124)

    def test_counter_clock_and_template_flag(self):
        addrs = [{"ifname": "wlp2s0", "addr_info": [
            {"local": "fd00::1", "mngtmpaddr": True}, {"local": "fd00::2", "temporary": True}
        ]}]
        with patch.object(net.time, "monotonic", return_value=123.5):
            links, counters, _ = net.parse_ip_link_and_addr(
                SAMPLE_LINK_JSON, json.dumps(addrs), proc_net_dev=SAMPLE_PROC_NET_DEV
            )
        self.assertEqual(counters["wlp2s0"]["ts_mono"], 123.5)
        wlan = next(link for link in links if link.name == "wlp2s0")
        self.assertEqual([a["temporary"] for a in wlan.addresses], [False, True])
        self.assertTrue(wlan.addresses[0]["mngtmpaddr"])

    def test_resolver_fallback_link_scope_ports_and_search_domains(self):
        server = {"addressString": "10.0.0.1"}
        data = [{"fallbackServers": [server], "searchDomains": ["lan", "~private", {"name": "arpa", "routeOnly": True}]}]
        fallback, = net.parse_resolvectl_status(json.dumps(data))
        self.assertEqual((fallback.scope, fallback.search_domains), ("fallback", ("lan",)))
        data.extend([{"ifname": "eth0", "servers": [server], "currentServer": dict(server, port=5353)},
                     {"ifname": "eth1", "servers": [server]}])
        resolvers = net.parse_resolvectl_status(json.dumps(data))
        self.assertEqual(len({r.resolver_id for r in resolvers}), 3)
        self.assertEqual([r.port for r in resolvers if r.is_current], [5353])

    def test_escaped_avahi_columns(self):
        item, = net.parse_avahi_browse(r"=;eth0;IPv4;My\;Phone;_http._tcp;local;phone.local;10.0.0.1;80;")
        self.assertEqual((item.instance_name, item.service_type, item.port), ("My;Phone", "_http._tcp", 80))

    def test_probe_retains_hostname_and_only_promotes_positive_ip_ping(self):
        for result, expected in [(("down", None, None), "unknown"), (("up", 2, 64), "up")]:
            for auto in (True, False):
                with patch.object(probe, "ping_host", side_effect=[("unknown", None, None), result]):
                    if auto:
                        row = probe.probe_auto_machine_ping({"host": "box.lan"}, "10.0.0.1")
                    else:
                        row = probe.probe_rtt_node({"dns": "box.lan", "ip": "10.0.0.1", "type": "machine"})
                self.assertEqual((row["host"], row["probe_target"], row["status"]),
                                 ("box.lan", "10.0.0.1", expected))


if __name__ == "__main__":
    unittest.main()
