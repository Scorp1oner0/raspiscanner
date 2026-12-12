import unittest
from unittest import mock

from scanner.discovery import passive


def _arp(op, psrc, pdst, hwsrc="aa:aa:aa:00:00:01"):
    return ("arp", op, psrc, hwsrc, pdst)


class TestInferNetwork(unittest.TestCase):
    def test_no_addresses_no_network(self):
        self.assertEqual(passive.infer_network([]), (None, []))

    def test_addresses_in_one_24(self):
        self.assertEqual(passive.infer_network(["192.168.7.10", "192.168.7.200"]), ("192.168.7.0/24", []))

    def test_adjacent_24s_that_fit_a_23(self):
        self.assertEqual(passive.infer_network(["10.0.4.5", "10.0.5.9"]), ("10.0.4.0/23", []))

    def test_four_24s_fit_a_22(self):
        self.assertEqual(passive.infer_network(["10.0.4.5", "10.0.7.9"]), ("10.0.4.0/22", []))

    def test_far_apart_picks_the_busiest_24_and_reports_the_others(self):
        cidr, others = passive.infer_network(["192.168.1.2", "192.168.1.3", "192.168.1.4", "10.9.9.9"])
        self.assertEqual(cidr, "192.168.1.0/24")
        self.assertEqual(others, ["10.9.9.0/24"])


class TestAnalyze(unittest.TestCase):
    def test_used_addresses_network_and_gateway(self):
        obs = [_arp(1, "192.168.7.10", "192.168.7.1", "aa:aa:aa:00:00:0a"),
               _arp(1, "192.168.7.20", "192.168.7.1", "aa:aa:aa:00:00:14"),
               ("ip", "192.168.7.30", "AA:AA:AA:00:00:1E")]
        result = passive.analyze(obs)
        self.assertEqual(result["cidr"], "192.168.7.0/24")
        self.assertEqual(result["gateway"], "192.168.7.1")
        self.assertEqual(result["hosts_heard"], 3)
        self.assertEqual(result["used"]["192.168.7.30"], "aa:aa:aa:00:00:1e")

    def test_probe_with_sender_zero_is_claimed_not_used(self):
        result = passive.analyze([_arp(1, "192.168.7.10", "192.168.7.1"), _arp(1, "0.0.0.0", "192.168.7.99")])
        self.assertEqual(result["claimed"], ["192.168.7.99"])
        self.assertNotIn("0.0.0.0", result["used"])
        self.assertNotIn("192.168.7.99", result["used"])

    def test_gateway_needs_two_distinct_askers(self):
        result = passive.analyze([_arp(1, "192.168.7.10", "192.168.7.1"), _arp(1, "192.168.7.10", "192.168.7.1")])
        self.assertIsNone(result["gateway"])

    def test_link_local_multicast_and_broadcast_are_ignored(self):
        obs = [("ip", "169.254.3.3", "aa"), ("ip", "224.0.0.251", "bb"), ("ip", "255.255.255.255", "cc"),
               ("ip", "0.0.0.0", "dd"), _arp(1, "169.254.1.1", "169.254.1.2")]
        result = passive.analyze(obs)
        self.assertEqual(result["used"], {})
        self.assertIsNone(result["cidr"])

    def test_nothing_heard(self):
        result = passive.analyze([])
        self.assertEqual((result["cidr"], result["hosts_heard"]), (None, 0))


class TestListen(unittest.TestCase):
    def test_listen_turns_sniffed_frames_into_the_analysis(self):
        from scapy.all import ARP, Ether
        frames = [Ether() / ARP(op=1, psrc="192.168.7.10", hwsrc="aa:aa:aa:00:00:0a", pdst="192.168.7.1"),
                  Ether() / ARP(op=1, psrc="192.168.7.20", hwsrc="aa:aa:aa:00:00:14", pdst="192.168.7.1")]

        def fake_sniff(iface, filter, store, prn, timeout, stop_filter):
            for frame in frames:
                prn(frame)
        with mock.patch.object(passive, "sniff", side_effect=fake_sniff):
            result = passive.listen("eth0", seconds=1, min_seconds=0, enough=99)
        self.assertEqual(result["cidr"], "192.168.7.0/24")
        self.assertEqual(result["gateway"], "192.168.7.1")
        self.assertIn("seconds", result)

    def test_a_failing_sniff_gives_an_empty_result_not_an_exception(self):
        with mock.patch.object(passive, "sniff", side_effect=OSError("no privileges")):
            result = passive.listen("eth0", seconds=1)
        self.assertIsNone(result["cidr"])


if __name__ == "__main__":
    unittest.main()
