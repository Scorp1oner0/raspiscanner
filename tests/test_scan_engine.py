import shutil
import tempfile
import threading
import unittest
from unittest import mock
from unittest.mock import patch
from pathlib import Path

from scanner import config, scan_engine, targets
from scanner.network import setup as network_setup


class TestScanWithoutAnAddress(unittest.TestCase):
    """Modalita' "senza IP": censimento ARP con mittente 0.0.0.0, solo MAC e
    produttore, niente porte (servirebbe un indirizzo locale)."""

    HOSTS = [{"ip": "192.168.7.1", "mac": "74:4D:28:00:00:01"}, {"ip": "192.168.7.20", "mac": "BC:AD:28:00:00:02"}]

    def setUp(self):
        status = {"eth": {"iface": "eth0", "up": True, "mode": "no-ip", "noip_cidr": "192.168.7.0/24", "addresses": [],
                          "heard": {"gateway": "192.168.7.1", "cidr": "192.168.7.0/24"}}, "wifi": {}, "vpn": {}}
        self.arp_calls = []

        def fake_arp(cidr, iface, timeout=None, psrc=None):
            self.arp_calls.append((cidr, iface, psrc))
            return [dict(h) for h in self.HOSTS]

        def forbidden(*args, **kwargs):
            raise AssertionError("needs an address of our own: must not run without one")
        patches = [
            patch.object(scan_engine.network_setup, "get_status", return_value=status),
            patch.object(scan_engine, "arp_scan", side_effect=fake_arp),
            patch.object(scan_engine, "lldp_cdp_probe", return_value=[]),
            patch.object(scan_engine, "trace_uplink", return_value={}),
            patch.object(scan_engine, "_scan_host", side_effect=forbidden),
            patch.object(scan_engine, "onvif_probe", side_effect=forbidden),
            patch.object(scan_engine, "mdns_probe", side_effect=forbidden),
            patch.object(scan_engine.storage, "save_scan", return_value=1),
            patch.object(scan_engine.storage, "get_previous_scan_id", return_value=None),
            patch.object(scan_engine.webhooks, "notify_scan_complete"),
        ]
        for p in patches:
            p.start()
        self.addCleanup(patch.stopall)
        scan_engine._state.update(running=True, devices={}, topology={}, uplink=None)

    def tearDown(self):
        scan_engine._state.update(running=False, devices={}, topology={}, uplink=None)

    def test_the_network_is_swept_with_sender_zero(self):
        networks = scan_engine._active_networks()
        self.assertEqual(networks, [("eth0", "192.168.7.0/24", config.NO_IP_SOURCE)])
        scan_engine._run_scan_thread(networks)
        self.assertEqual(self.arp_calls, [("192.168.7.0/24", "eth0", "0.0.0.0")])

    def test_devices_have_mac_and_vendor_only_and_are_marked_limited(self):
        scan_engine._run_scan_thread(scan_engine._active_networks())
        devices = scan_engine.get_state()["devices"]
        self.assertEqual(sorted(d["ip"] for d in devices), ["192.168.7.1", "192.168.7.20"])
        for device in devices:
            self.assertTrue(device["limited"])
            self.assertEqual(device["open_ports"], [])
            self.assertEqual(device["iface"], "eth0")
            self.assertEqual(device["network"], "192.168.7.0/24")

    def test_the_scanner_does_not_list_itself_and_has_no_local_ip(self):
        scan_engine._run_scan_thread(scan_engine._active_networks())
        self.assertNotIn("0.0.0.0", [d["ip"] for d in scan_engine.get_state()["devices"]])
        self.assertEqual(scan_engine.get_local_ips(), set())

    def test_topology_records_the_guessed_gateway_and_no_ip(self):
        scan_engine._run_scan_thread(scan_engine._active_networks())
        topology = scan_engine.get_state()["topology"]["eth0"]
        self.assertEqual((topology["cidr"], topology["gateway"], topology["no_ip"]), ("192.168.7.0/24", "192.168.7.1", True))
        self.assertIsNone(scan_engine.get_state()["error"])


class TestRunScanRaceCondition(unittest.TestCase):
    """P1: run_scan() leggeva _state["running"] senza lock prima di
    deciderne il valore nuovo — due chiamate concorrenti a /api/scan/start
    potevano entrambe leggere False prima che l'altra scrivesse True,
    partendo entrambe in parallelo e accavallandosi sullo stesso
    _state["devices"]. Check-then-set ora e' atomico sotto _lock."""

    def setUp(self):
        self._orig_run_thread = scan_engine._run_scan_thread
        self._orig_active_networks = scan_engine._active_networks
        # Nessuna vera scansione di rete nel test: il thread avviato da
        # run_scan() deve solo esistere, non fare I/O reale.
        scan_engine._run_scan_thread = lambda networks: None
        scan_engine._active_networks = lambda: [("eth0", "192.168.1.0/24", "192.168.1.10")]
        scan_engine._state.update(running=False, devices={}, topology={})

    def tearDown(self):
        scan_engine._run_scan_thread = self._orig_run_thread
        scan_engine._active_networks = self._orig_active_networks
        scan_engine._state.update(running=False, devices={}, topology={})

    def test_only_one_concurrent_scan_can_start(self):
        n_threads = 20
        results = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(n_threads)

        def attempt():
            barrier.wait()  # massimizza la sovrapposizione, rende il test deterministico
            result = scan_engine.run_scan()
            with results_lock:
                results.append(result)

        threads = [threading.Thread(target=attempt) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [r for r in results if r[0]]
        self.assertEqual(len(successes), 1, f"attese 1 scan avviata, trovate {len(successes)}: {results}")

    def test_second_call_while_running_is_rejected(self):
        ok1, _ = scan_engine.run_scan()
        self.assertTrue(ok1)
        ok2, message2 = scan_engine.run_scan()
        self.assertFalse(ok2)
        self.assertIn("already in progress", message2)


class TestScanAndNetworkReconfigureConcurrently(unittest.TestCase):
    """P3: run_scan() (scan_engine) e autoconfigure_ethernet() (network.setup)
    sono due sottosistemi indipendenti con lock separati — non devono
    corrompersi a vicenda ne' deadlockare se invocati in parallelo (es.
    l'utente clicca "Riconfigura rete" nella dashboard mentre uno scan e'
    gia' in corso). has_carrier=False forza autoconfigure_ethernet sul
    percorso piu' rapido (nessun tentativo DHCP/probe reale), cosi' il test
    resta veloce e deterministico: qui interessa solo l'assenza di
    deadlock/crash, la logica DHCP/fallback e' gia' testata altrove."""

    def setUp(self):
        self._orig_run_thread = scan_engine._run_scan_thread
        self._orig_active_networks = scan_engine._active_networks
        scan_engine._run_scan_thread = lambda networks: None
        scan_engine._active_networks = lambda: [("eth0", "192.168.1.0/24", "192.168.1.10")]
        scan_engine._state.update(running=False, devices={}, topology={})

        self._orig_carrier = network_setup.has_carrier
        network_setup.has_carrier = lambda iface: False

    def tearDown(self):
        scan_engine._run_scan_thread = self._orig_run_thread
        scan_engine._active_networks = self._orig_active_networks
        scan_engine._state.update(running=False, devices={}, topology={})
        network_setup.has_carrier = self._orig_carrier

    def test_no_crash_or_deadlock_when_run_concurrently(self):
        errors = []

        def run_scan_repeatedly():
            for _ in range(50):
                scan_engine.run_scan()
                scan_engine._state.update(running=False)

        def reconfigure_repeatedly():
            try:
                for _ in range(50):
                    network_setup.autoconfigure_ethernet("eth0")
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=run_scan_repeatedly)
        t2 = threading.Thread(target=reconfigure_repeatedly)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "run_scan e' rimasto bloccato (deadlock?)")
        self.assertFalse(t2.is_alive(), "autoconfigure_ethernet e' rimasto bloccato (deadlock?)")
        self.assertEqual(errors, [])


class TestActiveNetworks(unittest.TestCase):
    def setUp(self):
        self._orig_get_status = scan_engine.network_setup.get_status

    def tearDown(self):
        scan_engine.network_setup.get_status = self._orig_get_status

    def test_includes_vpn_networks(self):
        """Bug reale: le VPN (WireGuard, OpenVPN...) non finivano mai tra
        le reti scansionate, anche quando attive e con un indirizzo IP
        valido — restavano completamente invisibili allo scan."""
        scan_engine.network_setup.get_status = lambda: {
            "eth": {"up": False, "iface": "eth0", "addresses": []},
            "wifi": {},
            "vpn": {
                "wg0": {"up": True, "iface": "wg0", "addresses": [{"ip": "10.0.0.3", "cidr": "10.0.0.0/24"}]},
            },
        }
        self.assertEqual(scan_engine._active_networks(), [("wg0", "10.0.0.0/24", "10.0.0.3")])

    def test_skips_vpn_interface_that_is_down(self):
        scan_engine.network_setup.get_status = lambda: {
            "eth": {"up": False, "iface": "eth0", "addresses": []},
            "wifi": {},
            "vpn": {
                "wg0": {"up": False, "iface": "wg0", "addresses": []},
            },
        }
        self.assertEqual(scan_engine._active_networks(), [])

    def test_combines_eth_wifi_and_vpn(self):
        scan_engine.network_setup.get_status = lambda: {
            "eth": {"up": True, "iface": "eth0", "addresses": [{"ip": "192.168.88.249", "cidr": "192.168.88.0/24"}]},
            "wifi": {
                "wlan0": {"up": True, "iface": "wlan0", "addresses": [{"ip": "192.168.1.253", "cidr": "192.168.1.0/24"}]},
            },
            "vpn": {
                "wg0": {"up": True, "iface": "wg0", "addresses": [{"ip": "10.0.0.3", "cidr": "10.0.0.0/24"}]},
            },
        }
        result = set(scan_engine._active_networks())
        self.assertEqual(result, {
            ("eth0", "192.168.88.0/24", "192.168.88.249"),
            ("wlan0", "192.168.1.0/24", "192.168.1.253"),
            ("wg0", "10.0.0.0/24", "10.0.0.3"),
        })


class TestEgressInterfaceFor(unittest.TestCase):
    """_egress_interface_for(): usata da _routed_target_networks per
    sapere su quale interfaccia ascoltare le risposte ICMP di una rete
    "custom" (scanner.targets) raggiungibile solo per instradamento —
    subprocess.run mockato, mai un vero comando `ip` in un test."""

    def setUp(self):
        self._orig_run = scan_engine.subprocess.run

    def tearDown(self):
        scan_engine.subprocess.run = self._orig_run

    def test_parses_dev_from_ip_route_get_output(self):
        class _Result:
            returncode = 0
            stdout = "10.20.0.1 via 192.168.88.1 dev eth0 src 192.168.88.248 uid 1000 \n"
        scan_engine.subprocess.run = lambda *a, **k: _Result()
        self.assertEqual(scan_engine._egress_interface_for("10.20.0.0/24"), "eth0")

    def test_directly_connected_route_without_via(self):
        class _Result:
            returncode = 0
            stdout = "10.20.0.1 dev wlan0 src 10.20.0.5 \n"
        scan_engine.subprocess.run = lambda *a, **k: _Result()
        self.assertEqual(scan_engine._egress_interface_for("10.20.0.0/24"), "wlan0")

    def test_no_route_returns_none(self):
        class _Result:
            returncode = 1
            stdout = ""
        scan_engine.subprocess.run = lambda *a, **k: _Result()
        self.assertIsNone(scan_engine._egress_interface_for("10.20.0.0/24"))

    def test_ip_command_missing_returns_none_instead_of_raising(self):
        def _raise(*a, **k):
            raise FileNotFoundError("ip: command not found")
        scan_engine.subprocess.run = _raise
        self.assertIsNone(scan_engine._egress_interface_for("10.20.0.0/24"))

    def test_invalid_cidr_returns_none(self):
        self.assertIsNone(scan_engine._egress_interface_for("not-a-network"))


class TargetsConfigTestCase(unittest.TestCase):
    """Base per i test che leggono scanner.targets: file di configurazione
    su un percorso temporaneo, mai il vero data/targets.json."""

    def setUp(self):
        self._tmp_dir = tempfile.mkdtemp()
        self._orig_path = config.TARGETS_JSON_PATH
        config.TARGETS_JSON_PATH = str(Path(self._tmp_dir) / "targets.json")

    def tearDown(self):
        config.TARGETS_JSON_PATH = self._orig_path
        shutil.rmtree(self._tmp_dir, ignore_errors=True)


class TestRoutedTargetNetworks(TargetsConfigTestCase):
    def setUp(self):
        super().setUp()
        self._orig_egress = scan_engine._egress_interface_for

    def tearDown(self):
        scan_engine._egress_interface_for = self._orig_egress
        super().tearDown()

    def test_no_custom_targets_returns_empty(self):
        self.assertEqual(scan_engine._routed_target_networks(known_cidrs=set()), [])

    def test_custom_target_already_covered_by_an_interface_is_skipped(self):
        """Se una rete "custom" combacia con una gia' attiva su
        un'interfaccia, e' gia' inclusa da _active_networks() — includerla
        di nuovo qui la scansionerebbe due volte."""
        from scanner import targets
        targets.set_config(True, ["192.168.88.0/24"])
        result = scan_engine._routed_target_networks(known_cidrs={"192.168.88.0/24"})
        self.assertEqual(result, [])

    def test_custom_target_resolved_to_its_egress_interface(self):
        from scanner import targets
        targets.set_config(True, ["10.20.0.0/24"])
        scan_engine._egress_interface_for = lambda cidr: "eth0"
        result = scan_engine._routed_target_networks(known_cidrs=set())
        self.assertEqual(result, [("eth0", "10.20.0.0/24", None)])

    def test_unreachable_custom_target_is_skipped_not_crashed(self):
        from scanner import targets
        targets.set_config(True, ["10.20.0.0/24"])
        scan_engine._egress_interface_for = lambda cidr: None
        result = scan_engine._routed_target_networks(known_cidrs=set())
        self.assertEqual(result, [])


class TestPreviewScanTargets(TargetsConfigTestCase):
    def setUp(self):
        super().setUp()
        self._orig_get_status = scan_engine.network_setup.get_status
        self._orig_egress = scan_engine._egress_interface_for
        scan_engine.network_setup.get_status = lambda: {
            "eth": {"up": True, "iface": "eth0", "addresses": [{"ip": "192.168.88.249", "cidr": "192.168.88.0/24"}]},
            "wifi": {}, "vpn": {},
        }
        scan_engine._egress_interface_for = lambda cidr: "eth0"

    def tearDown(self):
        scan_engine.network_setup.get_status = self._orig_get_status
        scan_engine._egress_interface_for = self._orig_egress
        super().tearDown()

    def test_auto_interfaces_only_by_default(self):
        preview = scan_engine.preview_scan_targets()
        self.assertTrue(preview["auto_interfaces"])
        self.assertEqual(preview["interfaces"], [{"iface": "eth0", "cidr": "192.168.88.0/24"}])
        self.assertEqual(preview["routed"], [])

    def test_disabling_auto_interfaces_drops_them_from_the_preview(self):
        from scanner import targets
        targets.set_config(False, ["10.20.0.0/24"])
        preview = scan_engine.preview_scan_targets()
        self.assertFalse(preview["auto_interfaces"])
        self.assertEqual(preview["interfaces"], [])
        self.assertEqual(preview["routed"], [{"iface": "eth0", "cidr": "10.20.0.0/24"}])

    def test_custom_target_added_alongside_auto_interfaces(self):
        from scanner import targets
        targets.set_config(True, ["10.20.0.0/24"])
        preview = scan_engine.preview_scan_targets()
        self.assertEqual(preview["interfaces"], [{"iface": "eth0", "cidr": "192.168.88.0/24"}])
        self.assertEqual(preview["routed"], [{"iface": "eth0", "cidr": "10.20.0.0/24"}])


class TestExcludedNetworksInTheEngine(TargetsConfigTestCase):
    """L'elenco `excluded` toglie singole reti rilevate dallo scan e dalla anteprima."""

    def setUp(self):
        super().setUp()
        self._orig_active = scan_engine._active_networks
        self._orig_egress = scan_engine._egress_interface_for
        scan_engine._active_networks = lambda: [
            ("eth0", "192.168.88.0/24", "192.168.88.250"),
            ("wlan0", "172.20.10.0/24", "172.20.10.2"),
            ("wg0", "10.0.0.0/24", "10.0.0.3"),
        ]
        scan_engine._egress_interface_for = lambda cidr: "eth0"
        self._orig_running = scan_engine._state["running"]
        scan_engine._state["running"] = False

    def tearDown(self):
        scan_engine._active_networks = self._orig_active
        scan_engine._egress_interface_for = self._orig_egress
        scan_engine._state["running"] = self._orig_running
        super().tearDown()

    def test_everything_is_scanned_by_default(self):
        cidrs = [c for _, c, _ in scan_engine._selected_interface_networks(targets.get_config())]
        self.assertEqual(cidrs, ["192.168.88.0/24", "172.20.10.0/24", "10.0.0.0/24"])

    def test_excluded_networks_are_left_out_and_the_rest_keeps_its_local_ip(self):
        targets.set_config(True, [], ["10.0.0.0/24", "172.20.10.0/24"])
        selected = scan_engine._selected_interface_networks(targets.get_config())
        self.assertEqual(selected, [("eth0", "192.168.88.0/24", "192.168.88.250")])

    def test_a_network_that_appears_later_is_scanned(self):
        targets.set_config(True, [], ["10.0.0.0/24"])
        scan_engine._active_networks = lambda: [("eth0", "192.168.88.0/24", "192.168.88.250"),
                                               ("tailscale0", "100.64.0.0/24", "100.64.0.2")]
        cidrs = [c for _, c, _ in scan_engine._selected_interface_networks(targets.get_config())]
        self.assertEqual(cidrs, ["192.168.88.0/24", "100.64.0.0/24"])

    def test_auto_off_selects_no_detected_network(self):
        targets.set_config(False, [], [])
        self.assertEqual(scan_engine._selected_interface_networks(targets.get_config()), [])

    def test_an_excluded_network_does_not_come_back_as_a_custom_target(self):
        targets.set_config(True, ["10.0.0.0/24"], ["10.0.0.0/24"])
        self.assertEqual(scan_engine._routed_target_networks(known_cidrs=set()), [])

    def test_preview_lists_every_detected_network_with_its_state(self):
        targets.set_config(True, [], ["10.0.0.0/24"])
        preview = scan_engine.preview_scan_targets()
        self.assertEqual(preview["detected"], [
            {"iface": "eth0", "cidr": "192.168.88.0/24", "scanned": True},
            {"iface": "wlan0", "cidr": "172.20.10.0/24", "scanned": True},
            {"iface": "wg0", "cidr": "10.0.0.0/24", "scanned": False},
        ])
        self.assertEqual([n["cidr"] for n in preview["interfaces"]], ["192.168.88.0/24", "172.20.10.0/24"])
        self.assertEqual(preview["excluded"], ["10.0.0.0/24"])

    def test_run_scan_says_so_when_everything_is_unticked(self):
        targets.set_config(True, [], ["192.168.88.0/24", "172.20.10.0/24", "10.0.0.0/24"])
        ok, message = scan_engine.run_scan()
        self.assertFalse(ok)
        self.assertIn("unticked", message)

    def test_run_scan_keeps_the_old_message_when_nothing_is_connected(self):
        scan_engine._active_networks = lambda: []
        targets.set_config(True, [], ["10.0.0.0/24"])
        ok, message = scan_engine.run_scan()
        self.assertFalse(ok)
        self.assertIn("No active network", message)


class TestOrphanOnvifIps(unittest.TestCase):
    """_orphan_onvif_ips e' pura (nessuna rete reale coinvolta): un IP che
    ha risposto al probe ONVIF ma non e' mai stato trovato dall'ARP scan su
    nessuna rete attiva e' "orfano" nel senso di "non confermato dall'ARP",
    non necessariamente "fuori rete" — quella distinzione la fa
    _classify_orphan_ips (vedi sotto)."""

    def test_ip_not_in_known_ips_is_orphan(self):
        onvif_results = {"192.168.1.64": {"xaddrs": ["http://192.168.1.64/onvif"]}}
        known_ips = {"192.168.88.1", "192.168.88.2"}
        self.assertEqual(scan_engine._orphan_onvif_ips(onvif_results, known_ips), ["192.168.1.64"])

    def test_ip_in_known_ips_is_not_orphan(self):
        onvif_results = {"192.168.88.5": {"xaddrs": []}}
        known_ips = {"192.168.88.5"}
        self.assertEqual(scan_engine._orphan_onvif_ips(onvif_results, known_ips), [])

    def test_mixed_orphan_and_known(self):
        onvif_results = {
            "192.168.88.5": {"xaddrs": []},
            "10.0.0.99": {"xaddrs": []},
        }
        known_ips = {"192.168.88.5"}
        self.assertEqual(scan_engine._orphan_onvif_ips(onvif_results, known_ips), ["10.0.0.99"])

    def test_no_onvif_results_no_orphans(self):
        self.assertEqual(scan_engine._orphan_onvif_ips({}, {"192.168.88.1"}), [])


class TestMatchLldpCdpNeighbor(unittest.TestCase):
    """P4 'network topology map': corrobora un device gia' scoperto via
    ARP col vicino LLDP/CDP visto sulla stessa interfaccia, quando i MAC
    coincidono."""

    def test_matching_mac_returns_the_neighbor(self):
        neighbors = [{"protocol": "lldp", "chassis_id": "aa:bb:cc:11:22:33", "system_name": "core-switch"}]
        result = scan_engine._match_lldp_cdp_neighbor("AA:BB:CC:11:22:33", neighbors)
        self.assertEqual(result["system_name"], "core-switch")

    def test_case_insensitive_match(self):
        """LLDP formatta il MAC in minuscolo, il resto del progetto in
        maiuscolo: il confronto non deve dipendere da quale delle due."""
        neighbors = [{"chassis_id": "aa:bb:cc:11:22:33"}]
        self.assertIsNotNone(scan_engine._match_lldp_cdp_neighbor("AA:BB:CC:11:22:33", neighbors))

    def test_no_match_returns_none(self):
        neighbors = [{"chassis_id": "AA:BB:CC:99:99:99"}]
        self.assertIsNone(scan_engine._match_lldp_cdp_neighbor("AA:BB:CC:11:22:33", neighbors))

    def test_no_mac_returns_none(self):
        neighbors = [{"chassis_id": "AA:BB:CC:11:22:33"}]
        self.assertIsNone(scan_engine._match_lldp_cdp_neighbor(None, neighbors))

    def test_empty_neighbor_list_returns_none(self):
        self.assertIsNone(scan_engine._match_lldp_cdp_neighbor("AA:BB:CC:11:22:33", []))

    def test_neighbor_without_chassis_id_does_not_crash(self):
        """Un chassis_id di tipo diverso da MAC (es. subtype "nome
        locale") non deve mai far fallire il confronto."""
        neighbors = [{"chassis_id": "some-local-name"}]
        self.assertIsNone(scan_engine._match_lldp_cdp_neighbor("AA:BB:CC:11:22:33", neighbors))


class TestMatchActiveNetwork(unittest.TestCase):
    def test_ip_inside_active_cidr(self):
        networks = [("eth0", "192.168.1.0/24", "192.168.1.253")]
        self.assertEqual(scan_engine._match_active_network("192.168.1.64", networks), ("eth0", "192.168.1.0/24"))

    def test_ip_outside_all_active_cidrs(self):
        networks = [("eth0", "192.168.88.0/24", "192.168.88.249")]
        self.assertIsNone(scan_engine._match_active_network("192.168.1.64", networks))

    def test_picks_matching_network_among_several(self):
        networks = [
            ("eth0", "192.168.88.0/24", "192.168.88.249"),
            ("wlan0", "192.168.1.0/24", "192.168.1.253"),
        ]
        self.assertEqual(scan_engine._match_active_network("192.168.1.64", networks), ("wlan0", "192.168.1.0/24"))

    def test_no_active_networks(self):
        self.assertIsNone(scan_engine._match_active_network("192.168.1.64", []))

    def test_invalid_ip_returns_none(self):
        networks = [("eth0", "192.168.1.0/24", "192.168.1.253")]
        self.assertIsNone(scan_engine._match_active_network("not-an-ip", networks))


class TestClassifyOrphanIps(unittest.TestCase):
    """Bug reale: una camera "orfana" (vista solo via ONVIF) il cui IP
    ricade comunque in una rete gia' attiva veniva SEMPRE etichettata
    "fuori rete", anche quando l'ARP l'aveva semplicemente mancata in
    quel giro (host lento, pacchetto perso) — visivamente confusa con una
    vera camera fuori rete pur avendo un IP identico alle altre subnet
    scansionate."""

    def test_in_range_ip_goes_to_in_range(self):
        networks = [("eth0", "192.168.1.0/24", "192.168.1.253")]
        in_range, out_of_range = scan_engine._classify_orphan_ips(["192.168.1.64"], networks)
        self.assertEqual(in_range, [("192.168.1.64", "eth0", "192.168.1.0/24")])
        self.assertEqual(out_of_range, [])

    def test_out_of_range_ip_goes_to_out_of_range(self):
        networks = [("eth0", "192.168.88.0/24", "192.168.88.249")]
        in_range, out_of_range = scan_engine._classify_orphan_ips(["192.168.1.64"], networks)
        self.assertEqual(in_range, [])
        self.assertEqual(out_of_range, ["192.168.1.64"])

    def test_mixed_ips_split_correctly(self):
        networks = [("eth0", "192.168.88.0/24", "192.168.88.249")]
        in_range, out_of_range = scan_engine._classify_orphan_ips(
            ["192.168.88.50", "10.0.0.9"], networks,
        )
        self.assertEqual(in_range, [("192.168.88.50", "eth0", "192.168.88.0/24")])
        self.assertEqual(out_of_range, ["10.0.0.9"])

    def test_no_orphans_no_output(self):
        networks = [("eth0", "192.168.1.0/24", "192.168.1.253")]
        self.assertEqual(scan_engine._classify_orphan_ips([], networks), ([], []))


class TestScanHostSnmp(unittest.TestCase):
    """P4 'optional SNMP discovery': provato SOLO su host gia' sospettati
    di essere apparato di rete (is_infra), non su ogni host — evita di
    aggiungere un timeout per host all'intero scan senza un guadagno
    reale sulla stragrande maggioranza dei device (telefoni, PC, IoT)."""

    GATEWAY_IP = "192.168.1.1"

    def setUp(self):
        self._orig = {
            name: getattr(scan_engine, name)
            for name in ("scan_ports", "grab_http_banner", "get_device_info_multi",
                         "resolve_hostname", "snmp_probe")
        }
        scan_engine.scan_ports = lambda ip, ports=None: []
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": None}
        scan_engine.resolve_hostname = lambda ip, timeout=1: None
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}
        patcher = mock.patch.object(scan_engine.switch_fdb, "read_switch", return_value=None)
        self.read_switch = patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        for name, fn in self._orig.items():
            setattr(scan_engine, name, fn)

    def test_mac_table_read_only_from_a_device_that_answered_snmp(self):
        table = {"macs": {"aa:bb:cc:00:00:09": 3}, "ports": {3: "port 3"}}
        self.read_switch.return_value = table
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: {"sysDescr": "switch"}
        device = scan_engine._scan_host(self.GATEWAY_IP, "AA:BB:CC:00:00:01", {}, {}, self.GATEWAY_IP)
        self.read_switch.assert_called_once_with(self.GATEWAY_IP)
        self.assertEqual(device["switch_ports"], table)

    def test_mac_table_not_read_when_snmp_is_silent(self):
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: {}
        device = scan_engine._scan_host(self.GATEWAY_IP, "AA:BB:CC:00:00:01", {}, {}, self.GATEWAY_IP)
        self.read_switch.assert_not_called()
        self.assertIsNone(device["switch_ports"])

    def test_snmp_probed_when_host_is_the_gateway(self):
        calls = []
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: (
            calls.append(ip), {"sysDescr": "Linux router 5.4.0", "sysName": "core-router"}
        )[1]
        device = scan_engine._scan_host(self.GATEWAY_IP, "AA:BB:CC:00:00:01", {}, {}, self.GATEWAY_IP)
        self.assertEqual(calls, [self.GATEWAY_IP])
        self.assertEqual(device["snmp_info"]["sysDescr"], "Linux router 5.4.0")

    def test_snmp_not_probed_on_a_regular_host(self):
        def fail(*a, **k):
            raise AssertionError("snmp_probe non doveva essere chiamata su un host non-infra")
        scan_engine.snmp_probe = fail
        device = scan_engine._scan_host("192.168.1.50", "AA:BB:CC:00:00:02", {}, {}, self.GATEWAY_IP)
        self.assertEqual(device["snmp_info"], {})

    def test_sysdescr_fills_unknown_vendor(self):
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: {"sysDescr": "Cisco IOS Software"}
        device = scan_engine._scan_host(self.GATEWAY_IP, "AA:BB:CC:00:00:01", {}, {}, self.GATEWAY_IP)
        self.assertEqual(device["vendor"], "Cisco IOS Software")
        self.assertEqual(device["vendor_source"], "snmp")

    def test_sysdescr_does_not_override_a_known_vendor(self):
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: {"sysDescr": "Should not be used"}
        device = scan_engine._scan_host("192.168.1.1", "B8:27:EB:00:00:01", {}, {}, self.GATEWAY_IP)
        self.assertEqual(device["vendor"], "Raspberry Pi Foundation")
        self.assertEqual(device["vendor_source"], "oui")

    def test_sysname_fills_missing_hostname(self):
        scan_engine.snmp_probe = lambda ip, community="public", timeout=1.0: {"sysName": "core-switch"}
        device = scan_engine._scan_host(self.GATEWAY_IP, "AA:BB:CC:00:00:01", {}, {}, self.GATEWAY_IP)
        self.assertEqual(device["hostname"], "core-switch")


class TestScanHostModelSource(unittest.TestCase):
    """P3 (dashboard UX "detected vs inferred"): model_source distingue un
    "model" auto-dichiarato dal dispositivo via protocollo strutturato
    (ONVIF/mDNS) da uno assente — la dashboard lo mostra diversamente
    da un vendor/model indovinato da OUI/banner."""

    def setUp(self):
        self._orig = {
            name: getattr(scan_engine, name)
            for name in ("scan_ports", "grab_http_banner", "get_device_info_multi", "resolve_hostname")
        }
        scan_engine.scan_ports = lambda ip, ports=None: []
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": None}
        scan_engine.resolve_hostname = lambda ip, timeout=1: None

    def tearDown(self):
        for name, fn in self._orig.items():
            setattr(scan_engine, name, fn)

    def test_model_source_onvif_when_get_device_information_succeeds(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {"model": "DS-2CD2043G0"}
        onvif_results = {"10.0.0.5": {"xaddrs": ["http://10.0.0.5/onvif"], "types": ""}}
        device = scan_engine._scan_host("10.0.0.5", "AA:BB:CC:00:00:01", onvif_results, {}, None)
        self.assertEqual(device["model"], "DS-2CD2043G0")
        self.assertEqual(device["model_source"], "onvif")

    def test_model_source_mdns_when_onvif_has_no_model(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}
        mdns_results = {"10.0.0.5": {"hostname": "livingroom.local", "model": "AppleTV11,1"}}
        device = scan_engine._scan_host("10.0.0.5", "AA:BB:CC:00:00:01", {}, mdns_results, None)
        self.assertEqual(device["model"], "AppleTV11,1")
        self.assertEqual(device["model_source"], "mdns")

    def test_model_source_none_when_no_model_available_anywhere(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}
        device = scan_engine._scan_host("10.0.0.5", "AA:BB:CC:00:00:01", {}, {}, None)
        self.assertIsNone(device["model"])
        self.assertIsNone(device["model_source"])

    def test_onvif_model_takes_priority_over_mdns(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {"model": "DS-2CD2043G0"}
        onvif_results = {"10.0.0.5": {"xaddrs": ["http://10.0.0.5/onvif"], "types": ""}}
        mdns_results = {"10.0.0.5": {"hostname": "cam.local", "model": "SomeOtherModel"}}
        device = scan_engine._scan_host("10.0.0.5", "AA:BB:CC:00:00:01", onvif_results, mdns_results, None)
        self.assertEqual(device["model"], "DS-2CD2043G0")
        self.assertEqual(device["model_source"], "onvif")


class TestScanHostVendorSource(unittest.TestCase):
    """P4 'richer vendor fingerprint database': vendor_source distingue da
    dove viene il vendor mostrato — oui (default), banner (fallback quando
    l'OUI non lo sa), onvif (self-dichiarato, priorita' massima)."""

    UNKNOWN_OUI_MAC = "AA:BB:CC:00:00:01"  # non nel database OUI minimo locale

    def setUp(self):
        self._orig = {
            name: getattr(scan_engine, name)
            for name in ("scan_ports", "grab_http_banner", "get_device_info_multi", "resolve_hostname")
        }
        scan_engine.resolve_hostname = lambda ip, timeout=1: None
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}

    def tearDown(self):
        for name, fn in self._orig.items():
            setattr(scan_engine, name, fn)

    def test_oui_vendor_used_when_mac_is_known(self):
        scan_engine.scan_ports = lambda ip, ports=None: []
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": None}
        # Prefisso Raspberry Pi Foundation, presente nel database OUI minimo.
        device = scan_engine._scan_host("10.0.0.5", "B8:27:EB:00:00:01", {}, {}, None)
        self.assertEqual(device["vendor"], "Raspberry Pi Foundation")
        self.assertEqual(device["vendor_source"], "oui")

    def test_banner_fallback_when_oui_is_unknown(self):
        scan_engine.scan_ports = lambda ip, ports=None: [{"port": 80, "service": "HTTP"}]
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": "Hikvision - Login"}
        device = scan_engine._scan_host("10.0.0.5", self.UNKNOWN_OUI_MAC, {}, {}, None)
        self.assertEqual(device["vendor"], "Hikvision")
        self.assertEqual(device["vendor_source"], "banner")

    def test_vendor_stays_unknown_when_neither_oui_nor_banner_help(self):
        scan_engine.scan_ports = lambda ip, ports=None: []
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": None}
        device = scan_engine._scan_host("10.0.0.5", self.UNKNOWN_OUI_MAC, {}, {}, None)
        self.assertEqual(device["vendor"], "Unknown")
        self.assertIsNone(device["vendor_source"])

    def test_onvif_manufacturer_overrides_banner_fallback(self):
        scan_engine.scan_ports = lambda ip, ports=None: [{"port": 80, "service": "HTTP"}]
        scan_engine.grab_http_banner = lambda ip, port, use_https=False: {"server": None, "title": "Dahua NVR"}
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {"manufacturer": "Hikvision"}
        onvif_results = {"10.0.0.5": {"xaddrs": ["http://10.0.0.5/onvif"], "types": ""}}
        device = scan_engine._scan_host("10.0.0.5", self.UNKNOWN_OUI_MAC, onvif_results, {}, None)
        self.assertEqual(device["vendor"], "Hikvision")
        self.assertEqual(device["vendor_source"], "onvif")


class TestBuildOrphanOnvifDevice(unittest.TestCase):
    def setUp(self):
        self._orig_get_device_info_multi = scan_engine.get_device_info_multi

    def tearDown(self):
        scan_engine.get_device_info_multi = self._orig_get_device_info_multi

    def test_no_manufacturer_available(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}
        onvif_info = {"xaddrs": ["http://192.168.1.64/onvif/device_service"], "types": "NetworkVideoTransmitter"}
        device = scan_engine._build_orphan_onvif_device("192.168.1.64", onvif_info, "eth0")

        self.assertEqual(device["ip"], "192.168.1.64")
        self.assertIsNone(device["mac"])
        self.assertEqual(device["vendor"], "Unknown")
        self.assertIsNone(device["model"])
        self.assertEqual(device["open_ports"], [])
        self.assertTrue(device["is_camera"])
        self.assertFalse(device["is_nvr"])
        self.assertEqual(device["device_type"], "Camera")
        self.assertTrue(device["network_mismatch"])
        self.assertEqual(device["iface"], "eth0")
        self.assertIsNone(device["network"])
        self.assertEqual(device["onvif_xaddr"], "http://192.168.1.64/onvif/device_service")
        self.assertTrue(device["reasons"])

    def test_manufacturer_and_model_from_get_device_information(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {
            "manufacturer": "Hikvision", "model": "DS-2CD2043G0",
        }
        onvif_info = {"xaddrs": ["http://192.168.1.64/onvif/device_service"], "types": ""}
        device = scan_engine._build_orphan_onvif_device("192.168.1.64", onvif_info, "wlan0")

        self.assertEqual(device["vendor"], "Hikvision")
        self.assertEqual(device["model"], "DS-2CD2043G0")
        self.assertEqual(device["model_source"], "onvif")

    def test_model_source_is_none_when_no_model_available(self):
        scan_engine.get_device_info_multi = lambda xaddrs, timeout=3: {}
        onvif_info = {"xaddrs": ["http://192.168.1.64/onvif/device_service"], "types": ""}
        device = scan_engine._build_orphan_onvif_device("192.168.1.64", onvif_info, "eth0")
        self.assertIsNone(device["model_source"])

    def test_no_xaddrs_skips_device_info_lookup(self):
        def fail(*a, **k):
            raise AssertionError("get_device_info_multi non doveva essere chiamata senza xaddrs")
        scan_engine.get_device_info_multi = fail

        onvif_info = {"xaddrs": [], "types": ""}
        device = scan_engine._build_orphan_onvif_device("192.168.1.64", onvif_info, "eth0")
        self.assertIsNone(device["onvif_xaddr"])
        self.assertEqual(device["vendor"], "Unknown")


if __name__ == "__main__":
    unittest.main()
