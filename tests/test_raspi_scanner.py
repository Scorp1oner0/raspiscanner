"""Test sul comportamento di avvio di raspi-scanner.py (il file entry
point, non un pacchetto: caricato via importlib, stesso approccio gia'
usato manualmente durante lo sviluppo per testare l'app Flask completa)."""
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner import auth, config, monitoring, scan_engine, storage

RASPI_SCANNER_PATH = Path(__file__).resolve().parent.parent / "raspi-scanner.py"


def _load_raspi_scanner_module():
    spec = importlib.util.spec_from_file_location("raspi_scanner_under_test", RASPI_SCANNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestDashboardRefusesHttpFallback(unittest.TestCase):
    """P0 (release blocker): se il certificato TLS non e' disponibile, la
    dashboard non deve MAI avviarsi su HTTP semplice — manderebbe le
    credenziali Basic Auth in chiaro sulla stessa rete che sta
    scansionando. Deve rifiutarsi di partire con un errore chiaro invece
    di un fallback silenzioso."""

    def setUp(self):
        self._tmp_dir = tempfile.mkdtemp()
        self._orig_data_dir = config.DATA_DIR
        self._orig_users_path = config.USERS_JSON_PATH
        self._orig_tls_cert = config.TLS_CERT_PATH
        self._orig_tls_key = config.TLS_KEY_PATH
        config.DATA_DIR = self._tmp_dir
        config.USERS_JSON_PATH = str(Path(self._tmp_dir) / "users.json")
        config.TLS_CERT_PATH = str(Path(self._tmp_dir) / "tls_cert.pem")
        config.TLS_KEY_PATH = str(Path(self._tmp_dir) / "tls_key.pem")
        self.module = _load_raspi_scanner_module()
        # tls e' lo STESSO oggetto modulo di scanner.tls (condiviso, non
        # una copia): sovrascrivere ensure_cert qui lo sovrascrive per
        # tutto il processo finche' non lo si ripristina esplicitamente.
        self._orig_ensure_cert = self.module.tls.ensure_cert

    def tearDown(self):
        self.module.tls.ensure_cert = self._orig_ensure_cert
        config.DATA_DIR = self._orig_data_dir
        config.USERS_JSON_PATH = self._orig_users_path
        config.TLS_CERT_PATH = self._orig_tls_cert
        config.TLS_KEY_PATH = self._orig_tls_key
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def test_exits_instead_of_falling_back_to_http(self):
        self.module.tls.ensure_cert = lambda: (None, None)
        with patch.object(self.module.app, "run") as mock_run, \
                patch.object(self.module, "_ensure_startup") as mock_ensure_startup:
            with self.assertRaises(SystemExit) as ctx:
                self.module.run_dashboard(port=7799)

        self.assertEqual(ctx.exception.code, 1)
        mock_run.assert_not_called()
        mock_ensure_startup.assert_not_called()

    def test_starts_normally_when_cert_available(self):
        """Con il certificato disponibile la dashboard parte, servita da
        _LateTLSServer (non piu' da app.run con ssl_context: quella variante
        esegue la stretta di mano TLS dentro accept() e un client muto
        bloccherebbe l'intero server — vedi test_tls_handshake_dos.py)."""
        self.module.tls.ensure_cert = lambda: ("/fake/cert.pem", "/fake/key.pem")
        loaded = []

        class _FakeCtx:
            def load_cert_chain(self, cert, key):
                loaded.append((cert, key))

        with patch.object(self.module.ssl, "SSLContext", return_value=_FakeCtx()), \
                patch.object(self.module, "_LateTLSServer") as mock_server, \
                patch.object(self.module.app, "run") as mock_run, \
                patch.object(self.module, "_ensure_startup") as mock_ensure_startup:
            self.module.run_dashboard(port=7799)

        mock_ensure_startup.assert_called_once()
        # app.run NON deve piu' essere usato: e' la variante vulnerabile.
        mock_run.assert_not_called()
        self.assertEqual(loaded, [("/fake/cert.pem", "/fake/key.pem")])
        mock_server.assert_called_once()
        args, _ = mock_server.call_args
        self.assertEqual(args[0], "0.0.0.0")
        self.assertEqual(args[1], 7799)
        mock_server.return_value.serve_forever.assert_called_once()


class RaspiScannerAppTestCase(unittest.TestCase):
    """Base per i test che parlano con l'app Flask reale via test_client().
    scanner.auth e' un modulo singleton condiviso: patchare config.DATA_DIR
    prima di caricare raspi-scanner.py (che chiama auth.ensure_default_user()
    a livello di modulo) basta a isolare ogni test dal vero data/users.json."""

    def setUp(self):
        self._tmp_dir = tempfile.mkdtemp()
        self._orig_data_dir = config.DATA_DIR
        self._orig_users_path = config.USERS_JSON_PATH
        self._orig_tls_cert = config.TLS_CERT_PATH
        self._orig_tls_key = config.TLS_KEY_PATH
        self._orig_history_db = config.HISTORY_DB_PATH
        self._orig_webhooks_path = config.WEBHOOKS_JSON_PATH
        self._orig_monitoring_path = config.MONITORING_JSON_PATH
        self._orig_targets_path = config.TARGETS_JSON_PATH
        self._orig_network_mode_path = config.NETWORK_MODE_JSON_PATH
        self._orig_generate = auth.generate_initial_password
        config.DATA_DIR = self._tmp_dir
        config.USERS_JSON_PATH = str(Path(self._tmp_dir) / "users.json")
        config.TLS_CERT_PATH = str(Path(self._tmp_dir) / "tls_cert.pem")
        config.TLS_KEY_PATH = str(Path(self._tmp_dir) / "tls_key.pem")
        # /api/scan/start avvia un vero thread in background (scan_engine
        # non e' mockato in questa base class): se arriva a salvare lo
        # storico o a notificare un webhook, non deve MAI toccare i file
        # reali in data/.
        config.HISTORY_DB_PATH = str(Path(self._tmp_dir) / "history.db")
        config.WEBHOOKS_JSON_PATH = str(Path(self._tmp_dir) / "webhooks.json")
        config.MONITORING_JSON_PATH = str(Path(self._tmp_dir) / "monitoring.json")
        config.TARGETS_JSON_PATH = str(Path(self._tmp_dir) / "targets.json")
        config.NETWORK_MODE_JSON_PATH = str(Path(self._tmp_dir) / "network_mode.json")
        auth.generate_initial_password = lambda: "BootstrapPassw0rd"

        self.module = _load_raspi_scanner_module()
        self.module.app.testing = True
        self.client = self.module.app.test_client()

        # L'utente di bootstrap nasce con must_change_password=True: lo
        # cambiamo subito cosi' i test seguenti non restano bloccati da
        # _PASSWORD_CHANGE_ALWAYS_ALLOWED su endpoint che non c'entrano.
        auth.set_password(auth.DEFAULT_USERNAME, "AdminPassw0rd1")
        auth.add_user("operator1", "OperatorPassw0rd1", role="operator")
        auth.add_user("viewer1", "ViewerPassw0rd1", role="viewer")

        self.admin_auth = (auth.DEFAULT_USERNAME, "AdminPassw0rd1")
        self.operator_auth = ("operator1", "OperatorPassw0rd1")
        self.viewer_auth = ("viewer1", "ViewerPassw0rd1")

    def tearDown(self):
        auth.generate_initial_password = self._orig_generate
        config.DATA_DIR = self._orig_data_dir
        config.USERS_JSON_PATH = self._orig_users_path
        config.TLS_CERT_PATH = self._orig_tls_cert
        config.TLS_KEY_PATH = self._orig_tls_key
        config.HISTORY_DB_PATH = self._orig_history_db
        config.WEBHOOKS_JSON_PATH = self._orig_webhooks_path
        config.MONITORING_JSON_PATH = self._orig_monitoring_path
        config.TARGETS_JSON_PATH = self._orig_targets_path
        config.NETWORK_MODE_JSON_PATH = self._orig_network_mode_path
        shutil.rmtree(self._tmp_dir, ignore_errors=True)


class TestOriginCsrfProtection(RaspiScannerAppTestCase):
    """P1: senza controllo di Origin, un <form method="POST"> ospitato su
    un sito malevolo potrebbe far ripartire uno scan (o peggio) sfruttando
    le credenziali Basic Auth gia' salvate dal browser dell'operatore."""

    def test_mutating_request_with_foreign_origin_is_blocked(self):
        resp = self.client.post(
            "/api/scan/stop", auth=self.operator_auth,
            headers={"Origin": "http://evil.example.com"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["error"], "forbidden_origin")

    def test_mutating_request_with_matching_origin_is_allowed(self):
        resp = self.client.post(
            "/api/scan/stop", auth=self.operator_auth,
            headers={"Origin": "http://localhost"},
        )
        self.assertEqual(resp.status_code, 200)

    def test_mutating_request_without_origin_header_is_allowed(self):
        """Molti client (curl, richieste dirette same-origin di alcuni
        browser) non mandano affatto l'header Origin: non va bloccata una
        richiesta legittima solo perche' non lo manda."""
        resp = self.client.post("/api/scan/stop", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)

    def test_get_request_ignores_origin(self):
        """Il controllo Origin si applica solo ai metodi mutanti: una GET
        con Origin estraneo non deve mai essere bloccata da questo
        meccanismo (non e' un attacco CSRF possibile su una GET idempotente)."""
        resp = self.client.get(
            "/api/network", auth=self.viewer_auth,
            headers={"Origin": "http://evil.example.com"},
        )
        self.assertEqual(resp.status_code, 200)


class TestRoleBasedAccessControl(RaspiScannerAppTestCase):
    def test_viewer_can_read_network_status(self):
        resp = self.client.get("/api/network", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)

    def test_viewer_cannot_start_scan(self):
        resp = self.client.post("/api/scan/start", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["error"], "forbidden")

    def test_operator_can_start_scan(self):
        resp = self.client.post("/api/scan/start", auth=self.operator_auth)
        self.assertNotEqual(resp.status_code, 403)

    def test_operator_cannot_start_hotspot(self):
        """L'hotspot apre un nuovo punto di accesso non autenticato:
        trattato come admin-only, non basta il ruolo operator."""
        resp = self.client.post(
            "/api/hotspot/start", auth=self.operator_auth,
            json={"ssid": "test", "password": "password123"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_viewer_cannot_list_users(self):
        resp = self.client.get("/api/settings/users", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_viewer_cannot_read_report(self):
        """Su richiesta esplicita dell'utente, un viewer vede SOLO
        Devices/Cameras: report/history/topology (dati "di analisi", non
        l'inventario live) richiedono almeno operator."""
        resp = self.client.get("/api/report", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_operator_can_read_report(self):
        resp = self.client.get("/api/report", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)

    def test_admin_can_list_users_with_roles(self):
        resp = self.client.get("/api/settings/users", auth=self.admin_auth)
        self.assertEqual(resp.status_code, 200)
        by_name = {u["username"]: u["role"] for u in resp.get_json()["users"]}
        self.assertEqual(by_name["operator1"], "operator")

    def test_operator_cannot_add_user(self):
        resp = self.client.post(
            "/api/settings/users", auth=self.operator_auth,
            json={"username": "nuovo", "password": "password123"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_admin_can_add_user_with_role(self):
        resp = self.client.post(
            "/api/settings/users", auth=self.admin_auth,
            json={"username": "nuovo", "password": "password123", "role": "operator"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(auth.get_role("nuovo"), "operator")

    def test_operator_cannot_delete_user(self):
        resp = self.client.delete("/api/settings/users/viewer1", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 403)


class TestSettingsMeIncludesRole(RaspiScannerAppTestCase):
    def test_returns_own_role(self):
        resp = self.client.get("/api/settings/me", auth=self.operator_auth)
        self.assertEqual(resp.get_json()["role"], "operator")


class TestPasswordChangeSelfOrAdmin(RaspiScannerAppTestCase):
    """Ogni utente puo' sempre cambiare la PROPRIA password; cambiare
    quella di un altro utente richiede il ruolo admin."""

    def test_user_can_change_own_password(self):
        resp = self.client.post(
            "/api/settings/users/password", auth=self.viewer_auth,
            json={"username": "viewer1", "password": "NuovaPassword123"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(auth.verify("viewer1", "NuovaPassword123"))

    def test_non_admin_cannot_change_others_password(self):
        resp = self.client.post(
            "/api/settings/users/password", auth=self.viewer_auth,
            json={"username": "operator1", "password": "NuovaPassword123"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(auth.verify("operator1", "NuovaPassword123"))

    def test_admin_can_change_others_password(self):
        resp = self.client.post(
            "/api/settings/users/password", auth=self.admin_auth,
            json={"username": "operator1", "password": "NuovaPassword123"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(auth.verify("operator1", "NuovaPassword123"))


class TestExportStructuredJson(RaspiScannerAppTestCase):
    """P4 'structured JSON export': l'export JSON e' un envelope con
    metadati (quando lo scan e' stato raccolto, quanti device, che tipo di
    export), non piu' un array nudo — un consumatore esterno non deve
    dedurre il timing da un header HTTP o da un mtime del file scaricato."""

    _FAKE_DEVICE = {
        "ip": "192.168.1.21", "mac": "AA:BB:CC:11:22:33", "vendor": "Hikvision",
        "model": "DS-2CD2043G0", "hostname": None, "device_type": "Camera",
        "is_camera": True, "open_ports": [{"port": 554, "service": "RTSP"}],
        "rtsp_url": "rtsp://192.168.1.21:554/", "admin_url": None,
    }

    def setUp(self):
        super().setUp()
        self._orig_state = dict(scan_engine._state)
        scan_engine._state.update(
            devices={"192.168.1.21": dict(self._FAKE_DEVICE)},
            started_at=1000.0, finished_at=1090.0,
        )

    def tearDown(self):
        scan_engine._state.clear()
        scan_engine._state.update(self._orig_state)
        super().tearDown()

    def test_json_export_envelope_shape(self):
        resp = self.client.get("/api/export?type=all&format=json", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertEqual(payload["type"], "all")
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["scan_started_at"], 1000.0)
        self.assertEqual(payload["scan_finished_at"], 1090.0)
        self.assertIn("exported_at", payload)
        self.assertEqual(payload["devices"][0]["ip"], "192.168.1.21")

    def test_json_export_cameras_only(self):
        resp = self.client.get("/api/export?type=cameras&format=json", auth=self.viewer_auth)
        payload = resp.get_json()
        self.assertEqual(payload["type"], "cameras")
        self.assertEqual(payload["count"], 1)

    def test_csv_export_unaffected_by_envelope_change(self):
        resp = self.client.get("/api/export?type=all&format=csv", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/csv", resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn("192.168.1.21", body)
        self.assertIn("Hikvision", body)


class TestHistoryRoutes(RaspiScannerAppTestCase):
    """P4 'comparative reports' / 'local asset database' / 'historical
    dashboard': le route leggono da scanner.storage, gia' testato a
    fondo in isolamento in tests/test_storage.py — qui interessano solo
    ruoli richiesti e forma della risposta HTTP.

    Ruolo minimo "operator", non "viewer": su richiesta esplicita
    dell'utente, un viewer vede SOLO Devices/Cameras — history/report/
    topology (dati "di analisi", non l'inventario live) richiedono almeno
    operator."""

    def setUp(self):
        super().setUp()
        from scanner import storage
        self.storage = storage
        device_v1 = {"ip": "192.168.1.21", "mac": "AA:BB:CC:11:22:33", "vendor": "Hikvision",
                     "model": None, "device_type": "Camera", "is_camera": True, "is_nvr": False,
                     "network": "192.168.1.0/24", "open_ports": []}
        self.scan_id_1 = storage.save_scan([device_v1], 1000.0, 1010.0)
        device_v2 = dict(device_v1, open_ports=[{"port": 554, "service": "RTSP"}])
        self.scan_id_2 = storage.save_scan([device_v2], 2000.0, 2010.0)

    def test_viewer_cannot_read_history(self):
        for path in ("/api/history/scans", f"/api/history/scans/{self.scan_id_1}/devices",
                      f"/api/history/compare?old={self.scan_id_1}&new={self.scan_id_2}",
                      "/api/history/assets"):
            resp = self.client.get(path, auth=self.viewer_auth)
            self.assertEqual(resp.status_code, 403, path)

    def test_list_scans(self):
        resp = self.client.get("/api/history/scans", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        scans = resp.get_json()["scans"]
        self.assertEqual([s["id"] for s in scans], [self.scan_id_2, self.scan_id_1])

    def test_scan_devices(self):
        resp = self.client.get(f"/api/history/scans/{self.scan_id_1}/devices", auth=self.operator_auth)
        devices = resp.get_json()["devices"]
        self.assertEqual(devices[0]["ip"], "192.168.1.21")

    def test_compare_requires_both_ids(self):
        resp = self.client.get("/api/history/compare?old=1", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 400)

    def test_compare_detects_open_port_change(self):
        resp = self.client.get(
            f"/api/history/compare?old={self.scan_id_1}&new={self.scan_id_2}", auth=self.operator_auth,
        )
        diff = resp.get_json()
        self.assertEqual(len(diff["changed"]), 1)
        self.assertIn("open_ports", diff["changed"][0]["fields"])

    def test_list_assets(self):
        resp = self.client.get("/api/history/assets", auth=self.operator_auth)
        assets = resp.get_json()["assets"]
        self.assertEqual(assets[0]["mac"], "AA:BB:CC:11:22:33")
        self.assertEqual(assets[0]["times_seen"], 2)


class TestTopologyRoute(RaspiScannerAppTestCase):
    """P4 'network topology map': la route legge scan_engine.get_state()
    direttamente, gia' testato a fondo in test_scan_engine.py e
    test_integration_scan_report.py — qui interessa solo che risponda con
    la forma attesa. Ruolo minimo "operator" (vedi TestHistoryRoutes)."""

    def setUp(self):
        super().setUp()
        from scanner import scan_engine
        self._orig_topology = scan_engine._state.get("topology")
        # scan_engine._state e' un singleton di modulo condiviso con TUTTI
        # gli altri file di test nello stesso processo pytest: un test che
        # gira prima di questo (in un altro file) puo' aver lasciato
        # topology popolata. Reset esplicito qui, non ci si affida alla
        # pulizia altrui.
        scan_engine._state["topology"] = {}
        self.scan_engine = scan_engine

    def tearDown(self):
        self.scan_engine._state["topology"] = self._orig_topology
        super().tearDown()

    def test_viewer_cannot_read_topology(self):
        resp = self.client.get("/api/topology", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_empty_before_any_scan(self):
        resp = self.client.get("/api/topology", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {})

    def test_operator_can_read_topology(self):
        resp = self.client.get("/api/topology", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)

    def test_viewer_cannot_read_topology_map(self):
        resp = self.client.get("/api/topology/map", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_operator_reads_topology_map(self):
        resp = self.client.get("/api/topology/map", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(set(data), {"networks", "devices", "links", "uplink", "limits"})


class TestWebhookSettings(RaspiScannerAppTestCase):
    def test_viewer_cannot_read_webhook_config(self):
        resp = self.client.get("/api/settings/webhook", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_admin_can_get_and_set_webhook_config(self):
        resp = self.client.get("/api/settings/webhook", auth=self.admin_auth)
        self.assertEqual(resp.get_json(), {"url": None, "enabled": False})

        resp = self.client.post(
            "/api/settings/webhook", auth=self.admin_auth,
            json={"url": "https://example.com/hook", "enabled": True},
        )
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get("/api/settings/webhook", auth=self.admin_auth)
        self.assertEqual(resp.get_json(), {"url": "https://example.com/hook", "enabled": True})

    def test_operator_cannot_set_webhook_config(self):
        resp = self.client.post(
            "/api/settings/webhook", auth=self.operator_auth,
            json={"url": "https://example.com/hook", "enabled": True},
        )
        self.assertEqual(resp.status_code, 403)

    def test_invalid_scheme_rejected(self):
        resp = self.client.post(
            "/api/settings/webhook", auth=self.admin_auth,
            json={"url": "file:///etc/passwd", "enabled": True},
        )
        self.assertEqual(resp.status_code, 400)


class TestMonitoringSettings(RaspiScannerAppTestCase):
    def test_viewer_cannot_read_monitoring_config(self):
        resp = self.client.get("/api/settings/monitoring", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_admin_can_get_and_set_monitoring_config(self):
        resp = self.client.get("/api/settings/monitoring", auth=self.admin_auth)
        self.assertEqual(resp.get_json(), {"enabled": False, "interval_minutes": monitoring.DEFAULT_INTERVAL_MINUTES})

        resp = self.client.post(
            "/api/settings/monitoring", auth=self.admin_auth,
            json={"enabled": True, "interval_minutes": 30},
        )
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get("/api/settings/monitoring", auth=self.admin_auth)
        self.assertEqual(resp.get_json(), {"enabled": True, "interval_minutes": 30})

    def test_operator_cannot_set_monitoring_config(self):
        resp = self.client.post(
            "/api/settings/monitoring", auth=self.operator_auth,
            json={"enabled": True, "interval_minutes": 30},
        )
        self.assertEqual(resp.status_code, 403)

    def test_interval_below_minimum_rejected(self):
        resp = self.client.post(
            "/api/settings/monitoring", auth=self.admin_auth,
            json={"enabled": True, "interval_minutes": 1},
        )
        self.assertEqual(resp.status_code, 400)


class TestNoDhcpModeApi(RaspiScannerAppTestCase):
    def test_default_is_presets_and_every_user_can_read_it(self):
        resp = self.client.get("/api/network/mode", auth=self.viewer_auth)
        self.assertEqual(resp.get_json(), {"no_dhcp_mode": "presets", "modes": ["presets", "with-ip", "without-ip"]})

    def test_operator_sets_the_mode_and_it_is_read_back(self):
        resp = self.client.post("/api/network/mode", auth=self.operator_auth, json={"no_dhcp_mode": "without-ip"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()["ok"])
        self.assertEqual(self.client.get("/api/network/mode", auth=self.viewer_auth).get_json()["no_dhcp_mode"],
                         "without-ip")

    def test_unknown_mode_is_a_400(self):
        resp = self.client.post("/api/network/mode", auth=self.operator_auth, json={"no_dhcp_mode": "guess"})
        self.assertEqual(resp.status_code, 400)

    def test_viewer_cannot_change_it(self):
        resp = self.client.post("/api/network/mode", auth=self.viewer_auth, json={"no_dhcp_mode": "with-ip"})
        self.assertEqual(resp.status_code, 403)


class TestScanTargetsSettings(RaspiScannerAppTestCase):
    """Scan targets (P4): a differenza di webhook/monitoring, ruolo minimo
    "operator" non "admin" — chi puo' avviare uno scan (/api/scan/start,
    gia' operator) puo' anche decidere cosa scansiona."""

    def test_viewer_cannot_read_targets_config(self):
        resp = self.client.get("/api/settings/targets", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)

    def test_operator_can_get_and_set_targets_config(self):
        resp = self.client.get("/api/settings/targets", auth=self.operator_auth)
        self.assertEqual(resp.get_json(), {"auto_interfaces": True, "custom": [], "excluded": []})

        resp = self.client.post(
            "/api/settings/targets", auth=self.operator_auth,
            json={"auto_interfaces": False, "custom": ["192.168.20.0/24"]},
        )
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get("/api/settings/targets", auth=self.operator_auth)
        self.assertEqual(resp.get_json(), {"auto_interfaces": False, "custom": ["192.168.20.0/24"], "excluded": []})

    def test_excluded_networks_roundtrip_and_survive_a_save_without_them(self):
        resp = self.client.post("/api/settings/targets", auth=self.operator_auth,
                                json={"auto_interfaces": True, "custom": [], "excluded": ["10.0.0.0/24"]})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self.client.get("/api/settings/targets", auth=self.operator_auth).get_json()["excluded"],
                         ["10.0.0.0/24"])
        self.client.post("/api/settings/targets", auth=self.operator_auth,
                         json={"auto_interfaces": True, "custom": []})
        self.assertEqual(self.client.get("/api/settings/targets", auth=self.operator_auth).get_json()["excluded"],
                         ["10.0.0.0/24"])

    def test_invalid_excluded_network_rejected(self):
        resp = self.client.post("/api/settings/targets", auth=self.operator_auth,
                                json={"auto_interfaces": True, "custom": [], "excluded": ["nope"]})
        self.assertEqual(resp.status_code, 400)

    def test_viewer_cannot_change_excluded_networks(self):
        resp = self.client.post("/api/settings/targets", auth=self.viewer_auth,
                                json={"auto_interfaces": True, "custom": [], "excluded": ["10.0.0.0/24"]})
        self.assertEqual(resp.status_code, 403)

    def test_preview_includes_detected_and_excluded(self):
        resp = self.client.get("/api/scan/targets", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("detected", data)
        self.assertIn("excluded", data)

    def test_invalid_custom_network_rejected(self):
        resp = self.client.post(
            "/api/settings/targets", auth=self.operator_auth,
            json={"auto_interfaces": True, "custom": ["not-a-network"]},
        )
        self.assertEqual(resp.status_code, 400)

    def test_viewer_cannot_preview_scan_targets(self):
        """La preview (/api/scan/targets) e' un endpoint DIVERSO dalla
        configurazione: sola lettura, stesso ruolo minimo di /api/network
        (viewer) — mostra cosa scansionerebbe il prossimo scan, non
        permette di cambiarlo."""
        resp = self.client.get("/api/scan/targets", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)

    def test_preview_reflects_saved_config(self):
        self.client.post(
            "/api/settings/targets", auth=self.operator_auth,
            json={"auto_interfaces": False, "custom": []},
        )
        resp = self.client.get("/api/scan/targets", auth=self.viewer_auth)
        data = resp.get_json()
        self.assertFalse(data["auto_interfaces"])
        self.assertEqual(data["interfaces"], [])
        self.assertEqual(data["routed"], [])


class TestAuditReportRoute(RaspiScannerAppTestCase):
    """Audit mode (P4): report da uno scan SALVATO (non lo stato live di
    /api/report), con la sezione "changes since previous scan" calcolata
    automaticamente rispetto al giro precedente. Ruolo minimo "operator"
    (vedi TestHistoryRoutes)."""

    def setUp(self):
        super().setUp()
        device_v1 = {"ip": "192.168.1.21", "mac": "AA:BB:CC:11:22:33", "vendor": "Hikvision",
                     "model": None, "device_type": "Camera", "is_camera": True, "is_nvr": False,
                     "network": "192.168.1.0/24", "open_ports": []}
        self.scan_id_1 = storage.save_scan([device_v1], 1000.0, 1010.0)
        device_v2 = dict(device_v1, ip="192.168.1.30", mac="AA:BB:CC:99:88:77")
        self.scan_id_2 = storage.save_scan([device_v1, device_v2], 2000.0, 2010.0)

    def test_no_saved_scans_returns_404(self):
        """Un DB vuoto (nessuno scan mai salvato) e nessuno scan_id
        esplicito: non c'e' nulla da mostrare, 404 con un messaggio
        chiaro invece di un report vuoto o un errore 500."""
        storage.get_scan_meta(self.scan_id_1)  # sanity: il fixture esiste
        import sqlite3
        with sqlite3.connect(config.HISTORY_DB_PATH) as conn:
            conn.execute("DELETE FROM scans")
            conn.execute("DELETE FROM scan_devices")
        resp = self.client.get("/api/audit/report", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 404)

    def test_defaults_to_latest_scan(self):
        resp = self.client.get("/api/audit/report", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["scan_id"], self.scan_id_2)
        self.assertEqual(data["compared_to_scan_id"], self.scan_id_1)
        self.assertIn("CHANGES SINCE PREVIOUS SCAN", data["text"])
        self.assertIn("192.168.1.30", data["text"])

    def test_explicit_scan_id_with_no_previous_scan(self):
        resp = self.client.get(f"/api/audit/report?scan_id={self.scan_id_1}", auth=self.operator_auth)
        data = resp.get_json()
        self.assertIsNone(data["compared_to_scan_id"])
        self.assertNotIn("CHANGES SINCE PREVIOUS SCAN", data["text"])

    def test_unknown_scan_id_returns_404(self):
        resp = self.client.get("/api/audit/report?scan_id=999999", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 404)

    def test_operator_can_read_audit_report(self):
        resp = self.client.get("/api/audit/report", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)

    def test_viewer_cannot_read_audit_report(self):
        resp = self.client.get("/api/audit/report", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()


class TestPortProfileAndDeepScanApi(RaspiScannerAppTestCase):
    def test_profiles_are_readable_by_a_viewer(self):
        resp = self.client.get("/api/scan/profiles", auth=self.viewer_auth)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["common"]["ports"], len(config.PORTS_OF_INTEREST))
        self.assertGreater(data["extended"]["ports"], data["common"]["ports"])

    def test_unknown_port_profile_is_a_bad_request(self):
        resp = self.client.post("/api/scan/start", auth=self.operator_auth, json={"port_profile": "everything"})
        self.assertEqual(resp.status_code, 400)

    def test_scan_start_passes_the_chosen_profile(self):
        with patch.object(scan_engine, "run_scan", return_value=(True, "Scan started")) as run_scan:
            resp = self.client.post("/api/scan/start", auth=self.operator_auth, json={"port_profile": "extended"})
        self.assertEqual(resp.status_code, 200)
        run_scan.assert_called_once_with(port_profile="extended")

    def test_scan_start_without_body_uses_common_ports(self):
        with patch.object(scan_engine, "run_scan", return_value=(True, "Scan started")) as run_scan:
            self.client.post("/api/scan/start", auth=self.operator_auth)
        run_scan.assert_called_once_with(port_profile="common")

    def test_viewer_cannot_start_or_read_a_deep_scan(self):
        resp = self.client.post("/api/devices/deep-scan", auth=self.viewer_auth, json={"ip": "192.168.1.10"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self.client.get("/api/devices/deep-scan", auth=self.viewer_auth).status_code, 403)
        self.assertEqual(self.client.post("/api/devices/deep-scan/stop", auth=self.viewer_auth).status_code, 403)

    def test_deep_scan_needs_an_ip(self):
        resp = self.client.post("/api/devices/deep-scan", auth=self.operator_auth, json={})
        self.assertEqual(resp.status_code, 400)

    def test_deep_scan_refuses_a_device_not_found_by_the_scan(self):
        resp = self.client.post("/api/devices/deep-scan", auth=self.operator_auth,
                                json={"ip": "203.0.113.7", "ports": "1-100"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("not among the devices", resp.get_json()["message"])

    def test_operator_can_read_deep_scan_state(self):
        resp = self.client.get("/api/devices/deep-scan", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("running", resp.get_json())


class TestReportDownloads(RaspiScannerAppTestCase):
    """Il report si scarica come PDF o TXT dalla stessa rotta del report a
    video, con ?format=. Senza format resta il JSON di sempre."""

    DEVICES = [{
        "ip": "192.168.1.10", "mac": "AA:BB:CC:00:00:01", "vendor": "Hikvision", "model": None,
        "open_ports": [{"port": 23, "service": "Telnet"}], "http_banners": {},
        "is_camera": True, "is_nvr": False, "is_network_infra": False, "device_type": "Camera",
        "network": "192.168.1.0/24", "iface": "eth0",
    }]

    def setUp(self):
        super().setUp()
        self._orig_state = {k: scan_engine._state[k] for k in ("devices", "started_at", "finished_at", "running", "topology")}
        scan_engine._state.update(devices={d["ip"]: dict(d) for d in self.DEVICES},
                                  started_at=1_700_000_000, finished_at=1_700_000_030, running=False)

    def tearDown(self):
        scan_engine._state.update(self._orig_state)
        super().tearDown()

    def test_pdf_download(self):
        resp = self.client.get("/api/report?format=pdf", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/pdf")
        self.assertTrue(resp.data.startswith(b"%PDF-"))
        self.assertRegex(resp.headers["Content-Disposition"],
                         r'^attachment; filename="raspiscanner-report-\d{4}-\d{2}-\d{2}-\d{4}\.pdf"$')
        self.assertEqual(resp.headers["Cache-Control"], "no-store")

    def test_current_pdf_ends_with_the_network_map(self):
        scan_engine._state["topology"] = {"eth0": {"cidr": "192.168.1.0/24", "gateway": "192.168.1.1", "neighbors": []}}
        with patch.object(scan_engine, "get_local_ips", return_value=set()):
            pdf_bytes = self.client.get("/api/report?format=pdf", auth=self.operator_auth).data
        text = self._pdf_text(pdf_bytes)
        self.assertIn("NETWORK MAP", text)
        self.assertIn("192.168.1.10", text.split("NETWORK MAP")[1])

    def test_current_pdf_without_topology_has_no_map(self):
        scan_engine._state["topology"] = {}
        pdf_bytes = self.client.get("/api/report?format=pdf", auth=self.operator_auth).data
        self.assertNotIn("NETWORK MAP", self._pdf_text(pdf_bytes))

    def test_txt_download_matches_the_screen_report(self):
        shown = self.client.get("/api/report", auth=self.operator_auth).get_json()["text"]
        resp = self.client.get("/api/report?format=txt", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/plain")
        # la codifica una volta sola: Flask la aggiunge da se' ai tipi text/*
        self.assertEqual(resp.headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertIn('.txt"', resp.headers["Content-Disposition"])
        self.assertEqual(resp.data.decode("utf-8").strip(), shown.strip())

    def test_default_is_still_json(self):
        resp = self.client.get("/api/report", auth=self.operator_auth)
        self.assertEqual(resp.mimetype, "application/json")
        self.assertIn("NETWORK ASSESSMENT", resp.get_json()["text"])

    def test_viewer_cannot_download(self):
        self.assertEqual(self.client.get("/api/report?format=pdf", auth=self.viewer_auth).status_code, 403)

    def test_unknown_format_is_a_bad_request(self):
        self.assertEqual(self.client.get("/api/report?format=docx", auth=self.operator_auth).status_code, 400)

    def test_no_data_is_a_404_not_an_empty_file(self):
        scan_engine._state["devices"] = {}
        for fmt in ("pdf", "txt"):
            resp = self.client.get(f"/api/report?format={fmt}", auth=self.operator_auth)
            self.assertEqual(resp.status_code, 404)
            self.assertEqual(resp.get_json()["error"], "no_data")

    def test_partial_snapshot_while_scanning(self):
        scan_engine._state["running"] = True
        txt = self.client.get("/api/report?format=txt", auth=self.operator_auth).data.decode("utf-8")
        self.assertIn("partial snapshot", txt)
        pdf_bytes = self.client.get("/api/report?format=pdf", auth=self.operator_auth).data
        import re
        import zlib
        text = " ".join(zlib.decompress(s).decode("latin-1")
                        for s in re.findall(rb"stream\n(.*?)\nendstream", pdf_bytes, re.S))
        self.assertIn("Partial snapshot", text)

    def test_audit_report_pdf_from_a_saved_scan(self):
        scan_id = storage.save_scan(list(scan_engine._state["devices"].values()), 1_700_000_000, 1_700_000_030)
        resp = self.client.get(f"/api/audit/report?scan_id={scan_id}&format=pdf", auth=self.operator_auth)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/pdf")
        self.assertIn(f"raspiscanner-audit-scan{scan_id}-", resp.headers["Content-Disposition"])
        self.assertIn(f"Audit report - scan #{scan_id}", self._pdf_text(resp.data))
        self.assertIn(f"/Title (RaspiScanner - Audit report - scan #{scan_id})".encode(), resp.data)

    def test_audit_report_pdf_draws_the_map_saved_with_the_scan(self):
        saved = {"networks": [{"iface": "eth0", "cidr": "192.168.88.0/24", "gateway": "192.168.88.2", "kind": "ethernet"}],
                 "devices": [{"ip": "192.168.88.2", "label": "Pi-hole", "vendor": None, "device_type": "Generic",
                              "mac": None, "iface": "eth0", "network": "192.168.88.0/24", "is_gateway": True,
                              "is_self": False, "is_camera": False, "is_bridge": False}],
                 "links": []}
        scan_id = storage.save_scan(list(scan_engine._state["devices"].values()), 1_700_000_000, 1_700_000_030,
                                    netmap_data=saved)
        text = self._pdf_text(self.client.get(f"/api/audit/report?scan_id={scan_id}&format=pdf",
                                              auth=self.operator_auth).data)
        self.assertIn("NETWORK MAP", text)
        self.assertIn("Pi-hole", text.split("NETWORK MAP")[1])

    def test_audit_report_pdf_of_a_scan_without_a_map_has_no_map_section(self):
        scan_id = storage.save_scan(list(scan_engine._state["devices"].values()), 1_700_000_000, 1_700_000_030)
        text = self._pdf_text(self.client.get(f"/api/audit/report?scan_id={scan_id}&format=pdf",
                                              auth=self.operator_auth).data)
        self.assertNotIn("NETWORK MAP", text)

    @staticmethod
    def _pdf_text(blob):
        import re
        import zlib
        return " ".join(zlib.decompress(s).decode("latin-1")
                        for s in re.findall(rb"stream\n(.*?)\nendstream", blob, re.S))

    def test_live_report_pdf_keeps_the_assessment_title(self):
        resp = self.client.get("/api/report?format=pdf", auth=self.operator_auth)
        text = self._pdf_text(resp.data)
        self.assertIn("Network assessment report", text)
        self.assertNotIn("Audit report", text)

    def test_audit_report_unknown_scan_is_404_in_every_format(self):
        for fmt in ("json", "pdf"):
            resp = self.client.get(f"/api/audit/report?scan_id=9999&format={fmt}", auth=self.operator_auth)
            self.assertEqual(resp.status_code, 404)

    def test_audit_report_default_is_still_json(self):
        scan_id = storage.save_scan(list(scan_engine._state["devices"].values()), 1, 2)
        resp = self.client.get(f"/api/audit/report?scan_id={scan_id}", auth=self.operator_auth)
        self.assertEqual(resp.mimetype, "application/json")
        self.assertEqual(resp.get_json()["scan_id"], scan_id)
