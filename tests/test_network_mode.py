import shutil
import tempfile
import unittest
from pathlib import Path

from scanner import config
from scanner.network import mode


class TestNetworkMode(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._orig = (config.NETWORK_MODE_JSON_PATH, config.DATA_DIR)
        config.DATA_DIR = self._tmp
        config.NETWORK_MODE_JSON_PATH = str(Path(self._tmp) / "network_mode.json")

    def tearDown(self):
        config.NETWORK_MODE_JSON_PATH, config.DATA_DIR = self._orig
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_default_is_the_previous_behaviour(self):
        self.assertEqual(mode.get_mode(), "presets")

    def test_each_mode_is_saved_and_read_back(self):
        for value in mode.MODES:
            ok, _ = mode.set_mode(value)
            self.assertTrue(ok)
            self.assertEqual(mode.get_mode(), value)

    def test_unknown_mode_is_refused_and_leaves_the_current_one(self):
        mode.set_mode("with-ip")
        ok, message = mode.set_mode("guess")
        self.assertFalse(ok)
        self.assertIn("presets", message)
        self.assertEqual(mode.get_mode(), "with-ip")

    def test_corrupt_file_falls_back_to_the_default(self):
        Path(config.NETWORK_MODE_JSON_PATH).write_text("{not json")
        self.assertEqual(mode.get_mode(), "presets")
        Path(config.NETWORK_MODE_JSON_PATH).write_text('{"no_dhcp_mode": "nonsense"}')
        self.assertEqual(mode.get_mode(), "presets")


if __name__ == "__main__":
    unittest.main()
