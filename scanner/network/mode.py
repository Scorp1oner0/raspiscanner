"""Cosa fare su un cavo senza DHCP, scelto dall'operatore:

- `presets`: prova alcune sottoreti private comuni (il comportamento di
  sempre, con un indirizzo candidato controllato via ARP).
- `with-ip`: ascolta prima senza inviare nulla, poi prende un indirizzo libero
  nella rete che ha sentito, dopo averlo verificato.
- `without-ip`: ascolta e censisce i dispositivi senza prendere nessun
  indirizzo (solo MAC e produttore: porte e banner richiedono un IP).
"""
import json
import logging
import os

from .. import config

log = logging.getLogger("raspiscanner.network.mode")

MODES = ("presets", "with-ip", "without-ip")
DEFAULT_MODE = "presets"


def get_mode():
    try:
        with open(config.NETWORK_MODE_JSON_PATH, encoding="utf-8") as fh:
            mode = json.load(fh).get("no_dhcp_mode")
    except FileNotFoundError:
        return DEFAULT_MODE
    except (OSError, ValueError, AttributeError):
        log.exception("reading the network mode failed")
        return DEFAULT_MODE
    return mode if mode in MODES else DEFAULT_MODE


def set_mode(mode):
    if mode not in MODES:
        return False, f"Mode must be one of: {', '.join(MODES)}"
    os.makedirs(config.DATA_DIR, exist_ok=True)
    tmp_path = config.NETWORK_MODE_JSON_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump({"no_dhcp_mode": mode}, fh)
    os.replace(tmp_path, config.NETWORK_MODE_JSON_PATH)
    log.info("no-DHCP mode set to %s", mode)
    return True, f"Mode set to {mode}"
