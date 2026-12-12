"""Orchestrazione dello scan completo: discovery ARP su tutte le subnet
attive (eth + wifi), probe ONVIF, port scan e classificazione (camera,
NVR/DVR, apparato di rete) per host. Mantiene uno stato condiviso in
memoria che la dashboard interroga via polling HTTP (niente websocket/CDN
esterni: deve funzionare anche su reti isolate senza accesso a internet).
"""
import ipaddress
import logging
import subprocess
import threading
import time

from . import config, netmap, platform_net, storage, targets, vendor, webhooks
from .cameras.classify import classify_camera, guess_admin_url, guess_rtsp_url, guess_vendor_from_banner
from .cameras.onvif import get_device_info_multi, onvif_probe
from .discovery import (
    arp_scan, dhcp_probe, icmp_scan, ipv6_discovery, lldp_cdp_probe, mdns_probe, resolve_hostname, snmp_probe,
    switch_fdb, trace_uplink, wifi_link,
)
from .fingerprint import grab_http_banner, scan_ports, web_banner
from .hosts import classify_host
from .network import setup as network_setup
from .network.infra import classify_network_device, get_default_gateway
from .nvr.classify import classify_nvr

log = logging.getLogger("raspiscanner.scan_engine")

_lock = threading.Lock()
_state = {
    "running": False,
    "progress": 0,
    "total": 0,
    "current_ip": None,
    "started_at": None,
    "finished_at": None,
    "error": None,
    "port_profile": "common",
    "devices": {},  # ip -> dettagli
    # P4 "network topology map": adiacenza a un salto, non un grafo
    # multi-hop (richiederebbe interrogare switch remoti via SNMP walk
    # con credenziali che non abbiamo — fuori scope per un tool non
    # intrusivo). {iface: {"cidr":.., "gateway":.., "neighbors": [...]}}
    "topology": {},
    # Percorso dallo scanner verso Internet (scanner.discovery.uplink): i
    # salti fino al primo indirizzo pubblico, o None se la sonda e' spenta.
    "uplink": None,
}
_stop_flag = threading.Event()


def get_state():
    with _lock:
        snap = dict(_state)
        snap["devices"] = list(_state["devices"].values())
        return snap


def _update(**kwargs):
    with _lock:
        _state.update(kwargs)


def _set_device(ip, device):
    with _lock:
        _state["devices"][ip] = device


def _active_networks():
    """Ritorna [(iface, cidr, local_ip), ...], uno per OGNI indirizzo IPv4
    attivo su eth, su TUTTE le schede wifi e su TUTTE le VPN attive
    (un'interfaccia puo' averne piu' di uno, es. IP secondari configurati a
    mano per raggiungere piu' subnet sullo stesso cavo, e un dispositivo
    puo' avere piu' schede Wi-Fi/VPN: vanno scansionate tutte, non solo la
    prima)."""
    status = network_setup.get_status()
    nets = []
    eth = status.get("eth", {})
    if eth.get("up"):
        for addr in eth.get("addresses") or []:
            if addr.get("ip") and addr.get("cidr"):
                nets.append((eth["iface"], addr["cidr"], addr["ip"]))
    if eth.get("up") and eth.get("mode") == "no-ip" and eth.get("noip_cidr"):
        nets.append((eth["iface"], eth["noip_cidr"], config.NO_IP_SOURCE))
    for info in (status.get("wifi") or {}).values():
        if not info.get("up"):
            continue
        for addr in info.get("addresses") or []:
            if addr.get("ip") and addr.get("cidr"):
                nets.append((info["iface"], addr["cidr"], addr["ip"]))
    for info in (status.get("vpn") or {}).values():
        if not info.get("up"):
            continue
        for addr in info.get("addresses") or []:
            if addr.get("ip") and addr.get("cidr"):
                nets.append((info["iface"], addr["cidr"], addr["ip"]))
    return nets


def get_local_ips():
    """Indirizzi IPv4 che la macchina dello scanner ha sulle proprie interfacce attive."""
    return {ip for _, _, ip in _active_networks() if ip != config.NO_IP_SOURCE}


def _selected_interface_networks(cfg):
    """Le reti rilevate sulle interfacce che questo scan deve coprire: tutte,
    tranne quelle che l'operatore ha tolto (`excluded`) o, se
    `auto_interfaces` e' spento, nessuna. Una rete nuova non ancora vista
    resta inclusa."""
    if not cfg["auto_interfaces"]:
        return []
    excluded = set(cfg["excluded"])
    return [n for n in _active_networks() if n[1] not in excluded]


def _egress_interface_for(cidr):
    """Interfaccia che il kernel userebbe per raggiungere `cidr` (via
    tabella di routing reale, non un'ipotesi): serve per sapere su quale
    interfaccia ascoltare le risposte ICMP di una rete target "custom"
    (scanner.targets) che il Raspberry non ha come proprio indirizzo su
    nessuna interfaccia — instradata attraverso un gateway, non
    direttamente collegata via L2. None se il kernel non ha una rotta
    (rete davvero irraggiungibile, o comando `ip` assente)."""
    if platform_net.IS_WINDOWS:
        return platform_net.egress_interface_for(cidr)
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        probe_ip = str(next(network.hosts(), network.network_address))
        res = subprocess.run(
            ["ip", "-4", "route", "get", probe_ip],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError, StopIteration) as exc:
        log.warning("route lookup failed for custom target %s: %s", cidr, exc)
        return None
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        parts = line.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    return None


def _routed_target_networks(known_cidrs):
    """Reti "custom" configurate in scanner.targets che NON corrispondono
    gia' a una rete attiva su un'interfaccia (quelle sono gia' incluse da
    _active_networks() — niente duplicati). Ritornate come
    [(iface, cidr, None), ...]: `local_ip` e' sempre None perche', per
    definizione, il Raspberry non ha un proprio indirizzo li' dentro —
    scansionate SEMPRE via ICMP instradato in _run_scan_thread, mai ARP
    (l'ARP non attraversa un router), niente ONVIF/mDNS/LLDP-CDP/IPv6
    (richiederebbero un indirizzo locale in quella subnet per avere senso,
    e ri-userebbero comunque la stessa interfaccia gia' sondata nel giro
    "normale" di quell'iface, duplicando lavoro invece di aggiungerne)."""
    cfg = targets.get_config()
    routed = []
    for cidr in cfg["custom"]:
        # una rete tolta dall'operatore resta tolta anche se compare tra le custom
        if cidr in known_cidrs or cidr in cfg["excluded"]:
            continue
        iface = _egress_interface_for(cidr)
        if not iface:
            log.warning("no route to custom target network %s, skipped", cidr)
            continue
        routed.append((iface, cidr, None))
    return routed


def ports_for_profile(profile):
    """Porte da controllare per ogni host secondo il profilo scelto allo
    start: "common" = PORTS_OF_INTEREST, "extended" = in piu' EXTENDED_PORTS."""
    if profile == "extended":
        return {**config.PORTS_OF_INTEREST, **config.EXTENDED_PORTS}
    return config.PORTS_OF_INTEREST


def _passive_device(ip, mac, gateway_ip):
    """Dispositivo trovato senza indirizzo proprio (censimento ARP a mittente
    0.0.0.0): solo MAC e produttore, quindi niente porte, banner ne' ONVIF.
    "limited" lo dice a chi legge il report."""
    device_vendor = vendor.lookup_vendor(mac) if mac else "Unknown"
    is_infra, infra_subtype, infra_reasons = classify_network_device(ip, gateway_ip, device_vendor, {})
    host_label, host_reasons = classify_host(device_vendor, [], None)
    if is_infra:
        device_type, reasons = infra_subtype or "Network device", infra_reasons
    elif host_label:
        device_type, reasons = host_label, host_reasons
    else:
        device_type, reasons = "Generic", []
    return {
        "ip": ip, "mac": mac, "vendor": device_vendor, "vendor_source": "oui" if device_vendor != "Unknown" else None,
        "model": None, "model_source": None, "hostname": None, "snmp_info": {}, "switch_ports": None,
        "open_ports": [], "http_banners": {}, "onvif": None, "mdns": None, "is_camera": False, "is_nvr": False,
        "is_network_infra": is_infra, "device_type": device_type, "reasons": reasons,
        "classification_reasons": {"camera": [], "nvr": [], "network": infra_reasons, "host": host_reasons},
        "rtsp_url": None, "admin_url": None, "network_mismatch": False, "limited": True,
    }


def _scan_host(ip, mac, onvif_results, mdns_results, gateway_ip, ports=None):
    open_ports = scan_ports(ip, ports=ports)
    banners = {}
    for p in open_ports:
        if p["port"] in config.HTTP_BANNER_PORTS:
            banners[p["port"]] = grab_http_banner(ip, p["port"])
        elif p["port"] in config.HTTPS_BANNER_PORTS:
            banners[p["port"]] = grab_http_banner(ip, p["port"], use_https=True)
        elif p["port"] in config.ANY_WEB_BANNER_PORTS:
            banner = web_banner(ip, p["port"])
            if banner["server"] or banner["title"]:
                banners[p["port"]] = banner

    onvif_info = onvif_results.get(ip)
    mdns_info = mdns_results.get(ip)
    device_vendor = vendor.lookup_vendor(mac) if mac else "Unknown"
    # "vendor_source" (P4 richer vendor fingerprinting): "oui"/"banner"/
    # "onvif" — da dove viene il vendor mostrato, stesso principio di
    # model_source. Il banner HTTP e' usato SOLO come fallback quando il
    # lookup OUI (MAC) non da' un vendor noto: il nostro database OUI
    # locale e' minimo (~120 voci), un dispositivo il cui banner dice
    # letteralmente "Hikvision" non deve restare "Unknown" solo perche'
    # il suo prefisso MAC non e' nella lista.
    vendor_source = "oui" if device_vendor != "Unknown" else None
    if device_vendor == "Unknown":
        banner_vendor = guess_vendor_from_banner(banners)
        if banner_vendor:
            device_vendor = banner_vendor
            vendor_source = "banner"
    # Reverse DNS prima (dipende dal DNS locale, spesso assente per
    # dispositivi personali su reti domestiche); il nome amichevole
    # annunciato via mDNS/Bonjour (es. "Marios-iPhone") come fallback,
    # spesso l'unico disponibile proprio per i device che il reverse DNS
    # non risolve mai.
    hostname = resolve_hostname(ip) or (mdns_info.get("hostname") if mdns_info else None)

    is_camera, camera_reasons = classify_camera(open_ports, banners, onvif_info)
    is_nvr, nvr_reasons, nvr_subtype = classify_nvr(banners)
    is_infra, infra_subtype, infra_reasons = classify_network_device(ip, gateway_ip, device_vendor, banners)
    host_label, host_reasons = classify_host(device_vendor, open_ports, hostname)

    # SNMP (P4, opzionale): solo su apparati gia' sospettati di rete
    # (router/switch/AP), non su ogni host — SNMP e' spento sulla
    # stragrande maggioranza dei dispositivi (telefoni, PC, IoT), provarlo
    # su tutti aggiungerebbe un timeout in piu' per host all'intero scan
    # senza un guadagno reale. community "public" di sola lettura, mai
    # una lista indovinata (vedi scanner.discovery.snmp).
    snmp_info = {}
    if is_infra:
        snmp_info = snmp_probe(ip)
        if snmp_info.get("sysDescr") and device_vendor == "Unknown":
            device_vendor = snmp_info["sysDescr"]
            vendor_source = "snmp"
        if snmp_info.get("sysName") and not hostname:
            hostname = snmp_info["sysName"]
    switch_ports = switch_fdb.read_switch(ip) if snmp_info.get("sysDescr") else None

    # Se il dispositivo risponde a ONVIF, prova a interrogare
    # GetDeviceInformation per un vendor/model REALI invece di indovinarli
    # dal banner: non sempre riesce (spesso richiede autenticazione), in
    # quel caso restano i valori da OUI/banner. Il TXT "model=" di mDNS
    # (tipicamente _device-info, dispositivi Apple) e' un fallback quando
    # ONVIF non risponde affatto — comune perche' ONVIF e' una cosa da
    # telecamere, non da telefoni/computer.
    model = None
    # "onvif" | "mdns" | None: da dove viene il campo "model", mostrato in
    # dashboard per distinguere un dato che il dispositivo ha dichiarato di
    # se stesso via protocollo strutturato (ONVIF GetDeviceInformation, o
    # il TXT "model=" di mDNS) da uno assente/indovinato altrove (OUI,
    # banner) — la stessa distinzione "detected vs inferred" gia' fatta
    # per RTSP/Admin URL, qui applicata al vendor/model.
    model_source = None
    if onvif_info and onvif_info.get("xaddrs"):
        info = get_device_info_multi(onvif_info["xaddrs"])
        if info.get("model"):
            model = info["model"]
            model_source = "onvif"
        if info.get("manufacturer"):
            device_vendor = info["manufacturer"]
            vendor_source = "onvif"
    if not model and mdns_info and mdns_info.get("model"):
        model = mdns_info["model"]
        model_source = "mdns"

    # Priorita': NVR e camera sono le classificazioni piu' specifiche e
    # affidabili (segnali di protocollo dedicati). Poi l'apparato di rete
    # (Router/Switch/Access Point, o generico se solo il vendor lo
    # suggerisce). Poi l'hardware riconosciuto dal vendor o dalle porte
    # tipiche (Raspberry Pi, PC, stampante). Altrimenti resta "Generico":
    # un dispositivo senza nessuno di questi segnali (comune su telefoni e
    # PC moderni con firewall di default) non espone nulla da leggere, e
    # non si va oltre con fingerprint attivo dello stack TCP/IP in stile
    # `nmap -O`.
    # "reasons" segue la STESSA priorita' usata per device_type qui sopra:
    # mostra solo i motivi del classificatore che ha vinto, mai un mix di
    # tutti e quattro. Un gateway con anche la porta 631 (IPP) aperta e'
    # comunque "Router" con motivo "e' il gateway di default": mischiare
    # dentro anche "porta tipica stampante" (segnale di un classificatore
    # perdente, non del tipo mostrato) confonderebbe chi legge il report,
    # anche se la classificazione finale resta corretta.
    if is_nvr:
        device_type = nvr_subtype
        reasons = nvr_reasons
    elif is_camera:
        device_type = "Camera"
        reasons = camera_reasons
    elif is_infra:
        device_type = infra_subtype or "Network device"
        reasons = infra_reasons
    elif host_label:
        device_type = host_label
        reasons = host_reasons
    else:
        device_type = "Generic"
        reasons = []

    return {
        "ip": ip,
        "mac": mac,
        "vendor": device_vendor,
        "vendor_source": vendor_source,
        "model": model,
        "model_source": model_source,
        "hostname": hostname,
        "snmp_info": snmp_info,
        "switch_ports": switch_ports,
        "open_ports": open_ports,
        "http_banners": banners,
        "onvif": onvif_info,
        "mdns": mdns_info,
        "is_camera": is_camera or is_nvr,
        "is_nvr": is_nvr,
        "is_network_infra": is_infra,
        "device_type": device_type,
        "reasons": reasons,
        # Scomposizione completa per classificatore (debug/trasparenza):
        # NON usarla per mostrare "il motivo" di un device_type, usa
        # "reasons" sopra, gia' allineata al tipo mostrato.
        "classification_reasons": {
            "camera": camera_reasons,
            "nvr": nvr_reasons,
            "network": infra_reasons,
            "host": host_reasons,
        },
        "rtsp_url": guess_rtsp_url(ip, open_ports),
        "admin_url": guess_admin_url(ip, open_ports),
        "network_mismatch": False,
    }


ORPHAN_ONVIF_REASON = (
    "responds to ONVIF WS-Discovery, but its IP does not belong to any "
    "currently active network: likely a misconfigured static IP on the "
    "camera (e.g. left over from a previous installation)"
)


def _orphan_onvif_ips(onvif_results, known_ips):
    """IP che hanno risposto al probe ONVIF ma non sono stati trovati
    dall'ARP scan su nessuna rete attiva: il probe ONVIF e' multicast e non
    filtra per subnet come l'ARP scan (vedi discovery.arp.parse_arp_reply),
    quindi puo' ricevere risposta anche da una telecamera fisicamente
    collegata allo stesso segmento ma con un IP unicast "sbagliato" per la
    rete attuale — un caso che l'ARP scan da solo non potrebbe mai vedere.
    Estratta a parte per essere testabile senza rete reale.
    """
    return [ip for ip in onvif_results if ip not in known_ips]


def _match_active_network(ip, networks):
    """Ritorna (iface, cidr) della prima rete attiva a cui `ip` appartiene,
    o None se non rientra in nessuna. `networks`: stessa lista [(iface,
    cidr, local_ip), ...] usata per l'ARP scan."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for iface, cidr, _ in networks:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return iface, cidr
        except ValueError:
            continue
    return None


def _match_lldp_cdp_neighbor(mac, neighbors):
    """Se il chassis_id di un vicino LLDP/CDP visto su questa interfaccia
    coincide col MAC di questo device (confronto case-insensitive: LLDP
    formatta il MAC in minuscolo, il resto del progetto in maiuscolo),
    ritorna quel vicino — corrobora "questo e' davvero l'apparato visto
    via LLDP/CDP", non solo un IP/MAC scoperto via ARP. None se nessun
    vicino ha un chassis_id che sembra un MAC, o nessuno coincide."""
    if not mac:
        return None
    mac_upper = mac.upper()
    for neighbor in neighbors:
        chassis_id = neighbor.get("chassis_id")
        if chassis_id and chassis_id.upper() == mac_upper:
            return neighbor
    return None


def _match_ipv6_addresses(mac, ipv6_hosts):
    """Ritorna la lista di indirizzi IPv6 visti (via discovery.ipv6) con
    MAC sorgente uguale a quello di questo device — un host puo' rispondere
    da piu' di un indirizzo (es. privacy extension RFC 4941), quindi lista
    e non singolo valore come per LLDP/CDP. Lista vuota (non None) se
    nessuno coincide o mac e' None: coerente con "vlan_id: None" per
    "nessun segnale", ma qui il valore naturale di "niente" e' gia' una
    lista vuota."""
    if not mac:
        return []
    mac_upper = mac.upper()
    return [h["ipv6"] for h in ipv6_hosts if h.get("mac") and h["mac"].upper() == mac_upper]


def _classify_orphan_ips(orphan_ips, networks):
    """Un IP "orfano" (visto solo via ONVIF, mai dall'ARP scan) NON e'
    automaticamente "fuori rete": se rientra comunque in una subnet gia'
    attiva, l'ARP scan puo' semplicemente averlo mancato in questo giro
    (host lento a rispondere, porta switch STP che ritarda, pacchetto
    perso — casi gia' noti, vedi README) — non e' detto sia mal
    configurato. In quel caso va trattato come un host normale (mac
    ignoto), non etichettato erroneamente come "IP fuori rete": e'
    fisicamente indistinguibile da un device ARP-trovato una volta che ci
    proviamo a connettere via IP, quindi merita la stessa pipeline di port
    scan invece di restare un fantasma senza porte.

    Solo un IP che non appartiene a NESSUNA rete attiva e' strutturalmente
    non raggiungibile in unicast da qui: quello si' e' un probabile errore
    di configurazione IP sulla telecamera.

    Ritorna (in_range: list[(ip, iface, cidr)], out_of_range: list[ip]).
    """
    in_range = []
    out_of_range = []
    for ip in orphan_ips:
        match = _match_active_network(ip, networks)
        if match:
            iface, cidr = match
            in_range.append((ip, iface, cidr))
        else:
            out_of_range.append(ip)
    return in_range, out_of_range


def _build_orphan_onvif_device(ip, onvif_info, iface):
    """Device "fantasma": conosciamo solo cio' che il probe ONVIF ci ha
    detto (IP, XAddrs, eventuale vendor/model reali) — niente MAC (l'ARP
    non l'ha mai visto) ne' porte (non ha senso scansionarle: l'IP non e'
    raggiungibile in unicast su questa rete, e' arrivato solo il multicast).
    """
    xaddrs = onvif_info.get("xaddrs") or []
    model = None
    model_source = None
    device_vendor = "Unknown"
    vendor_source = None
    if xaddrs:
        info = get_device_info_multi(xaddrs)
        if info.get("model"):
            model = info["model"]
            model_source = "onvif"
        if info.get("manufacturer"):
            device_vendor = info["manufacturer"]
            vendor_source = "onvif"

    return {
        "ip": ip,
        "mac": None,
        "vendor": device_vendor,
        "vendor_source": vendor_source,
        "model": model,
        "model_source": model_source,
        "hostname": None,
        "snmp_info": {},
        "lldp_cdp_info": None,
        "open_ports": [],
        "http_banners": {},
        "onvif": onvif_info,
        "mdns": None,
        "is_camera": True,
        "is_nvr": False,
        "is_network_infra": False,
        "device_type": "Camera",
        "reasons": [ORPHAN_ONVIF_REASON],
        "classification_reasons": {
            "camera": [ORPHAN_ONVIF_REASON], "nvr": [], "network": [], "host": [],
        },
        "rtsp_url": None,
        "admin_url": None,
        "onvif_xaddr": xaddrs[0] if xaddrs else None,
        "network_mismatch": True,
        "iface": iface,
        "network": None,
        "vlan_id": None,
        "ipv6_addresses": [],
    }


def preview_scan_targets():
    """Cosa scansionerebbe il PROSSIMO run_scan() in questo momento, senza
    avviare nulla — per la dashboard (mostra all'operatore l'effetto della
    configurazione scan targets prima di premere "Start scan", vedi
    scanner.targets). Le reti "routed" sono gia' risolte (interfaccia di
    uscita reale via `ip route get`), non solo elencate come stringhe."""
    targets_cfg = targets.get_config()
    interface_networks = _selected_interface_networks(targets_cfg)
    routed_networks = _routed_target_networks({cidr for _, cidr, _ in interface_networks})
    scanned = {cidr for _, cidr, _ in interface_networks}
    return {
        "auto_interfaces": targets_cfg["auto_interfaces"],
        "interfaces": [{"iface": iface, "cidr": cidr} for iface, cidr, _ in interface_networks],
        "routed": [{"iface": iface, "cidr": cidr} for iface, cidr, _ in routed_networks],
        # tutte le reti rilevate adesso, anche quelle tolte: la dashboard le
        # elenca con una casella per sceglierle
        "detected": [{"iface": iface, "cidr": cidr, "scanned": cidr in scanned}
                     for iface, cidr, _ in _active_networks()],
        "excluded": targets_cfg["excluded"],
    }


def run_scan(port_profile="common"):
    # Check-then-set atomico sotto lo stesso lock: senza tenerlo per tutto
    # il blocco, due richieste /api/scan/start concorrenti potevano
    # entrambe leggere running=False prima che l'altra lo mettesse a True,
    # partendo entrambe (due scan paralleli che si accavallano sullo
    # stesso _state["devices"]). _update() non va chiamata qui dentro:
    # prende lo stesso lock e threading.Lock non e' rientrante, farebbe
    # deadlock — si scrive _state direttamente, gia' dentro il blocco.
    if port_profile not in config.PORT_PROFILES:
        return False, f"Unknown port profile: {port_profile}"
    with _lock:
        if _state["running"]:
            return False, "Scan already in progress"
        # Scan targets (separati dal bootstrap/fallback dell'indirizzo del
        # Raspberry, vedi scanner.targets): di default coincidono con le
        # interfacce attive (comportamento pre-esistente, invariato), ma
        # "auto_interfaces: false" li esclude e/o l'operatore puo' aggiungere
        # reti "custom" raggiungibili solo per instradamento (niente ARP
        # possibile li', vedi _routed_target_networks).
        targets_cfg = targets.get_config()
        interface_networks = _selected_interface_networks(targets_cfg)
        routed_networks = _routed_target_networks({cidr for _, cidr, _ in interface_networks})
        networks = interface_networks + routed_networks
        if not networks:
            if targets_cfg["auto_interfaces"] and targets_cfg["excluded"] and _active_networks():
                return False, "Every detected network is unticked in Scan targets: tick at least one"
            return False, "No active network (eth/wifi) or configured scan target to scan"
        _stop_flag.clear()
        _state.update(running=True, progress=0, total=0, current_ip=None,
                       started_at=time.time(), finished_at=None, error=None, devices={},
                       port_profile=port_profile)

    t = threading.Thread(target=_run_scan_thread, args=(networks, ports_for_profile(port_profile)), daemon=True)
    t.start()
    return True, "Scan started"


def _run_scan_thread(networks, ports=None):
    try:
        all_hosts = []  # (ip, mac, iface, cidr)
        onvif_results = {}
        mdns_results = {}
        gateways = {}
        topology = {}
        ipv6_by_iface = {}
        noip_ifaces = set()
        # Il percorso verso Internet non dipende da una rete in particolare:
        # parte subito in un thread suo e si raccoglie dopo il giro delle reti.
        uplink_result = {}
        t_uplink = threading.Thread(target=lambda: uplink_result.update(trace_uplink() or {}), daemon=True)
        t_uplink.start()
        for iface, cidr, iface_ip in networks:
            if _stop_flag.is_set():
                break
            # iface_ip None = rete "custom" instradata (scanner.targets):
            # il Raspberry non ha un proprio indirizzo li' dentro, quindi
            # niente ARP possibile (l'ARP non attraversa un router) e
            # niente probe che richiederebbero un indirizzo locale per
            # avere senso (ONVIF/mDNS si legano a un indirizzo locale;
            # LLDP/CDP e IPv6 discovery mandano/ascoltano frame L2, che
            # su un link instradato non arriverebbero comunque) — stesso
            # trattamento gia' riservato alle interfacce NOARP (VPN), qui
            # esteso a "non ho affatto un indirizzo locale in questa rete".
            is_routed_target = iface_ip is None
            is_noarp_iface = is_routed_target or network_setup.is_noarp(iface)
            if is_noarp_iface:
                # VPN instradata (WireGuard, OpenVPN tun, PPP...) o rete
                # target custom instradata: niente dominio di broadcast L2,
                # l'ARP scan non riceverebbe mai risposta indipendentemente
                # da quanti host reali ci siano (verificato per le VPN: il
                # kernel le marca NOARP; le reti custom instradate sono
                # per definizione fuori dal segmento L2 locale).
                log.info(
                    "ICMP discovery on %s (%s, %s)", cidr, iface,
                    "routed custom target" if is_routed_target else "NOARP interface",
                )
                hosts = icmp_scan(cidr, iface, psrc=iface_ip)
            else:
                log.info("ARP discovery on %s (%s)", cidr, iface)
                hosts = arp_scan(cidr, iface, psrc=iface_ip)
            seen_ips = set()
            for h in hosts:
                # vlan_id: solo arp_scan lo popola (802.1Q, vedi
                # scanner.discovery.arp.extract_vlan_id); icmp_scan (link
                # NOARP/VPN/target custom) non ha un concetto di VLAN a
                # questo livello, .get() con default None copre tutti i casi.
                all_hosts.append((h["ip"], h["mac"], iface, cidr, h.get("vlan_id")))
                seen_ips.add(h["ip"])
            if iface_ip is not None and iface_ip != config.NO_IP_SOURCE and iface_ip not in seen_ips:
                # Un host non riceve mai la propria richiesta ARP broadcast
                # di ritorno: senza questo, la macchina su cui gira lo
                # scanner non comparirebbe mai da sola nei risultati. Non
                # si applica a una rete custom instradata: li' il
                # Raspberry non ha nessun indirizzo proprio da aggiungere.
                all_hosts.append((iface_ip, network_setup.get_interface_mac(iface), iface, cidr, None))

            if iface_ip == config.NO_IP_SOURCE:
                # Senza indirizzo si puo' solo ascoltare: LLDP/CDP si, ONVIF,
                # mDNS e porte no (servono un IP locale).
                heard = network_setup.get_status()["eth"].get("heard") or {}
                gateways[iface] = heard.get("gateway")
                topology[iface] = {"cidr": cidr, "gateway": gateways[iface], "dhcp": [], "bssid": None,
                                   "neighbors": lldp_cdp_probe(iface, timeout=3), "no_ip": True}
                noip_ifaces.add(iface)
                continue

            if is_routed_target:
                # Nessun probe locale ha senso su una rete instradata (vedi
                # sopra): niente ONVIF/mDNS/LLDP-CDP/IPv6, niente voce di
                # topologia (l'interfaccia usata per instradare e' gia'
                # coperta, con la sua vera subnet, dal giro "normale" sopra
                # o in un'iterazione precedente di questo stesso loop).
                continue

            # ONVIF, mDNS, LLDP/CDP e IPv6 sono probe indipendenti: in
            # thread separati invece che in sequenza, cosi' la loro attesa
            # (3s + 2.5s + 3s + 2s) si sovrappone invece di sommarsi per
            # ogni rete attiva. LLDP/CDP e IPv6 vengono skippati sulle
            # interfacce NOARP per lo stesso motivo dell'ARP scan: LLDP/CDP
            # richiede un dominio di broadcast L2 su cui ascoltare annunci,
            # IPv6 discovery invia un frame Ethernet multicast che non ha
            # senso su un link punto-punto senza L2 (WireGuard/tun).
            onvif_partial, mdns_partial, lldp_cdp_neighbors, ipv6_partial = {}, {}, [], []
            dhcp_servers = []
            t_onvif = threading.Thread(target=lambda: onvif_partial.update(onvif_probe(iface_ip=iface_ip, timeout=3)))
            # reverse_ips=seen_ips: query PTR inversa per gli host gia'
            # trovati da ARP/ICMP su questa rete, oltre alle query per i
            # servizi comuni — da' l'hostname reale anche per device che
            # non espongono nessuno dei servizi interrogati di default.
            t_mdns = threading.Thread(
                target=lambda: mdns_partial.update(
                    mdns_probe(iface_ip=iface_ip, timeout=2.5, reverse_ips=seen_ips)
                )
            )
            threads = [t_onvif, t_mdns]
            if not is_noarp_iface:
                t_lldp_cdp = threading.Thread(target=lambda: lldp_cdp_neighbors.extend(lldp_cdp_probe(iface, timeout=3)))
                t_ipv6 = threading.Thread(target=lambda: ipv6_partial.extend(ipv6_discovery(iface)))
                t_dhcp = threading.Thread(target=lambda: dhcp_servers.extend(dhcp_probe(iface)))
                threads.append(t_lldp_cdp)
                threads.append(t_ipv6)
                threads.append(t_dhcp)
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            for onvif_ip, info in onvif_partial.items():
                onvif_results[onvif_ip] = {**info, "_iface": iface}
            mdns_results.update(mdns_partial)
            ipv6_by_iface[iface] = ipv6_partial

            if iface not in gateways:
                gateways[iface] = get_default_gateway(iface)

            # Topologia (P4): un salto solo, per interfaccia — chi e' il
            # gateway, e quali vicini LLDP/CDP sono stati visti (se il
            # timing di trasmissione dell'apparato ha coinciso con la
            # finestra di ascolto: un elenco vuoto NON significa "nessun
            # apparato LLDP/CDP-capable presente", vedi discovery.lldp_cdp).
            topology[iface] = {
                "cidr": cidr, "gateway": gateways[iface], "neighbors": lldp_cdp_neighbors,
                "dhcp": dhcp_servers, "bssid": wifi_link.associated_bssid(iface),
            }
        t_uplink.join(timeout=config.UPLINK_MAX_HOPS * config.UPLINK_HOP_TIMEOUT + 2)
        _update(topology=topology, uplink=uplink_result or None)

        known_ips = {h[0] for h in all_hosts}
        orphan_ips = _orphan_onvif_ips(onvif_results, known_ips)
        in_range_orphans, out_of_range_ips = _classify_orphan_ips(orphan_ips, networks)
        # In-range: probabile solo un miss dell'ARP sweep, non un IP mal
        # configurato — trattalo come un host normale (mac ignoto, ma
        # port scan/classificazione completi), non come un fantasma.
        for ip, iface, cidr in in_range_orphans:
            all_hosts.append((ip, None, iface, cidr, None))

        total = len(all_hosts) + len(out_of_range_ips)
        _update(total=total)

        for idx, (ip, mac, iface, cidr, vlan_id) in enumerate(all_hosts):
            if _stop_flag.is_set():
                break
            _update(progress=idx, current_ip=ip)
            if iface in noip_ifaces:
                device = _passive_device(ip, mac, gateways.get(iface))
            else:
                device = _scan_host(ip, mac, onvif_results, mdns_results, gateways.get(iface), ports=ports)
            device["iface"] = iface
            device["network"] = cidr
            device["vlan_id"] = vlan_id
            device["lldp_cdp_info"] = _match_lldp_cdp_neighbor(mac, topology.get(iface, {}).get("neighbors", []))
            device["ipv6_addresses"] = _match_ipv6_addresses(mac, ipv6_by_iface.get(iface, []))
            _set_device(ip, device)

        for idx, ip in enumerate(out_of_range_ips):
            if _stop_flag.is_set():
                break
            _update(progress=len(all_hosts) + idx, current_ip=ip)
            onvif_info = onvif_results[ip]
            device = _build_orphan_onvif_device(ip, onvif_info, onvif_info.get("_iface"))
            _set_device(ip, device)

        _update(progress=total, current_ip=None)
    except Exception as exc:  # non deve mai morire silenziosamente in un thread
        log.exception("error during the scan")
        _update(error=str(exc))
    finally:
        _update(running=False, finished_at=time.time())
        # Storico (P4): salvato anche per uno scan fermato a meta' o
        # terminato con errore — e' comunque un'istantanea reale di cosa
        # e' stato trovato, utile per l'asset database anche se
        # incompleta. Un fallimento qui (disco pieno, permessi) non deve
        # mai far sembrare fallito lo scan appena completato.
        try:
            state = get_state()
            try:
                map_data = netmap.build_map(state["topology"], state["devices"], get_local_ips(), state.get("uplink"))
            except Exception:
                log.exception("building the network map for the history failed (non-blocking)")
                map_data = None
            scan_id = storage.save_scan(state["devices"], state["started_at"], state["finished_at"], netmap_data=map_data)
            # Continuous Monitoring (P4): il valore di uno scan automatico
            # e' sapere COSA e' cambiato, non solo che uno scan e' finito
            # — calcolato per OGNI scan (manuale o automatico), non solo
            # quando il continuous monitoring e' abilitato: e' informazione
            # utile a prescindere da chi ha avviato lo scan, e riusa
            # compare_scans() gia' scritto per i report comparativi.
            previous_id = storage.get_previous_scan_id(scan_id)
            changes_summary = None
            if previous_id is not None:
                diff = storage.compare_scans(previous_id, scan_id)
                changes_summary = {
                    "added": len(diff["added"]), "removed": len(diff["removed"]), "changed": len(diff["changed"]),
                }
            webhooks.notify_scan_complete({
                "scan_id": scan_id,
                "started_at": state["started_at"],
                "finished_at": state["finished_at"],
                "device_count": len(state["devices"]),
                "camera_count": sum(1 for d in state["devices"] if d.get("is_camera")),
                "changes_since_previous_scan": changes_summary,
            })
        except Exception:
            log.exception("saving scan history failed (non-blocking)")


def stop_scan():
    _stop_flag.set()


def merge_deep_scan(ip, open_ports, banners, meta):
    """Aggiunge al dispositivo le porte e i banner trovati dallo scan
    approfondito (scanner.deep_scan). La classificazione resta quella dello
    scan principale; i findings del report si ricalcolano dalle porte, quindi
    un Telnet scoperto qui compare anche nel report. Ritorna False se il
    dispositivo non c'e' piu' (uno scan nuovo ha svuotato la lista)."""
    with _lock:
        device = _state["devices"].get(ip)
        if device is None:
            return False
        known = {p["port"]: p for p in device.get("open_ports") or []}
        for p in open_ports:
            known.setdefault(p["port"], {"port": p["port"], "service": p["service"]})
        device["open_ports"] = sorted(known.values(), key=lambda p: p["port"])
        device_banners = dict(device.get("http_banners") or {})
        for port, banner in banners.items():
            device_banners.setdefault(port, banner)
        device["http_banners"] = device_banners
        device["deep_scan"] = {
            "ports": meta.get("ports_spec"),
            "ports_checked": meta.get("ports_done"),
            "open_ports": [p["port"] for p in open_ports],
            "stopped": bool(meta.get("stopped")),
            "finished_at": time.time(),
        }
        return True


def devices_all():
    with _lock:
        return list(_state["devices"].values())


def devices_cameras():
    return [d for d in devices_all() if d.get("is_camera")]
