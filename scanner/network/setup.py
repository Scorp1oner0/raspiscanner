"""Auto-configurazione dell'interfaccia ethernet.

Logica richiesta:
  1. Quando l'interfaccia eth ha link (cavo collegato), si prova prima il
     DHCP.
  2. Se il DHCP non risponde entro un timeout, si provano TUTTE le classi
     private preimpostate (non ci si ferma alla prima "viva"): per ciascuna
     ci si assegna un IP statico "alto" (difficilmente occupato) e si
     verifica con un probe ARP se sulla rete rispondono altri host.
     - Se e' viva una sola classe, viene assegnata direttamente.
     - Se ne sono vive PIU' di una (es. piu' subnet private configurate
       manualmente sullo stesso segmento), la scelta di quale scansionare
       spetta a chi usa il tool, non a un ordine di priorita' arbitrario
       nel codice: l'interfaccia resta senza indirizzo, lo stato riporta
       tutte le candidate trovate, e la dashboard chiede di sceglierne una
       (endpoint `choose_preset_class`).
  3. Se nessuna classe risulta viva, l'interfaccia resta senza indirizzo e
     lo stato viene riportato come "nessuna rete rilevata": un nuovo giro
     viene ritentato al prossimo cambio di stato del cavo (o su richiesta
     manuale dalla dashboard).

Il modulo non assume systemd-networkd/dhcpcd/NetworkManager: usa solo i
comandi di base `ip` e `dhclient`, cosi' funziona su qualunque Raspberry Pi
OS purche' l'interfaccia non sia gestita in conflitto da un altro servizio
(vedi README per come marcarla "unmanaged" in NetworkManager/dhcpcd).
"""
import ipaddress
import logging
import os
import subprocess
import threading
import time

from .. import config
from .. import platform_net
from ..discovery import arp_scan, passive
from . import mode as netmode
from .nmcli_util import split_nmcli_terse

log = logging.getLogger("raspiscanner.network")

_state_lock = threading.Lock()
_status = {
    "eth": {
        "iface": None, "up": False, "mode": None, "ip": None, "cidr": None, "addresses": [],
        "reconfiguring": False, "error": None, "last_change": None, "candidates": [],
        "probing": False, "probe_index": None, "probe_total": None, "probe_cidr": None,
        "probe_timeout": None, "listening": False, "listen_seconds": None, "heard": None, "noip_cidr": None,
    },
    # Dizionario iface -> stato, NON un singolo stato: un dispositivo puo'
    # avere piu' schede Wi-Fi (es. una usata come client per raggiungere la
    # rete di casa, un'altra dedicata all'hotspot per la raggiungibilita'
    # senza cavo), e vanno tracciate/mostrate/controllate tutte, non solo la
    # prima trovata.
    "wifi": {},
    # Stesso principio per le VPN (WireGuard, OpenVPN, PPP...): letture,
    # mai gestite (nessuna connessione/disconnessione da qui, solo stato +
    # scan quando attive — vedi network.setup.is_noarp per la parte che
    # conta davvero, cioe' quale metodo di discovery usarci sopra).
    "vpn": {},
}

# Serializza autoconfigure_ethernet(): puo' essere chiamata sia dal monitor
# automatico (fronte di salita del carrier) sia manualmente dalla dashboard.
# Senza questo lock due chiamate concorrenti possono accavallare `ip addr
# flush/add` e lasciare l'interfaccia in uno stato incoerente che sembra
# "bloccato" sulla rete precedente.
_autoconfig_lock = threading.Lock()


def get_status():
    with _state_lock:
        return {
            "eth": dict(_status["eth"]),
            "wifi": {iface: dict(info) for iface, info in _status["wifi"].items()},
            "vpn": {iface: dict(info) for iface, info in _status["vpn"].items()},
        }


def _set_status(key, **kwargs):
    with _state_lock:
        _status[key].update(kwargs)


def _get_status_field(key, field, default=None):
    with _state_lock:
        return _status[key].get(field, default)


def list_interfaces():
    """Ritorna i nomi delle interfacce di rete presenti (esclusa lo)."""
    if platform_net.IS_WINDOWS:
        return platform_net.list_interfaces()
    try:
        names = os.listdir("/sys/class/net")
    except FileNotFoundError:
        return []
    return [n for n in names if n != "lo"]


def classify_interface(name):
    if platform_net.IS_WINDOWS:
        return platform_net.classify_windows_interface(name)
    if name.startswith(config.ETH_IFACE_PREFIXES):
        return "eth"
    if name.startswith(config.WIFI_IFACE_PREFIXES):
        return "wifi"
    if name.startswith(config.VPN_IFACE_PREFIXES):
        return "vpn"
    return None


def find_default_eth_iface():
    for name in sorted(list_interfaces()):
        if classify_interface(name) == "eth":
            return name
    return None


def list_wifi_ifaces():
    """Ritorna TUTTE le interfacce Wi-Fi presenti (non solo la prima): un
    dispositivo puo' avere piu' schede Wi-Fi, es. una usata come client per
    raggiungere la rete esistente e un'altra dedicata all'hotspot."""
    return sorted(n for n in list_interfaces() if classify_interface(n) == "wifi")


def find_default_wifi_iface():
    """Prima interfaccia Wi-Fi trovata: comoda dove serve UNA interfaccia
    (es. SSID di default suggerito nella dashboard) quando il chiamante non
    ne specifica una in particolare. NON usare per operazioni che devono
    coprire tutte le schede presenti: qui serve list_wifi_ifaces()."""
    ifaces = list_wifi_ifaces()
    return ifaces[0] if ifaces else None


def list_vpn_ifaces():
    """Ritorna TUTTE le interfacce VPN presenti (WireGuard, OpenVPN,
    PPP, Tailscale, ZeroTier...): un dispositivo puo' averne piu' di una
    attiva insieme, stesso principio del Wi-Fi."""
    return sorted(n for n in list_interfaces() if classify_interface(n) == "vpn")


_IFF_NOARP = 0x80


def is_noarp(iface):
    """True se il kernel marca l'interfaccia come NOARP: verificato
    concretamente su un'interfaccia WireGuard reale (flag NOARP presente,
    `ip neigh` sempre vuoto pur avendo un peer realmente raggiungibile via
    ping). Tipico di VPN instradate punto-punto senza dominio di broadcast
    L2 — l'ARP scan (discovery.arp) non puo' funzionarci, serve
    discovery.icmp_scan al suo posto (vedi scan_engine). Si legge il flag
    reale del kernel invece di dedurlo dal nome dell'interfaccia: piu'
    affidabile per qualunque VPN non elencata in config.VPN_IFACE_PREFIXES,
    e corretto anche per un'eventuale interfaccia VPN in modalita' TAP
    (bridged, quella si' supporta ARP)."""
    if platform_net.IS_WINDOWS:
        return platform_net.is_noarp(iface)
    try:
        with open(f"/sys/class/net/{iface}/flags") as fh:
            flags = int(fh.read().strip(), 16)
            return bool(flags & _IFF_NOARP)
    except (FileNotFoundError, OSError, ValueError):
        return False


def has_carrier(iface):
    """True se il cavo e' collegato (o l'interfaccia wifi e' associata)."""
    if platform_net.IS_WINDOWS:
        return platform_net.has_carrier(iface)
    try:
        with open(f"/sys/class/net/{iface}/carrier") as fh:
            return fh.read().strip() == "1"
    except (FileNotFoundError, OSError):
        return False


def get_interface_mac(iface):
    """MAC address dell'interfaccia locale, o None. Un host non riceve mai
    la propria richiesta ARP broadcast di ritorno (lo switch non la
    rimanda sulla porta da cui e' arrivata), quindi un ARP scan non trova
    mai se stesso: questo serve per aggiungere comunque la macchina locale
    all'elenco dei dispositivi, dato che IP e MAC li conosciamo gia'."""
    if platform_net.IS_WINDOWS:
        return platform_net.get_interface_mac(iface)
    try:
        with open(f"/sys/class/net/{iface}/address") as fh:
            mac = fh.read().strip().upper()
            return mac or None
    except (FileNotFoundError, OSError):
        return None


def _run(cmd, timeout=15):
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        log.warning("command failed %s: %s", cmd, exc)
        return None


def get_interface_ips(iface):
    """Ritorna [(ip, prefix), ...] per TUTTI gli IPv4 assegnati all'interfaccia.

    Un'interfaccia puo' avere piu' indirizzi (es. IP secondari configurati a
    mano per raggiungere piu' subnet sullo stesso cavo): vanno rilevati e
    scansionati tutti, non solo il primo.
    """
    if platform_net.IS_WINDOWS:
        return platform_net.get_interface_ips(iface)
    res = _run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    if not res or res.returncode != 0:
        return []
    out = []
    for line in res.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            cidr = parts[parts.index("inet") + 1]  # es 192.168.1.42/24
            ip, prefix = cidr.split("/")
            out.append((ip, int(prefix)))
    return out


def get_interface_ip(iface):
    """Ritorna (ip, prefix) del primo IPv4 assegnato, o None. Scorciatoia
    per i punti (DHCP, classe statica appena assegnata) in cui sappiamo che
    l'interfaccia ha al piu' un indirizzo perche' l'abbiamo appena flushata."""
    ips = get_interface_ips(iface)
    return ips[0] if ips else None


def _network_cidr(ip, prefix):
    """Calcola l'indirizzo di rete corretto per qualunque prefisso (non solo
    /24): l'IP di un'interfaccia configurata a mano puo' benissimo essere su
    una /16 o /23, non solo sulle /24 che questo tool assegna da solo."""
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _address_list(iface):
    return [
        {"ip": ip, "cidr": _network_cidr(ip, prefix)}
        for ip, prefix in get_interface_ips(iface)
    ]


def flush_addresses(iface):
    _run(["ip", "addr", "flush", "dev", iface])


def set_link_up(iface):
    _run(["ip", "link", "set", "dev", iface, "up"])


def try_dhcp(iface, timeout=config.DHCP_TIMEOUT_SECONDS):
    """Tenta un lease DHCP sull'interfaccia. Ritorna True se ottenuto un IP.

    Usa un file di lease/pid dedicato e lo cancella prima di ogni tentativo:
    con il lease file di default, se la rete e' cambiata, dhclient prova
    prima a rinnovare (INIT-REBOOT) il vecchio indirizzo verso il vecchio
    server DHCP (ormai irraggiungibile) e spesso consuma l'intero timeout
    prima di arrendersi e passare a un DISCOVER pulito sulla rete nuova.
    Partire sempre da un lease vuoto forza un DISCOVER immediato.
    """
    log.info("trying DHCP on %s (timeout %ss)", iface, timeout)
    lease_file = f"/run/raspiscanner-dhclient-{iface}.lease"
    pid_file = f"/run/raspiscanner-dhclient-{iface}.pid"
    dhclient_common = ["-lf", lease_file, "-pf", pid_file]

    _run(["dhclient", "-r"] + dhclient_common + [iface], timeout=5)
    for path in (lease_file, pid_file):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    flush_addresses(iface)
    set_link_up(iface)
    res = _run(
        ["dhclient", "-1", "-v", "-timeout", str(timeout)] + dhclient_common + [iface],
        timeout=timeout + 5,
    )
    if res is None:
        return False
    ip_info = get_interface_ip(iface)
    if ip_info:
        log.info("DHCP succeeded on %s: %s", iface, ip_info[0])
        return True
    return False


def assign_static(iface, ip, prefix=24):
    flush_addresses(iface)
    set_link_up(iface)
    _run(["ip", "addr", "add", f"{ip}/{prefix}", "dev", iface])


# Suffissi "alti" da provare in ordine per l'IP statico temporaneo di ogni
# classe preimpostata: si parte dal default storico (.250) e si scende
# verso indirizzi via via meno probabili da trovare gia' occupati.
_PRESET_FALLBACK_SUFFIXES = (250, 249, 248, 247, 246, 245, 244, 243, 242, 241)


def _probe_ip_taken(iface, ip, timeout=1.0):
    """True se un altro host risponde gia' per `ip`. Probe ARP mirato su un
    singolo indirizzo (cidr /32) con psrc "0.0.0.0", la stessa convenzione
    dell'"ARP probe" di RFC 5227 (address conflict detection): non
    rivendica l'indirizzo come nostro ne' lo assegna mai all'interfaccia,
    chiede solo "chi ce l'ha?" — cosi' il controllo stesso non puo' creare
    il conflitto che dovrebbe evitare.
    """
    return bool(arp_scan(f"{ip}/32", iface, timeout=timeout, psrc="0.0.0.0"))


def _find_free_static_ip(iface, cidr):
    """Cerca il primo indirizzo "alto" libero nella classe preimpostata,
    provando in ordine _PRESET_FALLBACK_SUFFIXES. Ritorna None se sono
    tutti occupati (classe scartata, non ha senso forzare comunque un
    conflitto per poterla scansionare).

    Bug reale che questo evita: prima si assegnava sempre e comunque il
    ".250" di default all'interfaccia per fare il probe della classe —
    se un altro host (un'altra istanza di RaspiScanner, o un dispositivo
    configurato a mano) aveva gia' quell'indirizzo, ci si metteva
    comunque in conflitto IP con lui solo per verificare se la classe
    era "viva".
    """
    network = ipaddress.ip_network(cidr, strict=False)
    for suffix in _PRESET_FALLBACK_SUFFIXES:
        candidate = str(network.network_address + suffix)
        if ipaddress.ip_address(candidate) not in network:
            continue
        if not _probe_ip_taken(iface, candidate):
            return candidate
        log.info("candidate IP %s already in use on %s, trying the next one", candidate, iface)
    return None


def probe_preset_classes(iface):
    """Prova OGNI classe preimpostata (non si ferma alla prima "viva"):
    assegna l'IP statico candidato e verifica con un probe ARP se ci sono
    host attivi su quella rete. Ritorna la lista di tutte le classi che
    hanno risposto (dict originale + "static_ip" effettivo e
    "hosts_found"), nello stesso ordine di config.PRESET_SUBNETS.

    Puo' capitare che piu' di una classe risulti viva sullo stesso cavo
    (es. piu' subnet private configurate manualmente sullo stesso
    segmento): fermarsi alla prima significherebbe scegliere per
    l'utente in base a un ordine arbitrario nel codice invece che dirgli
    che c'era un'ambiguita' da risolvere lui stesso.

    Aggiorna anche lo stato "probing" (indice/totale/cidr corrente) per
    dare un minimo di feedback in dashboard durante i ~30s che puo'
    richiedere provare tutte le classi in sequenza, invece di lasciarla
    ferma su "reconfiguring..." senza altre indicazioni.
    """
    total = len(config.PRESET_SUBNETS)
    _set_status("eth", probing=True, probe_index=0, probe_total=total,
                probe_cidr=None, probe_timeout=config.CLASS_PROBE_TIMEOUT)
    alive = []
    try:
        for index, preset in enumerate(config.PRESET_SUBNETS, start=1):
            cidr = preset["cidr"]
            _set_status("eth", probe_index=index, probe_cidr=cidr)
            static_ip = _find_free_static_ip(iface, cidr)
            if not static_ip:
                log.warning("no free candidate IP for range %s on %s, skipping", cidr, iface)
                continue
            log.info("trying range %s (candidate IP %s)", cidr, static_ip)
            assign_static(iface, static_ip, prefix=cidr.split("/")[1])
            hosts = arp_scan(cidr, iface, timeout=config.CLASS_PROBE_TIMEOUT, psrc=static_ip)
            if hosts:
                log.info("range %s active on %s (%d hosts)", cidr, iface, len(hosts))
                alive.append({**preset, "static_ip": static_ip, "hosts_found": len(hosts)})
            flush_addresses(iface)
    finally:
        _set_status("eth", probing=False, probe_index=None, probe_total=None,
                    probe_cidr=None, probe_timeout=None)
    return alive


def choose_preset_class(iface, cidr):
    """Assegna in modo definitivo una delle classi candidate trovate da
    probe_preset_classes, scelta manualmente dall'utente quando ce n'era
    piu' di una viva sullo stesso cavo. Ritorna (ok, messaggio).

    Ri-verifica un IP libero al momento della scelta (non riusa quello
    trovato dal probe iniziale): puo' essere passato del tempo tra il
    probe automatico e la scelta manuale dell'utente in dashboard, un
    altro host potrebbe aver preso nel frattempo l'indirizzo che era
    libero allora.
    """
    preset = next((p for p in config.PRESET_SUBNETS if p["cidr"] == cidr), None)
    if not preset:
        return False, f"Unknown preset network: {cidr}"

    static_ip = _find_free_static_ip(iface, cidr)
    if not static_ip:
        return False, f"No free address available on {cidr} right now"

    assign_static(iface, static_ip, prefix=cidr.split("/")[1])
    _set_status(
        "eth", iface=iface, up=True, mode="static-fallback",
        ip=static_ip, cidr=cidr,
        addresses=[{"ip": static_ip, "cidr": cidr}],
        candidates=[], reconfiguring=False, error=None, last_change=time.time(),
    )
    log.info("range %s chosen manually on %s (IP %s)", cidr, iface, static_ip)
    return True, f"Network {cidr} selected"


def _verify_free(iface, ip, tries=3):
    """Tre ARP probe di fila senza risposta (RFC 5227): solo allora l'indirizzo
    si considera libero."""
    return not any(_probe_ip_taken(iface, ip) for _ in range(tries))


def _pick_listened_ip(iface, heard, max_candidates=12):
    """Un indirizzo libero nella rete sentita: dall'alto, escludendo quelli
    visti in uso, quelli sondati da qualcuno e il gateway, e verificando
    ciascun candidato prima di sceglierlo. None se non ne trova."""
    network = ipaddress.ip_network(heard["cidr"])
    avoid = set(heard["used"]) | set(heard["claimed"])
    if heard.get("gateway"):
        avoid.add(heard["gateway"])
    tried = 0
    for host in reversed(list(network.hosts())):
        candidate = str(host)
        if candidate in avoid:
            continue
        if _verify_free(iface, candidate):
            return candidate
        log.info("candidate IP %s answered on %s, trying the next one", candidate, iface)
        tried += 1
        if tried >= max_candidates:
            break
    return None


def _listen_and_configure(iface, assign):
    """Cavo senza DHCP, modalita' "con IP" (assign=True) o "senza IP": ascolta
    senza inviare nulla e deduce la rete dagli indirizzi che passano. Con IP
    ne prende uno libero verificato; senza IP non assegna nulla e lascia la
    rete da censire con ARP a mittente 0.0.0.0."""
    flush_addresses(iface)
    set_link_up(iface)
    _set_status("eth", iface=iface, listening=True, listen_seconds=config.PASSIVE_LISTEN_SECONDS, heard=None)
    try:
        heard = passive.listen(iface)
    finally:
        _set_status("eth", listening=False, listen_seconds=None)
    summary = {"cidr": heard["cidr"], "gateway": heard["gateway"], "hosts_heard": heard["hosts_heard"],
               "others": heard["others"], "seconds": heard["seconds"]}
    base = {"iface": iface, "up": True, "ip": None, "cidr": None, "addresses": [], "candidates": [],
            "reconfiguring": False, "heard": summary, "noip_cidr": None, "last_change": time.time()}
    if not heard["cidr"]:
        _set_status("eth", mode="no-network", error=None, **base)
        log.warning("nothing heard on %s in %ss: no network deduced", iface, heard["seconds"])
        return
    if not assign:
        _set_status("eth", mode="no-ip", error=None, **{**base, "noip_cidr": heard["cidr"]})
        log.info("heard %s on %s (%d hosts): staying without an address", heard["cidr"], iface, heard["hosts_heard"])
        return
    ip = _pick_listened_ip(iface, heard)
    if not ip:
        _set_status("eth", mode="no-network", error=f"No free address found in {heard['cidr']}", **base)
        log.warning("no free address in %s on %s", heard["cidr"], iface)
        return
    prefix = heard["cidr"].split("/")[1]
    assign_static(iface, ip, prefix=prefix)
    addresses = _address_list(iface)
    _set_status("eth", mode="static-listen", error=None, **{**base, "ip": ip, "cidr": heard["cidr"], "addresses": addresses})
    log.info("took %s in %s on %s after listening (%d hosts heard)", ip, heard["cidr"], iface, heard["hosts_heard"])


def _read_only_eth_status(iface):
    """Percorso Windows di autoconfigure_ethernet: SOLA LETTURA.

    Sul portatile del tecnico la scheda e' gia' configurata da Windows (DHCP
    o statico) e sta gia' funzionando: non la tocchiamo (niente flush, niente
    DHCP forzato, niente probe delle classi preimpostate — quella logica ha
    senso solo per un Pi dedicato buttato su una rete ignota). Ci limitiamo a
    riportare nello stato gli indirizzi che l'interfaccia ha gia'."""
    addresses = _address_list(iface)
    if addresses:
        primary = addresses[0]
        _set_status(
            "eth", iface=iface, up=True, mode="manual",
            ip=primary["ip"], cidr=primary["cidr"], addresses=addresses,
            candidates=[], reconfiguring=False, error=None, last_change=time.time(),
        )
    else:
        _set_status(
            "eth", iface=iface, up=has_carrier(iface), mode="no-network",
            ip=None, cidr=None, addresses=[],
            candidates=[], reconfiguring=False, error=None, last_change=time.time(),
        )


def autoconfigure_ethernet(iface=None, force=False):
    """Esegue la logica DHCP -> fallback classi preimpostate su eth.

    Se l'interfaccia ha GIA' uno o piu' indirizzi IPv4 che non sono stati
    assegnati da noi (mode precedente None/"manuale" invece di
    "dhcp"/"static-fallback" — es. IP secondari configurati a mano per
    raggiungere piu' subnet sullo stesso cavo), non li tocchiamo: si
    passa `force=True` per azzerarli comunque e far ripartire DHCP/fallback
    da zero.

    Serializzata da _autoconfig_lock: se e' gia' in corso un tentativo
    (avviato dal monitor o da una richiesta precedente della dashboard),
    la chiamata viene ignorata invece di accavallarsi alla prima. Qualsiasi
    eccezione durante il tentativo viene intercettata e riportata nello
    stato invece di lasciare la dashboard bloccata sull'ultimo risultato
    valido senza spiegazione.
    """
    iface = iface or find_default_eth_iface()
    if not iface:
        log.warning("no Ethernet interface found")
        return

    # Sola lettura dove riconfigurare non è voluto o non è possibile: su
    # Windows sempre, su Linux quando lo scanner gira senza privilegi (il
    # tecnico lo sta provando sul proprio portatile, la sua rete non si
    # tocca). Vedi platform_net.can_configure_network().
    if not platform_net.can_configure_network():
        _read_only_eth_status(iface)
        return

    if not _autoconfig_lock.acquire(blocking=False):
        log.info("autoconfiguration already running on %s, request ignored", iface)
        return

    try:
        _set_status("eth", iface=iface, reconfiguring=True, error=None)

        if not has_carrier(iface):
            _set_status(
                "eth", iface=iface, up=False, mode=None, ip=None, cidr=None, addresses=[],
                candidates=[], reconfiguring=False, last_change=time.time(),
            )
            return

        try:
            owns_current_config = _get_status_field("eth", "mode") in ("dhcp", "static-fallback", "static-listen", "no-ip")
            existing = [] if force else _address_list(iface)
            if existing and not owns_current_config:
                primary = existing[0]
                _set_status(
                    "eth", iface=iface, up=True, mode="manual",
                    ip=primary["ip"], cidr=primary["cidr"], addresses=existing,
                    candidates=[], reconfiguring=False, error=None, last_change=time.time(),
                )
                log.info(
                    "%d pre-existing IPs on %s not assigned by this tool, left unchanged",
                    len(existing), iface,
                )
                return

            if try_dhcp(iface):
                addresses = _address_list(iface)
                primary = addresses[0]
                _set_status(
                    "eth", iface=iface, up=True, mode="dhcp",
                    ip=primary["ip"], cidr=primary["cidr"], addresses=addresses,
                    candidates=[], reconfiguring=False, error=None, last_change=time.time(),
                )
                return

            no_dhcp_mode = netmode.get_mode()
            if no_dhcp_mode in ("with-ip", "without-ip"):
                log.info("DHCP not available on %s, listening first (%s)", iface, no_dhcp_mode)
                _listen_and_configure(iface, assign=no_dhcp_mode == "with-ip")
                return

            log.info("DHCP not available on %s, trying preset ranges", iface)
            candidates = probe_preset_classes(iface)
            if len(candidates) == 1:
                preset = candidates[0]
                addresses = [{"ip": preset["static_ip"], "cidr": preset["cidr"]}]
                _set_status(
                    "eth", iface=iface, up=True, mode="static-fallback",
                    ip=preset["static_ip"], cidr=preset["cidr"], addresses=addresses,
                    candidates=[], reconfiguring=False, error=None, last_change=time.time(),
                )
                return

            if len(candidates) > 1:
                # Ambiguo: piu' di una classe preimpostata risulta viva sullo
                # stesso cavo. Non ne assegniamo nessuna da soli — la scelta
                # spetta all'utente (choose_preset_class), altrimenti
                # sceglieremmo per priorita' arbitraria nel codice invece che
                # in base a cosa serve davvero scansionare.
                flush_addresses(iface)
                _set_status(
                    "eth", iface=iface, up=True, mode="choose-network", ip=None, cidr=None,
                    addresses=[], candidates=candidates,
                    reconfiguring=False, error=None, last_change=time.time(),
                )
                log.warning(
                    "%d preset ranges active on %s, a manual choice is needed",
                    len(candidates), iface,
                )
                return

            flush_addresses(iface)
            _set_status(
                "eth", iface=iface, up=True, mode="no-network", ip=None, cidr=None, addresses=[],
                candidates=[], reconfiguring=False, error=None, last_change=time.time(),
            )
            log.warning("no preset range answered on %s", iface)
        except Exception as exc:  # non deve mai lasciare lo stato "congelato" in silenzio
            log.exception("autoconfiguration failed on %s", iface)
            _set_status("eth", iface=iface, reconfiguring=False, error=str(exc), last_change=time.time())
    finally:
        _autoconfig_lock.release()


def refresh_eth_addresses(iface):
    """Ri-legge SOLO la lista di indirizzi correnti, senza flush/DHCP: usato
    dal monitor per tenere la dashboard aggiornata quando un IP viene
    aggiunto/rimosso da fuori (es. configurazione manuale) senza un vero e
    proprio evento di link. Non cambia `mode`.
    """
    addresses = _address_list(iface)
    if addresses:
        primary = addresses[0]
        _set_status("eth", addresses=addresses, ip=primary["ip"], cidr=primary["cidr"])
    else:
        _set_status("eth", addresses=[])


def _refresh_one_wifi_iface(iface):
    addresses = _address_list(iface)
    ssid = None
    if platform_net.IS_WINDOWS:
        ssid = platform_net.wifi_ssid(iface)
    else:
        res = _run(["iwgetid", "-r", iface], timeout=3)
        if res and res.returncode == 0:
            ssid = res.stdout.strip() or None
    if addresses:
        primary = addresses[0]
        status = {
            "iface": iface, "up": True, "ssid": ssid,
            "ip": primary["ip"], "cidr": primary["cidr"], "addresses": addresses,
        }
    else:
        status = {
            "iface": iface, "up": bool(ssid), "ssid": ssid,
            "ip": None, "cidr": None, "addresses": [],
        }
    with _state_lock:
        _status["wifi"][iface] = status


def refresh_wifi_status():
    """Aggiorna lo stato di TUTTE le interfacce Wi-Fi presenti, non solo la
    prima. Una scheda scomparsa (es. adattatore USB scollegato) viene
    rimossa dallo stato invece di restare "fantasma"."""
    ifaces = list_wifi_ifaces()
    for iface in ifaces:
        _refresh_one_wifi_iface(iface)
    with _state_lock:
        for stale in list(_status["wifi"]):
            if stale not in ifaces:
                del _status["wifi"][stale]


def _refresh_one_vpn_iface(iface):
    addresses = _address_list(iface)
    primary = addresses[0] if addresses else None
    status = {
        "iface": iface,
        "up": bool(addresses),
        "ip": primary["ip"] if primary else None,
        "cidr": primary["cidr"] if primary else None,
        "addresses": addresses,
        "noarp": is_noarp(iface),
    }
    with _state_lock:
        _status["vpn"][iface] = status


def refresh_vpn_status():
    """Aggiorna lo stato di tutte le interfacce VPN presenti. Un tunnel
    chiuso (interfaccia scomparsa, es. WireGuard disattivato) viene
    rimosso dallo stato invece di restare "fantasma", stesso principio di
    refresh_wifi_status."""
    ifaces = list_vpn_ifaces()
    for iface in ifaces:
        _refresh_one_vpn_iface(iface)
    with _state_lock:
        for stale in list(_status["vpn"]):
            if stale not in ifaces:
                del _status["vpn"][stale]


def wifi_scan_networks(iface=None):
    """Elenca le reti Wi-Fi visibili (best-effort, richiede nmcli).

    Senza `iface` nmcli usa la prima scheda Wi-Fi disponibile: va bene per
    il caso con una sola scheda, ma con piu' schede va specificata quella su
    cui si vuole cercare (es. quella NON in uso come hotspot in quel
    momento).
    """
    if platform_net.IS_WINDOWS:
        return platform_net.wifi_scan_networks(name=iface)
    cmd = ["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list"]
    if iface:
        cmd += ["ifname", iface]
    res = _run(cmd, timeout=10)
    if not res or res.returncode != 0:
        return []
    networks = []
    seen = set()
    for line in res.stdout.splitlines():
        if not line:
            continue
        # split_nmcli_terse rispetta l'escape "\:" di nmcli: un naive
        # line.split(":") spezzerebbe in piu' pezzi (e disallineerebbe
        # segnale/sicurezza) un SSID che contiene letteralmente ":".
        ssid, signal, security = split_nmcli_terse(line, 3)
        if not ssid or ssid in seen:
            continue
        seen.add(ssid)
        networks.append({
            "ssid": ssid,
            "signal": signal or None,
            "security": security,
        })
    return networks


def wifi_connect(ssid, password=None, iface=None):
    """Connette il Wi-Fi tramite nmcli, se disponibile. Senza `iface` nmcli
    sceglie da solo la scheda Wi-Fi da usare (comodo con una sola scheda,
    ambiguo con piu' di una)."""
    if platform_net.IS_WINDOWS:
        ok, message = platform_net.wifi_connect(ssid, password, name=iface)
        if ok:
            refresh_wifi_status()
        return ok, message
    cmd = ["nmcli", "device", "wifi", "connect", ssid]
    if password:
        cmd += ["password", password]
    if iface:
        cmd += ["ifname", iface]
    res = _run(cmd, timeout=25)
    ok = bool(res and res.returncode == 0)
    if ok:
        refresh_wifi_status()
    return ok, (res.stdout + res.stderr) if res else "nmcli not available"


def _monitor_loop(stop_event):
    eth_iface = find_default_eth_iface()
    last_carrier = None
    while not stop_event.is_set():
        try:
            if eth_iface:
                carrier = has_carrier(eth_iface)
                if carrier and not last_carrier:
                    if platform_net.can_configure_network():
                        log.info("eth cable connected on %s, starting autoconfig", eth_iface)
                    else:
                        log.info("eth cable connected on %s: reading the existing configuration "
                                 "(no reconfiguration)", eth_iface)
                    autoconfigure_ethernet(eth_iface)
                elif not carrier and last_carrier:
                    log.info("eth cable disconnected from %s", eth_iface)
                    _set_status(
                        "eth", iface=eth_iface, up=False, mode=None, ip=None, cidr=None, addresses=[],
                        candidates=[], reconfiguring=False, error=None, last_change=time.time(),
                    )
                elif carrier and not _autoconfig_lock.locked():
                    # Nessun evento di link, ma teniamo aggiornata la lista
                    # indirizzi: puo' cambiare senza un vero cambio di cavo
                    # (es. un IP secondario aggiunto/rimosso a mano).
                    refresh_eth_addresses(eth_iface)
                last_carrier = carrier
            else:
                eth_iface = find_default_eth_iface()
            refresh_wifi_status()
            refresh_vpn_status()
        except Exception:
            # Il monitor gira per tutta la vita del processo: un'eccezione
            # qui non deve fermarlo per sempre, altrimenti nessuna
            # riconfigurazione automatica avverra' mai piu' finche' non si
            # riavvia il servizio.
            log.exception("error in the network monitor loop")
        stop_event.wait(config.LINK_POLL_INTERVAL)


def start_monitor():
    """Avvia il thread che sorveglia il cavo eth e lo stato wifi."""
    stop_event = threading.Event()
    t = threading.Thread(target=_monitor_loop, args=(stop_event,), daemon=True)
    t.start()
    return stop_event
