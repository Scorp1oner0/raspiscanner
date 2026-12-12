"""Ascolto passivo di una rete senza DHCP: niente indirizzo, niente pacchetti
inviati. Dai frame che passano da soli (richieste ARP, broadcast, mDNS,
NetBIOS) si ricavano gli indirizzi gia' in uso, la sottorete probabile e chi
fa da gateway, cosi' un indirizzo libero si sceglie tra quelli non visti
invece di indovinarlo.

L'ARP non porta la maschera: la rete e' dedotta dagli indirizzi osservati
(/24, o /23 e /22 se tutti gli indirizzi ci stanno) ed e' un'ipotesi. Se gli
indirizzi stanno in reti piu' lontane, vince la /24 con piu' indirizzi e le
altre sono segnalate come ambigue.
"""
import ipaddress
import logging
import time
from collections import Counter

from .. import config

log = logging.getLogger("raspiscanner.discovery.passive")

try:
    from scapy.all import ARP, Ether, IP, sniff, conf as scapy_conf
    scapy_conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    log.warning("scapy not available: passive listening is disabled")

_SNIFF_FILTER = "arp or (ip and (broadcast or multicast))"


def _usable(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return False
    return str(ip) != "255.255.255.255"


def infer_network(ips):
    """(cidr, altre_reti): la rete piu' piccola tra /24, /23 e /22 che contiene
    tutti gli indirizzi; se non ce n'e' una, la /24 con piu' indirizzi e le
    altre /24 viste come ambigue. (None, []) senza indirizzi."""
    addrs = [ipaddress.ip_address(i) for i in ips]
    if not addrs:
        return None, []
    for prefix in (24, 23, 22):
        candidate = ipaddress.ip_network(f"{addrs[0]}/{prefix}", strict=False)
        if all(a in candidate for a in addrs):
            return str(candidate), []
    counts = Counter(ipaddress.ip_network(f"{a}/24", strict=False) for a in addrs)
    ranked = [str(net) for net, _ in counts.most_common()]
    return ranked[0], ranked[1:]


def analyze(observations):
    """observations: ("arp", op, psrc, hwsrc, pdst) oppure ("ip", src, mac).
    Ritorna {"cidr", "gateway", "used": {ip: mac}, "claimed": [ip], "others",
    "hosts_heard"}. `claimed` sono gli indirizzi che qualcuno sta sondando
    (ARP probe con mittente 0.0.0.0): in uso o sul punto di esserlo."""
    used, asked, claimed = {}, {}, set()
    for obs in observations:
        if obs[0] == "arp":
            _, op, psrc, hwsrc, pdst = obs
            if psrc == "0.0.0.0":
                if _usable(pdst):
                    claimed.add(pdst)
                continue
            if _usable(psrc):
                used[psrc] = (hwsrc or "").lower()
                if op == 1 and _usable(pdst) and pdst != psrc:
                    asked.setdefault(pdst, set()).add(psrc)
        elif obs[0] == "ip" and _usable(obs[1]):
            used[obs[1]] = (obs[2] or "").lower()
    cidr, others = infer_network(sorted(used, key=ipaddress.ip_address))
    gateway = None
    if cidr:
        network = ipaddress.ip_network(cidr)
        ranked = sorted(((len(who), ip) for ip, who in asked.items() if ipaddress.ip_address(ip) in network),
                        reverse=True)
        if ranked and ranked[0][0] >= 2:
            gateway = ranked[0][1]
    return {
        "cidr": cidr, "gateway": gateway, "used": used, "claimed": sorted(claimed - set(used)),
        "others": others, "hosts_heard": len(used),
    }


def _observation(pkt):
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return ("arp", int(arp.op), arp.psrc, arp.hwsrc, arp.pdst)
    if pkt.haslayer(IP) and pkt.haslayer(Ether):
        return ("ip", pkt[IP].src, pkt[Ether].src)
    return None


def listen(iface, seconds=None, min_seconds=None, enough=None):
    """Ascolta su `iface` fino a `seconds`; si ferma prima se dopo
    `min_seconds` ha gia' sentito `enough` indirizzi diversi. Ritorna
    analyze() piu' "seconds" ascoltati."""
    seconds = config.PASSIVE_LISTEN_SECONDS if seconds is None else seconds
    min_seconds = config.PASSIVE_MIN_SECONDS if min_seconds is None else min_seconds
    enough = config.PASSIVE_ENOUGH_HOSTS if enough is None else enough
    if not SCAPY_AVAILABLE:
        return {**analyze([]), "seconds": 0}
    observations = []
    started = time.monotonic()

    def collect(pkt):
        obs = _observation(pkt)
        if obs:
            observations.append(obs)

    def done(_pkt):
        if time.monotonic() - started < min_seconds:
            return False
        return len({o[2] for o in observations if o[0] == "arp" and o[2] != "0.0.0.0"}
                   | {o[1] for o in observations if o[0] == "ip"}) >= enough
    try:
        sniff(iface=iface, filter=_SNIFF_FILTER, store=False, prn=collect, timeout=seconds, stop_filter=done)
    except Exception:
        log.exception("passive listening on %s failed", iface)
    return {**analyze(observations), "seconds": round(time.monotonic() - started, 1)}
