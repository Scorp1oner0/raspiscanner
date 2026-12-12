const $ = (id) => document.getElementById(id);

// Popolato una volta in init() da /api/settings/me: la UI dei ruoli (sezione
// gestione utenti visibile solo agli admin, dropdown cambio password) si basa
// su questo, ma e' solo un aiuto visivo — l'enforcement vero e' lato server
// (@require_role in raspi-scanner.py), qui serve solo a non mostrare
// controlli che il backend rifiuterebbe comunque con 403.
let CURRENT_USER = { username: null, role: null };

function escapeHtml(s) {
  if (s === null || s === undefined) return "";
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function formatAgo(ts) {
  if (!ts) return "-";
  const secs = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (secs < 5) return "just now";
  if (secs < 60) return `${secs}s ago`;
  return `${Math.round(secs / 60)}min ago`;
}

function renderAddressList(elId, addresses) {
  const box = $(elId);
  renderAddressListInto(box, addresses);
}

function renderAddressListInto(box, addresses) {
  if (!addresses || addresses.length === 0) {
    box.innerHTML = '<div class="addr-empty">-</div>';
    return;
  }
  box.innerHTML = addresses.map((a) => `
    <div class="addr-row"><span>${escapeHtml(a.ip)}</span><span class="iface-name">${escapeHtml(a.cidr)}</span></div>
  `).join("");
}

// Wi-Fi interfaces known from the last refresh: used to pre-fill the
// hotspot select without a separate network call.
let lastWifiIfaces = [];

function renderWifiBoxes(wifiByIface) {
  const container = $("wifi-boxes");
  const ifaces = Object.keys(wifiByIface || {}).sort();
  lastWifiIfaces = ifaces;

  if (ifaces.length === 0) {
    container.innerHTML = '<div class="net-box net-box-empty">📶 No Wi-Fi adapter detected</div>';
    return;
  }

  // Only recreate the boxes if the interface set changed, so the
  // open/closed state of the "visible networks" panel survives each poll.
  const existingIfaces = Array.from(container.querySelectorAll(".net-box[data-iface]")).map((b) => b.dataset.iface);
  const sameSet = existingIfaces.length === ifaces.length && existingIfaces.every((v, i) => v === ifaces[i]);
  if (!sameSet) {
    container.innerHTML = ifaces.map((iface) => `
      <div class="net-box" id="net-wifi-${escapeHtml(iface)}" data-iface="${escapeHtml(iface)}">
        <div class="net-title">📶 Wi-Fi <span class="iface-name">(${escapeHtml(iface)})</span></div>
        <div class="net-line">SSID: <span class="wifi-ssid">-</span></div>
        <div class="net-line">Addresses:</div>
        <div class="addr-list wifi-addresses"><div class="addr-empty">-</div></div>
        <button class="btn small btn-wifi-list" data-iface="${escapeHtml(iface)}">Visible networks</button>
        <button class="btn small btn-open-hotspot" data-iface="${escapeHtml(iface)}">📡 Hotspot</button>
        <div class="wifi-list hidden wifi-networks-panel"></div>
      </div>
    `).join("");
  }

  for (const iface of ifaces) {
    const info = wifiByIface[iface];
    const box = document.getElementById(`net-wifi-${iface}`);
    if (!box) continue;
    box.querySelector(".wifi-ssid").textContent = info.ssid || "-";
    renderAddressListInto(box.querySelector(".wifi-addresses"), info.addresses);
  }
}

function renderEthCandidates(candidates) {
  const box = $("eth-choose-network");
  const list = $("eth-candidates");
  if (!candidates || candidates.length === 0) {
    box.classList.add("hidden");
    return;
  }
  box.classList.remove("hidden");
  list.innerHTML = candidates.map((c) => `
    <button class="btn small btn-choose-network" data-cidr="${escapeHtml(c.cidr)}">
      ${escapeHtml(c.cidr)} <span class="iface-name">(${c.hosts_found} host${c.hosts_found === 1 ? "" : "s"})</span>
    </button>
  `).join("");
}

async function chooseNetwork(cidr) {
  $("net-msg").textContent = `Selecting ${cidr}...`;
  try {
    const res = await fetch("/api/network/choose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cidr }),
    });
    const data = await res.json();
    $("net-msg").textContent = data.message || "";
  } catch (e) {
    $("net-msg").textContent = "Network error.";
  }
  await refreshNetwork();
}

function renderVpnBoxes(vpnByIface) {
  const container = $("vpn-boxes");
  const ifaces = Object.keys(vpnByIface || {}).sort();

  if (ifaces.length === 0) {
    container.innerHTML = "";
    return;
  }

  container.innerHTML = ifaces.map((iface) => {
    const info = vpnByIface[iface];
    const noarpNote = info.noarp
      ? '<div class="net-line">Discovery: <span>ICMP (no ARP on this link)</span></div>'
      : "";
    return `
      <div class="net-box">
        <div class="net-title">🔒 VPN <span class="iface-name">(${escapeHtml(iface)})</span></div>
        <div class="net-line">Status: <span>${info.up ? "connected" : "disconnected"}</span></div>
        <div class="net-line">Addresses:</div>
        <div class="addr-list">${info.addresses && info.addresses.length
          ? info.addresses.map((a) => `<div class="addr-row"><span>${escapeHtml(a.ip)}</span><span class="iface-name">${escapeHtml(a.cidr)}</span></div>`).join("")
          : '<div class="addr-empty">-</div>'}</div>
        ${noarpNote}
      </div>
    `;
  }).join("");
}

const NO_DHCP_NOTES = {
  presets: "",
  "with-ip": "Listens for traffic first (nothing is sent), then takes an address nobody answers for, after three ARP probes.",
  "without-ip": "Listens first and takes no address. A scan lists each device with MAC and vendor only: ports and banners need an address.",
};

async function loadNoDhcpMode() {
  try {
    const res = await fetch("/api/network/mode");
    if (!res.ok) return;
    const data = await res.json();
    $("no-dhcp-mode").value = data.no_dhcp_mode;
    $("no-dhcp-note").textContent = NO_DHCP_NOTES[data.no_dhcp_mode] || "";
  } catch (e) {
    console.error("loadNoDhcpMode", e);
  }
}

async function saveNoDhcpMode() {
  const mode = $("no-dhcp-mode").value;
  $("no-dhcp-note").textContent = NO_DHCP_NOTES[mode] || "";
  const res = await fetch("/api/network/mode", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ no_dhcp_mode: mode }),
  });
  $("net-msg").textContent = res.ok ? "Saved: press Reconfigure network to apply" : "Could not save the mode";
}

async function refreshNetwork() {
  try {
    const res = await fetch("/api/network");
    const data = await res.json();

    $("eth-iface").textContent = data.eth.iface ? `(${data.eth.iface})` : "";
    $("eth-up").textContent = data.eth.reconfiguring
      ? "🔄 reconfiguring..."
      : (data.eth.up ? "connected" : "disconnected");
    $("eth-mode").textContent = data.eth.mode || "-";
    $("eth-listening-line").classList.toggle("hidden", !data.eth.listening);
    if (data.eth.listening) $("eth-listening-seconds").textContent = data.eth.listen_seconds ?? "-";
    const heard = data.eth.heard;
    const heardLine = $("eth-heard-line");
    heardLine.classList.toggle("hidden", !heard || data.eth.listening);
    if (heard && !data.eth.listening) {
      heardLine.textContent = heard.cidr
        ? `Heard ${heard.hosts_heard} host${heard.hosts_heard === 1 ? "" : "s"} on ${heard.cidr}`
          + (heard.gateway ? `, gateway probably ${heard.gateway}` : "") + ` in ${heard.seconds}s`
          + (heard.others && heard.others.length ? ` (also seen: ${heard.others.join(", ")})` : "")
        : `Nothing heard in ${heard.seconds}s: no traffic to deduce a network from`;
    }
    $("eth-probing-line").classList.toggle("hidden", !data.eth.probing);
    if (data.eth.probing) {
      $("eth-probing-index").textContent = data.eth.probe_index ?? "-";
      $("eth-probing-total").textContent = data.eth.probe_total ?? "-";
      $("eth-probing-cidr").textContent = data.eth.probe_cidr || "-";
      $("eth-probing-timeout").textContent = data.eth.probe_timeout ?? "-";
    }
    renderAddressList("eth-addresses", data.eth.addresses);
    $("eth-last-change").textContent = formatAgo(data.eth.last_change);
    renderEthCandidates(data.eth.candidates);

    const errLine = $("eth-error-line");
    if (data.eth.error) {
      errLine.classList.remove("hidden");
      $("eth-error").textContent = data.eth.error;
    } else {
      errLine.classList.add("hidden");
    }

    renderWifiBoxes(data.wifi);
    renderVpnBoxes(data.vpn);

    return data;
  } catch (e) {
    console.error("refreshNetwork", e);
  }
}

function renderNetworkCell(d) {
  let cell = escapeHtml(d.network) || "-";
  // vlan_id (P4): quasi sempre assente (la maggior parte delle porte sono
  // "access", lo switch toglie il tag 802.1Q prima di consegnare il
  // frame) — mostrato solo quando c'e' davvero, non una colonna sempre
  // visibile e vuota per il 99% degli scan.
  if (d.vlan_id !== null && d.vlan_id !== undefined) {
    cell += ` <span class="vlan-badge" title="802.1Q VLAN tag seen on this device's traffic">VLAN ${d.vlan_id}</span>`;
  }
  // ipv6_addresses (P4): idem, mostrato solo se il device ha davvero
  // risposto al probe IPv6 (ff02::1) — quasi sempre assente su reti dove
  // IPv6 e' disabilitato lato router/host.
  if (d.ipv6_addresses && d.ipv6_addresses.length > 0) {
    const title = escapeHtml(d.ipv6_addresses.join(", "));
    cell += ` <span class="vlan-badge" title="Responded to ICMPv6 Echo Request on ff02::1: ${title}">IPv6</span>`;
  }
  return cell;
}

function renderPorts(device) {
  if (device.limited) return '<span title="Found without an address of its own: MAC and vendor only, no ports or banners">-</span>';
  const openPorts = device.open_ports;
  if (openPorts && openPorts.length > 0) {
    return openPorts.map((p) => `${p.port}/${escapeHtml(p.service)}`).join(", ");
  }
  if (device.onvif_xaddr) {
    // No ports scanned because the IP isn't reachable over unicast on
    // this network: the only evidence is the multicast reply.
    return '<span class="badge badge-warn">ONVIF multicast</span>';
  }
  return "-";
}

function renderModelCell(d) {
  if (!d.model) return "-";
  // model_source e' sempre valorizzato quando model lo e' (scan_engine
  // popola entrambi insieme): il nome non e' mai indovinato/pattern-matchato
  // da altri campi, e' esattamente cio' che il dispositivo ha dichiarato di
  // se stesso — il tooltip lo rende esplicito invece di lasciarlo ambiguo.
  const sourceLabel = d.model_source === "onvif" ? "self-reported via ONVIF"
    : d.model_source === "mdns" ? "self-reported via mDNS/Bonjour"
    : null;
  const title = sourceLabel ? ` title="${escapeHtml(sourceLabel)}"` : "";
  return `<span${title}>${escapeHtml(d.model)}</span>`;
}

function renderVendorCell(d) {
  // vendor_source (P4 richer vendor fingerprinting): "oui" (default MAC
  // lookup) / "banner" (fallback quando l'OUI non sa nulla, indovinato dal
  // banner HTTP del dispositivo) / "onvif" (auto-dichiarato, il piu'
  // affidabile) — reso esplicito invece di mostrare lo stesso nome vendor
  // a prescindere da quanto sia affidabile la fonte.
  const sourceLabel = d.vendor_source === "onvif" ? "self-reported via ONVIF"
    : d.vendor_source === "snmp" ? "self-reported via SNMP (sysDescr)"
    : d.vendor_source === "banner" ? "guessed from the device's own HTTP banner (MAC vendor unknown)"
    : d.vendor_source === "oui" ? "from MAC vendor lookup (OUI database)"
    : null;
  const title = sourceLabel ? ` title="${escapeHtml(sourceLabel)}"` : "";
  return `<span${title}>${escapeHtml(d.vendor)}</span>`;
}

function deviceTypeCell(d) {
  if (d.network_mismatch) {
    return '<span class="badge badge-warn">⚠️ ' + escapeHtml(d.device_type) + ' — out of network</span>';
  }
  if (d.is_camera) {
    return '<span class="badge badge-ok">📹 ' + escapeHtml(d.device_type) + '</span>';
  }
  return escapeHtml(d.device_type);
}

function renderAllTable(devices) {
  const tbody = $("table-all");
  $("count-all").textContent = devices.length;
  if (devices.length === 0) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty">No data yet — start a scan</td></tr>';
    return;
  }
  tbody.innerHTML = devices.map((d) => `
    <tr>
      <td>${escapeHtml(d.ip)}</td>
      <td>${escapeHtml(d.mac) || "-"}</td>
      <td>${renderVendorCell(d)}</td>
      <td>${renderModelCell(d)}</td>
      <td>${escapeHtml(d.hostname)}</td>
      <td>${escapeHtml(d.iface)}</td>
      <td>${renderNetworkCell(d)}</td>
      <td>${renderPorts(d)}${deepScanButton(d)}</td>
      <td>${deviceTypeCell(d)}</td>
    </tr>
  `).join("");
}

function isAtLeastOperator() {
  return CURRENT_USER.role === "operator" || CURRENT_USER.role === "admin";
}

function deepScanButton(d) {
  // Solo per dispositivi raggiungibili davvero (non i fantasmi ONVIF fuori
  // rete) e per chi puo' avviare uno scan: il server rifiuta comunque.
  if (!isAtLeastOperator() || d.network_mismatch) return "";
  const done = d.deep_scan ? ` title="Deep scan done: ${escapeHtml(d.deep_scan.ports)}"` : "";
  return `<button class="btn tiny btn-deep-scan" data-ip="${escapeHtml(d.ip)}"${done}>🔎 ${d.deep_scan ? "Again" : "Deep scan"}</button>`;
}

function renderCameraRowOk(d) {
  return `
    <tr>
      <td>${escapeHtml(d.ip)}</td>
      <td>${escapeHtml(d.mac)}</td>
      <td>${renderVendorCell(d)}</td>
      <td>${renderModelCell(d)}</td>
      <td>${renderPorts(d)}</td>
      <td>${d.rtsp_url ? '<a class="link" title="Guessed from an open RTSP port, not a verified working stream" href="' + escapeHtml(d.rtsp_url) + '">' + escapeHtml(d.rtsp_url) + "</a>" : "-"}</td>
      <td>${d.admin_url ? '<a class="link" title="Guessed from an open web port, not confirmed to be the device\'s admin panel" target="_blank" href="' + escapeHtml(d.admin_url) + '">open</a>' : "-"}</td>
      <td>${escapeHtml((d.reasons || []).join("; "))}</td>
    </tr>
  `;
}

function renderCameraRowMismatch(d) {
  return `
    <tr>
      <td>${escapeHtml(d.ip)}</td>
      <td>${renderVendorCell(d)}</td>
      <td>${renderModelCell(d)}</td>
      <td>${escapeHtml(d.iface) || "-"}</td>
      <td>${d.onvif_xaddr ? '<a class="link" href="' + escapeHtml(d.onvif_xaddr) + '">' + escapeHtml(d.onvif_xaddr) + "</a>" : "-"}</td>
    </tr>
  `;
}

function renderCameraTables(devices) {
  const ok = devices.filter((d) => !d.network_mismatch);
  const mismatch = devices.filter((d) => d.network_mismatch);

  $("count-cameras").textContent = devices.length;
  $("count-cameras-ok").textContent = ok.length;
  $("count-cameras-mismatch").textContent = mismatch.length;

  const tbodyOk = $("table-cameras-ok");
  tbodyOk.innerHTML = ok.length === 0
    ? '<tr><td colspan="7" class="empty">No cameras found</td></tr>'
    : ok.map(renderCameraRowOk).join("");

  const showMismatch = mismatch.length > 0;
  $("mismatch-group-title").classList.toggle("hidden", !showMismatch);
  $("mismatch-group-note").classList.toggle("hidden", !showMismatch);
  $("table-mismatch-wrap").classList.toggle("hidden", !showMismatch);
  if (showMismatch) {
    $("table-cameras-mismatch").innerHTML = mismatch.map(renderCameraRowMismatch).join("");
  }
}

function updateStatTile(id, value) {
  $(id).textContent = value;
  $(id).closest(".stat-tile").classList.toggle("stat-tile-zero", value === 0);
}

function refreshStats(devices) {
  const cameras = devices.filter((d) => d.is_camera);
  const mismatch = devices.filter((d) => d.network_mismatch);
  const infra = devices.filter((d) => d.is_network_infra);

  updateStatTile("stat-devices", devices.length);
  updateStatTile("stat-cameras", cameras.length);
  updateStatTile("stat-mismatch", mismatch.length);
  updateStatTile("stat-infra", infra.length);
}

async function refreshSecurityStats() {
  try {
    const res = await fetch("/api/security/summary");
    const counts = await res.json();
    updateStatTile("stat-critical", counts.critical || 0);
    updateStatTile("stat-high", counts.high || 0);
    updateStatTile("stat-medium", counts.medium || 0);
  } catch (e) {
    console.error("refreshSecurityStats", e);
  }
}

let scanWasRunning = false;

async function refreshScan() {
  try {
    const res = await fetch("/api/scan/status");
    const state = await res.json();

    const running = state.running;
    if (scanWasRunning && !running && !$("panel-history").classList.contains("hidden")) refreshHistory();
    scanWasRunning = running;
    $("btn-scan-start").disabled = running;
    $("scan-status").textContent = running
      ? `Scanning... (${state.progress}/${state.total || "?"}) ${state.current_ip || ""}`
      : (state.error ? `Error: ${state.error}` : "Idle");

    const pct = state.total > 0 ? Math.round((state.progress / state.total) * 100) : 0;
    $("progress-fill").style.width = pct + "%";
    $("progress-label").textContent = running ? `${pct}%` : "";

    const devices = state.devices || [];
    renderAllTable(devices);
    renderCameraTables(devices.filter((d) => d.is_camera));
    refreshStats(devices);
  } catch (e) {
    console.error("refreshScan", e);
  }
}

function renderReportText(text, targetId = "report-text") {
  // Evidenzia solo righe con un prefisso ESATTO e noto (il testo e'
  // sempre escaped PRIMA di questo controllo, quindi anche se un campo
  // controllato dal dispositivo scansionato coincidesse per caso con uno
  // di questi prefissi non ci sarebbe nessun rischio, solo una riga
  // colorata per errore — puramente cosmetico, non un problema di
  // sicurezza).
  const escaped = escapeHtml(text);
  const html = escaped.split("\n").map((line) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("Critical:")) return `<span class="sev-line sev-critical">${line}</span>`;
    if (trimmed.startsWith("High:")) return `<span class="sev-line sev-high">${line}</span>`;
    if (trimmed.startsWith("Medium:")) return `<span class="sev-line sev-medium">${line}</span>`;
    if (trimmed.startsWith("Low:")) return `<span class="sev-line sev-low">${line}</span>`;
    if (trimmed.startsWith("⚠")) return `<span class="sev-line sev-warn">${line}</span>`;
    return line;
  }).join("\n");
  $(targetId).innerHTML = html;
}

async function refreshReport() {
  try {
    const res = await fetch("/api/report");
    const data = await res.json();
    renderReportText(data.text || "No data.");
  } catch (e) {
    $("report-text").textContent = "Failed to fetch the report.";
  }
}

function formatTimestamp(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString();
}

async function refreshHistory() {
  try {
    const res = await fetch("/api/history/scans?limit=20");
    const data = await res.json();
    const scans = data.scans || [];

    $("table-history-scans").innerHTML = scans.length
      ? scans.map((s) => `
          <tr>
            <td>${s.id}</td>
            <td>${formatTimestamp(s.started_at)}</td>
            <td>${formatTimestamp(s.finished_at)}</td>
            <td>${s.device_count}</td>
            <td>
              <button class="btn small btn-audit-report" data-scan-id="${s.id}">📋 Audit report</button>
              <a class="btn small" href="/api/audit/report?scan_id=${s.id}&format=pdf" title="Save this scan's audit report as a PDF file">⬇ PDF</a>
            </td>
          </tr>
        `).join("")
      : '<tr><td colspan="5" class="empty">No saved scans yet — run one first.</td></tr>';

    const options = scans.map((s) => `<option value="${s.id}">#${s.id} — ${formatTimestamp(s.started_at)}</option>`).join("");
    $("compare-old-scan").innerHTML = options;
    $("compare-new-scan").innerHTML = options;
    if (scans.length > 1) {
      $("compare-old-scan").value = scans[1].id;
      $("compare-new-scan").value = scans[0].id;
    }
  } catch (e) {
    console.error("refreshHistory (scans)", e);
  }

  try {
    const res = await fetch("/api/history/assets?limit=500");
    const data = await res.json();
    const assets = data.assets || [];
    $("table-history-assets").innerHTML = assets.length
      ? assets.map((a) => `
          <tr>
            <td>${escapeHtml(a.mac)}</td>
            <td>${escapeHtml(a.last_vendor) || "-"}</td>
            <td>${escapeHtml(a.last_device_type) || "-"}</td>
            <td>${formatTimestamp(a.first_seen)}</td>
            <td>${formatTimestamp(a.last_seen)}</td>
            <td>${a.times_seen}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="6" class="empty">No known assets yet.</td></tr>';
  } catch (e) {
    console.error("refreshHistory (assets)", e);
  }

  try {
    const res = await fetch("/api/topology/map");
    renderNetMap(await res.json());
  } catch (e) {
    console.error("refreshHistory (netmap)", e);
  }

  try {
    const res = await fetch("/api/topology");
    const topology = await res.json();
    const ifaces = Object.keys(topology).sort();
    $("topology-box").innerHTML = ifaces.length
      ? ifaces.map((iface) => {
          const info = topology[iface];
          const neighbors = info.neighbors || [];
          return `
            <div class="net-box">
              <div class="net-title">🔌 ${escapeHtml(iface)} <span class="iface-name">(${escapeHtml(info.cidr) || "-"})</span></div>
              <div class="net-line">Gateway: <span>${escapeHtml(info.gateway) || "-"}</span></div>
              <div class="net-line">LLDP/CDP neighbors:</div>
              ${neighbors.length
                ? neighbors.map((n) => `
                    <div class="addr-row">
                      <span>${escapeHtml(n.system_name || n.chassis_id || "?")}</span>
                      <span class="iface-name">${escapeHtml(n.protocol).toUpperCase()} · port ${escapeHtml(n.port_id) || "?"}</span>
                    </div>
                  `).join("")
                : '<div class="addr-empty">None seen this scan</div>'}
            </div>
          `;
        }).join("")
      : '<p class="modal-desc">No topology data yet — run a scan first.</p>';
  } catch (e) {
    console.error("refreshHistory (topology)", e);
  }
}

function renderNetMap(map) {
  const box = $("netmap-box");
  if (!box) return;
  if (!map.networks || !map.networks.length) {
    box.innerHTML = '<p class="modal-desc">No map yet — run a scan first.</p>';
    return;
  }
  const W = 1000, COLS = 2, BW = 218, BH = 46, GX = 14, GY = 10, DX = 420, NX = 200, NW = 150, NH = 66;
  const trunc = (t, n) => (t && t.length > n ? t.slice(0, n - 1) + "…" : t || "");
  const ROLE = { dhcp: "DHCP", dns: "DNS", gateway: "gateway", scanner: "this scanner", bridge: "bridge" };
  const path = map.uplink;
  const pathH = path ? 92 : 0;
  const bands = [];
  const wifiIps = new Set((map.links || []).filter((l) => l.kind === "wifi").flatMap((l) => [l.a, l.b]));
  let y = 8 + pathH;
  map.networks.forEach((net) => {
    let devs = map.devices.filter((d) => d.iface === net.iface && d.network === net.cidr);
    const hubDev = net.hub ? devs.find((d) => d.ip === net.hub.ip) : null;
    if (hubDev) devs = devs.filter((d) => d !== hubDev);
    const byIp = (a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true });
    const portNo = (d) => (d.port ? parseInt(String(d.port).replace(/\D/g, ""), 10) || 999 : 1000);
    devs.sort(hubDev
      ? (a, b) => (portNo(a) - portNo(b)) || (b.is_self - a.is_self) || (b.is_gateway - a.is_gateway) || byIp(a, b)
      : (a, b) => (b.is_self - a.is_self) || (b.is_gateway - a.is_gateway) || byIp(a, b));
    const cols = hubDev || devs.some((d) => wifiIps.has(d.ip)) ? 1 : COLS;
    const listed = new Set(devs.map((d) => d.ip));
    const under = (d) => hubDev && d.behind && listed.has(d.behind);
    const list = [];
    devs.filter((d) => !under(d)).forEach((d) => {
      list.push({ d, indent: 0 });
      devs.filter((k) => under(k) && k.behind === d.ip).forEach((k) => list.push({ d: k, indent: 1, parent: d }));
    });
    const rows = Math.max(1, Math.ceil(list.length / cols));
    const h = Math.max(rows * (BH + GY) + 14, NH + 14);
    bands.push({ net, devs, list, hubDev, cols, y, h, cy: y + h / 2 });
    y += h + 6;
  });
  const H = y + 4;
  const selfY = pathH + (H - pathH) / 2;
  const pos = {};
  let lines = "", boxes = "";

  if (path) {
    const hopW = 138, hopGap = 22, top = 8;
    const chain = [{ title: "This scanner", sub: "", cls: "nm-self" }].concat(path.hops.map((h) => ({
      title: h.label || (h.ip ? (h.is_public ? "Provider router" : "Router") : "no reply"),
      sub: h.ip ? `${h.ip}${h.rtt_ms != null ? " · " + h.rtt_ms + " ms" : ""}` : `hop ${h.ttl}`,
      cls: h.is_public ? "nm-gw" : "",
    })));
    if (path.internet) chain.push({ title: "Internet", sub: path.target ? "via " + path.target : "", cls: "nm-net-ethernet" });
    chain.forEach((c, i) => {
      const x = 14 + i * (hopW + hopGap);
      if (x + hopW > W + 40) return;
      if (i > 0) lines += `<path class="nm-line" d="M${x - hopGap} ${top + 26} H ${x}"/><path class="nm-line" d="M${x - 6} ${top + 22} L ${x} ${top + 26} L ${x - 6} ${top + 30}"/>`;
      boxes += `<g><rect class="nm-box ${c.cls}" x="${x}" y="${top}" width="${hopW}" height="52" rx="8"/>
        <text x="${x + 9}" y="${top + 22}" font-size="12">${escapeHtml(trunc(c.title, 17))}</text>
        <text class="nm-dim" x="${x + 9}" y="${top + 38}">${escapeHtml(trunc(c.sub, 24))}</text></g>`;
    });
    boxes += `<text class="nm-tag" x="14" y="${top + 68}">Path to the Internet (first hops of a traceroute)</text>`;
    lines += `<path class="nm-line" d="M73 ${top + 52} V ${selfY - 28}"/>`;
  }

  bands.forEach((b) => {
    lines += `<path class="nm-line" d="M150 ${selfY} C 175 ${selfY} 175 ${b.cy} ${NX} ${b.cy}"/>`;
    const HX = NX + NW + 24, HW = 172, HH = 54;
    const dx = b.hubDev ? HX + HW + 90 : DX;
    const busX = b.hubDev ? dx - 66 : dx - 18;
    if (b.hubDev) {
      lines += `<path class="nm-line" d="M${NX + NW} ${b.cy} H ${HX}"/><path class="nm-line" d="M${HX + HW} ${b.cy} H ${busX}"/>`;
      const hubSource = { snmp: "ports read from the switch", lldp: "port from LLDP", inferred: "links deduced" }[b.net.hub.source] || "";
      boxes += `<g><title>${escapeHtml(b.hubDev.label)} — ${escapeHtml(b.hubDev.ip)}${b.hubDev.mac ? " — " + escapeHtml(b.hubDev.mac) : ""}</title>
        <rect class="nm-box nm-hub" x="${HX}" y="${b.cy - HH / 2}" width="${HW}" height="${HH}" rx="9"/>
        <text x="${HX + 10}" y="${b.cy - 8}" font-size="12.5">${escapeHtml(trunc(b.hubDev.label, 22))}</text>
        <text class="nm-dim" x="${HX + 10}" y="${b.cy + 7}">${escapeHtml(b.hubDev.ip)} · switch</text>
        <text class="nm-tag" x="${HX + 10}" y="${b.cy + 21}">${escapeHtml(hubSource)}</text></g>`;
    } else if (b.devs.length) {
      lines += `<path class="nm-line" d="M${NX + NW} ${b.cy} H ${busX}"/>`;
    }
    if (b.devs.length) {
      const mainRows = b.list.map((e, i) => (e.indent ? -1 : i)).filter((i) => i >= 0);
      const lastRow = Math.floor(mainRows[mainRows.length - 1] / b.cols);
      const firstY = b.y + 7 + BH / 2, lastY = b.y + 7 + lastRow * (BH + GY) + BH / 2;
      lines += `<path class="nm-line" d="M${busX} ${firstY} V ${lastY}"/>`;
    }
    const placed = new Map();
    b.list.forEach((entry, i) => {
      const d = entry.d, col = i % b.cols, row = Math.floor(i / b.cols);
      const ind = entry.indent * 54, bw = BW - ind;
      const x = dx + col * (BW + GX) + ind, dy = b.y + 7 + row * (BH + GY);
      placed.set(d.ip, { x, dy });
      pos[d.ip + "|" + d.network] = { x, y: dy, w: bw };
      pos[d.ip] = pos[d.ip] || { x, y: dy, w: bw };
      const deduced = b.hubDev && d.attach !== "seen" ? ' stroke-dasharray="5 4"' : "";
      if (entry.indent) {
        const par = placed.get(entry.parent.ip);
        lines += `<path class="${d.behind_wifi ? "nm-wifi" : "nm-line"}" d="M${par.x + 16} ${par.dy + BH} V ${dy + BH / 2} H ${x}"/>`;
        if (d.via) boxes += `<text class="nm-tag${d.behind_wifi ? " nm-wifi-text" : ""}" x="${par.x + 20}" y="${dy + BH / 2 - 3}">${escapeHtml(trunc(d.via, 7))}</text>`;
      } else {
        lines += `<path class="nm-line" d="M${busX} ${dy + BH / 2} H ${x}"${deduced}/>`;
        if (b.hubDev && d.port) boxes += `<text class="nm-tag" x="${busX + 8}" y="${dy + BH / 2 - 4}">${escapeHtml(d.port)}</text>`;
      }
      const cls = "nm-box" + (d.is_self ? " nm-self" : "") + (d.is_gateway ? " nm-gw" : "") + (d.is_bridge ? " nm-bridge" : "");
      const tags = (d.roles || []).filter((r) => r !== "switch").map((r) => ROLE[r] || r).join(" · ");
      const extra = d.ips && d.ips.length > 1 ? ` +${d.ips.length - 1}` : "";
      boxes += `<g><title>${escapeHtml(d.label)} — ${escapeHtml((d.ips || [d.ip]).join(", "))}${d.mac ? " — " + escapeHtml(d.mac) : ""}${d.vendor ? " — " + escapeHtml(d.vendor) : ""}${d.port_name ? " — " + escapeHtml(d.port_name) : ""}</title>
        <rect class="${cls}" x="${x}" y="${dy}" width="${bw}" height="${BH}" rx="7"/>
        <text x="${x + 10}" y="${dy + 18}" font-size="12.5">${escapeHtml(trunc(d.label, tags ? 19 - Math.round(ind / 8) : 26 - Math.round(ind / 8)))}</text>
        <text class="nm-dim" x="${x + 10}" y="${dy + 34}">${escapeHtml(d.ip)}${extra}${d.device_type ? " · " + escapeHtml(trunc(d.device_type, 16)) : ""}</text>
        ${tags ? `<text class="nm-tag" x="${x + bw - 8}" y="${dy + 14}" text-anchor="end">${escapeHtml(trunc(tags, 30 - Math.round(ind / 6)))}</text>` : ""}</g>`;
    });
    const dhcp = (b.net.dhcp || []).map((o) => o.server).join(", ");
    boxes += `<g><rect class="nm-box nm-net-${escapeHtml(b.net.kind)}" x="${NX}" y="${b.cy - NH / 2}" width="${NW}" height="${NH}" rx="9"/>
      <text x="${NX + 12}" y="${b.cy - 15}" font-size="12.5">${escapeHtml((b.net.ifaces || [b.net.iface]).length > 1 ? b.net.ifaces.join(" + ") : b.net.iface + " · " + b.net.kind)}</text>
      <text class="nm-dim" x="${NX + 12}" y="${b.cy}">${escapeHtml(b.net.cidr || "")}</text>
      <text class="nm-tag" x="${NX + 12}" y="${b.cy + 14}">gateway ${escapeHtml(b.net.gateway || "-")}</text>
      <text class="nm-tag" x="${NX + 12}" y="${b.cy + 26}">${dhcp ? "DHCP " + escapeHtml(trunc(dhcp, 20)) : "DHCP not seen"}</text></g>`;
  });
  boxes = `<g><rect class="nm-box nm-self" x="14" y="${selfY - 28}" width="136" height="56" rx="10"/>
    <text x="26" y="${selfY - 4}" font-size="13" font-weight="600">This scanner</text>
    <text class="nm-dim" x="26" y="${selfY + 14}">${map.networks.length} network${map.networks.length === 1 ? "" : "s"}</text></g>` + boxes;
  let links = "";
  (map.links || []).forEach((l) => {
    const a = pos[l.a], b = pos[l.b];
    if (!a || !b) return;
    const ax = a.x + (a.w || BW), bx = b.x + (b.w || BW), ay = a.y + BH / 2, by = b.y + BH / 2;
    const wifi = l.kind === "wifi";
    links += `<path class="${wifi ? "nm-wifi" : "nm-same"}" d="M${ax} ${ay} C ${ax + 46} ${ay} ${bx + 46} ${by} ${bx} ${by}"/>`;
    if (wifi) links += `<text class="nm-tag nm-wifi-text" x="${Math.max(ax, bx) + 38}" y="${(ay + by) / 2 + 3}">Wi-Fi${l.via ? " " + escapeHtml(trunc(l.via, 7)) : ""}</text>`;
  });
  box.innerHTML = `<svg class="netmap-svg" viewBox="0 0 ${W + 60} ${H}" role="img" aria-label="Network map">${lines}${links}${boxes}</svg>`;
}

async function compareScans() {
  const oldId = $("compare-old-scan").value;
  const newId = $("compare-new-scan").value;
  const box = $("compare-result");
  if (!oldId || !newId) {
    box.style.display = "block";
    box.textContent = "Pick two scans to compare.";
    return;
  }
  box.style.display = "block";
  box.textContent = "Comparing...";
  try {
    const res = await fetch(`/api/history/compare?old=${oldId}&new=${newId}`);
    const diff = await res.json();
    const lines = [];
    lines.push(`Comparing scan #${oldId} -> #${newId}`);
    lines.push("");
    lines.push(`${diff.added.length} device(s) added:`);
    diff.added.forEach((d) => lines.push(`  + ${d.ip} (${d.mac}) ${d.vendor || ""}`));
    lines.push("");
    lines.push(`${diff.removed.length} device(s) removed:`);
    diff.removed.forEach((d) => lines.push(`  - ${d.ip} (${d.mac}) ${d.vendor || ""}`));
    lines.push("");
    lines.push(`${diff.changed.length} device(s) changed:`);
    diff.changed.forEach((c) => lines.push(`  ~ ${c.new.ip} (${c.mac}): ${c.fields.join(", ")}`));
    box.textContent = lines.join("\n");
  } catch (e) {
    box.textContent = "Failed to compare scans.";
  }
}

async function refreshWebhookConfig() {
  try {
    const res = await fetch("/api/settings/webhook");
    if (!res.ok) return;  // non-admin: 403, il campo resta nascosto insieme al resto della sezione
    const data = await res.json();
    $("webhook-url").value = data.url || "";
    $("webhook-enabled").checked = !!data.enabled;
  } catch (e) {
    console.error("refreshWebhookConfig", e);
  }
}

async function saveWebhookConfig() {
  const msg = $("webhook-msg");
  msg.textContent = "Saving...";
  try {
    const res = await fetch("/api/settings/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("webhook-url").value.trim(), enabled: $("webhook-enabled").checked }),
    });
    const data = await res.json();
    msg.textContent = data.message || "";
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function refreshMonitoringConfig() {
  try {
    const res = await fetch("/api/settings/monitoring");
    if (!res.ok) return;  // non-admin: 403, il campo resta nascosto insieme al resto della sezione
    const data = await res.json();
    $("monitoring-enabled").checked = !!data.enabled;
    $("monitoring-interval").value = data.interval_minutes;
  } catch (e) {
    console.error("refreshMonitoringConfig", e);
  }
}

async function saveMonitoringConfig() {
  const msg = $("monitoring-msg");
  msg.textContent = "Saving...";
  try {
    const res = await fetch("/api/settings/monitoring", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: $("monitoring-enabled").checked,
        interval_minutes: $("monitoring-interval").value,
      }),
    });
    const data = await res.json();
    msg.textContent = data.message || "";
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

// Scan targets (P4): stato locale non ancora salvato (l'utente puo'
// aggiungere/rimuovere reti custom prima di premere "Save", che manda
// tutta la lista in un colpo solo — vedi scanner.targets.set_config,
// rifiuta l'intera lista se anche un solo CIDR non e' valido).
let _pendingCustomTargets = [];
// Reti rilevate che l'operatore ha tolto dallo scan (CIDR), e quelle viste
// adesso dall'anteprima: la lista a caselle si disegna da entrambe, cosi' una
// rete tolta ma non piu' collegata resta visibile e si puo' rimettere.
let _pendingExcluded = new Set();
let _detectedNetworks = [];

function renderDetectedNetworks() {
  const box = $("targets-detected-list");
  const auto = $("targets-auto-interfaces").checked;
  const known = new Set(_detectedNetworks.map((n) => n.cidr));
  const rows = _detectedNetworks.map((n) => ({ cidr: n.cidr, iface: n.iface, absent: false }));
  for (const cidr of _pendingExcluded) {
    if (!known.has(cidr)) rows.push({ cidr, iface: null, absent: true });
  }
  box.innerHTML = rows.length
    ? rows.map((r) => `
        <label class="user-row">
          <span>
            <input type="checkbox" class="chk-detected-network" data-cidr="${escapeHtml(r.cidr)}"
              ${_pendingExcluded.has(r.cidr) ? "" : "checked"} ${auto ? "" : "disabled"}>
            <span class="mono">${escapeHtml(r.cidr)}</span>
          </span>
          <span class="iface-name">${r.absent ? "not connected now" : escapeHtml(r.iface)}</span>
        </label>
      `).join("")
    : '<p class="modal-desc">No network detected right now.</p>';
}

function renderTargetsCustomList() {
  const list = $("targets-custom-list");
  list.innerHTML = _pendingCustomTargets.length
    ? _pendingCustomTargets.map((cidr) => `
        <div class="user-row">
          <span class="mono">${escapeHtml(cidr)}</span>
          <button class="btn small btn-remove-target" data-cidr="${escapeHtml(cidr)}">🗑 Remove</button>
        </div>
      `).join("")
    : '<p class="modal-desc">No custom networks configured.</p>';
}

async function refreshScanTargets() {
  try {
    const res = await fetch("/api/settings/targets");
    if (!res.ok) return;  // viewer: 403, la sezione resta comunque nascosta da applyRoleBasedTabs
    const data = await res.json();
    $("targets-auto-interfaces").checked = !!data.auto_interfaces;
    _pendingCustomTargets = data.custom || [];
    _pendingExcluded = new Set(data.excluded || []);
    renderTargetsCustomList();
    renderDetectedNetworks();
  } catch (e) {
    console.error("refreshScanTargets", e);
  }
  refreshScanTargetsPreview();
}

async function refreshScanTargetsPreview() {
  const box = $("scan-targets-preview");
  try {
    const res = await fetch("/api/scan/targets");
    if (!res.ok) return;
    const data = await res.json();
    _detectedNetworks = data.detected || [];
    renderDetectedNetworks();
    const lines = [];
    for (const n of data.interfaces) {
      lines.push(`<div class="addr-row"><span>${escapeHtml(n.cidr)}</span><span class="iface-name">${escapeHtml(n.iface)}</span></div>`);
    }
    for (const n of data.routed) {
      lines.push(`<div class="addr-row"><span>${escapeHtml(n.cidr)}</span><span class="iface-name">${escapeHtml(n.iface)} · routed (ICMP only)</span></div>`);
    }
    box.innerHTML = lines.length ? lines.join("") : '<div class="addr-empty">Nothing to scan right now.</div>';
  } catch (e) {
    console.error("refreshScanTargetsPreview", e);
  }
}

function addTargetNetwork() {
  const input = $("targets-custom-input");
  const cidr = input.value.trim();
  if (!cidr) return;
  if (!_pendingCustomTargets.includes(cidr)) {
    _pendingCustomTargets.push(cidr);
    renderTargetsCustomList();
  }
  input.value = "";
}

function removeTargetNetwork(cidr) {
  _pendingCustomTargets = _pendingCustomTargets.filter((c) => c !== cidr);
  renderTargetsCustomList();
}

async function saveScanTargets() {
  const msg = $("targets-msg");
  msg.textContent = "Saving...";
  try {
    const res = await fetch("/api/settings/targets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        auto_interfaces: $("targets-auto-interfaces").checked,
        custom: _pendingCustomTargets,
        excluded: Array.from(_pendingExcluded),
      }),
    });
    const data = await res.json();
    msg.textContent = data.message || "";
    if (data.ok) refreshScanTargetsPreview();
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function viewAuditReport(scanId) {
  const box = $("audit-report-text");
  $("audit-report-box").classList.remove("hidden");
  $("audit-report-pdf").href = `/api/audit/report?scan_id=${scanId}&format=pdf`;
  $("audit-report-txt").href = `/api/audit/report?scan_id=${scanId}&format=txt`;
  box.textContent = "Loading...";
  try {
    const res = await fetch(`/api/audit/report?scan_id=${scanId}`);
    const data = await res.json();
    if (!res.ok) {
      box.textContent = data.message || "Failed to load the audit report.";
      return;
    }
    renderReportText(data.text, "audit-report-text");
  } catch (e) {
    box.textContent = "Failed to load the audit report.";
  }
}

function applyRoleBasedTabs() {
  // Viewer: solo Devices/Cameras (le uniche due tab visibili). Operator:
  // tutto tranne Settings (report/history/topology sono anche a livello
  // API "operator", non solo nascosti qui). Admin: tutto.
  const isAtLeastOperator = CURRENT_USER.role === "operator" || CURRENT_USER.role === "admin";
  const isAdmin = CURRENT_USER.role === "admin";
  document.querySelector('.tab-btn[data-tab="report"]').classList.toggle("hidden", !isAtLeastOperator);
  document.querySelector('.tab-btn[data-tab="history"]').classList.toggle("hidden", !isAtLeastOperator);
  document.querySelector('.tab-btn[data-tab="settings"]').classList.toggle("hidden", !isAdmin);
  // Scan targets e' operator-level lato API (chi puo' avviare uno scan
  // puo' decidere cosa scansiona), non admin-only come il resto delle
  // Settings — vive per questo nella card "Device scan", non li'.
  $("scan-targets-section").classList.toggle("hidden", !isAtLeastOperator);
  $("scan-port-profile").classList.toggle("hidden", !isAtLeastOperator);
}

function setupTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      $("panel-all").classList.toggle("hidden", tab !== "all");
      $("panel-cameras").classList.toggle("hidden", tab !== "cameras");
      $("panel-report").classList.toggle("hidden", tab !== "report");
      $("panel-history").classList.toggle("hidden", tab !== "history");
      $("panel-settings").classList.toggle("hidden", tab !== "settings");
      if (tab === "report") refreshReport();
      if (tab === "history") refreshHistory();
      if (tab === "settings") refreshUsers();
    });
  });
}

async function refreshUsers() {
  $("settings-my-account").textContent = CURRENT_USER.username
    ? `Signed in as ${CURRENT_USER.username} (role: ${CURRENT_USER.role}).`
    : "";

  const isAdmin = CURRENT_USER.role === "admin";
  $("settings-admin-section").classList.toggle("hidden", !isAdmin);

  const select = $("change-pass-username");
  if (!isAdmin) {
    // Un utente non-admin puo' cambiare solo la propria password (vedi
    // check self-or-admin lato server): niente dropdown, solo il proprio
    // username, per non far credere che si possa scegliere altro.
    select.innerHTML = `<option value="${escapeHtml(CURRENT_USER.username)}">${escapeHtml(CURRENT_USER.username)}</option>`;
    select.disabled = true;
    return;
  }
  select.disabled = false;
  refreshWebhookConfig();
  refreshMonitoringConfig();

  const list = $("settings-user-list");
  try {
    const res = await fetch("/api/settings/users");
    const data = await res.json();
    const users = data.users || [];

    list.innerHTML = users.map((u) => `
      <div class="user-row">
        <span>👤 ${escapeHtml(u.username)} <span class="role-badge">${escapeHtml(u.role)}</span></span>
        <button class="btn small btn-remove-user" data-username="${escapeHtml(u.username)}" ${users.length <= 1 ? "disabled" : ""}>🗑 Remove</button>
      </div>
    `).join("");

    const current = select.value;
    const usernames = users.map((u) => u.username);
    select.innerHTML = usernames.map((u) => `<option value="${escapeHtml(u)}">${escapeHtml(u)}</option>`).join("");
    if (usernames.includes(current)) select.value = current;
  } catch (e) {
    list.innerHTML = "Failed to fetch users.";
  }
}

async function addUser() {
  const username = $("new-user-username").value.trim();
  const password = $("new-user-password").value;
  const role = $("new-user-role").value;
  const msg = $("add-user-msg");
  msg.textContent = "Adding...";
  try {
    const res = await fetch("/api/settings/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, role }),
    });
    const data = await res.json();
    msg.textContent = data.message || "";
    if (data.ok) {
      $("new-user-username").value = "";
      $("new-user-password").value = "";
      refreshUsers();
    }
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function changePassword() {
  const username = $("change-pass-username").value;
  const password = $("change-pass-password").value;
  const msg = $("change-pass-msg");
  if (!username) {
    msg.textContent = "No user selected.";
    return;
  }
  msg.textContent = "Updating...";
  try {
    const res = await fetch("/api/settings/users/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    msg.textContent = data.message || "";
    if (data.ok) $("change-pass-password").value = "";
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function removeUser(username) {
  try {
    const res = await fetch(`/api/settings/users/${encodeURIComponent(username)}`, { method: "DELETE" });
    const data = await res.json();
    if (!data.ok) {
      $("add-user-msg").textContent = data.message || "";
    }
    refreshUsers();
  } catch (e) {
    $("add-user-msg").textContent = "Network error.";
  }
}

async function loadPortProfiles() {
  try {
    const res = await fetch("/api/scan/profiles");
    if (!res.ok) return;
    const profiles = await res.json();
    const select = $("scan-port-profile");
    select.querySelector('option[value="common"]').textContent = `Common ports (${profiles.common.ports})`;
    select.querySelector('option[value="extended"]').textContent = `Extended ports (${profiles.extended.ports})`;
  } catch (e) {
    console.error("loadPortProfiles", e);
  }
}

async function startScan() {
  const res = await fetch("/api/scan/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ port_profile: $("scan-port-profile").value }),
  });
  const data = await res.json();
  if (!data.ok) {
    $("scan-status").textContent = data.message;
  }
  refreshScan();
}

async function stopScan() {
  await fetch("/api/scan/stop", { method: "POST" });
  refreshScan();
}

async function rescanNetwork() {
  const force = $("chk-force-rescan").checked;
  $("net-msg").textContent = "Reconfiguring (can take up to a minute)...";
  $("btn-rescan-net").disabled = true;
  await fetch("/api/network/rescan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ force }),
  });

  // Poll until the backend reports reconfiguring:false instead of guessing
  // a fixed time: reconfiguration can take from a few seconds (DHCP
  // immediately available) to ~30s (all preset classes tried).
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 1500));
    const data = await refreshNetwork();
    if (data && !data.eth.reconfiguring) break;
  }
  $("net-msg").textContent = "";
  $("btn-rescan-net").disabled = false;
}

async function toggleWifiListFor(iface, panel) {
  if (!panel.classList.contains("hidden")) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  panel.innerHTML = "Scanning for networks...";
  try {
    const res = await fetch(`/api/wifi/networks?iface=${encodeURIComponent(iface)}`);
    const nets = await res.json();
    if (nets.length === 0) {
      panel.innerHTML = "No networks found (or nmcli not available).";
      return;
    }
    panel.innerHTML = nets.map((n) => `
      <div class="wifi-net-row">
        <span>${escapeHtml(n.ssid)} ${n.security ? "🔒" : ""}</span>
        <span>${escapeHtml(n.signal)}%</span>
        <button class="btn small btn-connect-wifi" data-ssid="${escapeHtml(n.ssid)}" data-secured="${n.security ? "1" : "0"}">Connect</button>
      </div>
    `).join("");
  } catch (e) {
    panel.innerHTML = "Failed to fetch networks.";
  }
}

function populateHotspotIfaceSelect(preferredIface) {
  const select = $("hotspot-iface");
  const ifaces = lastWifiIfaces.length > 0 ? lastWifiIfaces : (preferredIface ? [preferredIface] : []);
  select.innerHTML = ifaces.map((i) => `<option value="${escapeHtml(i)}">${escapeHtml(i)}</option>`).join("");
  if (preferredIface && ifaces.includes(preferredIface)) {
    select.value = preferredIface;
  }
}

async function openHotspotModal(iface) {
  $("hotspot-modal").classList.remove("hidden");
  $("hotspot-msg").textContent = "";
  $("hotspot-ssid").value = "";
  populateHotspotIfaceSelect(iface);
  await refreshHotspotStatus();
}

let deepScanPolling = false;

function openDeepScanModal(ip) {
  $("deep-scan-modal").dataset.ip = ip;
  $("deep-scan-ip").textContent = ip;
  $("deep-scan-modal").classList.remove("hidden");
  refreshDeepScan();
}

function closeDeepScanModal() {
  $("deep-scan-modal").classList.add("hidden");
}

async function startDeepScan() {
  const ip = $("deep-scan-modal").dataset.ip;
  const res = await fetch("/api/devices/deep-scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip, ports: $("deep-scan-ports").value }),
  });
  const data = await res.json();
  $("deep-scan-msg").textContent = data.message;
  if (data.ok) refreshDeepScan();
}

async function stopDeepScan() {
  await fetch("/api/devices/deep-scan/stop", { method: "POST" });
  refreshDeepScan();
}

function renderDeepScanResults(openPorts) {
  if (!openPorts.length) return '<div class="port-row">No open ports in this range.</div>';
  return openPorts.map((p) => {
    const web = p.http ? [p.http.title, p.http.server].filter(Boolean).join(" · ") : "";
    return `<div class="port-row"><span class="port-num">${p.port}</span>` +
      `<span>${escapeHtml(p.service)}</span><span class="port-web">${escapeHtml(web)}</span></div>`;
  }).join("");
}

async function refreshDeepScan() {
  const modal = $("deep-scan-modal");
  if (modal.classList.contains("hidden")) return;
  let state;
  try {
    const res = await fetch("/api/devices/deep-scan");
    state = await res.json();
  } catch (e) {
    console.error("refreshDeepScan", e);
    return;
  }
  const ip = modal.dataset.ip;
  const otherRunning = state.running && state.ip !== ip;
  const mine = state.ip === ip;
  $("btn-deep-scan-start").disabled = state.running;
  $("btn-deep-scan-stop").disabled = !(state.running && mine);

  const pct = mine && state.ports_total ? Math.round((state.ports_done / state.ports_total) * 100) : 0;
  $("deep-scan-fill").style.width = pct + "%";
  if (otherRunning) {
    $("deep-scan-msg").textContent = `A deep scan of ${state.ip} is running: wait for it to finish.`;
  } else if (mine && state.running) {
    $("deep-scan-msg").textContent = `Checking ports ${state.ports_done}/${state.ports_total} (${pct}%)...`;
  } else if (mine && state.error) {
    $("deep-scan-msg").textContent = `Error: ${state.error}`;
  } else if (mine && state.finished_at) {
    const verb = state.stopped ? "Stopped after" : "Done:";
    $("deep-scan-msg").textContent = `${verb} ${state.ports_done} ports checked, ${state.open_ports.length} open.`;
  }
  $("deep-scan-results").innerHTML = mine && !state.running && state.finished_at
    ? renderDeepScanResults(state.open_ports) : "";

  if (state.running && !deepScanPolling) {
    deepScanPolling = true;
    setTimeout(() => { deepScanPolling = false; refreshDeepScan(); }, 1000);
  }
}

function closeHotspotModal() {
  $("hotspot-modal").classList.add("hidden");
}

function openWifiConnectModal(iface, ssid, secured) {
  $("wifi-connect-modal").dataset.iface = iface;
  $("wifi-connect-iface").textContent = iface;
  $("wifi-connect-ssid").value = ssid;
  $("wifi-connect-password").value = "";
  $("wifi-connect-password").placeholder = secured ? "password" : "not required (open network)";
  $("wifi-connect-msg").textContent = "";
  $("wifi-connect-modal").classList.remove("hidden");
}

function closeWifiConnectModal() {
  $("wifi-connect-modal").classList.add("hidden");
}

async function submitWifiConnect() {
  const iface = $("wifi-connect-modal").dataset.iface;
  const ssid = $("wifi-connect-ssid").value;
  const password = $("wifi-connect-password").value;
  const msg = $("wifi-connect-msg");
  msg.textContent = "Connecting (can take a few seconds)...";
  try {
    const res = await fetch("/api/wifi/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ssid, password, iface }),
    });
    const data = await res.json();
    msg.textContent = data.message || (data.ok ? "Connected." : "Failed to connect.");
    if (data.ok) {
      await refreshNetwork();
      setTimeout(closeWifiConnectModal, 1200);
    }
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function refreshHotspotStatus() {
  const box = $("hotspot-status-box");
  const iface = $("hotspot-iface").value;
  box.textContent = "Checking status...";
  try {
    const res = await fetch(`/api/hotspot/status${iface ? `?iface=${encodeURIComponent(iface)}` : ""}`);
    const data = await res.json();
    if (data.active) {
      const port = window.location.port || (window.location.protocol === "https:" ? "443" : "80");
      box.innerHTML = `🟢 Active on <strong>${escapeHtml(data.iface)}</strong> — SSID <strong>${escapeHtml(data.ssid)}</strong>, reachable at <strong>${escapeHtml(data.ip)}:${port}</strong>`;
    } else {
      box.textContent = "⚪ Not active";
    }
    if (!$("hotspot-ssid").value) {
      $("hotspot-ssid").value = data.ssid || data.default_ssid || "";
    }
  } catch (e) {
    box.textContent = "Failed to fetch status.";
  }
}

async function generateHotspotPassword() {
  try {
    const res = await fetch("/api/hotspot/generate-password");
    const data = await res.json();
    $("hotspot-password").value = data.password;
  } catch (e) {
    console.error("generateHotspotPassword", e);
  }
}

async function startHotspot() {
  const ssid = $("hotspot-ssid").value.trim();
  const password = $("hotspot-password").value;
  const iface = $("hotspot-iface").value;
  $("hotspot-msg").textContent = "Activating...";
  try {
    const res = await fetch("/api/hotspot/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ssid, password, iface }),
    });
    const data = await res.json();
    $("hotspot-msg").textContent = data.message || "";
    await refreshHotspotStatus();
    await refreshNetwork();
  } catch (e) {
    $("hotspot-msg").textContent = "Network error.";
  }
}

async function stopHotspot() {
  $("hotspot-msg").textContent = "Deactivating...";
  try {
    const res = await fetch("/api/hotspot/stop", { method: "POST" });
    const data = await res.json();
    $("hotspot-msg").textContent = data.message || "";
    await refreshHotspotStatus();
    await refreshNetwork();
  } catch (e) {
    $("hotspot-msg").textContent = "Network error.";
  }
}

async function checkForcedPasswordChange() {
  try {
    const res = await fetch("/api/settings/me");
    if (!res.ok) return false;
    const data = await res.json();
    CURRENT_USER = { username: data.username, role: data.role };
    if (data.must_change_password) {
      $("forced-password-username").textContent = data.username;
      $("forced-password-overlay").dataset.username = data.username;
      $("forced-password-overlay").classList.remove("hidden");
      return true;
    }
  } catch (e) {
    console.error("checkForcedPasswordChange", e);
  }
  return false;
}

async function submitForcedPasswordChange() {
  const username = $("forced-password-overlay").dataset.username;
  const password = $("forced-password-input").value;
  const msg = $("forced-password-msg");
  msg.textContent = "Updating...";
  try {
    const res = await fetch("/api/settings/users/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (data.ok) {
      msg.textContent = "Password updated — reloading...";
      // Ricarica invece di proseguire in place: piu' semplice e sicuro
      // che reinizializzare a meta' uno stato che finora era bloccato di
      // proposito, e la pagina e' comunque leggera.
      setTimeout(() => window.location.reload(), 800);
    } else {
      msg.textContent = data.message || "Failed to update password.";
    }
  } catch (e) {
    msg.textContent = "Network error.";
  }
}

async function loadPlatform() {
  // Adatta la dashboard alla piattaforma: sulla build Windows la scheda di
  // rete e' in sola lettura (niente "Reconfigure network") e l'hotspot non
  // e' disponibile. Avvisa anche se manca Npcap (ARP scan degradato).
  try {
    const res = await fetch("/api/platform");
    if (!res.ok) return;
    const p = await res.json();
    if (!p.is_windows) return;

    document.body.classList.add("platform-windows", "no-hotspot", "no-net-reconfig");

    const note = $("net-platform-note");
    if (note) {
      let text = "Windows: the network card is read-only — DHCP/static is left "
        + "to Windows. \"Reconfigure network\" just re-reads the current addresses.";
      if (p.arp_raw_available === false) {
        text += " Npcap not detected: the ARP scan falls back to a TCP-connect "
          + "sweep + the system ARP table (install Npcap for a full L2 scan).";
      }
      note.textContent = text;
      note.classList.remove("hidden");
    }
  } catch (e) {
    console.error("loadPlatform", e);
  }
}

async function init() {
  // P0: se questo utente ha ancora la password casuale di bootstrap,
  // blocca tutto il resto della dashboard (niente scan, niente polling)
  // finche' non la cambia — vedi _PASSWORD_CHANGE_ALWAYS_ALLOWED lato
  // server, che rifiuta con 403 qualunque altro endpoint nel frattempo.
  const mustChangePassword = await checkForcedPasswordChange();
  if (mustChangePassword) {
    $("btn-forced-password-submit").addEventListener("click", submitForcedPasswordChange);
    return;
  }

  setupTabs();
  applyRoleBasedTabs();
  $("btn-scan-start").addEventListener("click", startScan);
  $("btn-scan-stop").addEventListener("click", stopScan);
  $("btn-rescan-net").addEventListener("click", rescanNetwork);
  $("no-dhcp-mode").addEventListener("change", saveNoDhcpMode);
  loadNoDhcpMode();
  $("eth-candidates").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".btn-choose-network");
    if (btn) chooseNetwork(btn.dataset.cidr);
  });
  $("btn-refresh-report").addEventListener("click", refreshReport);
  $("btn-close-hotspot").addEventListener("click", closeHotspotModal);
  $("btn-hotspot-generate").addEventListener("click", generateHotspotPassword);
  $("btn-hotspot-start").addEventListener("click", startHotspot);
  $("btn-hotspot-stop").addEventListener("click", stopHotspot);
  $("btn-add-user").addEventListener("click", addUser);
  $("btn-change-password").addEventListener("click", changePassword);
  $("btn-save-webhook").addEventListener("click", saveWebhookConfig);
  $("btn-compare-scans").addEventListener("click", compareScans);
  $("btn-save-monitoring").addEventListener("click", saveMonitoringConfig);
  $("table-history-scans").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".btn-audit-report");
    if (btn) viewAuditReport(btn.dataset.scanId);
  });
  $("btn-close-audit-report").addEventListener("click", () => {
    $("audit-report-box").classList.add("hidden");
  });
  $("btn-targets-add").addEventListener("click", addTargetNetwork);
  $("btn-targets-save").addEventListener("click", saveScanTargets);
  $("targets-custom-input").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") { ev.preventDefault(); addTargetNetwork(); }
  });
  $("targets-auto-interfaces").addEventListener("change", renderDetectedNetworks);
  $("targets-detected-list").addEventListener("change", (ev) => {
    const box = ev.target.closest(".chk-detected-network");
    if (!box) return;
    if (box.checked) _pendingExcluded.delete(box.dataset.cidr);
    else _pendingExcluded.add(box.dataset.cidr);
  });
  $("targets-custom-list").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".btn-remove-target");
    if (btn) removeTargetNetwork(btn.dataset.cidr);
  });
  $("settings-user-list").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".btn-remove-user");
    if (btn) removeUser(btn.dataset.username);
  });
  $("hotspot-iface").addEventListener("change", () => {
    $("hotspot-ssid").value = "";
    refreshHotspotStatus();
  });
  $("hotspot-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "hotspot-modal") closeHotspotModal();
  });
  $("scan-port-profile").addEventListener("change", () => {
    $("scan-profile-note").classList.toggle("hidden", $("scan-port-profile").value !== "extended");
  });
  $("table-all").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".btn-deep-scan");
    if (btn) openDeepScanModal(btn.dataset.ip);
  });
  $("btn-close-deep-scan").addEventListener("click", closeDeepScanModal);
  $("btn-deep-scan-start").addEventListener("click", startDeepScan);
  $("btn-deep-scan-stop").addEventListener("click", stopDeepScan);
  $("deep-scan-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "deep-scan-modal") closeDeepScanModal();
    const preset = ev.target.closest(".deep-scan-preset");
    if (preset) $("deep-scan-ports").value = preset.dataset.ports;
  });
  $("btn-close-wifi-connect").addEventListener("click", closeWifiConnectModal);
  $("btn-wifi-connect-submit").addEventListener("click", submitWifiConnect);
  $("wifi-connect-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "wifi-connect-modal") closeWifiConnectModal();
  });

  // The Wi-Fi boxes (one per adapter) are generated dynamically by
  // renderWifiBoxes: their "Visible networks"/"Hotspot"/"Connect" buttons
  // are wired up here by delegation instead of by id, since they can be
  // recreated or vary in number (0, 1, several adapters).
  $("wifi-boxes").addEventListener("click", (ev) => {
    const listBtn = ev.target.closest(".btn-wifi-list");
    if (listBtn) {
      const panel = listBtn.closest(".net-box").querySelector(".wifi-networks-panel");
      toggleWifiListFor(listBtn.dataset.iface, panel);
      return;
    }
    const hotspotBtn = ev.target.closest(".btn-open-hotspot");
    if (hotspotBtn) {
      openHotspotModal(hotspotBtn.dataset.iface);
      return;
    }
    const connectBtn = ev.target.closest(".btn-connect-wifi");
    if (connectBtn) {
      const iface = connectBtn.closest(".net-box").dataset.iface;
      openWifiConnectModal(iface, connectBtn.dataset.ssid, connectBtn.dataset.secured === "1");
    }
  });

  loadPlatform();
  loadPortProfiles();
  refreshNetwork();
  refreshScan();
  refreshSecurityStats();
  refreshScanTargets();
  // una VPN o una scheda Wi-Fi collegata a dashboard gia' aperta compare da sola
  setInterval(() => { if (isAtLeastOperator()) refreshScanTargetsPreview(); }, 10000);
  setInterval(refreshNetwork, 5000);
  setInterval(refreshScan, 1500);
  setInterval(refreshSecurityStats, 5000);
}

document.addEventListener("DOMContentLoaded", init);
