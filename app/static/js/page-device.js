(async () => {
  const { $, api, esc, icon, riskColor, dt, ago, toast } = S;
  const ip = $("#head").dataset.ip;
  let poll;
  async function load() {
    const d = await api("/api/devices/" + encodeURIComponent(ip));
    document.title = d.name + " · Sentinel Home";
    $("#hIco").className = "dev-ico " + d.type; $("#hIco").innerHTML = icon(d.icon, "lg");
    $("#hName").textContent = d.name;
    $("#hSub").innerHTML = `${esc(d.type_label)} · <span class="mono">${esc(d.ip)}</span> · ${d.status === "active" ? '<span style="color:var(--green)">online</span>' : "offline"} · last seen ${ago(d.last_seen)}`;
    const idn0 = d.identity || {};
    $("#identity").innerHTML = [
      ["IP address", `<span class="mono">${esc(d.ip)}</span>`], ["MAC", `<span class="mono">${esc(d.mac || "—")}</span>`],
      ["Vendor", esc(d.vendor || "Unknown")], ["Hostname", esc(d.hostname && d.hostname !== "None" ? d.hostname : "—")],
      ["Class", esc(d.type_label)], ["Model", esc(idn0.model || "—")], ["Owner", esc(idn0.owner || "—")], ["Room", esc(idn0.room || "—")], ["Role", esc(d.role || (d.infrastructure ? "Infrastructure" : "Client"))],
      ["MAC type", d.randomized_mac ? "Private / randomized" : "Burned-in (vendor)"],
      ["First seen", dt(d.first_seen)], ["Last seen", dt(d.last_seen)],
    ].map(([k, v]) => `<div>${k}</div><div>${v}</div>`).join("");
    const idn = d.identity || {};
    const SRC = { mdns: "Bonjour", upnp: "UPnP", ssdp: "SSDP", netbios: "NetBIOS", matter: "Matter", "mdns/upnp": "Bonjour/UPnP" };
    $("#idConf").innerHTML = idn.confidence ? `<span class="tag ${idn.confidence === "high" ? "cyan" : ""}">${esc(idn.confidence)} confidence</span>` : "";
    $("#evidence").innerHTML = (idn.evidence || []).length ? idn.evidence.map((e) => `
      <div class="feed-stat"><span class="tag" style="min-width:86px;justify-content:center">${esc(SRC[e.source] || e.source)}</span>
      <div class="grow"><div class="dim" style="font-size:11px">${esc(e.label)}</div><div>${esc(e.value)}</div></div></div>`).join("")
      : `<div class="empty">${icon("radio", "xl")}This device has not announced itself on the LAN</div>`;
    const svc = idn.services || [];
    $("#services").innerHTML = (idn.ecosystems || []).map((e) => `<span class="tag violet" style="margin:0 6px 6px 0">${esc(e)}</span>`).join("")
      + (svc.length ? `<div style="margin-top:8px">${svc.map((x) => `<span class="tag mono" style="margin:0 6px 6px 0">${esc(x.replace(".local", ""))}</span>`).join("")}</div>`
      : `<div class="dim">No Bonjour services advertised</div>`);
    $("#riskNum").innerHTML = `<span class="mono" style="font-size:18px;color:${riskColor(d.risk)}">${d.risk}</span><span class="dim">/100</span>`;
    $("#factors").innerHTML = d.risk_factors.length ? d.risk_factors.map((f) => `
      <div class="factor"><span>${esc(f.label)}</span><span class="pts">+${f.points}</span><span class="d">${esc(f.detail)}</span></div>`).join("")
      : `<div class="empty">${icon("shield-check", "xl")}No risk factors identified</div>`;
    if (document.activeElement !== $("#notes")) $("#notes").value = d.notes || "";
    if (d.protected) { $("#btnQuar").disabled = true; $("#btnQuar").title = "Protected host: the gateway, this machine and network.protected_ips can never be quarantined"; }
    const sc = d.last_scan;
    $("#scanTs").textContent = sc ? "scanned " + ago(sc.ts) + " · top 200 TCP ports" : "not scanned yet";
    $("#ports").innerHTML = !sc ? `<div class="empty">${icon("scan", "xl")}Run a port scan to inventory exposed services</div>`
      : sc.ports.length ? `<table class="t"><thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Assessment</th></tr></thead><tbody>
        ${sc.ports.map((p) => `<tr><td class="mono">${p.port}/${p.proto}</td><td>${esc(p.service)}</td><td class="dim">${esc(p.product || "—")}</td>
        <td>${p.risky ? '<span class="sev high">review</span>' : '<span class="sev low">expected</span>'}</td></tr>`).join("")}</tbody></table>`
      : `<div class="empty">${icon("shield-check", "xl")}No open TCP ports in the top 200</div>`;
    const job = d.scan_job;
    const btn = $("#btnScan");
    if (job && job.state === "running") {
      btn.disabled = true; btn.innerHTML = icon("loader-circle", "spin") + "Scanning";
      clearTimeout(poll); poll = setTimeout(load, 3000);
    } else { btn.disabled = false; btn.innerHTML = icon("scan") + "Port scan"; }
  }
  $("#btnScan").addEventListener("click", async () => {
    try { await api(`/api/devices/${encodeURIComponent(ip)}/scan`, { method: "POST" }); toast("Port scan started", "scan"); load(); }
    catch (e) { toast(e.message, "triangle-alert"); }
  });
  $("#btnNotes").addEventListener("click", async () => {
    await api(`/api/devices/${encodeURIComponent(ip)}/label`, { method: "POST", body: { notes: $("#notes").value } });
    toast("Notes saved");
  });
  // Quarantine: an inline form (no browser dialog). It only files a request; approval happens on Automation.
  const ask = $("#quarAsk");
  $("#btnQuar").addEventListener("click", () => { ask.hidden = !ask.hidden; if (!ask.hidden) { $("#quarReason").focus(); $("#quarReason").select(); } });
  $("#quarCancel").addEventListener("click", () => { ask.hidden = true; });
  ask.addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await api("/api/actions/propose", { method: "POST", body: { kind: "quarantine", target: ip, reason: $("#quarReason").value || "manual", ttl_s: 3600 } });
      ask.hidden = true; toast("Queued for approval in Automation", "lock"); }
    catch (err) { toast(err.message, "triangle-alert"); }
  });
  if (!S.cfg.features?.automation) { $("#btnQuar").disabled = true; $("#btnQuar").title = "Response actions are off (automation section in sentinel.config.yaml)"; }
  if (!S.cfg.port_scan) { $("#btnScan").title = S.cfg.demo ? "Port scans are switched off in demo mode" : "Port scans are off (discovery.port_scan in sentinel.config.yaml)"; }

  try {
    const t = await api(`/api/devices/${encodeURIComponent(ip)}/traffic`);
    if (t.has_data) {
      $("#trafficPanel").style.display = "block";
      const el = $("#devChart"), ax = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)" }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };
      new uPlot({ width: el.clientWidth, height: 200, legend: { show: false }, scales: { x: { time: true } },
        axes: [{ ...ax }, { ...ax, size: 60, values: (u, v) => v.map((b) => S.fmtBytes(b)) }],
        series: [{}, { stroke: "#2ee6d6", width: 1.5, fill: "rgba(46,230,214,.12)", points: { show: false } }, { stroke: "#9d7bff", width: 1.5, fill: "rgba(157,123,255,.12)", points: { show: false } }] },
        [t.series.map((p) => p.t), t.series.map((p) => p.in), t.series.map((p) => p.out)], el);
      $("#devDns").innerHTML = `<div class="dim" style="font-size:11px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px">Top lookups</div>` +
        t.dns.map((q) => `<div style="display:flex;justify-content:space-between;gap:8px;padding:4px 0" class="mono"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11.5px">${esc(q.qname)}</span><span class="dim">${q.n}</span></div>`).join("");
      $("#devDests").innerHTML = `<div class="dim" style="font-size:11px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px">Top destinations</div><div style="display:flex;flex-wrap:wrap;gap:6px">` +
        t.top_dests.map((x) => `<span class="tag mono">${esc(x.ip)} · ${S.fmtBytes(x.bytes)}</span>`).join("") + "</div>";
    }
  } catch (_) {}
  load();
})();
