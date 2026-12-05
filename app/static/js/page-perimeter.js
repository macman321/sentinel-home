(async () => {
  const { $, api, esc, icon } = S;
  const DOT = { live: "ok", warn: "warn", pending: "off", off: "bad" };
  const LBL = { live: "Running", warn: "Partial", pending: "Pending", off: "Down" };
  const n = (v) => (v == null ? "–" : Number(v).toLocaleString());

  function row(ic, label, value, state) {
    return `<div class="feed-stat"><div class="dev-ico" style="width:30px;height:30px">${icon(ic, "sm")}</div>
      <div class="grow"><div class="dim" style="font-size:11.5px">${esc(label)}</div><div class="mono" style="font-weight:500">${value}</div></div>
      ${state ? `<span class="status-dot ${DOT[state]}"></span>` : ""}</div>`;
  }

  function kpi(ic, label, value, sub) {
    return `<div class="panel kpi"><div class="panel-b"><div class="dim" style="display:flex;gap:6px;align-items:center;font-size:12px">${icon(ic, "sm")}${esc(label)}</div>
      <div style="font-size:26px;font-weight:600;margin-top:6px" class="mono">${value}</div><div class="dim" style="font-size:11.5px">${esc(sub)}</div></div></div>`;
  }

  async function load() {
    const r = await api("/api/perimeter");
    const fw = r.firewall || {}, sw = r.switch || {}, t = r.telemetry || {};
    $("#stageChip").innerHTML = `<span class="status-dot ${DOT[fw.state] || "off"}"></span>${fw.state === "live" ? "Firewall connected" : fw.state === "pending" ? "Firewall not set up yet" : "Firewall unreachable"}`;

    $("#kpis").innerHTML = [
      kpi("brick-wall", "Firewall decisions · 24h", n(t.fw_events), `${n(t.fw_blocked)} blocked`),
      kpi("siren", "Intrusion alerts · 24h", n(t.ids), "Suricata signatures"),
      kpi("search-code", "DNS lookups · 24h", n(t.dns), `${n(t.dns_blocked)} blocked by filter`),
      kpi("shield-ban", "Blocklist size", n((r.services || []).find((s) => s.id === "dns")?.mode?.replace(/\D/g, "")), "malware, scam and ad domains"),
    ].join("");

    $("#fwSub").textContent = fw.version || LBL[fw.state] || "";
    $("#fw").innerHTML = fw.state === "live" ? [
      row("server", "Appliance", esc(`${fw.name || "OPNsense"} · ${fw.os || ""}`), "live"),
      row("globe", "Upstream gateway", esc(fw.wan?.address ? `${fw.wan.address}${fw.wan.delay && fw.wan.delay !== "~" ? " · " + fw.wan.delay : ""}` : "–"), fw.wan?.address ? "live" : "warn"),
      row("memory-stick", "Memory in use", `${fw.mem_used_pct ?? "–"}%`, fw.mem_used_pct > 90 ? "warn" : "live"),
      row("lock-keyhole", "Management API", esc(fw.url) + (fw.pinned ? " · certificate pinned" : " · TLS verified"), "live"),
    ].join("") : `<div class="feed-stat"><div class="grow dim">${fw.state === "pending" ? "Not set up yet" : "The firewall is not answering"}${fw.error ? ": " + esc(fw.error) : ""}</div><span class="status-dot ${fw.state === "pending" ? "off" : "bad"}"></span></div>`;

    const devs = sw.devices || [];
    $("#swSub").textContent = devs.length ? "reporting by syslog" : "none listed";
    $("#sw").innerHTML = [
      row("network", "Devices sending events", devs.length ? devs.map(esc).join(", ") : "None. List them under syslog.network_devices", devs.length ? sw.state : null),
      row("activity", "Link drops · 24h", n(sw.link_flaps_24h), sw.link_flaps_24h > 3 ? "warn" : devs.length ? "live" : null),
      row("key-round", "Admin logins · 24h", n(sw.logins_24h), null),
      row("scan-eye", "Mirror-port sensor", S.cfg.features?.zeek ? (r.mirror?.zeek?.running
        ? `${esc(r.mirror.iface || "")} · Zeek running` : "Zeek not running") : "Off (zeek section)", S.cfg.features?.zeek ? (r.mirror?.zeek?.running ? "live" : "warn") : null),
    ].join("");
    const KIND = { link_down: ["bad", "Link down"], link_up: ["ok", "Link up"], login: ["off", "Admin login"], logout: ["off", "Logout"], config: ["warn", "Config change"], event: ["off", "Event"] };
    $("#swEvents").innerHTML = (sw.events || []).length ? sw.events.map((e) => {
      const [dot, lbl] = KIND[e.kind] || KIND.event;
      return `<div class="feed-stat"><span class="status-dot ${dot}"></span><div class="grow"><div style="font-weight:500">${lbl}${e.port ? ` <span class="mono dim">${esc(e.port)}</span>` : ""}</div>
        <div class="dim" style="font-size:11.5px">${esc(e.msg)}</div></div><span class="dim mono" style="font-size:11.5px">${new Date(e.ts * 1000).toLocaleTimeString()}</span></div>`;
    }).join("") : `<div class="feed-stat"><div class="grow dim">No events yet. A managed switch or access point can send its log here by syslog.</div></div>`;

    $("#svc").innerHTML = (r.services || []).map((s) => `
      <div class="feed-stat"><div class="dev-ico" style="width:34px;height:34px">${icon(s.icon, "sm")}</div>
        <div class="grow"><div style="font-weight:500">${esc(s.name)} <span class="dim" style="font-weight:400">· ${esc(s.engine)}</span></div>
          <div class="dim" style="font-size:11.5px">${esc(s.detail)}${s.top && s.top.length ? " · top: " + s.top.map(esc).join(", ") : ""}</div></div>
        <span class="tag">${esc(s.mode)}</span><span class="status-dot ${DOT[s.state]}"></span>
        <span class="dim" style="width:70px;font-size:11.5px">${LBL[s.state]}</span></div>`).join("")
      || `<div class="feed-stat"><div class="grow dim">No data from the firewall yet</div></div>`;
  }
  load(); setInterval(load, 15000);
})();
