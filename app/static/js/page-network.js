(async () => {
  const { $, $$, api, esc, icon, riskBar, ago, fmtBits } = S;
  const COLORS = { infra: "#2ee6d6", user: "#4f8cff", iot: "#9d7bff", unknown: "#ffb547" };
  const group = (d) => d.infrastructure || d.type === "router" || d.type === "switch" || d.type === "ap" ? "infra"
    : ["computer", "phone", "server"].includes(d.type) ? "user" : d.type === "unknown" ? "unknown" : "iot";

  // Preload icon paths from the sprite so canvas can draw real Lucide glyphs.
  const sprite = new DOMParser().parseFromString(await (await fetch("/static/vendor/lucide-sprite.svg")).text(), "image/svg+xml");
  const iconCache = {};
  function iconImg(name, color) {
    const key = name + color;
    if (iconCache[key]) return iconCache[key];
    const sym = sprite.getElementById(name);
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${sym ? sym.innerHTML : ""}</svg>`;
    const img = new Image(); img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
    return (iconCache[key] = img);
  }

  let devices = [], filter = "all", pulse = 0, liveBps = 0, mode = localStorage.getItem("sentinel.mapLayout") || "graph";
  const el = $("#graph");

  function buildGraph() {
    const active = visible();
    const nodes = [{ id: "internet", name: "Internet", kind: "internet", icon: "globe", color: "#e6ebf3", val: 14 }];
    const links = [];
    
    // Gateway: the device at network.gateway, else the first router found.
    const gw = active.find((d) => d.ip === S.cfg.gateway) || active.find((d) => d.type === "router");
    const gwId = gw ? gw.ip : "gw";
    nodes.push(gw ? { ...nodeOf(gw), val: 12 } : { id: "gw", name: "Gateway", kind: "dev", icon: "router", color: COLORS.infra, val: 12 });
    links.push({ source: "internet", target: gwId, wan: true });

    // A switch, if the device list has one; otherwise everything hangs off the gateway.
    const sw = active.find((d) => d.type === "switch");
    const hubId = sw ? sw.ip : gwId;
    if (sw) { nodes.push({ ...nodeOf(sw), val: 10 }); links.push({ source: gwId, target: sw.ip }); }

    // Access points
    const aps = active.filter((d) => d.type === "ap" && d.ip !== gwId);
    aps.forEach((a) => { nodes.push({ ...nodeOf(a), val: 8 }); links.push({ source: hubId, target: a.ip, backhaul: true }); });

    // Everything else. The map is logical, not physical: it cannot tell which access point a client is using.
    active.filter((d) => d.ip !== gwId && d.type !== "ap" && d.ip !== hubId).forEach((d) => {
      nodes.push(nodeOf(d));
      links.push({ source: hubId, target: d.ip, sensor: !!S.cfg.sensor_ip && d.ip === S.cfg.sensor_ip });
    });
    $("#mapStats").textContent = `${nodes.length - 1} nodes · ${links.length} links`;
    return { nodes, links };
  }
  function nodeOf(d) {
    const g = group(d);
    return { id: d.ip, name: d.name, kind: "dev", d, icon: d.icon, color: COLORS[g], val: d.infrastructure ? 7 : 4, risk: d.risk };
  }

  const graph = ForceGraph()(el)
    .backgroundColor("rgba(0,0,0,0)")
    .nodeRelSize(4)
    .linkColor((l) => l.wan ? "rgba(230,235,243,.35)" : l.sensor ? "rgba(46,230,214,.55)" : "rgba(148,170,205,.16)")
    .linkWidth((l) => l.wan ? 1.6 : l.sensor ? 1.4 : 0.8)
    .linkLineDash((l) => l.backhaul ? [3, 3] : null)
    .linkDirectionalParticles((l) => l.wan || l.sensor ? Math.max(1, Math.min(8, Math.round(Math.log10(liveBps + 10) * 1.4))) : 1)
    .linkDirectionalParticleWidth((l) => l.wan || l.sensor ? 2.4 : 1.2)
    .linkDirectionalParticleSpeed((l) => l.wan || l.sensor ? 0.006 + Math.min(0.02, liveBps / 5e8) : 0.0025)
    .linkDirectionalParticleColor((l) => l.wan || l.sensor ? "#2ee6d6" : "rgba(157,123,255,.7)")
    .d3VelocityDecay(0.3)
    .cooldownTicks(400).warmupTicks(120)
    .nodeCanvasObject((n, ctx, scale) => {
      const r = n.val * 2.2;
      if (n.risk >= 20) {
        const a = 0.25 + 0.2 * Math.sin(pulse / 18 + n.val);
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 6 + 2 * Math.sin(pulse / 18), 0, 2 * Math.PI);
        ctx.strokeStyle = n.risk >= 40 ? `rgba(255,107,74,${a})` : `rgba(255,181,71,${a})`; ctx.lineWidth = 2; ctx.stroke();
      }
      const g = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, r * 2.2);
      g.addColorStop(0, n.color + "33"); g.addColorStop(1, n.color + "00");
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(n.x, n.y, r * 2.2, 0, 2 * Math.PI); ctx.fill();
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 2 * Math.PI);
      ctx.fillStyle = "#0b111b"; ctx.fill(); ctx.strokeStyle = n.color; ctx.lineWidth = n === selected ? 2.4 : 1.3; ctx.stroke();
      const img = iconImg(n.icon, n.color), s = r * 1.1;
      if (img.complete) ctx.drawImage(img, n.x - s / 2, n.y - s / 2, s, s);
      {
        ctx.font = `500 ${11 / scale}px Inter`; ctx.textAlign = "center"; ctx.textBaseline = "top";
        ctx.fillStyle = "rgba(230,235,243,.88)"; ctx.fillText(n.name, n.x, n.y + r + 3);
        if (n.d && scale > 1.6) { ctx.font = `${Math.max(2.6, 9 / scale)}px JetBrains Mono`; ctx.fillStyle = "rgba(107,119,141,.95)"; ctx.fillText(n.id, n.x, n.y + r + 3 + 12 / scale); }
      }
    })
    .nodePointerAreaPaint((n, color, ctx) => { ctx.fillStyle = color; ctx.beginPath(); ctx.arc(n.x, n.y, n.val * 2.2 + 4, 0, 2 * Math.PI); ctx.fill(); })
    .onNodeClick((n) => { selected = n; inspect(n); graph.centerAt(n.x, n.y, 600); graph.zoom(2.2, 600); })
    .onBackgroundClick(() => { selected = null; $("#inspector").classList.remove("open"); });

  graph.d3Force("charge").strength((n) => n.val >= 7 ? -1400 : -520).distanceMax(900);
  graph.d3Force("link").distance((l) => l.wan ? 170 : l.backhaul ? 190 : 130).strength(0.6);
  let selected = null;

  function resize() { const r = $("#mapPanel").getBoundingClientRect(); graph.width(r.width).height(r.height); }
  new ResizeObserver(resize).observe($("#mapPanel"));
  (function tick() { pulse++; requestAnimationFrame(tick); })();

  const visible = () => devices.filter((d) => d.status === "active" && (filter === "all" || d.risk >= 20 || d.infrastructure));
  const flow = FlowView($("#flow"), { iconImg, colors: COLORS, groupOf: group, sensorIp: S.cfg.sensor_ip || "",
    onSelect: (s) => { if (!s) { $("#inspector").classList.remove("open"); return; } inspect(s.kind === "internet" ? {} : { d: s.d }); } });

  function setMode(m) {
    mode = m; localStorage.setItem("sentinel.mapLayout", m);
    $$("#layoutSeg button").forEach((b) => b.classList.toggle("on", b.dataset.l === m));
    const isFlow = m === "flow";
    $("#graph").style.display = isFlow ? "none" : "block";
    $("#flow").style.display = isFlow ? "block" : "none";
    $("#flowLegend").style.display = isFlow ? "grid" : "none";
    $("#btnFit").style.display = isFlow ? "none" : "";
    $(".netmap .overlay").style.display = isFlow ? "none" : "grid";
    $("#inspector").classList.remove("open");
    $("#mapSub").textContent = isFlow ? "Packet flow · Internet → gateway → device groups · live packets on the sensor path"
      : "Live topology · node size by role · halo by risk · particles show sensor traffic";
    if (isFlow) { graph.pauseAnimation(); flow.setDevices(visible()); flow.start(); }
    else { flow.stop(); graph.resumeAnimation(); resize(); }
  }

  function inspect(n) {
    const box = $("#inspector");
    if (!n.d) { box.innerHTML = `<div class="panel-h">${icon("globe", "sm")}<h3>Internet</h3></div><div class="panel-b muted">Your internet connection. The opnsense integration adds live figures for it on the Traffic page.</div>`; box.classList.add("open"); return; }
    const d = n.d;
    box.innerHTML = `
      <div class="panel-h"><div class="dev-ico ${d.type}">${icon(d.icon)}</div><div style="min-width:0"><h3>${esc(d.name)}</h3><div class="sub">${esc(d.type_label)}</div></div></div>
      <div class="panel-b"><div class="kv">
        <div>IP</div><div class="mono">${esc(d.ip)}</div>
        <div>MAC</div><div class="mono">${esc(d.mac || "—")}</div>
        <div>Vendor</div><div>${esc(d.vendor_short)}</div>
        <div>Last seen</div><div>${ago(d.last_seen)}</div>
        <div>Risk</div><div>${riskBar(d.risk)}</div></div>
        <a class="btn primary" style="margin-top:14px;width:100%;justify-content:center" href="/devices/${encodeURIComponent(d.ip)}">${icon("scan-search", "sm")}Open device</a></div>`;
    box.classList.add("open");
  }

  async function load() {
    devices = (await api("/api/devices")).devices;
    graph.graphData(buildGraph());
    setTimeout(() => graph.zoomToFit(800, 60), 2200);
  }
  $$("#viewSeg button").forEach((b) => b.addEventListener("click", () => {
    $$("#viewSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on");
    filter = b.dataset.v; graph.graphData(buildGraph()); flow.setDevices(visible()); setTimeout(() => graph.zoomToFit(600, 70), 700);
  }));
  $("#btnFit").addEventListener("click", () => graph.zoomToFit(600, 70));
  $$("#layoutSeg button").forEach((b) => b.addEventListener("click", () => setMode(b.dataset.l)));
  S.trafficStream((p) => { liveBps = p.rx + p.tx; flow.setRate(p.rx, p.tx); });
  await load(); resize(); setMode(mode);
  setInterval(async () => { devices = (await api("/api/devices")).devices; if (mode === "flow") flow.setDevices(visible()); }, 60000);
})();
