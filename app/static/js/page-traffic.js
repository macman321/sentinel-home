/* Traffic page: "Whole home" (firewall WAN counters + per-device rates + NetFlow history) or "Just this machine" (its own network interface). */
(async () => {
  const { $, $$, api, esc, fmtBits, fmtBytes, icon, ago } = S;
  let scope = localStorage.getItem("sentinel.traffic.scope") || "home", hours = 6, chart = null, hist = null;
  const win = [];
  const devLink = (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? `/devices/${encodeURIComponent(ip)}` : null;
  const empty = (ic, msg) => `<div class="empty">${icon(ic, "xl")}${msg}</div>`;

  function newChart() {
    $("#liveChart").innerHTML = "";
    chart = liveChart($("#liveChart"), { height: 300, window: scope === "home" ? 300 : 180 });
    win.length = 0;
  }
  const upd = (p) => {
    win.push(p); while (win.length > 300) win.shift();
    $("#tIn").textContent = fmtBits(p.rx); $("#tOut").textContent = fmtBits(p.tx);
    if (p.rxp != null) { $("#tInPk").textContent = p.rxp.toLocaleString() + " pkt/s"; $("#tOutPk").textContent = p.txp.toLocaleString() + " pkt/s"; }
    $("#tPeak").textContent = fmtBits(Math.max(...win.map((x) => x.rx + x.tx)));
    // live points are 2 s apart for the firewall, 1 s for the local interface
    const step = scope === "home" ? 2 : 1;
    $("#tVol").textContent = fmtBytes(win.reduce((a, x) => a + (x.rx + x.tx) / 8 * step, 0));
    $("#tVolFoot").textContent = `last ${Math.round(win.length * step / 60) || 1} min`;
  };

  // ---------------- Just this machine (interface WebSocket + per-process)
  S.trafficStream((p) => { if (scope === "mac") { chart.push(p); upd(p); } });
  async function procs() {
    if (scope !== "mac") return;
    const r = await api("/api/traffic/processes");
    const max = Math.max(1, ...r.rows.map((x) => x.in_bps + x.out_bps));
    $("#procs").innerHTML = r.rows.map((x) => `
      <div class="list-row"><div class="grow"><div class="title mono" style="font-size:12px">${esc(x.process)}</div>
        <div style="display:flex;height:4px;margin-top:7px;border-radius:2px;overflow:hidden;background:rgba(148,170,205,.08)">
          <div style="width:${x.in_bps / max * 100}%;background:var(--cyan)"></div><div style="width:${x.out_bps / max * 100}%;background:var(--violet)"></div></div></div>
        <div class="mono" style="text-align:right;font-size:11.5px;width:150px"><span style="color:var(--cyan)">↓ ${fmtBits(x.in_bps)}</span><br><span style="color:var(--violet)">↑ ${fmtBits(x.out_bps)}</span></div></div>`).join("")
      || empty("cpu", esc(r.note || "No active process traffic in this sample"));
  }

  // ---------------- Whole home
  let lastT = 0;
  async function homeTick() {
    if (scope !== "home") return;
    try {
      const r = await api("/api/traffic/home/latest");
      if (r.point && r.point.t > lastT) { lastT = r.point.t; chart.push(r.point); upd(r.point); }
      $("#chartSub").textContent = r.status.error ? `firewall not answering: ${r.status.error}` : `firewall ${r.status.iface || "WAN"} · every 2 s`;
    } catch (_) {}
  }

  function histChart(points) {
    const el = $("#histChart");
    if (hist) hist.destroy();
    const axis = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)" }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };
    hist = new uPlot({ width: el.clientWidth, height: 170, legend: { show: false }, cursor: { drag: { x: false, y: false } },
      scales: { x: { time: true } },
      axes: [{ ...axis }, { ...axis, size: 62, values: (u, v) => v.map((b) => fmtBits(b).replace("/s", "")) }],
      series: [{}, { stroke: "#2ee6d6", width: 1.4, fill: "rgba(46,230,214,.12)", points: { show: false } },
               { stroke: "#9d7bff", width: 1.4, fill: "rgba(157,123,255,.12)", points: { show: false } }] },
      [points.map((p) => p.t), points.map((p) => p.rx), points.map((p) => p.tx)], el);
  }
  new ResizeObserver(() => hist && hist.setSize({ width: $("#histChart").clientWidth, height: 170 })).observe($("#histChart"));

  async function homeDetail(first) {
    if (scope !== "home") return;
    const r = await api(`/api/traffic/home?hours=${hours}`);
    if (r.status.off && first) { return setScope("mac"); }   // no firewall integration: show this machine instead
    if (first) { chart.seed(r.live); r.live.forEach(upd); lastT = r.live.length ? r.live[r.live.length - 1].t : 0; }
    const dl = r.devices_live;
    $("#stHome").textContent = `${dl.rows.length} devices active · firewall WAN`;
    $("#devLiveSub").textContent = dl.error ? `firewall: ${dl.error}` : dl.age_s != null ? `firewall · updated ${Math.round(dl.age_s)} s ago` : "firewall · first sample in ~10 s";
    const max = Math.max(1, ...dl.rows.map((x) => x.up_bps + x.down_bps));
    $("#devLive").innerHTML = dl.rows.map((x) => { const h = devLink(x.ip);
      return `<${h ? `a href="${h}"` : "div"} class="list-row"><div class="grow"><div class="title" style="font-size:12.5px">${esc(x.name)}</div>
        <div class="meta mono">${esc(x.addrs.slice(0, 2).join(" · "))}${x.addrs.length > 2 ? ` +${x.addrs.length - 2}` : ""}</div>
        <div style="display:flex;height:4px;margin-top:7px;border-radius:2px;overflow:hidden;background:rgba(148,170,205,.08)">
          <div style="width:${x.down_bps / max * 100}%;background:var(--cyan)"></div><div style="width:${x.up_bps / max * 100}%;background:var(--violet)"></div></div></div>
        <div class="mono" style="text-align:right;font-size:11.5px;width:130px"><span style="color:var(--cyan)">↓ ${fmtBits(x.down_bps)}</span><br><span style="color:var(--violet)">↑ ${fmtBits(x.up_bps)}</span></div></${h ? "a" : "div"}>`; }).join("")
      || empty("monitor", dl.ts ? "No device is using the internet right now" : "Waiting for the first firewall sample");

    const hs = r.history;
    histChart(hs.points);
    const since = hs.data_since ? new Date(hs.data_since * 1000) : null;
    $("#flowSub").textContent = `NetFlow · ${hs.bucket_s >= 300 ? hs.bucket_s / 60 + " min" : "1 min"} buckets`;
    $("#histFoot").innerHTML = hs.points.length
      ? `${fmtBytes(hs.total_down)} downloaded · ${fmtBytes(hs.total_up)} uploaded in this window${since && since > Date.now() - hours * 3600e3 ? ` · byte counts since ${since.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} (earlier flows were recorded without sizes)` : ""}`
      : "No flow data in this window yet";
    const hmax = Math.max(1, ...hs.devices.map((x) => x.down + x.up));
    $("#devHist").innerHTML = hs.devices.map((x) => { const h = devLink(x.ip);
      return `<${h ? `a href="${h}"` : "div"} class="list-row" style="padding:8px 16px"><div class="grow"><div class="title" style="font-size:12.5px">${esc(x.name)}</div>
        <div style="display:flex;height:3px;margin-top:6px;border-radius:2px;overflow:hidden;background:rgba(148,170,205,.08)">
          <div style="width:${x.down / hmax * 100}%;background:var(--cyan)"></div><div style="width:${x.up / hmax * 100}%;background:var(--violet)"></div></div></div>
        <div class="mono dim" style="text-align:right;font-size:11px;width:150px">↓ ${fmtBytes(x.down)} · ↑ ${fmtBytes(x.up)}</div></${h ? "a" : "div"}>`; }).join("")
      || empty("waypoints", "No per-device flow totals yet");
  }

  // ---------------- scope switching
  async function setScope(s) {
    scope = s; localStorage.setItem("sentinel.traffic.scope", s);
    $$("#scopeSeg button").forEach((b) => { const on = b.dataset.scope === s; b.classList.toggle("on", on); b.setAttribute("aria-selected", on); });
    const home = s === "home";
    $("#homeView").style.display = home ? "" : "none";
    $("#macView").style.display = home ? "none" : "";
    $("#tSub").textContent = home ? "Everything the house sends and receives over the internet, live from the firewall"
      : "This machine only · interface throughput and per-app traffic";
    $("#chartTitle").textContent = home ? "Internet throughput · whole home" : "Interface throughput · this machine";
    $("#lIn").textContent = home ? "Download now" : "Inbound now";
    $("#lOut").textContent = home ? "Upload now" : "Outbound now";
    ["#tIn", "#tOut", "#tPeak", "#tVol"].forEach((k) => ($(k).textContent = "—"));
    $("#tInPk").innerHTML = $("#tOutPk").innerHTML = "&nbsp;";
    newChart();
    if (home) { $("#chartSub").textContent = "firewall WAN · every 2 s"; await homeDetail(true); }
    else {
      $("#chartSub").textContent = "streaming";
      try { const h = await api("/api/traffic/history"); chart.seed(h.points); h.points.forEach(upd); } catch (_) {}
      procs();
    }
  }
  $$("#scopeSeg button").forEach((b) => b.addEventListener("click", () => b.dataset.scope !== scope && setScope(b.dataset.scope)));
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => {
    $$("#rangeSeg button").forEach((x) => x.classList.toggle("on", x === b)); hours = +b.dataset.h; homeDetail(false); }));

  await setScope(scope);
  setInterval(homeTick, 2000);
  setInterval(() => homeDetail(false), 10000);
  setInterval(procs, 5000);
})();
