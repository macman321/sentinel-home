(async () => {
  const { $, $$, api, esc, icon, toast } = S;
  const PALETTE = ["#2ee6d6", "#4f8cff", "#9d7bff", "#ffb547", "#3ddc97", "#ff6b4a"];
  let COL = {}, NAMES = {};
  let hours = 24, plot;
  const axis = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)" }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };

  async function load() {
    const h = await api("/api/health?hours=" + hours);
    const L = h.latest || {};
    NAMES = h.labels || {}; COL = {};
    Object.keys(NAMES).forEach((k, i) => (COL[k] = PALETTE[i % PALETTE.length]));
    const inet = h.internet_target;
    $("#pingCards").innerHTML = (L.ping || []).map((p) => `
      <div class="panel kpi"><div class="label"><span class="status-dot ${p.reachable && p.loss < 5 ? "ok" : "bad"}"></span>${esc(NAMES[p.host] || p.host)}<span class="dim mono" style="margin-left:auto;font-size:10.5px">${esc(p.host)}</span></div>
      <div class="value">${p.avg_ms != null ? p.avg_ms.toFixed(1) : "—"}<small>ms</small></div>
      <div class="foot">loss ${p.loss}% · jitter ${p.jitter_ms != null ? p.jitter_ms.toFixed(1) + " ms" : "—"}</div></div>`).join("");
    $("#dns").innerHTML = (L.dns || []).map((d) => `
      <div class="feed-stat"><span class="status-dot ${d.success ? "ok" : "bad"}"></span><div class="grow">${esc(d.label)}<div class="dim mono">${esc(d.server)}</div></div>
      <span class="mono">${d.ms != null ? d.ms + " ms" : "—"}</span></div>`).join("");

    const hosts = Object.keys(COL).filter((k) => h.series["ping:" + k]);
    const base = h.series["ping:" + inet] || h.series["ping:" + hosts[0]] || [];
    const xs = base.map((r) => new Date(r.ts).getTime() / 1000);
    const data = [xs, ...hosts.map((k) => { const m = new Map((h.series["ping:" + k] || []).map((r) => [r.ts, r.avg_ms])); return base.map((r) => m.get(r.ts) ?? null); })];
    $("#latLegend").innerHTML = hosts.map((k) => `<span class="legend-item"><i style="background:${COL[k]}"></i>${esc(NAMES[k] || k)}</span>`).join("");
    const el = $("#latChart");
    if (plot) plot.destroy();
    plot = new uPlot({ width: el.clientWidth, height: 260, legend: { show: false }, cursor: { drag: { x: false, y: false } },
      scales: { x: { time: true }, y: { range: (u, mn, mx) => [0, Math.max(5, mx * 1.2)] } },
      axes: [{ ...axis, space: 90 }, { ...axis, size: 50 }],
      series: [{}, ...hosts.map((k) => ({ stroke: COL[k], width: 1.5, points: { show: false }, spanGaps: true }))] }, data, el);

    const up = (h.series["ping:" + inet] || []);
    const buckets = 96, step = Math.max(1, Math.ceil(up.length / buckets));
    const cells = [];
    for (let i = 0; i < up.length; i += step) { const s = up.slice(i, i + step); cells.push(s.every((r) => r.ok && (r.loss ?? 0) < 5) ? "ok" : s.some((r) => r.ok) ? "warn" : "bad"); }
    $("#upStrip").innerHTML = cells.map((c) => `<div style="flex:1;border-radius:2px;background:${c === "ok" ? "rgba(61,220,151,.55)" : c === "warn" ? "rgba(255,181,71,.7)" : "rgba(255,77,106,.8)"}"></div>`).join("")
      || `<div class="dim">Collecting samples. History builds every minute.</div>`;
    $("#upSub").textContent = h.uptime_pct != null ? `${h.uptime_pct}% over ${h.samples} probes` : "";
  }
  new ResizeObserver(() => plot && plot.setSize({ width: $("#latChart").clientWidth, height: 260 })).observe($("#latChart"));
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => { $$("#rangeSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); hours = +b.dataset.h; load(); }));
  $("#btnRun").addEventListener("click", async (e) => {
    const b = e.currentTarget; b.disabled = true; b.innerHTML = icon("loader-circle", "spin") + "Probing";
    try { await api("/api/health/run", { method: "POST" }); await load(); toast("Probe complete"); } catch (err) { toast(err.message, "triangle-alert"); }
    b.disabled = false; b.innerHTML = icon("refresh-cw") + "Probe now";
  });
  load(); setInterval(load, 60000);
})();
