(async () => {
  const { $, $$, api, esc, icon, ago } = S;
  let hours = 24, plot;
  const empty = (ic, msg) => `<div class="empty">${icon(ic, "xl")}${msg}</div>`;
  const bar = (n, max, color) => `<div style="height:3px;border-radius:2px;background:rgba(148,170,205,.08);margin-top:6px"><div style="height:100%;width:${(n / max) * 100}%;background:${color};border-radius:2px"></div></div>`;
  const axis = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)" }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };

  async function load() {
    const d = await api("/api/dns?hours=" + hours);
    $("#waitBanner").style.display = d.available.d ? "none" : "flex";
    $("#kQ").textContent = d.total.toLocaleString(); $("#kQf").textContent = `${d.nxdomain.toLocaleString()} NXDOMAIN`;
    $("#kB").textContent = d.blocked.toLocaleString(); $("#kBf").textContent = d.total ? `${((d.blocked / d.total) * 100).toFixed(1)}% of lookups` : "—";
    $("#kT").textContent = d.tracker_share; $("#kN").textContent = d.new_domains.length;

    const xs = d.series.map((p) => p.t), el = $("#vol");
    if (plot) plot.destroy();
    plot = new uPlot({ width: el.clientWidth, height: 180, legend: { show: false }, cursor: { drag: { x: false, y: false } },
      scales: { x: { time: true } }, axes: [{ ...axis }, { ...axis, size: 50 }],
      series: [{}, { stroke: "#2ee6d6", width: 1.5, fill: "rgba(46,230,214,.12)", points: { show: false } },
               { stroke: "#ff4d6a", width: 1.5, fill: "rgba(255,77,106,.12)", points: { show: false } }] },
      [xs, d.series.map((p) => p.q), d.series.map((p) => p.b)], el);

    const cmax = Math.max(1, ...d.clients.map((c) => c.n));
    $("#clients").innerHTML = d.clients.map((c) => `<a class="list-row" href="/devices/${encodeURIComponent(c.ip)}"><div class="grow">
      <div class="title">${esc(c.name || c.ip)}</div><div class="meta mono">${esc(c.ip)}</div>${bar(c.n, cmax, "var(--cyan)")}</div><span class="mono">${c.n.toLocaleString()}</span></a>`).join("") || empty("monitor", "No data yet");
    const tmax = Math.max(1, ...d.top.map((c) => c.n));
    $("#top").innerHTML = d.top.map((t) => `<div class="list-row"><div class="grow"><div class="title mono" style="font-size:12px">${esc(t.domain)} ${t.tracker ? '<span class="tag violet">tracker</span>' : ""}</div>${bar(t.n, tmax, "var(--blue)")}</div><span class="mono">${t.n.toLocaleString()}</span></div>`).join("") || empty("globe", "No data yet");
    $("#sus").innerHTML = d.suspicious.map((s) => `<div class="list-row"><span class="sev ${s.kind === "tunnelling" ? "high" : "medium"}">${esc(s.kind)}</span><div class="grow">
      <div class="title mono" style="font-size:11.5px;word-break:break-all">${esc(s.qname)}</div><div class="meta">${esc(s.client_name || s.client)} · score ${s.score}</div></div></div>`).join("") || empty("shield-check", d.total ? "Nothing suspicious" : "No data yet");
    $("#nod").innerHTML = d.new_domains.map((n) => `<div class="list-row"><div class="grow"><div class="title mono" style="font-size:12px">${esc(n.domain)}</div>
      <div class="meta">first asked by ${esc(n.client_name || n.client)}</div></div><span class="dim">${ago(new Date(n.first * 1000))}</span></div>`).join("") || empty("sparkles", d.total ? "No new domains" : "No data yet");
    $("#blk").innerHTML = (d.blocked_top.length || d.trackers.length) ? [
      ...d.blocked_top.map((b) => `<div class="list-row"><span class="sev high">blocked</span><div class="grow mono" style="font-size:12px">${esc(b.domain)}</div><span class="mono">${b.n}</span></div>`),
      ...d.trackers.map((b) => `<div class="list-row"><span class="tag violet">tracker</span><div class="grow mono" style="font-size:12px">${esc(b.domain)}</div><span class="mono">${b.n}</span></div>`)].join("")
      : empty("shield-ban", "No data yet");
  }
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => { $$("#rangeSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); hours = +b.dataset.h; load(); }));
  new ResizeObserver(() => plot && plot.setSize({ width: $("#vol").clientWidth, height: 180 })).observe($("#vol"));
  load(); setInterval(load, 30000);
})();
