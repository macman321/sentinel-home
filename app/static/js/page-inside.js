(async () => {
  const { $, $$, api, esc, icon, ago, fmtBytes, toast } = S;
  let hours = 24, plot;
  const empty = (ic, msg) => `<div class="empty">${icon(ic, "xl")}${msg}</div>`;
  const n = (v) => (v == null ? "–" : Number(v).toLocaleString());
  const when = (ts) => (ts ? ago(new Date(ts * 1000)) : "—");
  const who = (name, ip) => name ? `${esc(name)} <span class="dim mono" style="font-size:11px">${esc(ip)}</span>` : `<span class="mono">${esc(ip)}</span>`;
  const devLink = (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? `/devices/${encodeURIComponent(ip)}` : null;
  const bar = (v, max, color) => `<div style="height:3px;border-radius:2px;background:rgba(148,170,205,.08);margin-top:6px"><div style="height:100%;width:${Math.max(2, (v / max) * 100)}%;background:${color};border-radius:2px"></div></div>`;
  const axis = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)" }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };
  const KIND = { ja4: "TLS client", ja4h: "HTTP client", ja4t: "TCP stack" };

  function row(ic, label, value, state) {
    return `<div class="feed-stat"><div class="dev-ico" style="width:30px;height:30px">${icon(ic, "sm")}</div>
      <div class="grow"><div class="dim" style="font-size:11.5px">${esc(label)}</div><div class="mono" style="font-weight:500">${value}</div></div>
      ${state ? `<span class="status-dot ${state}"></span>` : ""}</div>`;
  }

  async function grab(ip) {
    toast(`Carving 15 min of packets for ${ip}…`, "download");
    try {
      const r = await api("/api/inside/extract", { method: "POST", body: { ip, minutes: 15 } });
      toast(`Saved ${r.file} (${fmtBytes(r.size)}) · listed on Forensics`, "file-down");
    } catch (e) { toast(e.message, "triangle-alert"); }
  }

  async function load() {
    const d = await api("/api/inside?hours=" + hours);
    const s = d.sensor, z = s.zeek, ring = s.ring, t = d.totals;
    const up = z.running && ring.running;
    $("#sensorChip").innerHTML = `<span class="status-dot ${up ? "ok" : z.running || ring.running ? "warn" : "bad"}"></span>${up ? `Mirror live · ${esc(s.iface)}` : z.running ? "Zeek live · packet buffer down" : ring.running ? "Packet buffer live · Zeek down" : "Mirror sensor down"}`;
    const waiting = !t.conns;
    $("#waitBanner").style.display = waiting || !z.running ? "flex" : "none";
    $("#waitText").innerHTML = !z.running
      ? `<b>Zeek isn't writing logs yet.</b> Check that Zeek is installed, that <span class="mono">zeek.interface</span> (${esc(s.iface || "not set")}) is the port your switch mirrors to, and that this user may capture packets.`
      : `<b>Warming up.</b> Zeek writes a connection when it ends, so the first rows land within a minute or two.`;

    $("#kC").textContent = n(t.conns);
    $("#kCf").textContent = `${fmtBytes(t.bytes)} · ${n(t.hosts)} home devices`;
    $("#kE").textContent = n(t.east_west_pairs);
    $("#kF").textContent = n(t.fingerprints);
    $("#kFf").textContent = t.new_fingerprints ? `${t.new_fingerprints} new in window` : t.baseline_since ? `baseline since ${new Date(t.baseline_since * 1000).toLocaleDateString()}` : "learning";
    $("#kP").textContent = fmtBytes(ring.bytes);
    $("#kPf").textContent = ring.oldest ? `rewind to ${new Date(ring.oldest * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} · ${ring.window_h} h window` : "not recording";

    const el = $("#vol"), xs = d.series.map((p) => p.t);
    if (plot) plot.destroy();
    plot = new uPlot({ width: el.clientWidth, height: 170, legend: { show: false }, cursor: { drag: { x: false, y: false } },
      scales: { x: { time: true } }, axes: [{ ...axis }, { ...axis, size: 50 }],
      series: [{}, { stroke: "#2ee6d6", width: 1.5, fill: "rgba(46,230,214,.10)", points: { show: false } },
               { stroke: "#9d7bff", width: 1.5, fill: "rgba(157,123,255,.14)", points: { show: false } }] },
      [xs, d.series.map((p) => p.ext), d.series.map((p) => p.lan)], el);

    $("#ew").innerHTML = d.east_west.length ? d.east_west.map((e) => `<div class="list-row" data-focus="east-west ${esc(e.src)} to ${esc(e.dst)}">
      <div class="grow"><div class="title">${who(e.src_name, e.src)} <span class="dim">${icon("arrow-right", "sm")}</span> ${who(e.dst_name, e.dst)}</div>
        <div class="meta">${e.ports.map((p) => `<span class="tag">${esc(p)}</span>`).join(" ")}${e.port_count > 5 ? ` <span class="dim">+${e.port_count - 5} more</span>` : ""}
        ${e.services.length ? ` · ${esc(e.services.join(", "))}` : ""}${e.failed ? ` · <span style="color:var(--sev-medium)">${e.failed} unanswered</span>` : ""}</div></div>
      <div style="text-align:right"><div class="mono">${n(e.n)}</div><div class="dim" style="font-size:11px">${fmtBytes(e.bytes)} · ${when(e.last)}</div></div></div>`).join("")
      : empty("house-wifi", waiting ? "No data yet" : "No direct device-to-device traffic");

    $("#newfp").innerHTML = d.new_fingerprints.length ? d.new_fingerprints.map((f) => `<div class="list-row" data-focus="new fingerprint ${esc(f.fp)} on ${esc(f.host)}">
      <span class="tag violet">${KIND[f.kind] || f.kind}</span>
      <div class="grow"><div class="title">${who(f.name, f.host)}</div>
        <div class="meta mono" style="word-break:break-all">${esc(f.fp)}</div>
        <div class="meta">${f.label ? `<b>${esc(f.label)}</b> · ` : ""}${f.sample ? "first used for " + esc(f.sample) : ""}</div></div>
      <span class="dim" style="font-size:11.5px;white-space:nowrap">${when(f.first_ts)}</span></div>`).join("")
      : empty("shield-check", t.baseline_since && Date.now() / 1000 - t.baseline_since < 3600 ? "Learning the household baseline (first hour)" : "No new software fingerprints");

    $("#scan").innerHTML = d.scanners.length ? d.scanners.map((x) => `<div class="list-row"><span class="sev high">fan-out</span>
      <div class="grow"><div class="title">${who(x.name, x.ip)}</div><div class="meta">${x.peers} devices · ${x.ports} ports · ${x.failed} unanswered</div></div>
      <button class="btn sm" data-grab="${esc(x.ip)}">${icon("download", "sm")}Packets</button></div>`).join("")
      : empty("shield-check", waiting ? "No data yet" : "No device is probing the others");

    $("#byp").innerHTML = d.dns_bypass.length ? d.dns_bypass.map((b) => `<div class="list-row"><div class="grow">
      <div class="title">${who(b.name, b.ip)}</div><div class="meta">asks <span class="mono">${esc(b.resolver)}</span> directly · ${esc(b.sample.join(", "))}</div></div>
      <span class="mono">${n(b.n)}</span></div>`).join("")
      : empty("shield-check", waiting ? "No data yet" : "Every lookup goes through the firewall");

    const hmax = Math.max(1, ...d.http.map((h) => h.n));
    $("#http").innerHTML = d.http.length ? d.http.map((h) => `<div class="list-row"><div class="grow">
      <div class="title">${who(h.name, h.ip)}</div><div class="meta mono" style="word-break:break-all">${esc(h.host || "?")}${esc((h.uri || "").slice(0, 60))}</div>
      ${h.ua ? `<div class="meta">${esc(h.ua.slice(0, 80))}</div>` : ""}${bar(h.n, hmax, h.internal ? "#9d7bff" : "var(--sev-medium)")}</div>
      <span class="mono">${n(h.n)}</span></div>`).join("")
      : empty("lock", waiting ? "No data yet" : "No clear-text HTTP");

    const jmax = Math.max(1, ...d.tls_clients.map((c) => c.n));
    $("#ja4").innerHTML = d.tls_clients.length ? d.tls_clients.map((c) => `<div class="list-row" data-focus="JA4 ${esc(c.ja4)}"><div class="grow">
      <div class="title mono" style="font-size:12px;word-break:break-all">${esc(c.ja4)}</div>
      <div class="meta">${c.label ? `<b>${esc(c.label)}</b> · ` : ""}${c.hosts} device${c.hosts === 1 ? "" : "s"}${c.hosts === 1 ? ` <span class="tag">unique</span>` : ""} · ${esc(c.snis.join(", "))}</div>
      ${bar(c.n, jmax, "var(--cyan)")}</div><span class="mono">${n(c.n)}</span></div>`).join("")
      : empty("binary", "No TLS yet");

    const tmax = Math.max(1, ...d.talkers.map((x) => x.up + x.down));
    $("#talk").innerHTML = d.talkers.length ? d.talkers.map((x) => {
      const href = devLink(x.ip);
      return `<${href ? `a href="${href}"` : "div"} class="list-row"><div class="grow"><div class="title">${who(x.name, x.ip)}</div>
        <div class="meta">${icon("arrow-up", "sm")} ${fmtBytes(x.up)} · ${icon("arrow-down", "sm")} ${fmtBytes(x.down)} · ${n(x.peers)} peers</div>${bar(x.up + x.down, tmax, "var(--blue)")}</div>
        <button class="btn sm" data-grab="${esc(x.ip)}" title="Save the last 15 minutes of this device's packets">${icon("download", "sm")}</button></${href ? "a" : "div"}>`;
    }).join("") : empty("monitor", "No data yet");

    $("#notices").innerHTML = d.notices.length ? d.notices.map((x) => `<div class="list-row"><span class="sev medium">${esc((x.note || "").split("::").pop().replace(/_/g, " "))}</span>
      <div class="grow"><div class="title" style="font-size:12.5px">${esc(x.msg)}</div><div class="meta">${x.src ? who(x.src_name, x.src) : ""}${x.dst ? " → " + who(x.dst_name, x.dst) : ""}${x.p ? ":" + x.p : ""}</div></div>
      <span class="dim" style="font-size:11.5px;white-space:nowrap">${when(x.ts)}</span></div>`).join("")
      : empty("shield-check", "No notices");

    const lossBad = z.capture_loss_pct > 1, dropBad = z.pkts_dropped > 0;
    $("#sensSub").textContent = `mirror port → ${s.iface || "?"}`;
    $("#sens").innerHTML = [
      row("scan-eye", "Zeek 9 + FoxIO JA4+", z.running ? `running · last log ${Math.round(z.log_age_s)} s ago${z.mem_mb ? ` · ${z.mem_mb} MB` : ""}` : "not running", z.running ? "ok" : "bad"),
      row("gauge", "Capture loss (TCP gaps)", z.capture_loss_pct == null ? "measuring (5 min)" : `${Number(z.capture_loss_pct).toFixed(2)}%`, z.capture_loss_pct == null ? "off" : lossBad ? "warn" : "ok"),
      row("cpu", "Kernel drops (last interval)", z.pkts_dropped == null ? "–" : `${n(z.pkts_dropped)} of ${n(z.pkts_link)}`, z.pkts_dropped == null ? "off" : dropBad ? "warn" : "ok"),
      row("hard-drive", `Packet buffer · ${esc((ring.volume || "").split("/").pop() || "internal disk")}`, ring.running ? `${ring.files} × 5 min files · ${fmtBytes(ring.bytes)} · ${fmtBytes(ring.disk_free || 0)} free` : `stopped${ring.last_error ? ": " + esc(ring.last_error.msg || "") : ""}`, ring.running ? "ok" : "bad"),
      row("database", "Ingest into the dashboard", z.ingest_last_seen ? `${n(z.lines.rows)} rows · ${when(z.ingest_last_seen)}` : "waiting", z.ingest_last_seen ? "ok" : "warn"),
    ].join("");

    $$("[data-grab]").forEach((b) => b.addEventListener("click", (ev) => { ev.preventDefault(); ev.stopPropagation(); grab(b.dataset.grab); }));
  }
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => { $$("#rangeSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); hours = +b.dataset.h; load(); }));
  new ResizeObserver(() => plot && plot.setSize({ width: $("#vol").clientWidth, height: 170 })).observe($("#vol"));
  load(); setInterval(load, 20000);
})();
