(async () => {
  const { $, api, icon, esc, sev, ago, fmtBits, gauge, spark, sevColor, toast } = S;
  const chart = liveChart($("#liveChart"), { height: 250 });
  const trafficHist = [];
  try { const h = await api("/api/traffic/history"); chart.seed(h.points); h.points.slice(-60).forEach((p) => trafficHist.push(p.rx + p.tx)); } catch (_) {}
  S.trafficStream((p) => {
    chart.push(p);
    trafficHist.push(p.rx + p.tx); if (trafficHist.length > 60) trafficHist.shift();
    $("#kThroughput").textContent = fmtBits(p.rx + p.tx);
    $("#kRx").textContent = "↓ " + fmtBits(p.rx); $("#kTx").textContent = "↑ " + fmtBits(p.tx);
    spark($("#sparkTraffic"), trafficHist, "#2ee6d6");
  });

  async function load() {
    const o = await api("/api/overview");
    const p = o.posture, col = p.score >= 80 ? "#3ddc97" : p.score >= 60 ? "#ffb547" : "#ff4d6a";
    gauge($("#gauge"), p.score, col);
    $("#gaugeGrade").textContent = "GRADE " + p.grade;
    $("#postureTs").textContent = o.health.ts ? "updated " + ago(o.health.ts) : "";

    const sv = o.findings.by_severity;
    $("#breakdown").innerHTML = (p.breakdown || []).length ? p.breakdown.map((b) => `
      <a class="sevbar" href="/threats#${encodeURIComponent(b.id)}" style="grid-template-columns:auto 1fr 44px;margin-bottom:6px;text-decoration:none;color:inherit">
        ${sev(b.severity)}<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(b.title)}</span>
        <span class="n mono" style="color:${sevColor[b.severity]}">−${b.points}</span></a>`).join("")
      : `<div class="dim" style="font-size:12.5px">${icon("shield-check", "sm")} Nothing is costing points</div>`;

    $("#kDevices").textContent = o.devices.active;
    $("#kDevicesFoot").innerHTML = `${o.devices.total} known · <span style="color:var(--amber)">${o.devices.unidentified} unidentified</span>`;
    $("#kFindings").textContent = o.findings.open;
    $("#kFindingsFoot").innerHTML = `<span style="color:var(--sev-high)">${sv.high + sv.critical} high</span> · ${sv.medium} medium`;
    $("#kLatency").textContent = o.health.internet_ms != null ? o.health.internet_ms.toFixed(1) : "—";
    $("#kLatencyFoot").textContent = `gateway ${o.health.gateway_ms != null ? o.health.gateway_ms.toFixed(1) + " ms" : "—"} · loss ${o.health.loss}%`;

    $("#topFindings").innerHTML = o.findings.top.map((f) => `
      <a class="list-row" href="/threats#${encodeURIComponent(f.id)}">${sev(f.severity)}
        <div class="grow"><div class="title">${esc(f.title)}</div><div class="meta">${esc(f.category)} · ${esc(f.entity)}</div></div>
        <svg class="i sm dim"><use href="/static/vendor/lucide-sprite.svg#chevron-right"/></svg></a>`).join("")
      || `<div class="empty">${icon("shield-check", "xl")}No open findings</div>`;

    const types = Object.entries(o.devices.by_type).sort((a, b) => b[1] - a[1]);
    const tot = types.reduce((a, [, n]) => a + n, 0) || 1;
    const palette = ["#2ee6d6", "#4f8cff", "#9d7bff", "#ffb547", "#3ddc97", "#ff6b4a", "#6b778d"];
    $("#composition").innerHTML = `
      <div style="display:flex;height:10px;border-radius:5px;overflow:hidden;gap:2px;margin-bottom:16px">
        ${types.map(([, n], i) => `<div style="flex:${n};background:${palette[i % palette.length]}"></div>`).join("")}</div>
      ${types.map(([t, n], i) => `<div class="sevbar" style="grid-template-columns:12px 1fr 40px;margin-bottom:8px">
        <i style="width:8px;height:8px;border-radius:2px;background:${palette[i % palette.length]}"></i><span>${esc(t)}</span>
        <span class="n">${n} <span class="dim">${Math.round(n / tot * 100)}%</span></span></div>`).join("")}`;
  }

  async function latency() {
    try {
      const h = await api("/api/health?hours=6");
      const s = (h.series["ping:" + h.internet_target] || []).map((r) => r.avg_ms || 0);
      spark($("#sparkLatency"), s.slice(-60), "#4f8cff");
    } catch (_) {}
  }

  $("#btnRescan").addEventListener("click", async (e) => {
    e.currentTarget.disabled = true;
    try { await api("/api/discover", { method: "POST" }); toast("Network discovery running. It takes a few minutes", "radar"); }
    catch (err) { toast(err.message, "triangle-alert"); }
    setTimeout(() => (e.target.disabled = false), 60000);
  });

  async function trend() {
    try {
      const h = await api("/api/posture/history?days=7");
      $("#sustainMin").textContent = h.sustain_min;
      const pts = h.points, cv = $("#trend");
      const W = cv.clientWidth, H = cv.clientHeight, dpr = window.devicePixelRatio || 1;
      cv.width = W * dpr; cv.height = H * dpr;
      const ctx = cv.getContext("2d"); ctx.scale(dpr, dpr); ctx.clearRect(0, 0, W, H);
      // grade bands
      [[90, "rgba(61,220,151,.07)"], [80, "rgba(255,181,71,.06)"], [0, "rgba(255,77,106,.05)"]].reduce((top, [lo, c]) => {
        const y0 = H - (top / 100) * H, y1 = H - (lo / 100) * H; ctx.fillStyle = c; ctx.fillRect(0, y0, W, y1 - y0); return lo; }, 100);
      if (pts.length < 2) {
        ctx.fillStyle = "rgba(160,174,200,.7)"; ctx.font = "12px Inter, sans-serif";
        ctx.fillText("Recording a sample every 5 minutes. The trend fills in over the next hour.", 8, H / 2 + 4);
      } else {
        const t0 = Date.parse(pts[0].ts), t1 = Date.parse(pts[pts.length - 1].ts) || t0 + 1;
        const x = (t) => ((Date.parse(t) - t0) / Math.max(1, t1 - t0)) * (W - 4) + 2, y = (s) => H - (s / 100) * (H - 6) - 3;
        ctx.strokeStyle = "#2ee6d6"; ctx.lineWidth = 1.6; ctx.beginPath();
        pts.forEach((p, i) => { const X = x(p.ts), Y = y(p.score); if (i) { ctx.lineTo(X, y(pts[i - 1].score)); ctx.lineTo(X, Y); } else ctx.moveTo(X, Y); });
        ctx.stroke();
        const lo = Math.min(...pts.map((p) => p.score)), hi = Math.max(...pts.map((p) => p.score));
        $("#trendRange").textContent = `low ${lo} · high ${hi} · now ${pts[pts.length - 1].score}`;
      }
      $("#changes").innerHTML = h.changes.slice(0, 4).map((c) => {
        const up = c.to > c.from;
        const why = [...c.added.map((t) => "+ " + t), ...c.cleared.map((t) => "resolved: " + t)].join(" · ") || "finding severity changed";
        return `<div class="feed-stat" style="padding:6px 0"><span class="mono" style="width:70px;color:${up ? "var(--green)" : "var(--sev-high)"}">${c.from} → ${c.to}</span>
          <div class="grow dim" style="font-size:11.5px">${esc(why)}</div><span class="dim" style="font-size:11px">${ago(c.ts)}</span></div>`;
      }).join("");
    } catch (_) {}
  }

  await load(); latency(); trend();
  setInterval(load, 30000); setInterval(latency, 60000); setInterval(trend, 300000);
})();
