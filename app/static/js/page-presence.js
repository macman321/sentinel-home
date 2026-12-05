(async () => {
  const { $, $$, api, esc, icon } = S;
  let hours = 24, who = "personal", data;

  function render() {
    const end = Date.now(), start = end - hours * 3600e3;
    const rows = data.devices.filter((r) => who === "all" || r.personal || r.person);
    $("#kHome").textContent = data.online_personal;
    $("#peopleRow").innerHTML = data.people.length ? data.people.map((p) => `
      <div class="chip" style="height:34px;padding:0 12px;${p.home ? "border-color:rgba(61,220,151,.4)" : ""}">
        <span class="status-dot ${p.home ? "ok" : "off"}"></span><b style="color:var(--text);font-weight:600">${esc(p.person)}</b>
        <span class="dim">${p.home ? "home" : "away"} · ${p.devices.length} device${p.devices.length > 1 ? "s" : ""}</span></div>`).join("")
      : `<span class="dim">No owners tagged yet. Add <span class="mono">owner: Name</span> to a phone's notes.</span>`;
    const sinceTs = data.since_start ? new Date(data.since_start).getTime() : end;
    $("#tlSub").textContent = sinceTs > start ? `tracking since ${new Date(sinceTs).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}` : "";

    // Axis ticks
    const step = hours <= 6 ? 3600e3 : hours <= 24 ? 3 * 3600e3 : hours <= 72 ? 12 * 3600e3 : 24 * 3600e3;
    const ticks = [];
    for (let t = Math.ceil(start / step) * step; t <= end; t += step) ticks.push(t);
    const pct = (t) => ((Math.max(start, Math.min(end, t)) - start) / (end - start)) * 100;
    const fmt = (t) => new Date(t).toLocaleString([], hours > 24 ? { weekday: "short", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" });

    $("#timeline").innerHTML = `
      <div style="display:grid;grid-template-columns:260px 1fr;border-bottom:1px solid var(--line)">
        <div></div><div style="position:relative;height:28px">${ticks.filter((t) => pct(t) > 3 && pct(t) < 96).map((t) => `<span class="mono dim" style="position:absolute;left:${pct(t)}%;top:8px;font-size:10.5px;transform:translateX(-50%);white-space:nowrap">${fmt(t)}</span>`).join("")}</div></div>
      ${rows.map((r) => `
      <a href="/devices/${encodeURIComponent(r.ip)}" style="display:grid;grid-template-columns:260px 1fr;border-bottom:1px solid var(--line);align-items:center" class="tl-row">
        <div style="display:flex;gap:10px;align-items:center;padding:8px 16px;min-width:0">
          <div class="dev-ico ${r.type}" style="width:28px;height:28px">${icon(r.icon, "sm")}</div>
          <div style="min-width:0"><div style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:500">${esc(r.name)}</div>
          <div class="dim" style="font-size:11px">${r.person ? esc(r.person) + " · " : ""}${r.online ? '<span style="color:var(--green)">online</span>' : "away"}</div></div></div>
        <div style="position:relative;height:40px;margin-right:16px">
          ${ticks.map((t) => `<i style="position:absolute;left:${pct(t)}%;top:0;bottom:0;width:1px;background:rgba(148,170,205,.06)"></i>`).join("")}
          ${r.sessions.map((s) => { const a = new Date(s.start).getTime(), b = s.end ? new Date(s.end).getTime() : end;
            if (b < start) return ""; const l = pct(a), w = Math.max(0.4, pct(b) - l);
            return `<i title="${esc(new Date(a).toLocaleString())} → ${s.end ? esc(new Date(b).toLocaleString()) : "now"}" style="position:absolute;left:${l}%;width:${w}%;top:13px;height:14px;border-radius:4px;
              background:linear-gradient(90deg, ${r.personal ? "rgba(79,140,255,.75), rgba(46,230,214,.75)" : "rgba(157,123,255,.45), rgba(157,123,255,.6)"});
              ${s.end ? "" : "box-shadow:0 0 10px rgba(46,230,214,.45)"}"></i>`; }).join("")}
        </div></a>`).join("") || `<div class="empty">${icon("clock", "xl")}Collecting presence. The first sightings appear within a minute.</div>`}`;
  }
  async function load() { data = await api("/api/presence?hours=" + hours); render(); }
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => { $$("#rangeSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); hours = +b.dataset.h; load(); }));
  $$("#whoSeg button").forEach((b) => b.addEventListener("click", () => { $$("#whoSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); who = b.dataset.v; render(); }));
  load(); setInterval(load, 30000);
})();
