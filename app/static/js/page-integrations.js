(async () => {
  const { $, api, esc, icon } = S;
  const DOT = { live: "ok", warn: "warn", pending: "warn", off: "off", demo: "ok" };
  const LBL = { live: "On · working", warn: "On · needs attention", pending: "On · waiting", off: "Off", demo: "Demo data" };
  async function load() {
    const r = await api("/api/integrations");
    const groups = {};
    r.items.forEach((i) => (groups[i.group] = groups[i.group] || []).push(i));
    const on = r.items.filter((i) => i.state !== "off").length;
    $("#sumChip").innerHTML = r.demo ? `<span class="status-dot ok"></span>Demo: all ${r.items.length} shown with made-up data`
      : `<span class="status-dot ${on ? "ok" : "off"}"></span>${on} of ${r.items.length} turned on`;
    $("#groups").innerHTML = Object.entries(groups).map(([g, list]) => `
      <div class="panel"><div class="panel-h"><h3>${esc(g)}</h3><span class="sub">${list.filter((i) => i.state !== "off").length}/${list.length} on</span></div>
      <div class="panel-b flush">${list.map((i) => `
        <div class="feed-stat" style="align-items:flex-start"><div class="dev-ico" style="width:30px;height:30px">${icon(i.icon, "sm")}</div>
          <div class="grow"><div style="font-weight:500">${esc(i.name)} <span class="tag mono" style="margin-left:4px">${esc(i.section)}</span>${i.sensitive
            ? ' <span class="tag" style="color:var(--amber);border-color:rgba(255,181,71,.4)">household data</span>' : ""}</div>
            <div class="dim" style="font-size:11.5px;margin-top:3px">${esc(i.detail)}</div>
            ${i.hint ? `<div class="int-hint">${esc(i.hint)}</div>` : ""}</div>
          <span class="status-dot ${DOT[i.state] || "off"}" style="margin-top:6px"></span><span class="int-state" style="margin-top:1px">${LBL[i.state] || esc(i.state)}</span></div>`).join("")}</div></div>`).join("");
  }
  load(); setInterval(load, 10000);
})();
