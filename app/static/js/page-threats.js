(async () => {
  const { $, $$, api, esc, icon, sev, ago } = S;
  let all = [], f = "all";
  const keep = (x) => f === "all" || (f === "high" ? ["critical", "high"].includes(x.severity) : f === "medium" ? x.severity === "medium" : ["low", "info"].includes(x.severity));
  const catIcon = { Asset: "monitor", Exposure: "scan-search", Segmentation: "layers", Availability: "heart-pulse", Coverage: "eye" };
  function render() {
    const rows = all.filter(keep);
    $("#queue").innerHTML = rows.map((x) => `
      <div class="list-row" id="${esc(x.id)}" style="align-items:flex-start;padding:14px 16px">
        <div class="dev-ico" style="margin-top:2px">${icon(catIcon[x.category] || "shield-alert")}</div>
        <div class="grow">
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">${sev(x.severity)}<span class="title">${esc(x.title)}</span></div>
          <div class="muted" style="margin-top:6px">${esc(x.detail)}</div>
          <div style="margin-top:8px;display:flex;gap:8px;align-items:center;color:var(--cyan);font-size:12px">${icon("arrow-up-right", "sm")}${esc(x.action)}</div>
        </div>
        <div style="text-align:right;flex-shrink:0"><div class="tag">${esc(x.category)}</div><div class="dim mono" style="margin-top:6px;font-size:11px">${esc(x.entity)}</div><div class="dim" style="font-size:11px;margin-top:2px">${ago(x.since)}</div></div>
      </div>`).join("") || `<div class="empty">${icon("shield-check", "xl")}Nothing in this view</div>`;
    const cats = {}; all.forEach((x) => (cats[x.category] = (cats[x.category] || 0) + 1));
    const max = Math.max(1, ...Object.values(cats));
    $("#byCat").innerHTML = Object.entries(cats).map(([c, n]) => `<div class="sevbar" style="grid-template-columns:100px 1fr 24px;margin-bottom:8px"><span>${esc(c)}</span><div class="track"><div class="fill" style="width:${n / max * 100}%;background:var(--cyan)"></div></div><span class="n">${n}</span></div>`).join("");
    if (location.hash) { const el = document.getElementById(decodeURIComponent(location.hash.slice(1))); if (el) { el.style.background = "rgba(46,230,214,.06)"; el.scrollIntoView({ block: "center" }); } }
  }
  all = (await api("/api/findings")).findings; render();
  $$("#sevSeg button").forEach((b) => b.addEventListener("click", () => { $$("#sevSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); f = b.dataset.v; render(); }));
})();
