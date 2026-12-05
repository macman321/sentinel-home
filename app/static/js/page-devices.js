(async () => {
  const { $, $$, api, esc, icon, devCell, riskBar, ago, dt } = S;
  let all = [], state = "active", q = "";
  function render() {
    const rows = all.filter((d) => state === "all" || (state === "active" ? d.status === "active" : d.risk >= 20 && d.status === "active"))
      .filter((d) => !q || [d.name, d.ip, d.mac, d.vendor, d.type_label].join(" ").toLowerCase().includes(q));
    $("#rows").innerHTML = rows.map((d) => `
      <tr class="row ${d.status === "active" ? "" : "off"}" data-ip="${esc(d.ip)}">
        <td>${devCell(d)}</td>
        <td class="mono">${esc(d.ip)}</td>
        <td class="mono dim">${esc(d.mac || "—")}${d.randomized_mac ? ' <span class="tag violet">private</span>' : ""}</td>
        <td>${esc(d.vendor_short)}</td>
        <td>${riskBar(d.risk)}</td>
        <td class="dim">${dt(d.first_seen)}</td>
        <td>${d.status === "active" ? '<span class="status-dot ok" style="display:inline-block;margin-right:6px"></span>' : ""}${ago(d.last_seen)}</td>
        <td>${icon("chevron-right", "sm dim")}</td></tr>`).join("")
      || `<tr><td colspan="8"><div class="empty">${icon("search", "xl")}No devices match</div></td></tr>`;
    $$("#rows tr.row").forEach((r) => r.addEventListener("click", () => (location.href = "/devices/" + encodeURIComponent(r.dataset.ip))));
  }
  const data = await api("/api/devices");
  all = data.devices;
  $("#invSub").textContent = `${data.active} active of ${data.count} observed · identity from MAC OUI, discovery and port scans`;
  render();
  $("#q").addEventListener("input", (e) => { q = e.target.value.trim().toLowerCase(); render(); });
  $$("#stateSeg button").forEach((b) => b.addEventListener("click", () => { $$("#stateSeg button").forEach((x) => x.classList.remove("on")); b.classList.add("on"); state = b.dataset.v; render(); }));
})();
