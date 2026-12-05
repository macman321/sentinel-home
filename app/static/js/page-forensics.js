(async () => {
  const { $, api, esc, icon, fmtBytes, dt, toast } = S;
  async function load() {
    const r = await api("/api/captures");
    $("#capBanner").style.display = r.can_capture ? "none" : "flex";
    $("#btnCap").disabled = !r.can_capture;
    $("#capCount").textContent = `${r.captures.length} file${r.captures.length === 1 ? "" : "s"}`;
    $("#caps").innerHTML = r.captures.length ? `<table class="t"><thead><tr><th>File</th><th>Size</th><th>Captured</th></tr></thead><tbody>
      ${r.captures.map((c) => `<tr><td class="mono">${icon("file-search", "sm")} ${esc(c.name)}</td><td class="mono">${fmtBytes(c.size)}</td><td class="dim">${dt(c.mtime)}</td></tr>`).join("")}</tbody></table>`
      : `<div class="empty">${icon("hard-drive", "xl")}No captures yet</div>`;
  }
  $("#btnCap").addEventListener("click", async () => {
    try { const r = await api("/api/capture", { method: "POST" }); toast("Capturing to " + r.file, "circle-dot"); setTimeout(load, 62000); }
    catch (e) { toast(e.message, "triangle-alert"); }
  });
  load();
})();
