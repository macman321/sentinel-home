/* Global Connections globe (v2, rebuilt 2026-10-28).
 * Satellite / map / night styles (XYZ tile engine), real zoom from orbit to street level, rich hover card,
 * click-to-fly into satellite view with a pin + inspector. Geolocation is city-level (DB-IP Lite): the pin
 * marks the city/district the IP is registered to, not a building. */
(async () => {
  const { $, $$, api, esc, icon, ago, fmtBytes } = S;
  let scope = localStorage.getItem("sentinel.conn.scope") || "home", hours = 24, devFilter = "", lastData = null;
  const devLabel = (d) => d.name || d.ip;
  const devLink = (d) => /^\d+\.\d+\.\d+\.\d+$/.test(d.ip) ? `/devices/${encodeURIComponent(d.ip)}` : null;
  const who = (r) => scope === "home" ? (r.devices || []).map(devLabel) : (r.procs || []);
  const el = $("#globe"), panel = $("#globePanel"), tip = $("#gTip"), insp = $("#gInsp"), altEl = $("#gAlt");
  const R_KM = 6371, RG = 100;                       // globe.gl radius = 100 scene units
  const MIN_ALT = 0.15 / R_KM, MAX_ALT = 4.5;         // ~150 m … ~28,000 km (globe radii)
  const STREET_ALT = 0.45 / R_KM;                     // fly-to target: ~450 m up
  const STYLES = {
    satellite: { url: (x, y, l) => `https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/${l}/${y}/${x}`,
                 max: 19, credit: "Imagery © Esri, Maxar, Earthstar Geographics" },
    // Esri Dark Gray Canvas: its base + labels layers are composited server-side (app/maptiles.py) into one
    // same-origin tile. Both tile styles need the map_tiles option; without it only the bundled night globe is used.
    // Real tiles exist to zoom 16 everywhere (deeper = an Esri "Map data not yet available" placeholder).
    dark:      { url: (x, y, l) => `/tiles/dark/${l}/${x}/${y}.jpg`, max: 16,
                 credit: "Esri, HERE, Garmin, © OpenStreetMap contributors, and the GIS user community" },
    classic:   { url: null, credit: "" },
  };

  let rows = [], byIp = new Map(), hoverIp = null, selected = null, home = null, firstLoad = true, pscale = 1;
  let altNow = 2.3, mouse = { x: 0, y: 0 }, mouseOnGlobe = false;
  const seed = (s) => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return ((h >>> 0) % 1000) / 1000; };
  const kmText = (alt) => { const km = alt * R_KM; return km >= 10 ? `${Math.round(km).toLocaleString()} km` : km >= 1 ? `${km.toFixed(1)} km` : `${Math.round(km * 1000)} m`; };
  const bad = (r) => r && r.intel && r.intel.length > 0;

  const g = Globe({ rendererConfig: { antialias: true, logarithmicDepthBuffer: true } })(el)
    .backgroundColor("rgba(0,0,0,0)")
    .globeImageUrl("/static/img/earth-dark.jpg")
    .showAtmosphere(true).atmosphereColor("#2ee6d6").atmosphereAltitude(0.14)
    .arcColor((a) => hoverIp === a.ip || selected?.ip === a.ip ? ["#ffffff", "#ffffff"]
      : a.intel ? ["rgba(255,77,106,.95)", "rgba(255,77,106,.3)"] : a.isNew ? ["rgba(255,181,71,.95)", "rgba(255,181,71,.25)"]
      : ["rgba(46,230,214,.9)", "rgba(157,123,255,.4)"])
    .arcStroke((a) => (hoverIp === a.ip || selected?.ip === a.ip ? 1.4 : a.intel ? 0.9 : 0.55) * Math.max(0.12, pscale))
    .arcDashLength(0.4).arcDashGap(0.6).arcDashInitialGap((a) => a.phase).arcDashAnimateTime((a) => a.speed)
    .arcAltitudeAutoScale(0.42).arcsTransitionDuration(0)
    .pointColor((p) => (p.home ? "#2ee6d6" : p.intel ? "#ff4d6a" : hoverIp === p.ip || selected?.ip === p.ip ? "#ffffff" : "#b9a3ff"))
    .pointAltitude(0.006).pointsMerge(false).pointsTransitionDuration(0)
    .pointRadius((p) => (p.home ? 0.5 : hoverIp === p.ip ? 0.55 : 0.38) * pscale)   // generous radius = easy to hover/click
    .ringColor((r) => (t) => (r.intel ? `rgba(255,77,106,${1 - t})` : `rgba(46,230,214,${(1 - t) * 0.7})`))
    .ringMaxRadius((r) => (r.intel ? 5 : 2.5) * pscale).ringPropagationSpeed(2).ringRepeatPeriod((r) => (r.intel ? 700 : 1800))
    .htmlElementsData([]).htmlAltitude(0).htmlTransitionDuration(0)
    .htmlElement((d) => { const n = document.createElement("div"); n.className = "g-pin" + (d.bad ? " bad" : "");
      n.innerHTML = `<div class="g-pin-lbl">${esc(d.label)}</div><div class="g-pin-dot"></div>`; return n; });

  // ---------- controls
  const ctl = g.controls(), cam = g.camera();
  ctl.enableDamping = true; ctl.dampingFactor = 0.12;
  ctl.autoRotate = true; ctl.autoRotateSpeed = 0.3;
  ctl.minDistance = RG * (1 + MIN_ALT); ctl.maxDistance = RG * (1 + MAX_ALT);
  const touch = matchMedia("(pointer: coarse)").matches;
  ctl.enableZoom = touch;                 // touch keeps pinch; mouse wheel is handled below (altitude-aware)
  const fit = () => { g.width(el.clientWidth); g.height(el.clientHeight); };
  new ResizeObserver(fit).observe(el); fit();

  function setSpin(on) { ctl.autoRotate = on; $("#gSpin").classList.toggle("on", on); }
  // A grab must win over any running fly-in: cancel the queued legs and freeze the current tween where it is.
  let flyTimers = [];
  const cancelFly = () => { flyTimers.forEach(clearTimeout); flyTimers = []; const p = g.pointOfView(); g.pointOfView(p, 0); };
  ctl.addEventListener("start", () => { cancelFly(); setSpin(false); $("#gHint").classList.add("gone"); });

  // Everything that depends on altitude: camera clip planes (so the surface never clips at street level),
  // drag speed (slow near the ground), marker/arc sizes (in degrees, so they'd balloon), readout.
  function onAlt(pov) {
    altNow = pov.altitude;
    const surf = Math.max(altNow * RG, 1e-4);
    cam.near = Math.max(1e-4, surf * 0.02); cam.far = surf + RG * 4; cam.updateProjectionMatrix();
    // Drag speed must track altitude all the way down: one pixel of drag should move the ground about one pixel.
    // (OrbitControls turns rotateSpeed into radians/pixel ≈ 2π·rs/height; the visible ground ≈ 0.93·alt·R, so rs ≈ 0.15·alt.)
    // A floor here was the "shoots off into the ocean" bug: at 450 m a 0.02 floor is ~2,000× too fast.
    ctl.rotateSpeed = Math.min(1, 0.15 * altNow * (1 + altNow));
    ctl.zoomSpeed = Math.min(1.2, 0.6 * Math.sqrt(altNow) + 0.2);
    const ns = Math.max(0.004, Math.min(1, altNow / 1.6));
    if (Math.abs(ns - pscale) / pscale > 0.12) {
      pscale = ns;
      g.pointRadius(g.pointRadius()).arcStroke(g.arcStroke()).ringMaxRadius(g.ringMaxRadius());
    }
    const close = altNow < 0.03;            // < ~190 km: arcs become clutter; show the pin only
    if (close !== onAlt.close) { onAlt.close = close; g.arcsData(close ? [] : arcCache); g.ringsData(close ? [] : ringCache); g.pointsData(close ? [] : pointCache); }
    altEl.innerHTML = `${icon("mountain", "sm")}${kmText(altNow)}`;
  }
  g.onZoom(onAlt);

  // Mouse wheel: change altitude geometrically (feels the same at 20,000 km and 500 m) and drift toward the cursor.
  el.addEventListener("wheel", (e) => {
    e.preventDefault(); setSpin(false); $("#gHint").classList.add("gone");
    const pov = g.pointOfView();
    const f = Math.exp(Math.sign(e.deltaY) * Math.min(Math.abs(e.deltaY), 240) * 0.006);
    const alt = Math.min(MAX_ALT, Math.max(MIN_ALT, pov.altitude * f));
    let { lat, lng } = pov;
    const b = el.getBoundingClientRect(), c = g.toGlobeCoords(e.clientX - b.left, e.clientY - b.top);
    if (c && f < 1) { const k = 1 - f; lat += (c.lat - lat) * k; let d = c.lng - lng; d = ((d + 540) % 360) - 180; lng += d * k; }
    g.pointOfView({ lat, lng, altitude: alt }, 400);
  }, { passive: false });

  const zoomBy = (f) => { const p = g.pointOfView(); setSpin(false); g.pointOfView({ ...p, altitude: Math.min(MAX_ALT, Math.max(MIN_ALT, p.altitude * f)) }, 500); };
  const view0 = () => (home ? { lat: home.lat - 5, lng: home.lng, altitude: 2.3 } : { lat: 20, lng: 0, altitude: 2.6 });
  const goHome = () => { closeInsp(); g.pointOfView(view0(), 1600); };
  $("#gIn").onclick = () => zoomBy(0.45);
  $("#gOut").onclick = () => zoomBy(2.2);
  $("#gHome").onclick = goHome;
  $("#gSpin").onclick = () => setSpin(!ctl.autoRotate);
  $("#gFull").onclick = () => (document.fullscreenElement ? document.exitFullscreen() : panel.requestFullscreen());
  document.addEventListener("keydown", (e) => {
    if (e.target.closest("input, textarea, [contenteditable]") || e.metaKey || e.ctrlKey) return;
    const k = e.key.toLowerCase();
    if (k === "+" || k === "=") zoomBy(0.5); else if (k === "-" || k === "_") zoomBy(2);
    else if (k === "h") goHome(); else if (k === "r") setSpin(!ctl.autoRotate);
    else if (k === "f") $("#gFull").click(); else if (k === "escape" && selected) goHome();
  });

  // ---------- map styles
  function setStyle(name) {
    const s = STYLES[name] || STYLES.satellite;
    // Clear first: the engine otherwise keeps showing the previous style's cached tiles until each one is re-requested.
    if (s.url) { g.globeTileEngineClearCache(); g.globeTileEngineMaxLevel(s.max).globeTileEngineUrl(s.url); }  // ClearCache() doesn't chain
    else g.globeTileEngineUrl(null).globeImageUrl("/static/img/earth-dark.jpg");
    panel.dataset.credit = s.credit;
    document.querySelectorAll("[data-style]").forEach((b) => b.classList.toggle("on", b.dataset.style === name));
    if (S.cfg.map_tiles) localStorage.setItem("sentinel.globe.style", name);
  }
  document.querySelectorAll("[data-style]").forEach((b) => (b.onclick = () => setStyle(b.dataset.style)));
  if (!S.cfg.map_tiles) document.querySelector(".g-styles").style.display = "none";   // tiles are opt-in (map_tiles)
  setStyle(S.cfg.map_tiles ? localStorage.getItem("sentinel.globe.style") || "satellite" : "classic");

  // ---------- hover card
  const tipHtml = (r) => `<div class="t-h">${r.live ? '<span class="t-live"></span>' : ""}<b>${esc(r.rdns || r.as_org || r.ip)}</b></div>
    <div class="t-g"><span>IP</span><span class="mono">${esc(r.ip)}</span>
      <span>Network</span><span>${esc(r.as_org || "—")}${r.asn ? ` <span class="dim mono">AS${esc(r.asn)}</span>` : ""}</span>
      <span>Location</span><span>${esc([r.city, r.country].filter(Boolean).join(", ") || "—")}</span>
      <span>Ports</span><span class="mono">${esc((r.ports || []).slice(0, 5).join(", ") || "—")}</span>
      <span>${scope === "home" ? "Devices" : "Process"}</span><span>${esc(who(r).slice(0, 3).join(", ") || "—")}${who(r).length > 3 ? ` +${who(r).length - 3}` : ""}</span>
      ${r.bytes_in != null ? `<span>Traffic</span><span class="mono">${fmtBytes(r.bytes_in)} in · ${fmtBytes(r.bytes_out)} out</span>` : ""}
      <span>Status</span><span>${r.live ? "live now" : r.last_seen ? `last seen ${ago(new Date(r.last_seen * 1000))}` : "—"}</span></div>
    ${bad(r) ? `<div class="t-intel">${icon("shield-alert", "sm")}${esc(r.intel[0].feed || "threat intel")} match</div>` : ""}
    <div class="t-foot">Click to fly to satellite view</div>`;
  el.addEventListener("mousemove", (e) => { const b = panel.getBoundingClientRect(); mouse = { x: e.clientX - b.left, y: e.clientY - b.top }; mouseOnGlobe = true; placeTip(); });
  el.addEventListener("mouseleave", () => { mouseOnGlobe = false; setHover(null); });
  function placeTip() {
    if (tip.hidden) return;
    const pw = panel.clientWidth, ph = panel.clientHeight, w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = `${Math.min(pw - w - 8, mouse.x + 16)}px`;
    tip.style.top = `${Math.max(8, Math.min(ph - h - 8, mouse.y + 16))}px`;
  }
  function setHover(ip, fromTable) {
    if (ip === hoverIp) return;
    hoverIp = ip;
    const r = ip && byIp.get(ip);
    if (r && !fromTable && mouseOnGlobe) { tip.innerHTML = tipHtml(r); tip.hidden = false; placeTip(); el.style.cursor = "pointer"; }
    else { tip.hidden = true; el.style.cursor = ""; }
    g.arcColor(g.arcColor()).arcStroke(g.arcStroke()).pointColor(g.pointColor()).pointRadius(g.pointRadius());
    document.querySelectorAll("#rows tr.hl").forEach((t) => t.classList.remove("hl"));
    if (ip) document.querySelector(`#rows tr[data-ip="${CSS.escape(ip)}"]`)?.classList.add("hl");
  }
  g.onArcHover((a) => setHover(a?.ip || null)).onPointHover((p) => setHover(p && !p.home ? p.ip : null));

  // ---------- click to fly
  function flyTo(ip) {
    const r = byIp.get(ip); if (!r || r.lat == null) return;
    selected = r; setSpin(false); tip.hidden = true; $("#gHint").classList.add("gone");
    if (STYLES[localStorage.getItem("sentinel.globe.style")]?.url == null) setStyle("satellite");
    g.htmlElementsData([{ lat: r.lat, lng: r.lng, label: r.rdns || r.as_org || r.ip, bad: bad(r) }]);
    renderInsp(r);
    const cur = g.pointOfView();
    flyTimers.forEach(clearTimeout);
    g.pointOfView({ lat: r.lat, lng: r.lng, altitude: Math.max(cur.altitude, 1.2) }, 1400);          // swing round
    flyTimers = [
      setTimeout(() => selected === r && g.pointOfView({ lat: r.lat, lng: r.lng, altitude: 0.02 }, 2200), 1450),        // drop in
      setTimeout(() => selected === r && g.pointOfView({ lat: r.lat, lng: r.lng, altitude: STREET_ALT }, 2400), 3700),  // street level
    ];
    g.arcColor(g.arcColor()).pointColor(g.pointColor());
  }
  g.onArcClick((a) => flyTo(a.ip)).onPointClick((p) => !p.home && flyTo(p.ip));
  function renderInsp(r) {
    const gm = `https://www.google.com/maps/@${r.lat},${r.lng},600m/data=!3m1!1e3`, am = `https://maps.apple.com/?ll=${r.lat},${r.lng}&t=k&z=17`;
    insp.innerHTML = `<div class="i-h">${icon(bad(r) ? "shield-alert" : "map-pin", "sm")}<div class="i-t">${esc(r.rdns || r.as_org || r.ip)}</div></div>
      ${tipHtml(r).replace(/<div class="t-foot">.*?<\/div>/, "").replace(/^<div class="t-h">.*?<\/div>/, "")}
      <div class="i-note">${icon("info", "sm")}<span>Location is city-level from the IP registry (DB-IP), not the exact building.</span></div>
      <div class="i-act"><a class="btn" href="${gm}" target="_blank" rel="noopener">${icon("map", "sm")}Google Maps</a>
        <a class="btn" href="${am}" target="_blank" rel="noopener">${icon("map", "sm")}Apple Maps</a>
        <button class="btn" id="iBack">${icon("locate-fixed", "sm")}Back</button></div>`;
    insp.dataset.focus = `Connection ${r.ip} (${r.rdns || r.as_org || "unknown"}, ${[r.city, r.country].filter(Boolean).join(", ")})`;
    insp.hidden = false;
    $("#iBack").onclick = goHome;
  }
  function closeInsp() { selected = null; insp.hidden = true; g.htmlElementsData([]); g.arcColor(g.arcColor()).pointColor(g.pointColor()); }

  // ---------- table
  $("#rows").addEventListener("mouseover", (e) => { const tr = e.target.closest("tr"); if (tr) setHover(tr.dataset.ip, true); });
  $("#rows").addEventListener("mouseleave", () => setHover(null, true));
  $("#rows").addEventListener("click", (e) => { if (e.target.closest("a")) return; const tr = e.target.closest("tr.geo"); if (tr) { panel.scrollIntoView({ behavior: "smooth", block: "center" }); flyTo(tr.dataset.ip); } });

  // ---------- data
  let arcCache = [], ringCache = [], pointCache = [];
  function setScope(s) {
    scope = s; localStorage.setItem("sentinel.conn.scope", s);
    $$("#scopeSeg button").forEach((b) => { const on = b.dataset.scope === s; b.classList.toggle("on", on); b.setAttribute("aria-selected", on); });
    const home = s === "home";
    $("#rangeSeg").style.display = $("#devSel").style.display = $("#devH").style.display = $("#devs").style.display = home ? "" : "none";
    $("#whoTh").textContent = home ? "Devices" : "Process";
    $("#cSub").textContent = home ? "Every internet connection from every device in the house, geolocated and checked against threat intelligence"
      : "This machine's live connections to the internet, with the program that opened each one";
    if (!home) devFilter = "";
  }
  $$("#scopeSeg button").forEach((b) => b.addEventListener("click", () => { setScope(b.dataset.scope); closeInsp(); load(); }));
  $$("#rangeSeg button").forEach((b) => b.addEventListener("click", () => { $$("#rangeSeg button").forEach((x) => x.classList.toggle("on", x === b)); hours = +b.dataset.h; load(); }));
  $("#devSel").addEventListener("change", (e) => { devFilter = e.target.value; render(lastData); });
  $("#devs").addEventListener("click", (e) => { const r = e.target.closest("[data-dev]"); if (!r) return;
    devFilter = devFilter === r.dataset.dev ? "" : r.dataset.dev; $("#devSel").value = devFilter; render(lastData); });
  setScope(scope);

  async function load() {
    const d = await api(`/api/connections?scope=${scope}&hours=${hours}`);
    lastData = d; render(d);
  }

  function render(d) {
    if (!d) return;
    home = d.home && d.home.lat != null && d.home.lng != null ? d.home : null;   // network.home_location is optional
    rows = devFilter ? d.rows.filter((r) => (r.devices || []).some((x) => devLabel(x) === devFilter)) : d.rows;
    byIp = new Map(rows.map((r) => [r.ip, r]));
    $("#srcLabel").textContent = d.local_only && scope === "home" ? "This machine only" : d.source;
    if (d.scope === "home") $("#stHome").textContent = `${d.live} live · ${(d.devices || []).length} devices`;
    else if (d.scope === "mac") $("#stMac").textContent = `${d.live} live · with app names`;
    if (d.devices) {
      const cur = devFilter;
      $("#devSel").innerHTML = `<option value="">All devices (${d.devices.length})</option>` + d.devices.map((x) =>
        `<option value="${esc(x.name)}"${x.name === cur ? " selected" : ""}>${esc(x.name)}</option>`).join("");
      const dmax = Math.max(1, ...d.devices.map((x) => x.bytes));
      $("#devs").innerHTML = d.devices.slice(0, 25).map((x) => `<div class="list-row" data-dev="${esc(x.name)}" style="cursor:pointer;${x.name === devFilter ? "background:var(--cyan-dim)" : ""}">
        <div class="grow"><div class="title" style="font-size:12.5px">${esc(x.name)}</div>
        <div class="meta">${x.endpoints} endpoints${x.live ? ` · ${x.live} live` : ""} · ${fmtBytes(x.bytes)}</div>
        <div style="height:3px;border-radius:2px;background:rgba(148,170,205,.08);margin-top:5px"><div style="height:100%;width:${Math.max(2, x.bytes / dmax * 100)}%;background:var(--blue);border-radius:2px"></div></div></div></div>`).join("")
        || `<div class="empty">${icon("monitor", "xl")}No devices yet</div>`;
    }
    const live = rows.filter((r) => r.live);
    // Arcs: every intel hit + the busiest live endpoints (a few hundred arcs keeps the globe smooth).
    const located = live.filter((r) => r.lat != null).sort((a, b) => bad(b) - bad(a) || ((b.bytes_in || 0) + (b.bytes_out || 0)) - ((a.bytes_in || 0) + (a.bytes_out || 0))).slice(0, 250);
    const total = devFilter ? rows.length : d.total_endpoints || rows.length;
    $("#kLive").textContent = devFilter ? live.length : d.live;
    $("#kLiveFoot").textContent = `${total.toLocaleString()} seen in ${scope === "home" ? hours + " h" : "24 h"} · ${located.length} on the globe`;
    $("#kCc").textContent = d.by_country.filter(([c]) => c !== "??").length;
    $("#kCcFoot").textContent = d.by_country.slice(0, 4).map(([c, n]) => `${c} ${n}`).join(" · ") || (d.geo_ready ? "—" : "needs threat_intel");
    $("#kAsn").textContent = new Set(live.map((r) => r.as_org).filter(Boolean)).size;
    $("#kAsnFoot").textContent = d.by_org[0] ? `top: ${d.by_org[0][0]}` : "—";
    const hits = devFilter ? rows.filter(bad).length : d.intel_hits;
    $("#kIntel").textContent = hits; $("#kIntel").style.color = hits ? "var(--red)" : "var(--green)";
    if (firstLoad) { firstLoad = false; g.pointOfView(view0(), 0); onAlt(g.pointOfView()); }

    // Stable per-IP animation phase/speed so the 15 s refresh doesn't make arcs jump.
    arcCache = !home ? [] : located.map((r) => { const s = seed(r.ip); return { startLat: home.lat, startLng: home.lng, endLat: r.lat, endLng: r.lng,
      ip: r.ip, intel: bad(r), isNew: r.new, phase: s, speed: 1500 + s * 1500 }; });
    ringCache = [...(home ? [{ lat: home.lat, lng: home.lng }] : []), ...located.filter((r) => bad(r) || r.new).map((r) => ({ lat: r.lat, lng: r.lng, intel: bad(r) }))];
    pointCache = [...(home ? [{ lat: home.lat, lng: home.lng, home: true }] : []), ...located.map((r) => ({ lat: r.lat, lng: r.lng, ip: r.ip, intel: bad(r) }))];
    if (!onAlt.close) { g.arcsData(arcCache); g.ringsData(ringCache); g.pointsData(pointCache); }

    const max = Math.max(1, ...d.by_org.map(([, n]) => n));
    $("#orgs").innerHTML = d.by_org.map(([o, n]) => `<div class="sevbar" style="grid-template-columns:1fr 90px 28px;margin-bottom:10px">
      <span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(o)}</span><div class="track"><div class="fill" style="width:${n / max * 100}%;background:linear-gradient(90deg,#2ee6d6,#9d7bff)"></div></div><span class="n">${n}</span></div>`).join("")
      || `<div class="empty">${icon("globe", "xl")}${d.geo_ready ? "No live connections" : "Network names need the threat_intel option"}</div>`;
    $("#eTitle").textContent = `Endpoints · last ${scope === "home" ? (hours === 1 ? "hour" : hours + " h") : "24 h"}${devFilter ? " · " + devFilter : ""}`;
    $("#eSub").textContent = `${total.toLocaleString()} endpoints${rows.length > 300 ? " · top 300 shown" : ""} · hover a row to highlight it on the globe · click to fly there`;
    $("#rows").innerHTML = rows.slice(0, 300).map((r) => `<tr data-ip="${esc(r.ip)}" class="${r.lat != null ? "geo" : ""}${hoverIp === r.ip ? " hl" : ""}">
      <td class="mono">${esc(r.ip)}${r.rdns ? `<div class="dim" style="font-size:11px">${esc(r.rdns)}</div>` : ""}</td>
      <td>${esc(r.as_org || "—")}${r.asn ? ` <span class="dim mono">AS${esc(r.asn)}</span>` : ""}</td>
      <td>${esc([r.city, r.country].filter(Boolean).join(", ") || "—")}</td><td class="mono dim">${r.ports.slice(0, 4).join(", ")}${r.ports.length > 4 ? "…" : ""}</td>
      <td>${scope === "home" ? [...(r.devices || [])].sort((a, b) => (devLabel(b) === devFilter) - (devLabel(a) === devFilter)).slice(0, 3).map((x) => { const h = devLink(x);
          const st = devLabel(x) === devFilter ? ' style="background:var(--cyan-dim);color:var(--cyan)"' : "";
          return h ? `<a class="dev-chip"${st} href="${h}">${esc(devLabel(x))}</a>` : `<span class="dev-chip"${st}>${esc(devLabel(x))}</span>`; }).join("")
          + ((r.devices || []).length > 3 ? `<span class="dim" style="font-size:11px">+${r.devices.length - 3}</span>` : "")
        : `<span class="dim">${esc((r.procs || []).slice(0, 2).join(", "))}</span>`}</td>
      <td class="mono dim" style="white-space:nowrap;font-size:11.5px">${r.bytes_in != null ? `${fmtBytes(r.bytes_in)} / ${fmtBytes(r.bytes_out)}` : r.sockets ? `${r.sockets} socket${r.sockets === 1 ? "" : "s"}` : "—"}</td>
      <td>${bad(r) ? `<span class="sev critical">${esc(r.intel[0].feed || "intel")}</span>` : r.live ? '<span class="sev low">live</span>' : `<span class="dim">${ago(new Date(r.last_seen * 1000))}</span>`}${r.new ? ' <span class="tag" style="color:var(--amber);border-color:rgba(255,181,71,.35)">new</span>' : ""}</td></tr>`).join("");
  }
  await load(); setInterval(load, 20000);
  // QA hook: screen point -> lat/lng (used by scripts/qa_globe.py drag tests). Read-only.
  window.__gc = (x, y) => g.toGlobeCoords(x, y);
})();
