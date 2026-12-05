/* Sentinel Home shared client library. No inline handlers (strict CSP). */
const S = (() => {
  const ICONS = "/static/vendor/lucide-sprite.svg";
  const icon = (name, cls = "") => `<svg class="i ${cls}"><use href="${ICONS}#${name}"/></svg>`;
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  const meta = (n) => document.querySelector(`meta[name="${n}"]`)?.content || "";
  let cfg = {};
  try { cfg = JSON.parse(meta("sentinel-client") || "{}"); } catch (_) {}

  async function api(path, opts = {}) {
    const o = { ...opts, headers: { "X-Sentinel": "1", "X-CSRF-Token": meta("csrf-token"), ...(opts.headers || {}) } };
    if (o.body && typeof o.body !== "string") { o.body = JSON.stringify(o.body); o.headers["Content-Type"] = "application/json"; }
    const r = await fetch(path, o);
    if (r.status === 401) { location.href = "/login"; throw new Error("auth"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }

  const fmtBits = (b) => b >= 1e9 ? (b / 1e9).toFixed(2) + " Gb/s" : b >= 1e6 ? (b / 1e6).toFixed(1) + " Mb/s" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kb/s" : (b || 0).toFixed(0) + " b/s";
  const fmtBytes = (b) => b >= 1e9 ? (b / 1e9).toFixed(2) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : b >= 1e3 ? (b / 1e3).toFixed(0) + " KB" : (b || 0) + " B";
  function ago(ts) {
    if (!ts) return "—";
    const s = (Date.now() - new Date(ts).getTime()) / 1000;
    if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago"; return Math.floor(s / 86400) + "d ago";
  }
  const dt = (ts) => ts ? new Date(ts).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
  const riskColor = (r) => r >= 40 ? "var(--sev-high)" : r >= 20 ? "var(--sev-medium)" : "var(--green)";
  const sevColor = { critical: "#ff2e55", high: "#ff6b4a", medium: "#ffb547", low: "#4f8cff", info: "#6b778d" };

  function toast(msg, ic = "circle-check") {
    let t = $("#toast");
    if (!t) { t = document.createElement("div"); t.id = "toast"; t.className = "toast"; document.body.appendChild(t); }
    t.innerHTML = icon(ic) + `<span>${esc(msg)}</span>`;
    t.classList.add("show"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 3200);
  }

  function devCell(d, sub) {
    return `<div class="cell-dev"><div class="dev-ico ${d.type}">${icon(d.icon)}</div>
      <div style="min-width:0"><div class="n">${esc(d.name)}</div><div class="s">${sub ?? esc(d.type_label + " · " + d.vendor_short)}</div></div></div>`;
  }
  const riskBar = (r) => `<div class="riskbar"><div class="track"><div class="fill" style="width:${Math.max(4, r)}%;background:${riskColor(r)}"></div></div><span class="mono" style="color:${riskColor(r)}">${r}</span></div>`;
  const sev = (s) => `<span class="sev ${s}">${s}</span>`;

  /* Live traffic stream: one socket per page, many listeners. Opened on every page so sensor status is real. */
  const listeners = []; let ws, retry = 1000;
  function openStream() {
    ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/traffic`);
    ws.onopen = () => { retry = 1000; setSensor(true); };
    ws.onmessage = (e) => { const p = JSON.parse(e.data); listeners.forEach((f) => f(p)); };
    ws.onclose = () => { setSensor(false); setTimeout(openStream, retry); retry = Math.min(retry * 2, 15000); };
  }
  function trafficStream(onPoint) { listeners.push(onPoint); }
  function setSensor(ok) {
    const p = $("#sensorPulse"), l = $("#sensorLabel");
    if (!p) return; p.classList.toggle("warn", !ok); l.textContent = ok ? (cfg.demo ? "Demo stream" : cfg.local_sensor === false ? "Connected" : "Sensor streaming") : "Reconnecting";
  }

  /* Tiny canvas sparkline (for KPI cards). */
  function spark(canvas, values, color = "#2ee6d6") {
    const dpr = devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    const c = canvas.getContext("2d"); c.scale(dpr, dpr); c.clearRect(0, 0, w, h);
    if (values.length < 2) return;
    const max = Math.max(...values, 1e-9), min = Math.min(...values, 0);
    const pts = values.map((v, i) => [i / (values.length - 1) * w, h - 3 - (v - min) / (max - min || 1) * (h - 8)]);
    const g = c.createLinearGradient(0, 0, 0, h); g.addColorStop(0, color + "40"); g.addColorStop(1, color + "00");
    c.beginPath(); pts.forEach(([x, y], i) => i ? c.lineTo(x, y) : c.moveTo(x, y));
    c.lineTo(w, h); c.lineTo(0, h); c.closePath(); c.fillStyle = g; c.fill();
    c.beginPath(); pts.forEach(([x, y], i) => i ? c.lineTo(x, y) : c.moveTo(x, y));
    c.strokeStyle = color; c.lineWidth = 1.4; c.stroke();
  }

  /* Animated radial gauge. */
  function gauge(canvas, value, color) {
    const dpr = devicePixelRatio || 1, size = canvas.clientWidth;
    canvas.width = size * dpr; canvas.height = size * dpr;
    const c = canvas.getContext("2d"); c.scale(dpr, dpr);
    const cx = size / 2, r = size / 2 - 10, start = Math.PI * 0.75, span = Math.PI * 1.5;
    let cur = 0;
    (function frame() {
      cur += (value - cur) * 0.08;
      c.clearRect(0, 0, size, size);
      for (let i = 0; i <= 60; i++) {
        const a = start + span * i / 60, on = i / 60 <= cur / 100;
        c.beginPath(); c.moveTo(cx + Math.cos(a) * (r - 2), cx + Math.sin(a) * (r - 2));
        c.lineTo(cx + Math.cos(a) * (r - (i % 5 ? 7 : 11)), cx + Math.sin(a) * (r - (i % 5 ? 7 : 11)));
        c.strokeStyle = on ? color : "rgba(148,170,205,.14)"; c.lineWidth = 2; c.lineCap = "round";
        if (on) { c.shadowColor = color; c.shadowBlur = 8; } else c.shadowBlur = 0;
        c.stroke();
      }
      c.shadowBlur = 0;
      c.beginPath(); c.arc(cx, cx, r - 20, start, start + span * cur / 100);
      c.strokeStyle = color + "55"; c.lineWidth = 3; c.stroke();
      const n = document.getElementById(canvas.dataset.num); if (n) n.textContent = Math.round(cur);
      if (Math.abs(value - cur) > 0.3) requestAnimationFrame(frame); else if (n) n.textContent = value;
    })();
  }

  function clock() {
    const el = $("#clock"); if (!el) return;
    const tick = () => el.textContent = new Date().toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    tick(); setInterval(tick, 1000);
  }
  async function navBadges() {
    try {
      const f = await api("/api/findings");
      const n = f.findings.filter((x) => ["critical", "high", "medium"].includes(x.severity)).length;
      const b = $("#navThreatCount"); if (b && n) { b.textContent = n; b.hidden = false; }
    } catch (_) {}
  }
  document.addEventListener("DOMContentLoaded", () => { clock(); navBadges(); openStream(); });

  return { cfg, icon, esc, $, $$, api, fmtBits, fmtBytes, ago, dt, riskColor, sevColor, toast, devCell, riskBar, sev, trafficStream, spark, gauge };
})();
