/* Flow view: org-chart layout with straight orthogonal links and animated packets.
   Bright packets on the internet link and on this machine's path follow the live sensor rate;
   other links carry a dim heartbeat that only means "this device is online". */
function FlowView(host, { iconImg, colors, groupOf, onSelect, sensorIp }) {
  const cv = document.createElement("canvas");
  cv.style.display = "block";
  host.appendChild(cv);
  const ctx = cv.getContext("2d");
  const CW = 210, CH = 46, ROW = 60;
  const GROUPS = [
    ["infra", "Infrastructure"], ["user", "Computers & mobile"], ["iot", "IoT & media"], ["unknown", "Unidentified"],
  ];
  let W = 0, H = 0, cards = [], headers = [], paths = [], packets = [];
  let hover = null, selected = null, running = false, last = 0, t = 0;
  let rx = 0, tx = 0, devs = [];

  function rr(x, y, w, h, r) {
    ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }
  function polyLen(pts) {
    const seg = []; let L = 0;
    for (let i = 1; i < pts.length; i++) { const d = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); seg.push(d); L += d; }
    return { pts, seg, L };
  }
  function at(p, dist) {
    let d = dist;
    for (let i = 0; i < p.seg.length; i++) {
      if (d <= p.seg[i]) { const f = d / (p.seg[i] || 1), a = p.pts[i], b = p.pts[i + 1]; return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f]; }
      d -= p.seg[i];
    }
    return p.pts[p.pts.length - 1];
  }

  function layout() {
    W = host.clientWidth;
    const gw = devs.find((d) => d.type === "router");
    const rest = devs.filter((d) => d !== gw);
    const cols = GROUPS.map(([k, label]) => ({ k, label, items: rest.filter((d) => groupOf(d) === k) })).filter((c) => c.items.length);
    const maxRows = Math.max(1, ...cols.map((c) => c.items.length));
    H = Math.max(host.clientHeight, 330 + maxRows * ROW + 30);
    const dpr = devicePixelRatio || 1;
    cv.width = W * dpr; cv.height = H * dpr; cv.style.width = W + "px"; cv.style.height = H + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cx = W / 2, yNet = 44, yGw = 140, yBus = 212, yHdr = 248, yChild0 = 312;
    cards = []; headers = []; paths = [];
    const TW = 280;
    const inet = { x: cx - TW / 2, y: yNet - CH / 2, w: TW, h: CH, name: "Internet", sub: "your internet connection", icon: "globe", color: "#e6ebf3", kind: "internet" };
    const gcard = { x: cx - TW / 2, y: yGw - CH / 2, w: TW, h: CH, name: gw ? gw.name : "Gateway", sub: gw ? gw.ip : "", icon: "router", color: colors.infra, d: gw };
    cards.push(inet, gcard);
    const trunk = [[cx, yNet + CH / 2], [cx, yGw - CH / 2]];
    paths.push({ ...polyLen(trunk), id: "wan", wan: true });

    const colW = W / cols.length;
    cols.forEach((c, i) => {
      const colX = colW * (i + 0.5);
      headers.push({ x: colX, y: yHdr, label: c.label, n: c.items.length, color: colors[c.k] });
      const spineX = colX - CW / 2 - 16;
      c.items.forEach((d, j) => {
        const cy = yChild0 + j * ROW;
        const card = { x: colX - CW / 2, y: cy - CH / 2, w: CW, h: CH, name: d.name, sub: d.ip, icon: d.icon, color: colors[c.k], d };
        cards.push(card);
        const pts = [[cx, yNet + CH / 2], [cx, yGw + CH / 2], [cx, yBus], [colX, yBus], [colX, yHdr + 14], [colX, yHdr + 30], [spineX, yHdr + 30], [spineX, cy], [colX - CW / 2, cy]];
        // Dedupe zero-length legs so packets move at a steady speed.
        const clean = pts.filter((p, k) => !k || p[0] !== pts[k - 1][0] || p[1] !== pts[k - 1][1]);
        paths.push({ ...polyLen(clean), id: d.ip, sensor: d.ip === sensorIp, card });
      });
    });
  }

  function spawn(dt) {
    const bps = rx + tx;
    const liveRate = bps > 0 ? Math.min(14, 1 + Math.log10(bps + 1) * 1.6) : 0.4;
    const down = bps > 0 ? rx / bps : 0.5;
    for (const p of paths) {
      const live = p.wan || p.sensor;
      const rate = live ? liveRate : 0.12;
      if (Math.random() < rate * dt) {
        const inbound = Math.random() < down;
        packets.push({ p, d: inbound ? 0 : p.L, dir: inbound ? 1 : -1, v: live ? 230 + Math.random() * 120 : 110,
          live, color: live ? (inbound ? "#2ee6d6" : "#9d7bff") : "rgba(157,123,255,.55)" });
      }
    }
    if (packets.length > 600) packets.splice(0, packets.length - 600);
  }

  function drawLinks() {
    ctx.lineCap = "round"; ctx.lineJoin = "round";
    for (const p of paths) {
      ctx.beginPath(); p.pts.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
      const hot = p.wan || p.sensor || (hover && hover.d && p.card === hover) || (selected && p.card === selected);
      ctx.strokeStyle = hot ? "rgba(46,230,214,.42)" : "rgba(148,170,205,.15)";
      ctx.lineWidth = hot ? 1.6 : 1;
      ctx.stroke();
    }
    // Junction dots on the bus.
    ctx.fillStyle = "rgba(148,170,205,.35)";
    headers.forEach((h) => { ctx.beginPath(); ctx.arc(h.x, 212, 2.5, 0, Math.PI * 2); ctx.fill(); });
  }

  function drawPackets(dt) {
    for (let i = packets.length - 1; i >= 0; i--) {
      const k = packets[i];
      k.d += k.dir * k.v * dt;
      if (k.d < 0 || k.d > k.p.L) { packets.splice(i, 1); continue; }
      const [x, y] = at(k.p, k.d);
      const [tx0, ty0] = at(k.p, Math.max(0, Math.min(k.p.L, k.d - k.dir * 14)));
      if (k.live) {
        const g = ctx.createLinearGradient(tx0, ty0, x, y); g.addColorStop(0, k.color + "00"); g.addColorStop(1, k.color);
        ctx.strokeStyle = g; ctx.lineWidth = 2.2; ctx.beginPath(); ctx.moveTo(tx0, ty0); ctx.lineTo(x, y); ctx.stroke();
        ctx.shadowColor = k.color; ctx.shadowBlur = 10;
      }
      ctx.fillStyle = k.color; ctx.beginPath(); ctx.arc(x, y, k.live ? 2.4 : 1.6, 0, Math.PI * 2); ctx.fill();
      ctx.shadowBlur = 0;
    }
  }

  function fit(text, max) {
    if (ctx.measureText(text).width <= max) return text;
    while (text.length > 1 && ctx.measureText(text + "…").width > max) text = text.slice(0, -1);
    return text + "…";
  }

  function drawCards() {
    for (const c of cards) {
      const isH = c === hover, isS = c === selected, risk = c.d ? c.d.risk : 0;
      if (risk >= 20) {
        const a = 0.25 + 0.25 * Math.sin(t * 3);
        rr(c.x - 4, c.y - 4, c.w + 8, c.h + 8, 11);
        ctx.strokeStyle = risk >= 40 ? `rgba(255,107,74,${a})` : `rgba(255,181,71,${a})`; ctx.lineWidth = 1.5; ctx.stroke();
      }
      rr(c.x, c.y, c.w, c.h, 8);
      ctx.fillStyle = isH || isS ? "#111a28" : "#0b111b"; ctx.fill();
      ctx.strokeStyle = isS ? c.color : isH ? c.color + "cc" : c.color + "55"; ctx.lineWidth = isS ? 1.8 : 1; ctx.stroke();
      // Accent bar.
      rr(c.x, c.y + 8, 2.5, c.h - 16, 1.5); ctx.fillStyle = c.color; ctx.fill();
      // Icon tile.
      rr(c.x + 12, c.y + 9, 28, 28, 6); ctx.fillStyle = c.color + "14"; ctx.fill();
      const img = iconImg(c.icon, c.color); if (img.complete) ctx.drawImage(img, c.x + 17, c.y + 14, 18, 18);
      ctx.textAlign = "left"; ctx.textBaseline = "alphabetic";
      ctx.font = "500 12px Inter"; ctx.fillStyle = "#e6ebf3"; ctx.fillText(fit(c.name, c.w - 64), c.x + 50, c.y + 20);
      ctx.font = "10.5px 'JetBrains Mono'"; ctx.fillStyle = "#6b778d"; ctx.fillText(fit(c.sub || "", c.w - 64), c.x + 50, c.y + 35);
      if (c.d && c.d.ip === sensorIp) {
        ctx.fillStyle = "#2ee6d6"; ctx.beginPath(); ctx.arc(c.x + c.w - 12, c.y + 12, 3, 0, Math.PI * 2); ctx.fill();
      }
    }
    for (const h of headers) {
      ctx.font = "600 10px Inter"; const label = h.label.toUpperCase() + "  " + h.n;
      const w = ctx.measureText(label).width + 22;
      rr(h.x - w / 2, h.y - 11, w, 22, 11); ctx.fillStyle = "#0f1520"; ctx.fill(); ctx.strokeStyle = h.color + "55"; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = h.color; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(label, h.x, h.y + 0.5);
    }
  }

  function frame(ts) {
    if (!running) return;
    const dt = Math.min(0.05, (ts - (last || ts)) / 1000); last = ts; t += dt;
    ctx.clearRect(0, 0, W, H);
    drawLinks(); spawn(dt); drawPackets(dt); drawCards();
    requestAnimationFrame(frame);
  }

  const hit = (e) => { const r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top; return cards.find((c) => x >= c.x && x <= c.x + c.w && y >= c.y && y <= c.y + c.h) || null; };
  cv.addEventListener("mousemove", (e) => { hover = hit(e); cv.style.cursor = hover ? "pointer" : "default"; });
  cv.addEventListener("mouseleave", () => (hover = null));
  cv.addEventListener("click", (e) => { selected = hit(e); onSelect(selected ? (selected.kind === "internet" ? { kind: "internet" } : { d: selected.d }) : null); });
  new ResizeObserver(() => running && layout()).observe(host);

  return {
    setDevices(list) { devs = list; layout(); },
    setRate(r, t2) { rx = r; tx = t2; },
    start() { if (running) return; running = true; last = 0; layout(); requestAnimationFrame(frame); },
    stop() { running = false; },
    stats() { return { nodes: cards.length - 1, links: paths.length }; },
  };
}
