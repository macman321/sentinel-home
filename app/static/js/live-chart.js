/* Live throughput chart built on uPlot, fed by the shared WebSocket. */
function liveChart(el, { height = 260, window: win = 180 } = {}) {
  const xs = [], rx = [], tx = [];
  const now = Date.now() / 1000;
  for (let i = win; i > 0; i--) { xs.push(now - i); rx.push(null); tx.push(null); }
  const grad = (u, c) => { const g = u.ctx.createLinearGradient(0, 0, 0, u.bbox.height); g.addColorStop(0, c + "55"); g.addColorStop(1, c + "00"); return g; };
  const axis = { stroke: "#6b778d", grid: { stroke: "rgba(148,170,205,.07)", width: 1 }, ticks: { stroke: "rgba(148,170,205,.1)" }, font: "11px JetBrains Mono" };
  const u = new uPlot({
    width: el.clientWidth, height,
    cursor: { points: { size: 6 }, drag: { x: false, y: false } },
    legend: { show: false },
    scales: { x: { time: true }, y: { range: (u, mn, mx) => [0, Math.max(mx * 1.15, 1e5)] } },
    axes: [{ ...axis, space: 70 }, { ...axis, size: 70, values: (u, v) => v.map((b) => S.fmtBits(b).replace("/s", "")) }],
    series: [{},
      { label: "In", stroke: "#2ee6d6", width: 1.6, fill: (u) => grad(u, "#2ee6d6"), points: { show: false } },
      { label: "Out", stroke: "#9d7bff", width: 1.6, fill: (u) => grad(u, "#9d7bff"), points: { show: false } }],
  }, [xs, rx, tx], el);
  new ResizeObserver(() => u.setSize({ width: el.clientWidth, height })).observe(el);
  return {
    push(p) {
      xs.push(p.t); rx.push(p.rx); tx.push(p.tx);
      if (xs.length > win) { xs.shift(); rx.shift(); tx.shift(); }
      u.setData([xs, rx, tx]);
    },
    seed(points) { points.forEach((p) => this.push({ t: p.t, rx: p.rx, tx: p.tx })); },
  };
}
