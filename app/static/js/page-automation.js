(async () => {
  const { $, $$, api, esc, icon, ago, toast } = S;
  const KIND = { quarantine: ["lock", "Quarantine device"], block_ip: ["shield-ban", "Block IP"], block_domain: ["shield-ban", "Block domain"] };
  const STATE = { pending: "medium", active: "high", released: "info", rejected: "info" };
  async function load() {
    const d = await api("/api/actions");
    $("#enfChip").innerHTML = d.enforcement_live ? `<span class="status-dot ok"></span>Approved actions go to the firewall` : `<span class="status-dot warn"></span>Dry run: no firewall connected (opnsense section)`;
    const pend = d.actions.filter((a) => a.state === "pending"), act = d.actions.filter((a) => a.state === "active");
    $("#kP").textContent = pend.length; $("#kA").textContent = act.filter((a) => a.kind === "quarantine").length;
    $("#kAf").textContent = `limit ${d.max_quarantine} concurrent`; $("#kR").textContent = d.rules.filter((r) => r.enabled).length;
    $("#kX").textContent = d.protected.length; $("#protList").textContent = d.protected.join(", ");
    $("#capText").textContent = `at most ${d.max_quarantine} devices quarantined at once`;
    const rows = [...pend, ...act, ...d.actions.filter((a) => !["pending", "active"].includes(a.state)).slice(0, 15)];
    $("#queue").innerHTML = rows.map((a) => `
      <div class="list-row" style="align-items:flex-start">
        <div class="dev-ico">${icon(KIND[a.kind][0])}</div>
        <div class="grow"><div style="display:flex;gap:8px;align-items:center"><span class="sev ${STATE[a.state]}">${esc(a.state)}</span><span class="title">${esc(KIND[a.kind][1])}: ${esc(a.target_name || a.target)}</span>${a.dry_run && a.state === "active" ? '<span class="tag">dry-run</span>' : ""}</div>
          <div class="muted" style="margin-top:4px">${esc(a.reason)}</div>
          <div class="dim" style="font-size:11px;margin-top:4px">${esc(a.source)} · ${ago(new Date(a.created * 1000))}${a.expires ? " · expires " + new Date(a.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""}</div></div>
        <div class="actions">${a.state === "pending" ? `<button class="btn primary" data-a="approve" data-id="${a.id}">Approve</button><button class="btn" data-a="reject" data-id="${a.id}">Reject</button>` : a.state === "active" ? `<button class="btn" data-a="release" data-id="${a.id}">Release</button>` : ""}</div>
      </div>`).join("") || `<div class="empty">${icon("shield-check", "xl")}Nothing waiting. Quarantine any device from its page.</div>`;
    $$("#queue [data-a]").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true;
      try { const r = await api(`/api/actions/${b.dataset.id}/${b.dataset.a}`, { method: "POST" }); toast(`${b.dataset.a}d${r.dry_run ? " (dry-run)" : ""}`); }
      catch (e) { toast(e.message, "triangle-alert"); }
      load();
    }));
    $("#rules").innerHTML = d.rules.map((r) => `<tr><td style="font-weight:500">${esc(r.name)}</td><td class="mono dim" style="font-size:11.5px">${esc(r.trigger)}</td><td>${esc(r.scope)}</td>
      <td><span class="tag ${r.action === "notify" ? "" : "cyan"}">${esc(r.action.replace("_", " "))}</span></td>
      <td><div class="seg">${["approve", "auto", "off"].map((m) => `<button data-rule="${r.id}" data-mode="${m}" class="${r.mode === m ? "on" : ""}">${m}</button>`).join("")}</div></td>
      <td><span class="status-dot ${r.enabled ? "ok" : "off"}"></span></td></tr>`).join("");
    $$("#rules [data-rule]").forEach((b) => b.addEventListener("click", async () => {
      try { await api(`/api/rules/${b.dataset.rule}`, { method: "POST", body: { mode: b.dataset.mode, enabled: b.dataset.mode !== "off" } }); load(); }
      catch (e) { toast(e.message, "lock"); }
    }));
    $("#audit").innerHTML = d.audit.map((e) => `<div class="feed-stat"><span class="mono dim" style="font-size:11px;width:120px">${new Date(e.ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}</span>
      <span class="tag">#${e.action_id}</span><div class="grow">${esc(e.event)} <span class="dim">${esc((e.detail || "").slice(0, 160))}</span></div></div>`).join("") || `<div class="empty">No actions yet</div>`;
  }
  load(); setInterval(load, 15000);
})();
