/* People & Places: household roster, device ownership with evidence, claim-my-device, co-presence suggestions. */
(async () => {
  const { $, api, esc, icon, devCell, ago, toast } = S;
  const METHOD = {
    claim:     { label: "claimed",   icon: "hand",        tip: "Owner rejoined Wi-Fi while claiming it" },
    assigned:  { label: "assigned",  icon: "user-check",  tip: "Assigned on this page" },
    name:      { label: "by name",   icon: "tag",         tip: "The device announces its owner's name" },
    suggested: { label: "suggested", icon: "activity",    tip: "Accepted from co-presence" },
  };
  let data, claimTimer = null;
  const roster = () => data.roster.map((p) => p.name);
  const colorOf = (n) => (data.roster.find((p) => p.name === n) || {}).color || "#6b778d";
  const initials = (n) => n.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();

  const ownerMenu = (d) => `<select class="pp-sel" data-mac="${esc(d.mac)}" title="Change owner">
      <option value="">${d.owner ? "Remove owner" : "Assign to…"}</option>
      ${roster().map((n) => `<option value="${esc(n)}" ${d.owner === n ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>`;

  const devRow = (d) => {
    const m = METHOD[d.owner_method] || null;
    const tags = `${m ? `<span class="pp-ev" title="${esc(m.tip)}">${icon(m.icon, "sm")}${m.label}</span>` : ""}${d.randomized_mac ? '<span class="pp-ev v" title="Private Wi-Fi address">private</span>' : ""}${d.status !== "active" ? `<span class="pp-ev off">offline · ${ago(d.last_seen)}</span>` : ""}`;
    return `<div class="pp-dev${d.status !== "active" ? " is-off" : ""}">
      <a href="/devices/${encodeURIComponent(d.ip)}" class="pp-devlink">${devCell(d, `${esc(d.type_label)} · <span class="mono">${esc(d.ip)}</span>`)}</a>
      ${ownerMenu(d)}<div class="pp-tags">${tags}</div></div>`;
  };

  function render() {
    const people = data.roster.map((p) => ({ ...p, devices: data.people[p.name] || [] }));
    const withDevs = people.filter((p) => p.devices.length);
    const owned = Object.values(data.people).flat().filter((d) => d.personal || ["watch", "tablet"].includes(d.type)).length;
    const sugg = data.unassigned_personal.filter((d) => d.suggest).length;
    $("#kPeople").textContent = `${withDevs.length} / ${people.length}`;
    $("#kPeopleFoot").textContent = people.filter((p) => !p.devices.length).map((p) => p.name).join(", ") ? `no devices yet: ${people.filter((p) => !p.devices.length).map((p) => p.name).join(", ")}` : "everyone has a device";
    $("#kOwned").textContent = owned;
    $("#kOwnedFoot").textContent = "phones, tablets, watches, computers";
    $("#kUnassigned").textContent = data.unassigned_personal.length;
    $("#kSugFoot").textContent = sugg ? `${sugg} with a suggested owner` : "claim or assign below";
    $("#kNamed").textContent = data.named; $("#kNamedFoot").textContent = `of ${data.total} active devices`;
    const inv = data.inventory || {};
    $("#invLabel").textContent = inv.ok ? `firewall inventory · ${inv.active} live · ${ago(new Date(inv.ts * 1000))}` : inv.error ? "inventory error" : "inventory starting";
    $("#invChip").classList.toggle("warn", inv.ok === false);

    $("#peopleCards").innerHTML = people.map((p) => {
      const personal = p.devices.filter((d) => d.personal || ["watch", "tablet"].includes(d.type));
      const other = p.devices.filter((d) => !personal.includes(d));
      return `<section class="panel pp-card" style="--pc:${p.color}">
        <div class="pp-head"><div class="pp-av">${esc(initials(p.name))}</div>
          <div class="grow"><div class="pp-name">${esc(p.name)}</div>
            <div class="pp-meta">${personal.length} personal · ${other.length} other${p.role === "owner" ? " · admin" : ""}</div></div>
          <button class="btn pp-claim" data-person="${esc(p.name)}" title="Claim a device by turning its Wi-Fi off and on">${icon("hand", "sm")}Claim</button></div>
        <div class="pp-devs">${[...personal, ...other].map(devRow).join("")
          || `<div class="pp-empty">${icon("smartphone", "lg")}<span>No devices yet. Tap <b>Claim</b>, or rename the iPhone to "${esc(p.name)}'s iPhone".</span></div>`}</div></section>`;
    }).join("");

    $("#unassigned").innerHTML = data.unassigned_personal.map((d) => {
      const s = d.suggest && d.suggest[0];
      return `<div class="pp-dev pp-un">
        <a href="/devices/${encodeURIComponent(d.ip)}" class="pp-devlink">${devCell(d, `${esc(d.type_label)} · <span class="mono">${esc(d.ip)}</span> · seen ${ago(d.last_seen)}`)}</a>
        ${s ? `<button class="btn pp-accept" data-mac="${esc(d.mac)}" data-person="${esc(s.person)}" title="Arrives and leaves with ${esc(s.person)}'s devices: matched ${s.matched} of ${s.events} comings/goings, ${Math.round(s.overlap * 100)}% time together over 7 days">
               ${icon("activity", "sm")}Looks like ${esc(s.person)}'s · ${Math.round(s.score * 100)}%</button>` : "<span></span>"}
        ${ownerMenu(d)}<div class="pp-tags">${d.randomized_mac ? '<span class="pp-ev v">private</span>' : ""}</div></div>`;
    }).join("") || `<div class="empty">${icon("shield-check", "xl")}Every personal device has an owner</div>`;

    const rooms = Object.entries(data.rooms).sort((a, b) => b[1].length - a[1].length);
    $("#rooms").innerHTML = rooms.map(([r, l]) => `<div class="list-row"><div class="dev-ico" style="color:#2ee6d6">${icon("house")}</div>
      <div class="grow"><div class="title">${esc(r)}</div><div class="meta">${l.map((d) => esc(d.name)).join(" · ")}</div></div></div>`).join("")
      || `<div class="empty">${icon("house", "xl")}No room names announced yet</div>`;
    const ecos = Object.entries(data.ecosystems).sort((a, b) => b[1] - a[1]);
    const max = Math.max(1, ...ecos.map(([, n]) => n));
    $("#ecos").innerHTML = ecos.map(([e, n]) => `<div class="sevbar" style="grid-template-columns:120px 1fr 28px;margin-bottom:9px">
      <span>${esc(e)}</span><div class="track"><div class="fill" style="width:${n / max * 100}%;background:var(--violet)"></div></div><span class="n">${n}</span></div>`).join("");
  }

  async function load() { data = await api("/api/people"); render(); }
  async function assign(mac, person, method) {
    await api("/api/people/assign", { method: "POST", body: { mac, person, method } });
    toast(person ? `Assigned to ${person}` : "Owner removed"); await load();
  }

  document.addEventListener("change", (e) => { const s = e.target.closest(".pp-sel"); if (s) assign(s.dataset.mac, s.value || null, "assigned"); });
  document.addEventListener("click", (e) => {
    const a = e.target.closest(".pp-accept"); if (a) return assign(a.dataset.mac, a.dataset.person, "suggested");
    const c = e.target.closest(".pp-claim"); if (c) return startClaim(c.dataset.person);
  });

  // ---- claim my device: snapshot, person toggles Wi-Fi, the device that rejoins is theirs
  const modal = $("#claimModal"), body = $("#cmBody");
  function closeClaim() { clearInterval(claimTimer); claimTimer = null; modal.hidden = true; }
  $("#cmCancel").onclick = closeClaim;
  async function startClaim(person) {
    $("#cmTitle").textContent = `Claim a device for ${person}`;
    modal.hidden = false;
    const { id, window: win } = await api("/api/people/claim", { method: "POST", body: { person } });
    const until = Date.now() + win * 1000;
    body.innerHTML = `<ol class="pp-steps">
        <li>Take the device that should be ${esc(person)}'s: iPhone, iPad or Mac. (Watches mostly ride on their iPhone's Bluetooth and often don't rejoin Wi-Fi; assign those from the list instead.)</li>
        <li>Make sure it's on the house Wi-Fi (not "Abby House"), then turn <b>Wi-Fi off</b>, wait 10 seconds, turn it <b>back on</b>.</li>
        <li>Keep this page open. The dashboard watches for the device that rejoins.</li></ol>
      <div class="pp-wait">${icon("radar", "sm")}<span id="cmState">Waiting for a device to rejoin…</span><span class="grow"></span><span class="mono" id="cmLeft"></span></div>
      <p class="dim" style="font-size:11.5px;margin-top:10px">Only one device should rejoin during the window. If two do, you'll pick the right one.</p>`;
    claimTimer = setInterval(async () => {
      $("#cmLeft") && ($("#cmLeft").textContent = `${Math.max(0, Math.round((until - Date.now()) / 1000))}s`);
      const r = await api(`/api/people/claim/${id}`).catch(() => null);
      if (!r || r.status === "waiting") { if (r && r.seen && $("#cmState")) $("#cmState").textContent = "Saw a device drop off and rejoin. Confirming…"; return; }
      clearInterval(claimTimer);
      if (r.status !== "matched") { body.innerHTML = `<div class="pp-wait warn">${icon("clock", "sm")}No device rejoined in time. Try again and toggle Wi-Fi a little sooner.</div>`; return; }
      body.innerHTML = `<p>${r.devices.length === 1 ? "This device rejoined:" : "These devices rejoined. Pick the one you toggled:"}</p>
        ${r.devices.map((d) => `<div class="pp-dev"><div class="grow"><b>${esc(d.name)}</b><div class="dim mono" style="font-size:11.5px">${esc(d.type || "")} · ${esc(d.ip || "")} · ${esc(d.mac)}${d.how ? ` · ${esc(d.how)}` : ""}</div></div>
          <button class="btn primary pp-confirm" data-mac="${esc(d.mac)}">${icon("check", "sm")}It's ${esc(person)}'s</button></div>`).join("")}`;
      body.querySelectorAll(".pp-confirm").forEach((b) => (b.onclick = async () => { await assign(b.dataset.mac, person, "claim"); closeClaim(); }));
    }, 2000);
  }

  await load(); setInterval(() => { if (modal.hidden) load(); }, 30000);
})();
