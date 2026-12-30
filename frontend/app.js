/* DOOMSDAY // Multiverse Protocol - dashboard */
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const money = (v) => "$" + Math.round(v).toLocaleString();
const api = async (path, body) => {
  const r = await fetch(path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.detail || r.statusText); }
  return r.json();
};
const KILL_CHAIN = ["Reconnaissance", "Initial Access", "Privilege Escalation", "Lateral Movement", "Command & Control", "Exfiltration", "Impact"];
const COLORS = { healthy: "#22c55e", suspicious: "#eab308", under_attack: "#f97316", compromised: "#ef4444", isolated: "#64748b", encrypted: "#a855f7" };
const DEFCON_TXT = { 5: "NOMINAL", 4: "ELEVATED", 3: "HIGH", 2: "SEVERE", 1: "DOOMSDAY" };

const S = { devices: {}, incidents: [], alerts: [], multiverse: null, mvIncident: null, tab: "incidents", topo: null, lastIncRender: 0, response: null };
let cy, chart, mvCharts = [];

/* ------------------------------------------------------------------ toasts */
const toastSeen = {};
function toast(msg, kind = "", key = null) {
  if (key) { if (Date.now() - (toastSeen[key] || 0) < 8000) return; toastSeen[key] = Date.now(); }
  const box = $("#toasts");
  while (box.children.length >= 3) box.firstChild.remove();
  const el = document.createElement("div");
  el.className = "toast " + kind; el.innerHTML = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 6500);
}

/* ------------------------------------------------------------------ map */
const SHAPES = { cloud: "round-rectangle", firewall: "diamond", switch: "hexagon", server: "round-rectangle", database: "barrel", workstation: "ellipse", iot: "triangle" };
function buildMap(topo) {
  const els = topo.devices.map((d) => ({
    data: { id: d.id, label: d.id === "internet" ? "INTERNET" : d.id, ip: d.ip, type: d.type },
    position: { x: d.x, y: d.y }, classes: d.type,
  }));
  topo.links.forEach((l, i) => els.push({ data: { id: "l" + i, source: l.source, target: l.target }, classes: "link" }));
  cy = cytoscape({
    container: $("#cy"), elements: els, layout: { name: "preset", padding: 25 },
    wheelSensitivity: 0.2, minZoom: 0.5, maxZoom: 2.5, autoungrabify: false,
    style: [
      { selector: "node", style: {
          "background-color": COLORS.healthy, "border-width": 2, "border-color": "#0b1220", width: 26, height: 26,
          label: "data(label)", color: "#c9d6ea", "font-size": 9, "text-valign": "bottom", "text-margin-y": 4,
          "font-family": "Consolas, monospace", "text-outline-color": "#060a13", "text-outline-width": 2,
          shape: (e) => SHAPES[e.data("type")] || "ellipse", "transition-property": "background-color, border-color, width, height", "transition-duration": "300ms" } },
      { selector: "node.cloud", style: { width: 120, height: 34, "background-color": "#13284a", "border-color": "#38bdf8", "border-width": 1, "text-valign": "center", "text-margin-y": 0, "font-size": 11, "font-weight": 700, color: "#7dd3fc" } },
      { selector: "node.firewall", style: { width: 34, height: 34, "background-color": "#f59e0b" } },
      { selector: "node.switch", style: { width: 24, height: 24, "background-color": "#334155", "border-color": "#64748b" } },
      { selector: "node.database", style: { width: 30, height: 32 } },
      { selector: "node.server", style: { width: 30, height: 26 } },
      { selector: "node.iot", style: { width: 22, height: 22 } },
      { selector: "node.external", style: { shape: "star", width: 26, height: 26, "background-color": "#ff2d55", "border-color": "#ffd1dc", "border-width": 1, color: "#fda4af", "font-size": 8, "text-valign": "top", "text-margin-y": -4 } },
      { selector: "node.external.c2", style: { "background-color": "#d946ef", color: "#f0abfc" } },
      { selector: "node.external.blocked", style: { "background-color": "#475569", "border-color": "#94a3b8", color: "#94a3b8", opacity: 0.7 } },
      { selector: "node.st-suspicious", style: { "background-color": COLORS.suspicious } },
      { selector: "node.st-under_attack", style: { "background-color": COLORS.under_attack, "border-color": "#fed7aa", "border-width": 3 } },
      { selector: "node.st-compromised", style: { "background-color": COLORS.compromised, "border-color": "#fecaca", "border-width": 4, width: 34, height: 34 } },
      { selector: "node.st-isolated", style: { "background-color": COLORS.isolated, "border-color": "#cbd5e1", "border-width": 3, "border-style": "dashed", opacity: 0.85 } },
      { selector: "node.st-encrypted", style: { "background-color": COLORS.encrypted, "border-color": "#f5d0fe", "border-width": 4, width: 34, height: 34 } },
      { selector: "node:selected", style: { "overlay-color": "#38bdf8", "overlay-opacity": 0.25, "overlay-padding": 6 } },
      { selector: "edge.link", style: { width: 1.4, "line-color": "#22324f", "curve-style": "bezier" } },
      { selector: "edge.flow", style: { width: 1.2, "line-color": "#38bdf8", opacity: 0.55, "curve-style": "unbundled-bezier", "control-point-distances": 30,
          "target-arrow-shape": "triangle", "target-arrow-color": "#38bdf8", "arrow-scale": 0.6, "line-style": "dashed", "line-dash-pattern": [4, 3] } },
      { selector: "edge.flow.mal", style: { width: 2.4, "line-color": "#ff2d55", "target-arrow-color": "#ff2d55", opacity: 0.9 } },
      { selector: "edge.flow.dropped", style: { width: 2, "line-color": "#64748b", "target-arrow-shape": "tee", "target-arrow-color": "#94a3b8", opacity: 0.8 } },
    ],
  });
  cy.on("tap", "node", (e) => openDevice(e.target.id()));
  setInterval(() => { // breathing glow for compromised
    cy.nodes(".st-compromised, .st-encrypted").forEach((n) => n.animate({ style: { "border-width": n.style("border-width") === "4px" ? 9 : 4 } }, { duration: 600 }));
  }, 700);
}

function syncExternals(list) {
  const want = new Set(list.map((e) => e.id));
  cy.nodes(".external").forEach((n) => { if (!want.has(n.id())) n.remove(); });
  const n = list.length;
  list.forEach((e, i) => {
    let node = cy.getElementById(e.id);
    const side = i % 2 === 0 ? -1 : 1, k = Math.floor(i / 2);
    const pos = { x: 520 + side * (115 + k * 62), y: 40 + (k % 2) * 34 };
    if (node.empty()) {
      node = cy.add({ data: { id: e.id, label: e.id, type: "external" }, position: pos, classes: "external" });
      cy.add({ data: { id: "x-" + e.id, source: e.id, target: "internet" }, classes: "link" });
    }
    node.toggleClass("c2", e.role === "c2");
    node.toggleClass("blocked", !!e.blocked);
  });
}

function updateDevices(devs) {
  devs.forEach((d) => {
    S.devices[d.id] = d;
    const n = cy.getElementById(d.id);
    if (n.empty()) return;
    const st = d.encrypted ? "encrypted" : d.status;
    ["suspicious", "under_attack", "compromised", "isolated", "encrypted"].forEach((c) => n.toggleClass("st-" + c, c === st));
  });
}

let flowSeq = 0;
function drawFlows(flows) {
  const seen = new Set();
  flows.forEach((f) => {
    if (f.src === f.dst) return;
    const key = f.src + ">" + f.dst + (f.mal ? "m" : f.dropped ? "d" : "b");
    if (seen.has(key) || cy.getElementById(f.src).empty() || cy.getElementById(f.dst).empty()) return;
    seen.add(key);
    const id = "f" + flowSeq++;
    const e = cy.add({ data: { id, source: f.src, target: f.dst }, classes: "flow" + (f.mal ? " mal" : "") + (f.dropped ? " dropped" : "") });
    setTimeout(() => e.animate({ style: { opacity: 0 } }, { duration: 500, complete: () => e.remove() }), 450);
  });
}

/* ------------------------------------------------------------------ KPIs */
function renderKpis(k) {
  const cards = [
    ["Flows analysed", k.flows_total.toLocaleString(), "acc"],
    ["Malicious flows", k.malicious.toLocaleString(), k.malicious ? "bad" : ""],
    ["Detection rate", k.detection_rate == null ? "-" : (k.detection_rate * 100).toFixed(1) + "%", "good"],
    ["False-positive rate", (k.false_pos_rate * 100).toFixed(2) + "%", ""],
    ["Alerts", k.alerts, k.alerts ? "warn" : ""],
    ["Open incidents", k.open_incidents, k.open_incidents ? "bad" : "good"],
    ["Compromised hosts", k.compromised, k.compromised ? "bad" : "good"],
    ["Isolated hosts", k.isolated, k.isolated ? "warn" : ""],
    ["Flows blocked", k.blocked.toLocaleString(), "acc"],
  ];
  $("#kpis").innerHTML = cards.map(([a, b, c]) => `<div class="kpi ${c}"><div class="k">${a}</div><div class="v">${b}</div></div>`).join("");
  $("#clock").textContent = "T+" + k.t + "s";
  const d = $("#defcon");
  d.className = "defcon l" + k.defcon;
  $("#defconVal").textContent = k.defcon;
  $("#defconTxt").textContent = DEFCON_TXT[k.defcon];
}

/* ------------------------------------------------------------------ chart */
function buildChart() {
  chart = new Chart($("#trafficChart"), {
    type: "line",
    data: { labels: [], datasets: [
      { label: "Benign", data: [], borderColor: "#38bdf8", backgroundColor: "#38bdf822", fill: true, tension: 0.35, pointRadius: 0, borderWidth: 1.5 },
      { label: "Malicious", data: [], borderColor: "#ef4444", backgroundColor: "#ef444433", fill: true, tension: 0.35, pointRadius: 0, borderWidth: 1.5 },
      { label: "Detected", data: [], borderColor: "#a78bfa", borderDash: [4, 3], tension: 0.35, pointRadius: 0, borderWidth: 1.5 },
      { label: "Blocked / dropped", data: [], borderColor: "#22c55e", tension: 0.35, pointRadius: 0, borderWidth: 1.5 },
    ] },
    options: { animation: false, maintainAspectRatio: false, interaction: { intersect: false, mode: "index" },
      plugins: { legend: { labels: { color: "#9fb0cc", boxWidth: 10, font: { size: 10 } } } },
      scales: { x: { ticks: { color: "#55647e", maxTicksLimit: 10 }, grid: { color: "#131e33" } }, y: { beginAtZero: true, ticks: { color: "#55647e" }, grid: { color: "#131e33" } } } },
  });
}
function pushHistory(h) {
  const d = chart.data;
  d.labels.push(h.t); d.datasets[0].data.push(h.benign); d.datasets[1].data.push(h.malicious);
  d.datasets[2].data.push(h.detected); d.datasets[3].data.push(h.blocked);
  if (d.labels.length > 90) { d.labels.shift(); d.datasets.forEach((x) => x.data.shift()); }
  chart.update("none");
}

/* ------------------------------------------------------------------ alerts / events */
function detTags(dets) {
  return dets.map((d) => `<span class="tag ${d.startsWith("ML") ? "ml" : "rule"}">${esc(d)}</span>`).join("");
}
function addAlerts(list) {
  if (!list.length) return;
  const box = $("#alerts");
  list.forEach((a) => {
    S.alerts.push(a);
    const el = document.createElement("div");
    el.className = "alert " + a.severity;
    el.innerHTML = `<div class="row1"><span>${esc(a.title)}</span><span class="sev ${a.severity}">${a.severity}</span></div>
      <div class="row2">T+${a.t}s &nbsp; ${esc(a.src)} &rarr; ${esc(a.dst)} &nbsp; ${(a.confidence * 100).toFixed(0)}%</div>
      <div><span class="tag mitre">${a.mitre}</span>${detTags(a.detectors)}</div>`;
    el.title = a.description;
    el.onclick = () => openDevice(a.dst.startsWith("10.") || S.devices[a.dst] ? a.dst : a.src);
    box.prepend(el);
    if (a.sev >= 4) toast(`<b>&#9888; ${esc(a.title)}</b><br><small>${esc(a.src)} &rarr; ${esc(a.dst)} &middot; ${a.mitre} ${esc(a.technique)}</small>`, "bad", a.category + a.src);
  });
  while (box.children.length > 120) box.lastChild.remove();
  $("#alertCount").textContent = S.alerts.length;
}
function addEvents(list) {
  const box = $("#events");
  list.forEach((e) => {
    const el = document.createElement("div");
    el.className = "ev " + e.kind;
    el.innerHTML = `<span class="t">T+${e.t}s</span>${esc(e.text)}`;
    box.prepend(el);
  });
  while (box.children.length > 150) box.lastChild.remove();
}
function renderScenarios(list) {
  $("#scnStatus").innerHTML = list.slice(-4).reverse().map((s) => `
    <div class="scn-row"><span>${esc(s.name)} ${s.stage && s.status === "running" ? `<small>&middot; ${esc(s.stage)}</small>` : ""}</span>
    <span class="st ${s.status}">${s.status}</span><div class="bar"><i style="width:${Math.round(s.progress * 100)}%"></i></div></div>`).join("");
}

/* ------------------------------------------------------------------ incidents */
function renderIncidents() {
  const list = S.incidents.filter((i) => i.status !== "resolved" || i.alert_count > 2);
  $("#incCount").textContent = S.incidents.filter((i) => i.status === "open").length;
  if (!list.length) { $("#incidents").innerHTML = `<div class="empty">No incidents. Launch an attack from the simulator.</div>`; return; }
  const open = new Set($$("#incidents details[open]").map((d) => d.dataset.id));
  $("#incidents").innerHTML = list.map((i) => `
    <div class="inc sev-${i.severity}">
      <div class="head"><div><h3>#${i.id} ${esc(i.title)}</h3>
        <div class="meta">T+${i.first_seen}s &rarr; T+${i.last_seen}s &middot; ${i.alert_count} alerts / ${i.event_count} events</div></div>
        <div><span class="sev ${i.severity}">${i.severity}</span> <span class="status ${i.status}">${i.status}</span></div></div>
      <div class="killchain">${KILL_CHAIN.map((k) => `<div class="${i.stages.includes(k) ? "on" : ""}">${k}</div>`).join("")}</div>
      <div class="ents">
        <div><b>Threat actors</b>${i.attackers.map((a) => `<span class="chip red" onclick="openDevice('${a}')">${a}</span>`).join("") || "-"}</div>
        <div><b>Targets</b>${i.victims.map((a) => `<span class="chip" onclick="openDevice('${a}')">${a}</span>`).join("") || "-"}</div>
        <div><b>Compromised</b>${i.compromised.map((a) => `<span class="chip red" onclick="openDevice('${a}')">${a}</span>`).join("") || "none"}</div>
      </div>
      <div style="margin-top:6px">${i.mitre.map(([m, n]) => `<span class="tag mitre" title="${esc(n)}">${m} ${esc(n)}</span>`).join("")}</div>
      <div class="btns">
        <button class="btn primary small" onclick="runMultiverse(${i.id})">&#x27C1; Open Multiverse</button>
        ${i.compromised.length ? `<button class="btn danger small" onclick="quick(${i.id},'isolate')">Isolate compromised</button>` : ""}
        ${i.attackers.length ? `<button class="btn small" onclick="quick(${i.id},'block')">Block attackers</button>` : ""}
        <a class="btn small" href="/api/incident/${i.id}/report" download>&#8681; Report</a>
      </div>
      <details data-id="${i.id}" ${open.has(String(i.id)) ? "open" : ""}><summary>Timeline (${i.timeline.length})${i.actions.length ? ` &middot; ${i.actions.length} response actions` : ""}</summary>
        <div class="timeline">${i.timeline.slice().reverse().map((t) => `<div>T+${t.t}s ${t.mitre ? `<span class="tag mitre">${t.mitre}</span>` : ""}${esc(t.text)}</div>`).join("")}</div></details>
    </div>`).join("");
}
async function quick(id, what) {
  const i = S.incidents.find((x) => x.id === id);
  const acts = what === "isolate" ? i.compromised.map((h) => ({ type: "isolate_host", target: h })) : i.attackers.map((ip) => ({ type: "block_ip", target: ip }));
  for (const a of acts) await api("/api/action", { ...a, incident_id: id }).catch((e) => toast(esc(e.message), "bad"));
  toast(`Applied ${acts.length} action(s) to incident #${id}`, "ok");
}

/* ------------------------------------------------------------------ multiverse */
async function runMultiverse(id) {
  switchTab("multiverse");
  S.mvIncident = id;
  $("#multiverse").innerHTML = `<div class="loading"><div class="spin">&#x27C1;</div><br>Forking the network into parallel universes&hellip;<br><small>Monte-Carlo simulation of every response strategy</small></div>`;
  try {
    const [mv] = await Promise.all([api(`/api/multiverse/${id}`, {}), new Promise((r) => setTimeout(r, 900))]);
    S.multiverse = mv;
    renderMultiverse();
  } catch (e) { $("#multiverse").innerHTML = `<div class="empty">Multiverse failed: ${esc(e.message)}</div>`; }
}
function lossClass(u, mv) {
  const base = mv.universes[0].metrics.total_loss || 1;
  const r = u.metrics.total_loss / base;
  return r < 0.15 ? "good" : r < 0.6 ? "mid" : "bad";
}
function renderMultiverse() {
  const mv = S.multiverse;
  if (!mv) return;
  const best = mv.universes.find((u) => u.id === mv.recommended);
  const ordered = mv.universes.slice().sort((a, b) => a.rank - b.rank);
  $("#multiverse").innerHTML = `
    <div class="mv-head"><div><h3>&#x27C1; Multiverse for incident #${mv.incident_id}: ${esc(mv.incident_title)}</h3>
      <small>Forked at T+${mv.fork_tick}s &middot; ${mv.universes.length} universes &times; ${mv.runs} Monte-Carlo futures &middot; horizon ${mv.horizon} ticks &middot; computed in ${mv.compute_ms} ms</small></div>
      <button class="btn small" onclick="runMultiverse(${mv.incident_id})">&#8635; Re-fork from now</button></div>
    <div class="mv-rec"><div class="big">&#9733;</div><div><b>Recommended: Universe ${String.fromCharCode(65 + best.id)} &mdash; ${esc(best.name)}</b><br><small>${esc(mv.reason)}</small></div>
      <div style="margin-left:auto"><button class="btn ok" onclick="applyUniverse(${best.id})" ${mv.applied != null ? "disabled" : ""}>${mv.applied === best.id ? "&#10003; Applied" : "Apply recommended"}</button></div></div>
    <div class="mv-grid">${ordered.map((u) => uniCard(u, mv)).join("")}</div>
    <div class="mv-charts">
      <div class="chart-wrap"><canvas id="mvC1"></canvas></div>
      <div class="chart-wrap"><canvas id="mvC2"></canvas></div>
      <div class="chart-wrap"><canvas id="mvC3"></canvas></div>
    </div>`;
  drawMvCharts(mv);
}
function uniCard(u, mv) {
  const m = u.metrics;
  const hosts = Object.entries(u.states);
  return `<div class="uni ${u.id === mv.recommended ? "best" : ""} ${mv.applied === u.id ? "applied" : ""}" style="animation-delay:${u.rank * 70}ms">
    <div class="rank">#${u.rank}</div>
    <div class="u-id">UNIVERSE ${String.fromCharCode(65 + u.id)}</div>
    <h4>${esc(u.name)}</h4>
    <div class="rat">${esc(u.rationale)}</div>
    <div class="loss ${lossClass(u, mv)}">${money(m.total_loss)}</div>
    <div class="avoid">${u.id === 0 ? "baseline projected loss" : u.loss_avoided >= 0 ? `${u.loss_avoided_pct}% loss avoided vs. doing nothing` : `${Math.abs(u.loss_avoided_pct)}% WORSE than doing nothing`}</div>
    <div class="mgrid">
      <span>Data exfiltrated</span><b>${m.exfil_mb} MB</b>
      <span>Hosts compromised</span><b>${m.compromised}</b>
      <span>Ransomware hosts</span><b>${m.encrypted}</b>
      <span>Service availability</span><b>${m.availability}%</b>
      <span>Peak users impacted</span><b>${m.peak_users}</b>
      <span>Containment prob.</span><b>${Math.round(m.containment_prob * 100)}%</b>
    </div>
    <div class="mini" title="Projected end state of every host in this universe">${hosts.map(([h, s]) => `<i class="${s}" title="${h}: ${s}"></i>`).join("")}</div>
    <div class="acts">${u.actions.length ? u.actions.map((a) => `&#9656; ${esc(a.label)} ${esc(a.target)}`).join("<br>") : "&#9656; no action"}</div>
    ${u.actions.length ? `<button class="btn small ${u.id === mv.recommended ? "primary" : ""}" onclick="applyUniverse(${u.id})" ${mv.applied != null ? "disabled" : ""}>${mv.applied === u.id ? "&#10003; Applied" : "Collapse into this universe"}</button>` : ""}
  </div>`;
}
const UCOL = ["#94a3b8", "#38bdf8", "#22c55e", "#eab308", "#f97316", "#a78bfa", "#ec4899", "#14b8a6", "#ef4444"];
function drawMvCharts(mv) {
  mvCharts.forEach((c) => c.destroy());
  const mk = (id, key, title) => new Chart($(id), {
    type: "line",
    data: { labels: mv.universes[0].series[key].map((_, i) => "+" + (i + 1)),
      datasets: mv.universes.map((u) => ({ label: String.fromCharCode(65 + u.id) + ": " + u.name, data: u.series[key], borderColor: UCOL[u.id % UCOL.length],
        borderWidth: u.id === mv.recommended ? 3 : 1.4, pointRadius: 0, tension: 0.3, borderDash: u.id === 0 ? [5, 4] : [] })) },
    options: { animation: { duration: 900 }, maintainAspectRatio: false,
      plugins: { title: { display: true, text: title, color: "#b9c8e2", font: { size: 11 } }, legend: { display: key === "availability", position: "bottom", labels: { color: "#9fb0cc", boxWidth: 8, font: { size: 9 } } } },
      scales: { x: { ticks: { color: "#55647e", maxTicksLimit: 8 }, grid: { color: "#131e33" } }, y: { beginAtZero: true, ticks: { color: "#55647e" }, grid: { color: "#131e33" } } } },
  });
  mvCharts = [mk("#mvC1", "compromised", "Active attacker footholds over time"), mk("#mvC2", "exfil", "Cumulative data exfiltrated (MB)"), mk("#mvC3", "availability", "Business service availability (%)")];
}
async function applyUniverse(uid) {
  const mv = S.multiverse;
  try {
    await api(`/api/multiverse/${mv.incident_id}/apply/${uid}`, {});
    mv.applied = uid;
    renderMultiverse();
    toast(`<b>Timeline collapsed into Universe ${String.fromCharCode(65 + uid)}</b><br><small>${esc(mv.universes[uid].name)} applied to the live network</small>`, "ok");
  } catch (e) { toast(esc(e.message), "bad"); }
}

/* ------------------------------------------------------------------ model tab */
async function renderModel() {
  const m = await api("/api/model");
  const c = m.classifier, b = m.binary, ob = m.official_benchmark;
  const pct = (v) => (v * 100).toFixed(1) + "%";
  const rep = c.report;
  $("#model").innerHTML = `<div class="model-grid">
    <div class="card"><h4>Deployed hybrid detector &middot; ${esc(m.dataset)}</h4>
      <div class="big-metrics">
        <div class="bm"><div class="v">${pct(c.accuracy)}</div><div class="k">5-class accuracy</div></div>
        <div class="bm"><div class="v">${pct(b.hybrid.detection_rate)}</div><div class="k">Attack detection</div></div>
        <div class="bm"><div class="v">${pct(b.random_forest.false_positive_rate)}</div><div class="k">False-positive rate</div></div>
      </div>
      <table style="margin-top:10px"><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr>
        ${m.classes.map((k) => `<tr><td>${k.toUpperCase()}</td><td>${pct(rep[k].precision)}</td><td>${pct(rep[k].recall)}</td><td>${pct(rep[k]["f1-score"])}</td><td>${rep[k].support}</td></tr>`).join("")}</table>
      <div class="note">Trained on ${m.train_records.toLocaleString()} real labelled connections (${m.features} features). Evaluated on ${m.test_records.toLocaleString()} held-out records that are also the only records replayed in the live simulation.</div></div>
    <div class="card"><h4>Confusion matrix (held-out)</h4>
      <table class="cm"><tr><th>true \\ pred</th>${m.classes.map((k) => `<th>${k}</th>`).join("")}</tr>
        ${c.confusion_matrix.map((row, i) => `<tr><td>${m.classes[i]}</td>${row.map((v, j) => `<td style="background:${i === j ? `rgba(34,197,94,${Math.min(0.85, 0.12 + v / 3000)})` : v ? `rgba(239,68,68,${Math.min(0.7, 0.1 + v / 300)})` : "transparent"}">${v}</td>`).join("")}</tr>`).join("")}</table>
      <h4 style="margin-top:14px">Why hybrid? (official KDDTrain+ &rarr; KDDTest+ benchmark)</h4>
      <table><tr><th>Detector</th><th>Detection</th><th>FPR</th><th>Novel attacks</th></tr>
        <tr><td>RandomForest only</td><td>${pct(ob.binary.random_forest.detection_rate)}</td><td>${pct(ob.binary.random_forest.false_positive_rate)}</td><td>${pct(ob.novel_attacks_detection.random_forest)}</td></tr>
        <tr><td>IsolationForest only</td><td>${pct(ob.binary.isolation_forest.detection_rate)}</td><td>${pct(ob.binary.isolation_forest.false_positive_rate)}</td><td>-</td></tr>
        <tr class="hl"><td>Hybrid (ours)</td><td>${pct(ob.binary.hybrid.detection_rate)}</td><td>${pct(ob.binary.hybrid.false_positive_rate)}</td><td>${pct(ob.novel_attacks_detection.hybrid)}</td></tr></table>
      <div class="note">On the official split, ${ob.test_novel_attack_records.toLocaleString()} test records belong to attack types never seen in training. The unsupervised anomaly layer lifts zero-day detection from ${pct(ob.novel_attacks_detection.random_forest)} to ${pct(ob.novel_attacks_detection.hybrid)}.</div></div>
    <div class="card"><h4>Top features (RandomForest importance)</h4><div class="chart-wrap" style="height:300px"><canvas id="fiChart"></canvas></div>
      <div class="note">Detection layers: RandomForest classifier &rarr; IsolationForest zero-day detector &rarr; behavioural rules (fan-out, beaconing, exfil volume, SYN-flood) &rarr; MITRE ATT&amp;CK correlation.</div></div>
  </div>`;
  new Chart($("#fiChart"), { type: "bar", data: { labels: m.feature_importance.map((f) => f.feature), datasets: [{ data: m.feature_importance.map((f) => f.importance), backgroundColor: "#8b5cf6" }] },
    options: { indexAxis: "y", maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { ticks: { color: "#55647e" }, grid: { color: "#131e33" } }, y: { ticks: { color: "#b9c8e2", font: { size: 10 } } } } } });
}

/* ------------------------------------------------------------------ response tab */
function renderResponse() {
  const r = S.response;
  if (!r) return;
  $("#response").innerHTML = `<div class="model-grid">
    <div class="card"><h4>Quarantined hosts</h4>${r.isolated.map((h) => `<div class="scn-row"><span class="chip">${h}</span><button class="btn small" onclick="act('release_host','${h}')">Release</button></div>`).join("") || "<small>none</small>"}</div>
    <div class="card"><h4>Firewall blocklist</h4>${r.blocked.map((h) => `<div class="scn-row"><span class="chip red">${h}</span><button class="btn small" onclick="act('unblock_ip','${h}')">Unblock</button></div>`).join("") || "<small>none</small>"}
      <h4 style="margin-top:10px">DDoS scrubbing</h4>${r.rate_limited.map((h) => `<span class="chip">${h}</span>`).join("") || "<small>none</small>"}</div>
    <div class="card"><h4>Audit log</h4><div class="timeline" style="max-height:260px">${r.log.slice().reverse().map((l) => `<div>T+${l.t}s <b>${esc(l.label)}</b> ${esc(l.target)} <small>by ${esc(l.actor)}</small>${l.note ? `<br><small>${esc(l.note)}</small>` : ""}</div>`).join("") || "<small>no actions yet</small>"}</div></div>
  </div>`;
}

/* ------------------------------------------------------------------ device drawer */
async function openDevice(id) {
  const d = await api("/api/device/" + encodeURIComponent(id));
  const internal = !!d.zone && d.zone !== "internet";
  const status = d.encrypted ? "encrypted" : d.status;
  $("#drawer").innerHTML = `<button class="btn small close" onclick="closeDrawer()">&#10005;</button>
    <h3>${esc(d.id)}</h3><small>${esc(d.name)}</small>
    <div class="kv"><span>IP address</span><b style="font-family:var(--mono)">${esc(d.ip)}</b><span>Type / zone</span><span>${esc(d.type)} &middot; ${esc(d.zone)}</span>
      ${d.os ? `<span>OS</span><span>${esc(d.os)}</span>` : ""}
      ${d.criticality ? `<span>Criticality</span><span>${"&#9733;".repeat(d.criticality)}${"&#9734;".repeat(5 - d.criticality)}</span>` : ""}
      ${d.users ? `<span>Dependent users</span><span>${d.users}</span>` : ""}
      <span>Status</span><span><i class="dot ${status}"></i><b>${esc(status).toUpperCase()}</b></span>
      ${d.compromise_reason ? `<span>Evidence</span><span style="color:#fca5a5">${esc(d.compromise_reason)}</span>` : ""}
      <span>Risk score</span><div><div class="risk"><i style="width:${d.risk}%"></i></div><small>${d.risk}/100</small></div></div>
    <div class="btns">${internal ? `
      ${d.status === "isolated" ? `<button class="btn ok small" onclick="act('release_host','${d.id}')">Release from quarantine</button>` : `<button class="btn danger small" onclick="act('isolate_host','${d.id}')">Isolate host</button>`}
      <button class="btn small" onclick="act('reset_credentials','${d.id}')">Reset credentials</button>
      <button class="btn small" onclick="act('rate_limit','${d.id}')">Enable DDoS scrubbing</button>` :
      d.ip !== "0.0.0.0/0" ? `${d.status === "blocked" ? `<button class="btn small" onclick="act('unblock_ip','${d.id}')">Unblock</button>` : `<button class="btn danger small" onclick="act('block_ip','${d.id}')">Block at firewall</button>`}` : ""}</div>
    <h4>Alerts (${d.alerts.length})</h4>
    ${d.alerts.map((a) => `<div class="alert ${a.severity}" style="cursor:default"><div class="row1"><span>${esc(a.title)}</span><span class="sev ${a.severity}">${a.severity}</span></div>
      <div class="row2">T+${a.t}s ${esc(a.src)} &rarr; ${esc(a.dst)} &middot; x${a.count}</div><div style="font-size:11px;color:#9fb0cc;margin-top:3px">${esc(a.description)}</div>
      <div><span class="tag mitre">${a.mitre}</span>${detTags(a.detectors)}</div></div>`).join("") || "<small>No alerts</small>"}
    ${d.actions.length ? `<h4>Response history</h4>${d.actions.map((l) => `<div class="ev defense">T+${l.t}s ${esc(l.label)} (${esc(l.actor)})</div>`).join("")}` : ""}`;
  $("#drawer").classList.remove("hidden");
  S.drawer = id;
}
function closeDrawer() { $("#drawer").classList.add("hidden"); S.drawer = null; }
async function act(type, target) {
  try {
    const r = await api("/api/action", { type, target });
    toast(`<b>${esc(r.label)}</b> &rarr; ${esc(target)}`, "ok");
    if (S.drawer) openDevice(S.drawer);
  } catch (e) { toast(esc(e.message), "bad"); }
}

/* ------------------------------------------------------------------ tabs & controls */
function switchTab(t) {
  S.tab = t;
  $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
  $$(".tab-body").forEach((b) => b.classList.toggle("hidden", b.id !== "tab-" + t));
  if (t === "model") renderModel();
  if (t === "response") renderResponse();
  if (t === "incidents") renderIncidents();
}
$$(".tab").forEach((b) => (b.onclick = () => switchTab(b.dataset.tab)));
$$(".scn").forEach((b) => (b.onclick = async () => {
  const r = await api("/api/scenario/" + b.dataset.key, {});
  toast(`<b>Red team:</b> ${esc(r.scenario)} launched`, "bad");
}));
$("#stopBtn").onclick = () => api("/api/stop", {});
$("#resetBtn").onclick = async () => {
  await api("/api/reset", {});
  S.alerts = []; S.incidents = []; S.multiverse = null;
  $("#alerts").innerHTML = ""; $("#events").innerHTML = ""; $("#alertCount").textContent = "0";
  $("#multiverse").innerHTML = `<div class="empty">Select an incident and click <b>Open Multiverse</b>.</div>`;
  chart.data.labels = []; chart.data.datasets.forEach((d) => (d.data = [])); chart.update();
  cy.nodes(".external").remove();
  renderIncidents();
  toast("Simulation reset", "ok");
};
$("#autoToggle").onchange = (e) => { api("/api/auto", { enabled: e.target.checked }); toast(e.target.checked ? "<b>Autonomous response ENABLED</b><br><small>Critical incidents will be resolved via the multiverse</small>" : "Autonomous response disabled"); };
$("#speed").onchange = (e) => api("/api/speed", { speed: parseFloat(e.target.value) });
let paused = false;
$("#pauseBtn").onclick = async () => { paused = !paused; await api("/api/pause", { enabled: paused }); $("#pauseBtn").textContent = paused ? "Resume" : "Pause"; };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

/* ------------------------------------------------------------------ live feed */
function onTick(m) {
  renderKpis(m.kpi);
  updateDevices(m.devices);
  syncExternals(m.externals);
  drawFlows(m.flows);
  pushHistory(m.history);
  addAlerts(m.alerts);
  addEvents(m.events);
  renderScenarios(m.scenarios);
  S.incidents = m.incidents;
  S.response = m.response;
  $("#autoToggle").checked = m.auto;
  const now = Date.now();
  if (S.tab === "incidents" && (now - S.lastIncRender > 1500 || m.alerts.length)) { S.lastIncRender = now; renderIncidents(); }
  if (S.tab === "response" && m.t % 2 === 0) renderResponse();
  $("#incCount").textContent = m.incidents.filter((i) => i.status === "open").length;
  m.auto_actions.forEach((a) => {
    toast(`<b>&#x27C1; AUTO-RESPONSE &middot; incident #${a.incident}</b><br>Collapsed into <b>${esc(a.strategy)}</b><br><small>${esc(a.reason)}</small>`, "ok");
    api(`/api/multiverse/${a.incident}`).then((mv) => { S.multiverse = mv; if (S.tab === "multiverse") renderMultiverse(); }).catch(() => {});
  });
}
function connect() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws.onopen = () => { $("#conn").textContent = "\u25CF live"; $("#conn").classList.add("on"); };
  ws.onclose = () => { $("#conn").textContent = "\u25CF offline"; $("#conn").classList.remove("on"); setTimeout(connect, 1500); };
  ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.type === "tick") onTick(m); else if (m.type === "error") console.error(m.message); };
}

(async function init() {
  S.topo = await api("/api/topology");
  buildMap(S.topo);
  buildChart();
  const st = await api("/api/state");
  renderKpis(st.kpi); updateDevices(st.devices); syncExternals(st.externals);
  st.history.forEach(pushHistory); st.alerts.slice(-40).forEach((a) => (toastSeen[a.category + a.src] = Date.now())); addAlerts(st.alerts.slice(-40)); addEvents(st.events.slice(-30));
  S.incidents = st.incidents; S.response = st.response; renderIncidents(); renderScenarios(st.scenarios);
  $("#autoToggle").checked = st.auto; $("#speed").value = String(st.speed);
  connect();
})();
