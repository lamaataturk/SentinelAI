"use strict";
/* The Live Monitor. The server sends a full picture when something changed plus the new events; this file only
   draws it. Text from the network is always set as text, never as HTML. */
const $ = (id) => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const SVG = "http://www.w3.org/2000/svg";
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(Infinity).filter((k) => k != null && k !== false));
  return el;
}
function s(tag, props, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(props || {})) if (v != null) el.setAttribute(k, v);
  el.append(...kids.flat().filter((k) => k != null));
  return el;
}
const memory = {
  get(k) { try { return JSON.parse(localStorage.getItem("sentinelai." + k)); } catch { return null; } },
  set(k, v) { try { localStorage.setItem("sentinelai." + k, JSON.stringify(v)); } catch { /* a private window */ } },
};

/* ---------------------------------------------------------------- words */
const num = (v) => v == null ? null : v.toLocaleString("en-US");
const plural = (n, word) => `${num(n)} ${word}${n === 1 ? "" : "s"}`;
const seconds = (v) => v == null ? null : v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(2)} s`;
const toDate = (v) => v == null ? null : new Date(typeof v === "number" ? v * 1000 : v);
const clock = (v) => v == null ? "" : toDate(v).toLocaleTimeString("en-GB");
function ago(v) {
  if (v == null) return "Never";
  const d = Math.max(0, now() - v);
  return d < 2 ? "Just now" : d < 60 ? `${Math.floor(d)} s ago` : d < 3600 ? `${Math.floor(d / 60)} min ago`
    : d < 86400 ? `${Math.floor(d / 3600)} h ago` : toDate(v).toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(toDate(v).getFullYear() === new Date().getFullYear() ? {} : { year: "numeric" }), hour: "2-digit", minute: "2-digit" });
}
const stamp = (v) => v == null ? "Not recorded" : toDate(v).toLocaleString("en-GB", { day: "numeric", month: "short", ...(toDate(v).getFullYear() === new Date().getFullYear() ? {} : { year: "numeric" }), hour: "2-digit", minute: "2-digit" });
const bytes = (v) => v == null ? "Not recorded" : v < 1024 ? `${v} B` : v < 1048576 ? `${(v / 1024).toFixed(1)} KB` : `${(v / 1048576).toFixed(1)} MB`;

/* ---------------------------------------------------------------- state */
let live = null, view = null, viewing = null, page = "live", me = { role: "viewer", csrf: null }, capture = null;
/* live = the newest picture from the stream; view = what is drawn: the live one, a session from the history, or a replay */
let stream = null, lastWord = 0, connected = false, skew = 0;
let replay = null, seen = new Set(), history = [], measured = [], baseline = null, openDrawer = null, speaker = "capture";
const hold = {};                       // agent -> {state, text, until}: how long a real event stays visible
const now = () => Date.now() / 1000 + skew;
const running = () => replay || (!viewing && ["running", "stopping"].includes(view.status.state));
const dataset = () => view.status.state === "replay";                   // recorded flows of a public dataset (AIT), never this network
const offline = () => !viewing && !replay && !view.demonstration && !dataset() && !running();             // Live now, and nobody is capturing
const may = (role) => ["viewer", "analyst", "administrator"].indexOf(me.role) >= ["viewer", "analyst", "administrator"].indexOf(role);

/* ---------------------------------------------------------------- server */
async function api(path, options) {
  if (!options && view && view.session && /^\/api\/(flows|alerts|incidents|reports)\//.test(path)) path += `?session=${encodeURIComponent(view.session)}`;      // evidence of the session on screen
  const answer = await fetch(path, { cache: "no-store", credentials: "same-origin", ...options });
  if (answer.status === 401) { signedOut(); throw new Error("Sign in to continue."); }
  const body = await answer.json().catch(() => ({}));
  if (!answer.ok) throw new Error(typeof body.detail === "string" ? body.detail : `The request failed (${answer.status}).`);
  return body;
}
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body || {}),
  headers: { "Content-Type": "application/json", ...(me.csrf ? { "X-CSRF-Token": me.csrf } : {}) } });

function signedOut() {
  if (stream) stream.close();
  connected = false;
  notice("You are signed out.", h("button", { type: "button", onclick: () => { top.location.href = location.origin + "/login?next=monitor"; } }, "Sign in"));
}
function connect() {
  if (stream) stream.close();
  stream = new EventSource("/api/live/stream" + (live && live.cursor ? "?cursor=" + encodeURIComponent(live.cursor) : ""));
  const alive = () => { lastWord = performance.now(); connected = true; };
  stream.addEventListener("update", (e) => { alive(); const data = JSON.parse(e.data); skewFrom(data.server_time); accept(data); });
  stream.addEventListener("ping", (e) => { alive(); skewFrom(JSON.parse(e.data).server_time); });
  stream.addEventListener("trouble", alive);
  stream.addEventListener("signedout", signedOut);
  stream.addEventListener("error", () => {
    connected = false;
    if (stream.readyState === EventSource.CLOSED)       // refused: signed out, or the API is restarting
      api("/api/auth/session").then(() => setTimeout(connect, 1500), () => { if (!$("notice").textContent.includes("signed out")) setTimeout(connect, 2000); });
  });
}
function skewFrom(server) { const d = server - Date.now() / 1000; skew = Math.abs(d) > 2 ? d : 0; }   // only matters on another device

function accept(data) {
  const before = live; live = data; live.recent = (data.initial || !before ? [] : before.recent).concat(data.events.filter((e) => e.kind !== "flow")).slice(-120);
  if (viewing || replay) {                              // looking at the past: say so when something real begins
    if (before && before.status.state !== "running" && data.status.state === "running") banner();
    return;
  }
  const changed = !view || view !== before || data.session !== before.session || data.initial;
  if (changed) reset(data);
  view = data; if (changed && dataset() && page === "live") banner();
  const fresh = data.events.filter((e) => !seen.has(e.id) && seen.add(e.id));
  if (seen.size > 20000) seen = new Set([...seen].slice(-8000));
  take(fresh, !data.initial);
}
function reset(data) {
  seen = new Set(); history = []; measured = []; for (const k in hold) delete hold[k]; clearToasts(); shownBlock = shownIncidents = ""; queue.length = 0;
  baseline = memory.get("baseline." + data.session); $("b-clear").textContent = baseline ? "Show full counters" : "Clear counters";
}
function take(events, announce) {
  history = history.concat(events.filter((e) => e.kind !== "flow")).slice(-120);
  if (announce) for (const e of events) react(e);
  draw(announce ? events : []);
  if (announce && !replay) {
    const stored = events.filter((e) => e.stored_at);
    if (stored.length) requestAnimationFrame(() => requestAnimationFrame(() => {      // after the browser has painted it
      for (const e of stored) measured.push(Math.max(0, now() - e.stored_at));
      measured = measured.slice(-200);
    }));
  }
}

/* ---------------------------------------------------------------- reactions to one real event */
function keep(agent, state, text, sec) { hold[agent] = { state, text, until: performance.now() + sec * 1000 }; speaker = agent; }
const urgent = (agent) => hold[agent] && hold[agent].until > performance.now() && ["alarm", "shield", "error"].includes(hold[agent].state);
const queue = [];
function react(e) {
  if (e.kind === "flow") pulse(e.flow.src_ip, e.flow.dst_ip, e.flow.flagged ? "hot" : "", e.flow.answered);
  if (e.kind === "Alert") { if (view.demonstration) pulse(e.alert.src_ip, e.alert.dst_ip, "hot"); toastAlert(e); }
  if (e.kind === "ContainmentAction" && e.action === "block_ip") toastBlock(e.target);
  if (e.kind === "firewall") toastBlock(e.ip);
  if (queue.length < 40) queue.push(e);                 // the words and numbers never wait, only the choreography does
}
setInterval(() => { const n = queue.length > 12 ? 3 : 1; for (let i = 0; i < n && queue.length; i++) perform(queue.shift()); }, 170);
function perform(e) {
  if (!view) return;
  if (e.kind === "flow") {
    if (!urgent("capture")) keep("capture", "talk", "Communicating", 1.1); mail("capture", "detection", e.flow.flagged);
    if (!urgent("detection")) keep("detection", "work", "Processing", 1.3);
  } else if (e.kind === "Alert") { keep("detection", "alarm", "Suspicious activity detected", 3.2); mail("detection", "investigation", true); if (!urgent("investigation")) keep("investigation", "work", "Processing", 2.2); speaker = "detection"; }
  else if (e.kind === "IncidentUpdate") { keep("investigation", "talk", "Communicating", 1.8); mail("investigation", "response", true); if (!urgent("response")) keep("response", "work", "Processing", 1.6); }
  else if (e.kind === "ContainmentAction" && e.operation === "apply" && e.action === "block_ip") { keep("response", "shield", "Responding", 5); robots.response.hop(.8); }
  else if (e.kind === "firewall") { if (e.event === "failed") keep("response", "error", "Error", 10); else keep("response", e.event === "blocked" ? "shield" : "done", e.event === "blocked" ? "Responding" : "Completed", 6); if (e.event === "blocked") robots.response.hop(); }
  else if (e.kind === "ReportRequest") { mail("response", "reporting", false); keep("reporting", "work", "Processing", 1.8); if (!urgent("response")) keep("response", "talk", "Communicating", 1.4); }
  else if (e.kind === "report") { keep("reporting", "done", "Completed", 5); }
  drawAgents(); drawGuide();
}
/* one real message = one capsule travelling along the rail */
function mail(from, to, hot) {
  const a = $("a-" + from), b = $("a-" + to), box = $("team").getBoundingClientRect(); if (!a || !b || Robot.calm() || document.hidden || document.querySelectorAll(".mail").length > 14) return;
  const x = (el) => { const r = el.querySelector(".bot").getBoundingClientRect(); return [r.left - box.left + r.width * .75, r.top - box.top + r.height * .62]; };
  const [x1, y1] = x(a), [x2, y2] = x(b), el = h("i", { class: "mail" + (hot ? " hot" : "") }); $("team").append(el);
  const wide = Math.abs(y2 - y1) < 30, end = [x2 - (wide ? 46 : 0), y2], rail = box.height - 11;
  el.animate([{ transform: `translate(${x1}px, ${y1}px) scale(.4)`, opacity: 0 }, { transform: `translate(${x1 + (end[0] - x1) * .2}px, ${wide ? rail : y1}px) scale(1)`, opacity: 1, offset: .2 }, { transform: `translate(${x1 + (end[0] - x1) * .8}px, ${wide ? rail : y2}px) scale(1)`, opacity: 1, offset: .8 }, { transform: `translate(${end[0]}px, ${end[1]}px) scale(.4)`, opacity: 0 }], { duration: 1050, easing: "cubic-bezier(.4,0,.3,1)" }).onfinish = () => el.remove();
}

/* ---------------------------------------------------------------- drawing */
function draw(events) {
  const off = offline(); $("numbers").hidden = $("grid").hidden = $("guide").hidden = off; $("start").hidden = !off; document.body.classList.toggle("off", off); if (off) clearToasts();
  document.body.classList.toggle("demo", !!view.demonstration); document.body.classList.toggle("past", !!viewing || !!replay || dataset());
  drawHeader(); drawAgents();
  if (off) { drawStart(); return; }
  drawNumbers(); drawNet(); drawResponse(); drawIncidents(); drawLog(events); refreshToasts(); drawGuide();
  if (openDrawer && openDrawer.live) openDrawer.live();
}
function set(id, text) { const el = $(id); if (el.textContent !== text) el.textContent = text; }
function notice(text, ...kids) {
  const el = $("notice");
  if (!text) { el.hidden = true; el.textContent = ""; return; }
  if (el.dataset.text === text && !el.hidden) return;
  el.dataset.text = text; el.hidden = false; el.className = "notice"; el.replaceChildren(h("span", {}, text), ...kids);
}
const STATES = { running: "Capturing live", stopping: "Stopping", stopped: "Capture stopped", disconnected: "Capture disconnected", failed: "Capture failed", none: "No capture yet", replay: "AIT replay" };
function drawHeader() {
  const st = view.status, demo = view.demonstration, past = (viewing || dataset()) && !replay;
  set("mode", demo ? "Demo Mode" : dataset() ? "Dataset replay" : "Live Mode"); $("t-live").textContent = demo ? "Demo session" : live && live.status.state === "replay" ? "Recorded dataset" : "Live now";
  $("source").hidden = offline(); set("source", demo ? "Synthetic data" : view.source.label);
  $("enforcement").className = "tag " + (view.enforcement.kind === "real" ? "real" : "sim");
  set("enforcement", view.enforcement.label); $("enforcement").title = view.enforcement.detail;
  $("enforcement").hidden = offline(); $("lamp").className = replay || past ? "past" : st.state;
  set("capture", replay ? "Replay" : past ? (dataset() ? "Recorded dataset" : "Recorded session") : demo ? "Demo data" : STATES[st.state]);
  const note = replay ? "Recorded events, not live" : past ? (dataset() ? "AIT test data, not live" : st.heartbeat ? `Ended ${stamp(st.heartbeat)}` : "Not live") : demo ? "Not connected to a network" : st.state === "running" ? (st.last_traffic && now() - st.last_traffic < 15 ? "Receiving traffic" : "Waiting for traffic")
    : st.state === "disconnected" ? "It stopped reporting. The network is not being watched." : "The network is not being watched.";
  set("capture-note", note);
  const errors = Object.values(view.agents).filter((a) => a.error);
  const active = view.blocks.find((b) => b.real && ["installed", "requested", "failed", "unconfirmed"].includes(b.status));
  const wall = demo || view.enforcement.kind !== "real" ? ["Not connected (simulated)", ""]
    : active ? { installed: ["Rule active", "ok"], requested: ["Waiting for the rule", "warn"], failed: ["Rule failed", "bad"], unconfirmed: ["Removal not confirmed", "bad"] }[active.status]
    : st.state === "running" ? ["Ready", "ok"] : ["No rule active", ""];
  if (replay || past) wall[0] = active && active.status === "unconfirmed" ? "Removal not confirmed" : "As recorded", wall[1] = "";
  if (offline()) {
    const x = capture && capture.helper; facts([["Capture helper", x && x.online ? "Ready" : "Not running", x && x.online ? "ok" : "warn"], ["Active firewall rules", active ? "Removal not confirmed" : "None from SentinelAI", active ? "bad" : ""], ["Last session", view.session || "None", ""], ["Last traffic", ago(st.last_traffic), ""], ["Dashboard link", connected ? "Connected" : "Reconnecting", connected ? "ok" : "bad"]]); return;
  }
  const rows = [["Interface", st.interface || (demo ? "None" : "Not recorded"), ""], ["Session", view.session || st.network || "None", ""],
    [st.monitored_recorded || !st.monitored_ip ? "This laptop" : "Main destination", st.monitored_ip || "Unknown", ""],
    ["Dashboard link", connected || replay ? "Connected" : "Reconnecting", connected || replay ? "ok" : "bad"],
    ["Agents", replay || past ? "As recorded" : errors.length ? `${errors.length} with an error` : st.errors ? `${st.errors} errors recorded` : running() ? "Healthy" : "Idle, no errors", replay || past ? "" : errors.length ? "bad" : running() ? "ok" : ""],
    ["Firewall", wall[0], wall[1]], ["Last heartbeat", demo ? "None" : past || replay ? stamp(st.heartbeat) : ago(st.heartbeat), ""], ["Last traffic", demo ? "None" : past || replay ? stamp(st.last_traffic) : ago(st.last_traffic), ""]];
  facts(rows);
}
function facts(rows) {
  const dl = $("facts");
  if (dl.children.length !== rows.length) dl.replaceChildren(...rows.map(() => h("div", {}, h("dt"), h("dd"))));
  rows.forEach(([k, v, c], i) => { const [dt, dd] = dl.children[i].children; if (dt.textContent !== k) dt.textContent = k; if (dd.textContent !== v) dd.textContent = v; dd.className = c; });
}
function counter(name) { const v = view.stats[name]; return v == null ? null : Math.max(0, v - ((!replay && baseline && baseline[name]) || 0)); }
function drawNumbers() {
  const t = view.stats, blocked = t.blocked_real || t.blocked_simulated;
  const rows = [["Packets captured", num(counter("packets")), "", ""], ["Flows processed", num(counter("flows")), "", ""],
    ["Flows per second", t.flow_rate.value == null ? null : t.flow_rate.value.toLocaleString("en-US", { maximumFractionDigits: 2 }), t.flow_rate.value == null ? "" : t.flow_rate.basis, ""],
    ["Alerts", num(counter("alerts")), t.incidents ? plural(counter("incidents"), "incident") : "", counter("alerts") ? "hot" : ""], running() && !replay ? ["Active threats", num(t.threats_active), t.threats_active ? "not contained yet" : "", t.threats_active ? "danger" : ""] : ["Reports", num(t.reports), "", ""],
    [(viewing || dataset()) && !replay ? "Blocked devices" : "Active blocks", num((viewing || dataset()) && !replay ? Math.max(blocked, t.blocked_ever) : blocked), t.blocked_real ? "real firewall" : t.blocked_simulated ? "simulated" : t.blocked_ever ? "real, since removed" : "", blocked ? "cut" : ""],
    ["Detection latency", t.detection_s && seconds(t.detection_s.median), t.detection_s ? "first packet to alert" : "", ""], ["Response latency", t.response_s && seconds(t.response_s.median), t.response_s ? "alert to decision" : "", ""]];
  const box = $("numbers");
  if (!box.children.length) box.replaceChildren(...rows.map(() => h("div", { class: "num" }, h("b"), h("span"), h("small"))));
  rows.forEach(([name, value, sub, tone], i) => {
    const el = box.children[i], [b, span, small] = el.children, text = value == null ? "Not recorded" : value;
    if (b.textContent !== text) { b.textContent = text; b.className = value == null ? "none" : ""; el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump"); }
    span.textContent = name; small.textContent = sub; el.classList.toggle("hot", tone === "hot"); el.classList.toggle("cut", tone === "cut"); el.classList.toggle("danger", tone === "danger");
  });
}

/* ---- network: one node per observed address, placed once and then only updated ---- */
const nodes = new Map(), lines = new Map(), pulses = [];
let shape = "", netW = 0, netH = 0;
const gLines = s("g"), gPulse = s("g"), gLocks = s("g"), gDev = s("g");
const gRadar = s("g", { class: "radar" }, [0, 1, 2].map((i) => s("circle", { class: "r" + i, r: 60 })));
$("net").append(gRadar, gLines, gPulse, gLocks, gDev);
const GLYPH = { laptop: "M-11 -8 H11 V6 H-11 Z M-16 10 H16", device: "M-7 -12 H7 V12 H-7 Z M-2 8 H2" };
function drawNet() {
  const svg = $("net"), box = svg.getBoundingClientRect();
  const list = view.devices, key = list.map((d) => d.ip).join() + `|${Math.round(box.width)}x${Math.round(box.height)}|${document.body.className.includes("present")}`;
  const empty = $("net-empty"); empty.hidden = list.length > 0;
  if (!list.length) empty.textContent = view.status.state === "running" ? "Listening. A device appears here as soon as its traffic is captured." : "No traffic was captured in this session.";
  if (key !== shape && box.width > 0) {
    shape = key; netW = box.width; netH = box.height; svg.setAttribute("viewBox", `0 0 ${netW} ${netH}`);
    const home = list.find((d) => d.monitored), others = list.filter((d) => d !== home), few = others.length <= 3;
    const cx = home && few ? netW * .74 : netW / 2, cy = netH * .47;
    nodes.clear(); gDev.replaceChildren();
    if (home) nodes.set(home.ip, { x: cx, y: cy });
    others.forEach((d, i) => {
      const a = few ? 0 : ((i + .5) / others.length) * 2 * Math.PI + Math.PI;
      nodes.set(d.ip, few ? { x: netW * .24, y: netH * (others.length === 1 ? .47 : .2 + .56 * i / (others.length - 1)) }
        : { x: cx + Math.cos(a) * netW * .39, y: cy + Math.sin(a) * netH * .33 });
    });
    const small = others.length > 5;
    for (const d of list) {
      const n = nodes.get(d.ip), big = few && netH > 300, r = d.monitored ? (big ? 42 : 34) : small ? 17 : big ? 36 : 29;
      n.r = r; n.role = s("text", { class: "role state", y: r + 39 }); n.time = s("text", { class: "role", y: r + 55 });
      const show = () => deviceDrawer(d.ip);
      n.el = s("g", { class: "dev", transform: `translate(${n.x} ${n.y})`, tabindex: 0, role: "button", "aria-label": `Device ${d.ip}` },
        s("circle", { class: "halo", r: r + 7 }), s("circle", { class: "disc", r }), small && !d.monitored ? null : s("path", { class: "glyph", d: d.monitored ? GLYPH.laptop : GLYPH.device }),
        s("text", { y: r + (small && !d.monitored ? 19 : 22) }), small && !d.monitored ? null : [n.role, n.time]);
      n.el.addEventListener("click", show); n.el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(); } });
      n.el.querySelector("text").textContent = d.ip; gDev.append(n.el);
    }
    lines.clear(); gLines.replaceChildren(); pulses.length = 0; gPulse.replaceChildren();
  }
  for (const d of list) {
    const n = nodes.get(d.ip); if (!n) continue;
    n.el.setAttribute("class", `dev ${d.level}`);
    n.role.textContent = d.monitored ? (view.status.monitored_recorded ? "This laptop" : "Main destination") : d.state_text;
    n.time.textContent = d.monitored || (!viewing && d.last_seen && now() - d.last_seen < 60) ? "" : d.last_seen ? `Last seen ${viewing || dataset() ? stamp(d.last_seen) : ago(d.last_seen).toLowerCase()}` : "";
  }
  const home = nodes.get((list.find((d) => d.monitored) || {}).ip), calmNet = running() && !replay && !list.some((d) => ["suspicious", "threat"].includes(d.level));
  gRadar.setAttribute("class", calmNet && home ? "radar on" : "radar"); if (home) gRadar.setAttribute("transform", `translate(${home.x} ${home.y})`);
  const want = new Set(); gLocks.replaceChildren();
  for (const l of view.links) {
    const a = nodes.get(l.src), b = nodes.get(l.dst); if (!a || !b || a === b) continue;
    const id = [l.src, l.dst].sort().join(); want.add(id);
    let line = lines.get(id);
    if (!line) {
      line = s("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y }); lines.set(id, line); gLines.append(line);
      if (view.devices.length <= 4) { line.note = s("text", { class: "link-note", x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 - 34 }); gLines.append(line.note); }
    }
    if (line.note) line.note.textContent = `${l.ports.join(", ")}`;
    const src = view.devices.find((d) => d.ip === l.src), cut = src && src.held;
    if (cut || !line.dataset.cut) line.setAttribute("class", "link-line" + (cut ? " cut" : l.alerts ? " hot" : ""));
    if (cut) {
      const block = view.blocks.find((x) => x.ip === l.src), ok = block && block.steps.some((x) => x.state === "verified");
      gLocks.append(s("g", { class: "lock" + (ok ? " ok" : ""), transform: `translate(${a.x + (b.x - a.x) * .56} ${a.y + (b.y - a.y) * .56})` },
        s("path", { d: "M0 -21 L17 -14 V0 C17 12 9 19 0 23 C-9 19 -17 12 -17 0 V-14 Z" }), s("path", { d: ok ? "M-7 1 L-2 6 L7 -5" : "M-6 -5 L6 7 M6 -5 L-6 7" })));
    }
  }
  for (const [id, line] of lines) if (!want.has(id)) { line.remove(); if (line.note) line.note.remove(); lines.delete(id); }
}
function pulse(src, dst, tone) {                       // one captured flow = one moving dot
  const a = nodes.get(src), b = nodes.get(dst);
  if (!a || !b || a === b || Robot.calm() || pulses.length > 70 || document.hidden) return;
  const dev = view.devices.find((d) => d.ip === src), cut = dev && dev.held;
  const dot = s("circle", { r: tone ? 5.5 : 4.5, fill: cut ? "#60a5fa" : tone ? "#fb923c" : "#34d399" }); dot.setAttribute("opacity", 0); gPulse.append(dot);
  pulses.push({ dot, a, b, end: cut ? .5 : 1, start: performance.now() + (pulses.length % 8) * 90, time: cut ? 650 : 1000 });
}
function animate(t) {
  for (let i = pulses.length - 1; i >= 0; i--) {
    const p = pulses[i], k = (t - p.start) / p.time; if (k < 0) continue;
    if (k >= 1) { p.dot.remove(); pulses.splice(i, 1); continue; }
    p.dot.setAttribute("cx", p.a.x + (p.b.x - p.a.x) * k * p.end); p.dot.setAttribute("cy", p.a.y + (p.b.y - p.a.y) * k * p.end);
    p.dot.setAttribute("opacity", p.end < 1 && k > .8 ? (1 - k) * 5 : 1);
  }
  requestAnimationFrame(animate);
}

/* ---- the team: one robot per real component, posed by what that component last did ---- */
const ORDER = ["capture", "detection", "investigation", "response", "reporting"], robots = {};
const SHORT = { capture: "Capture", detection: "Detection", investigation: "Investigation", response: "Response", reporting: "Reporting" };
function agentState(name) {
  const a = view.agents[name], held = hold[name], st = view.status.state;
  if (offline()) return a.error && st === "failed" ? ["error", "Error", a.error] : ["offline", "Offline", name === "capture" ? "Not capturing" : "Waits for a capture"];
  if (a.error) return ["error", "Error", a.error];
  const last = name === "capture" ? a.output : a.output ? (name === "detection" ? a.reason : a.output) : "Nothing to do yet";
  if (held && held.until > performance.now()) return [held.state, held.text, last];
  if (!replay && (viewing || dataset() || view.demonstration)) return a.count ? ["done", "Completed", last] : ["idle", "Idle", last];
  if (name === "response" && view.blocks.some((b) => b.status === "installed")) return ["shield", "Responding", "Its firewall rule is active"];
  if (name === "response" && view.blocks.some((b) => ["failed", "unconfirmed"].includes(b.status))) return ["error", "Error", view.blocks[0].status_text];
  if (st === "stopping") return ["work", "Processing", "Finishing the last flows"];
  if (["capture", "detection"].includes(name)) return ["monitor", "Monitoring", last];
  return ["idle", "Idle", last];
}
// the ids of incidents and reports are in the details of each agent; the card is for people
const plain = (text) => (text || "").replace(/\binc-\S+ version (\d+): /, "").replace(/^Report \S*\d\S*$/, "Report written").replace(/ for inc-\S+/, "").replace(/T\d{4}(\.\d+)?/g, (id) => { const t = view.incidents.flatMap((i) => i.techniques).find((x) => x.id === id); return t ? t.name : id; });
function drawAgents() {
  const box = $("team");
  if (!box.querySelector(".agent")) box.replaceChildren(...ORDER.map((name) => {
    robots[name] = new Robot(name); return h("button", { type: "button", class: "agent " + name, id: "a-" + name, onclick: () => { robots[name].hop(.7); agentDrawer(name); } }, h("span", { class: "bot" }, robots[name].el), h("span", { class: "say" }, h("strong", {}, SHORT[name]), h("span", { class: "st" }), h("span", { class: "what" }), h("span", { class: "n" })));
  }));
  const put = (node, value) => { if (node.textContent !== value) node.textContent = value; };
  for (const name of ORDER) {
    const a = view.agents[name], el = $("a-" + name), [state, text, line] = agentState(name);
    robots[name].pose(state); el.dataset.state = state; put(el.querySelector(".st"), text); put(el.querySelector(".what"), plain(line)); el.title = line || "";
    const spent = a.processing_s; put(el.querySelector(".n"), offline() || a.count == null ? "" : `${plural(a.count, a.unit.slice(0, -1))}${spent && !replay ? `, ${seconds(spent.median)} each` : ""}`);
  }
}

/* ---- the guide: the robot that acted last says in one sentence what is going on ---- */
const guideBots = {};
function guideWords() {
  const st = view.status, t = view.stats, b = view.blocks[0], i = view.incidents[0], broken = ORDER.find((n) => view.agents[n].error);
  if (broken) return [broken, `The ${view.agents[broken].name} reported an error. Click it to see what happened.`, null];
  if (!replay && (viewing || dataset() || view.demonstration)) {
    const what = view.demonstration ? "This is synthetic demo data." : `This is a recording from ${stamp(st.last_traffic)}, not live traffic.`;
    return [b ? "response" : "reporting", `${what} ${i ? `${plural(t.alerts, "alert")} became ${plural(t.incidents, "incident")}${b && b.applied ? ` and ${b.ip} was blocked${b.real ? " in the real firewall" : " on the simulated layer"}` : ""}.` : "Nothing suspicious was found."} Press Replay to watch it happen.`, i];
  }
  const act = speaker;
  if (b && b.status === "installed") return ["response", `I blocked ${b.ip} in this laptop's real firewall because it was scanning. ${b.steps.some((x) => x.state === "verified") ? "Its traffic is no longer answered." : "I am still checking the effect."}`, i];
  if (b && b.status === "requested") return ["response", `I decided to block ${b.ip}. The firewall has not confirmed the rule yet.`, i];
  if (b && b.status === "simulated") return ["response", `I blocked ${b.ip}, but only on the simulated layer. No real firewall was changed.`, i];
  if (b && b.status === "waiting" && (!viewing || replay)) return ["response", `I propose to block ${b.ip}. The evidence is weak, so I am waiting for an administrator to decide.`, i];
  if (b && b.status === "failed") return ["response", `I could not block ${b.ip}: the firewall rule failed. The device is NOT blocked.`, i];
  if (t.threats_active || (replay && i) || view.devices.some((d) => d.level === "suspicious")) {
    const src = i ? i.source : "A device", more = "";
    if (act === "investigation" && i) return ["investigation", `I linked ${plural(i.alerts, "alert")} from ${src} into one incident.${i.techniques[0] ? ` It could be ${i.techniques[0].name}, but the evidence is ${i.techniques[0].support}.` : ""}${more}`, i];
    return ["detection", `${src} looks suspicious. ${view.agents.detection.reason || ""}.${more}`.replace("..", "."), i];
  }
  if (b && b.status === "removed" && !b.applied && !replay) return ["response", `The proposed block of ${b.ip} was declined. I keep watching it.`, i];
  if (b && b.status === "removed" && !replay) return ["response", `The block of ${b.ip} was lifted${b.undone_by ? ` by ${b.undone_by}` : ""}. I am watching it again.`, i];
  if (replay) return ["capture", "The recorded session begins. Watch the messages travel from robot to robot.", null];
  if (!t.flows) return ["capture", `I am listening on ${st.interface || "the network"}. No traffic from ${st.watched.join(", ") || "the watched device"} yet.`, null];
  return ["detection", `All quiet. I checked ${plural(t.flows, "flow")} and ${t.alerts ? "nothing new looks suspicious" : "none looked suspicious"}.`, i && t.alerts ? i : null];
}
function drawGuide() {
  if (!view || offline()) return;
  const [who, text, incident] = guideWords(); if (!guideBots[who]) guideBots[who] = new Robot(who, { head: true });
  if ($("guide-bot").firstChild !== guideBots[who].el) $("guide-bot").replaceChildren(guideBots[who].el);
  guideBots[who].pose(["error", "alarm", "done", "shield"].includes(agentState(who)[0]) ? agentState(who)[0] : "idle");
  set("guide-text", text); $("guide").dataset.who = who; $("guide-more").hidden = !incident; $("guide-more").onclick = () => incidentDrawer(incident.incident_id);
}

/* ---- response ---- */
function stepList(block) {
  return h("ol", { class: "steps" }, block.steps.map((x) => h("li", { class: x.state }, x.at && h("span", { class: "when" }, clock(x.at)),
    h("b", {}, x.label + ({ simulated: " (simulated)", verified: ": verified", not_measured: ": not measured", not_effective: ": not effective", waiting: ": waiting" }[x.state] || "")), h("p", {}, x.text))));
}
function blockButtons(b) {
  const incident = view.incidents.find((i) => i.incident_id === b.incident_id);
  return h("div", { class: "row" }, h("button", { type: "button", onclick: () => incidentDrawer(b.incident_id) }, "View evidence"),
    h("button", { type: "button", disabled: !(incident && incident.report_id), onclick: () => reportDrawer(incident.report_id) }, "View report"),
    !replay && !viewing && b.can_undo && may(view.demonstration ? "analyst" : "administrator") && h("button", { type: "button", class: "danger", onclick: (e) => undo(b, e.currentTarget) }, "Undo block"),
    ...(!replay && !viewing && b.waiting && may(view.demonstration ? "analyst" : "administrator") ? [h("button", { type: "button", class: "primary", onclick: (e) => decide(b, "approve", e.currentTarget) }, "Approve block"), h("button", { type: "button", onclick: (e) => decide(b, "undo", e.currentTarget) }, "Decline")] : []));
}
async function decide(b, decision, button) {
  for (const x of button.parentElement.querySelectorAll("button")) x.disabled = true;
  try { await post(`/api/containment/${b.action_id}/${decision}`, { comment: decision === "approve" ? "Approved on the Live Monitor" : "Declined on the Live Monitor" }); }
  catch (error) { button.disabled = false; button.after(h("p", { class: "bad" }, error.message)); }
}
async function undo(b, button) {
  if (!button.dataset.sure) {                         // a second click, not a blocking browser dialog
    button.dataset.sure = "1"; button.textContent = `Unblock ${b.ip}?`; undo.wait = performance.now() + 4000;
    setTimeout(() => { if (button.isConnected && !button.disabled) { delete button.dataset.sure; button.textContent = "Undo block"; } }, 4000);
    return;
  }
  button.disabled = true; button.textContent = "Undoing"; undo.wait = 0;
  try { await post(`/api/containment/${b.action_id}/undo`, { comment: "Undone on the Live Monitor" }); }
  catch (error) { button.textContent = "Undo block"; button.disabled = false; button.after(h("p", { class: "bad" }, error.message)); }
}
let shownBlock = "";
function drawResponse() {
  const b = view.blocks[0], tag = $("resp-tag"); tag.hidden = !b;
  const key = JSON.stringify([b, !!viewing, view.status.state, view.status.respond, !!replay, view.incidents.map((i) => i.report_id), view.stats.alerts > 0]);
  if (key === shownBlock || (undo.wait || 0) > performance.now()) return;
  shownBlock = key;
  if (!b) {
    const st = view.status, what = view.stats.alerts ? "The agent only logged and watched this activity." : "Nothing to respond to.";
    const plan = st.state === "running" && !viewing ? { firewall: `If ${st.blockable.join(", ")} scans this laptop and both detectors agree, the agent blocks it in the real firewall. For weaker evidence it asks you first.`, block: `If ${st.blockable.join(", ")} scans this laptop and both detectors agree, the agent blocks it on the simulated layer. For weaker evidence it asks you first.`, watch: "This session only watches. It never blocks." }[st.respond] : "";
    $("response").replaceChildren(h("p", { class: "verdict" }, "No block"), h("p", { class: "why" }, `${what} ${plan || ""}`)); return;
  }
  tag.className = "tag " + (b.real ? "real" : "sim"); tag.textContent = b.real ? "Real firewall" : "Simulated";
  const took = b.install_s != null ? ` Rule in place ${seconds(b.install_s)} after the decision.` : "";
  $("response").replaceChildren(h("p", { class: "verdict" }, `${b.ip}: ${b.status_text.charAt(0).toLowerCase()}${b.status_text.slice(1)}`),
    h("p", { class: "why" }, `Severity ${b.severity}. ${b.rule === "CONTAIN-LIVE-PROPOSE-BLOCK" ? "Weak evidence, so an administrator decides." : b.rule === "CONTAIN-LIVE-BLOCK-SOURCE" ? (b.severity === "Low" ? "Blocked by the earlier rule, which counted alerts." : "A scan on which both detectors agree.") : "Standard action for this severity."}${took}`),
    stepList(b), blockButtons(b));
  const steps = $("response").querySelector(".steps"); steps.scrollTop = steps.scrollHeight;      // the newest step stays visible
}

/* ---- incidents, log, timings ---- */
let shownIncidents = "";
function drawIncidents() {
  const key = JSON.stringify(view.incidents); if (key === shownIncidents) return; shownIncidents = key;
  if (!view.incidents.length) { $("incidents").replaceChildren(h("p", { class: "quiet" }, "No incident. Related alerts will be grouped here into one.")); return; }
  $("incidents").replaceChildren(...view.incidents.slice(0, 8).map((i) => h("div", { class: "incident" }, h("b", {}, i.source || "Unknown source"),
    h("p", {}, `${plural(i.alerts, "related alert")}, `, h("span", { class: "sev " + (i.severity || "") }, i.severity ? `severity ${i.severity}` : "not assessed yet")),
    i.evidence && h("p", { class: "evidence " + i.evidence.level }, i.evidence.text),
    i.techniques.map((t) => h("p", {}, `Possible ${t.id} ${t.name}${t.support === "weak" ? ". Weak evidence, only a hypothesis." : `, ${t.support} evidence.`}`)),
    h("button", { type: "button", class: "link", onclick: () => incidentDrawer(i.incident_id) }, "Why did this happen?"))));
}
const ROUTE = { flow: ["Capture", "Detection"], Alert: ["Detection", "Investigation"], IncidentUpdate: ["Investigation", "Response"], Assessment: ["Response", "Reporting"], ContainmentAction: ["Response", "Firewall"], report: ["Reporting", "Administrator"], firewall: ["Firewall", "Response"] };
const route = (e) => e.kind === "ContainmentAction" && e.operation === "revert" ? ["Administrator", "Response"] : e.kind === "ContainmentAction" && e.action !== "block_ip" ? ["Response", "Simulated layer"] : ROUTE[e.kind];
const worth = (e) => ROUTE[e.kind] && !(e.kind === "ContainmentAction" && e.action === "log_only");
function message(e, fresh) {
  const [from, to] = route(e);
  return h("li", { class: `${e.kind} ${e.event || ""} ${fresh ? "new" : ""}`, "data-id": e.id }, h("div", { class: "way" }, h("b", {}, from), " to ", h("b", {}, to), h("time", {}, clock(e.at))),
    e.kind === "Alert" ? h("button", { type: "button", class: "link", onclick: () => alertDrawer(e.alert.alert_id) }, `${e.text} from ${e.alert.src_ip}`) : e.text);
}
function drawLog(events) {
  const ol = $("log"), pinned = ol.scrollTop < 8, fresh = new Set(events.map((e) => e.id)), items = history.filter(worth).slice(-60).reverse();
  if (!items.length) { ol.replaceChildren(h("li", { class: "quiet" }, "The agents have nothing to tell each other yet.")); return; }
  const have = new Map([...ol.children].map((li) => [li.dataset.id, li])), next = items.map((e) => have.get(e.id) || message(e, fresh.has(e.id)));
  if (next.length !== ol.children.length || next.some((li, i) => ol.children[i] !== li)) { const y = ol.scrollTop; ol.replaceChildren(...next); if (!pinned) ol.scrollTop = y; }
}

/* ---- notifications: one per source and behaviour, updated in place ---- */
const toasts = new Map();
function clearToasts() { for (const t of toasts.values()) t.el.remove(); toasts.clear(); }
function toastFor(key, cls) {
  let t = toasts.get(key);
  if (!t) {
    t = { el: h("div", { class: "toast " + cls }), count: 0, fold: performance.now() + 9000 }; toasts.set(key, t); $("toasts").prepend(t.el); beep(cls);
    while (toasts.size > 3) { const [k, old] = toasts.entries().next().value; old.el.remove(); toasts.delete(k); }
  }
  t.until = performance.now() + 14000; t.close = () => { t.el.remove(); toasts.delete(key); t.closed = true; };
  return t;
}
const muted = new Map();                               // closed by the operator: stay closed for this burst
function toastAlert(e) {
  const a = e.alert, key = "from|" + a.src_ip;               // one evolving notification per source
  if (muted.get(key) > performance.now()) { muted.set(key, performance.now() + 60000); return; }
  const t = toastFor(key, ""); t.count += 1; if (a.rules.length || !t.alert || !t.alert.rules.length) t.alert = a; paintAlert(t, key);
}
function paintAlert(t, key) {
  const a = t.alert, incident = view.incidents.find((i) => i.incident_id === a.incident_id) || view.incidents.find((i) => i.source === a.src_ip), block = view.blocks.find((b) => b.ip === a.src_ip);
  const rows = [["Route", `${a.src_ip} to ${a.dst_ip}`], ["Port", `${a.dst_port ?? "Unknown"} ${a.protocol || ""}`], ["Severity", (incident && incident.severity) || "Not assessed yet"], ["Detected by", a.method + (a.rf_score != null && a.method !== "Rule" ? `, score ${a.rf_score.toFixed(2)}` : "")],
    ["Rule", a.rules.join(", ") || "None"], ["Time", clock(a.first_seen)], ["Response", block ? block.status_text : incident ? incident.response : "Under investigation"]];
  t.el.replaceChildren(h("button", { type: "button", class: "x", "aria-label": "Close", onclick: () => { muted.set(key, performance.now() + 60000); t.close(); } }, "×"), h("h3", {}, t.count > 1 ? `${a.behaviour} (${t.count} alerts)` : a.behaviour),
    h("dl", {}, rows.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])), h("button", { type: "button", onclick: () => incident ? incidentDrawer(incident.incident_id) : alertDrawer(a.alert_id) }, "View evidence"));
}
function toastBlock(ip) { const t = toastFor("block|" + ip, "cut"); t.ip = ip; paintBlock(t); for (const x of toasts.values()) if (x.alert) x.fold = 0; }        // one large notification at a time
function paintBlock(t) {
  const b = view.blocks.find((x) => x.ip === t.ip); if (!b) return;
  t.el.className = "toast " + (t.small ? "small " : "") + (["failed", "unconfirmed"].includes(b.status) ? "fail" : "cut");
  const text = { installed: "The Response Agent decided and this laptop's firewall confirmed the rule.", requested: "The Response Agent decided. Waiting for the firewall to confirm.", failed: "The firewall refused the rule. The device is NOT blocked.", simulated: "Recorded on the simulated layer. No firewall was changed.",
    removed: !b.applied ? `Declined by ${b.undone_by || "an administrator"}. Nothing was blocked.` : b.undone_by ? `Undone by ${b.undone_by}.` : "The rule was removed when the capture ended.", unconfirmed: "The capture stopped reporting.", waiting: "Nothing is blocked yet. An administrator has to decide.", expired: "Nobody decided before the capture ended." }[b.status];
  t.el.replaceChildren(h("button", { type: "button", class: "x", "aria-label": "Close", onclick: t.close }, "×"), h("h3", {}, `${b.status_text}: ${b.ip}`), h("p", { class: "why" }, text));
}
function refreshToasts() { for (const [key, t] of toasts) { if (t.alert) paintAlert(t, key); else if ((undo.wait || 0) < performance.now()) paintBlock(t); } }

let audio = null, sound = memory.get("sound") === true;
function beep(cls) {
  if (!sound) return;
  try {
    audio = audio || new AudioContext(); audio.resume();
    (cls ? [523, 784] : [880, 660]).forEach((f, i) => {
      const o = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime + i * .13;
      o.frequency.value = f; o.type = "sine"; g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(.12, t + .015); g.gain.exponentialRampToValueAtTime(.001, t + .22);
      o.connect(g).connect(audio.destination); o.start(t); o.stop(t + .24);
    });
  } catch { /* no audio device */ }
}
function drawSound() { $("b-sound").textContent = sound ? "Sound on" : "Sound off"; $("b-sound").setAttribute("aria-pressed", String(sound)); }

/* ---------------------------------------------------------------- details */
let returnTo = null;
function drawer(title, ...body) {
  if ($("drawer").hidden) returnTo = document.activeElement;
  openDrawer = {}; $("d-title").textContent = title; $("d-body").replaceChildren(...body.flat()); $("drawer").hidden = false; $("drawer").scrollTop = 0; $("d-title").focus();
  return openDrawer;
}
function closeDrawer() { if ($("drawer").hidden) return; $("drawer").hidden = true; openDrawer = null; if (returnTo && returnTo.isConnected) returnTo.focus(); }
const factList = (rows) => h("dl", { class: "facts" }, rows.filter((r) => r[1] != null && r[1] !== "").map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
function refs(list) {
  return h("div", { class: "refs" }, (list || []).map((r) => {
    const [kind, id] = [r.slice(0, r.indexOf(":")), r.slice(r.indexOf(":") + 1)], open = { flow: () => flowDrawer(id), alert: () => alertDrawer(id), incident: () => incidentDrawer(id) }[kind];
    return open ? h("button", { type: "button", class: "link", onclick: open }, r) : h("span", {}, r);
  }));
}
async function load(title, path, build) {
  const mine = drawer(title, h("p", {}, "Loading"));
  try { const data = await api(path); if (openDrawer === mine) $("d-body").replaceChildren(...build(data).flat(Infinity).filter(Boolean)); }
  catch (error) { if (openDrawer === mine) $("d-body").replaceChildren(h("p", { class: "bad" }, error.message)); }
}
const flowDrawer = (id) => load("Captured flow", "/api/flows/" + encodeURIComponent(id), (f) => [factList([["Flow", f.flow_id], ["Route", `${f.src_ip} to ${f.dst_ip}`], ["Port", `${f.dst_port} ${f.protocol_name || ""}`], ["Source port", f.src_port],
  ["Started", f.start_ms ? toDate(f.start_ms / 1000).toLocaleString("en-GB") : f.start_time], ["Payload", bytes(f.bytes)], ["Packets", f.packets], ["Answered", f.answered == null ? "Not recorded" : f.answered ? "Yes" : "No"],
  ["Forest score", f.rf_score == null ? "Not stored with this flow" : f.rf_score.toFixed(3)], ["Rules", (f.rule_hits || []).join(", ") || (f.scored_at ? "None" : null)]])]);
const alertDrawer = (id) => load("Alert", "/api/alerts/" + encodeURIComponent(id), (a) => [factList([["Alert", a.message_id], ["Type", a.kind], ["Route", `${a.src_ip || a.host_ip} to ${a.dst_ip || "Unknown"}`], ["Port", a.dst_port], ["Seen", toDate(a.first_seen).toLocaleString("en-GB")],
  ["Forest score", a.rf_score == null ? "None" : a.rf_score.toFixed(3)], ["Rules", a.rule_hits.join(", ") || "None"], ["Summary", a.summary]]), h("h3", {}, "Evidence"), refs(a.evidence_refs), a.incident_ids.length > 0 && [h("h3", {}, "Incident"), refs(a.incident_ids.map((i) => "incident:" + i))]]);
const incidentDrawer = (id) => load("Why did this happen?", `/api/incidents/${encodeURIComponent(id)}/explain`, (x) => [h("p", {}, `${id}, version ${x.version}. Severity ${x.severity || "not assessed"}.`),
  x.sections.map((q) => [h("h3", {}, q.question), h("p", {}, q.answer), q.facts.length > 0 && h("ul", {}, q.facts.map((f) => h("li", {}, f))), q.refs.length > 0 && refs(q.refs)])]);
const reportDrawer = (id) => load("Incident report", "/api/reports/" + encodeURIComponent(id), (r) => [factList([["Severity", r.severity], ["Written", r.generated_at && toDate(r.generated_at).toLocaleString("en-GB")]]),
  r.newer_analyst_actions.length > 0 && h("p", { class: "warn" }, "An administrator acted on this incident after the report was written."), r.content && h("div", { class: "row" }, h("a", { class: "button", href: "/api/reports/" + encodeURIComponent(id) + "/pdf" + (viewing ? "?session=" + encodeURIComponent(viewing) : ""), download: "" }, "Download PDF")), h("div", { class: "report-text" }, r.content || "The report file is missing.")]);
function deviceDrawer(ip) {
  const paint = () => {
    const d = view.devices.find((x) => x.ip === ip); if (!d) return [h("p", {}, "This device is no longer shown.")];
    const block = view.blocks.find((b) => b.ip === ip);
    return [factList([["Role", d.monitored ? "Receives the monitored traffic" : "Observed on the network"], ["Flows", d.flows == null ? "Not recorded" : num(d.flows)], ["Payload", bytes(d.bytes)], ["Ports", d.ports.join(", ")], ["Alerts raised", num(d.alerts)], ["Last seen", ago(d.last_seen)]]),
      d.incidents.length > 0 && [h("h3", {}, "Incidents"), refs(d.incidents.map((i) => "incident:" + i))], block && [h("h3", {}, "Response"), stepList(block), blockButtons(block)]].flat(Infinity).filter(Boolean);
  };
  drawer(ip, paint()).live = () => { if ((undo.wait || 0) < performance.now()) $("d-body").replaceChildren(...paint()); };
}
const ABOUT = { capture: "Reads real packets from the network card and turns each connection into one flow record. It is the data source of the team, not a deciding agent. Payloads are never stored.", detection: "Scores each flow with the Random Forest and three rules, and raises an alert by itself when either says so.", investigation: "Decides which alerts belong together and proposes techniques only as far as the evidence supports them.",
  response: "Rates severity with a fixed policy, then chooses and carries out reversible actions.", reporting: "Writes a report in which every statement cites stored evidence." };
function agentDrawer(name) {
  const paint = () => {
    const a = view.agents[name], [, text, line] = agentState(name), t = view.timings, spent = name === "capture" ? t.capture_to_scoring : a.processing_s, mine = history.filter((e) => worth(e) && route(e).includes(SHORT[name])).slice(-8).reverse();
    return [h("p", {}, ABOUT[name]), h("h3", {}, "Now"), h("p", {}, `${text}. ${line || ""}`), a.error && [h("h3", {}, "Last error"), h("p", { class: "bad" }, a.error)], h("h3", {}, "Last input"), h("p", {}, a.input || "Nothing yet"), h("h3", {}, name === "capture" ? "Output" : "Last decision"), h("p", {}, a.output || "Nothing yet"), h("h3", {}, "Why"), h("p", {}, a.reason || "Nothing yet"),
      h("h3", {}, "Processing time"), h("p", {}, spent ? `${seconds(spent.median)} typical, ${seconds(spent.max)} longest${name === "capture" ? ". From a flow's first packet until it was scored, including the wait for the connection to end." : ""}` : "Not measured"),
      name === "response" && [h("p", {}, `From alert to decision: ${t.alert_to_decision ? seconds(t.alert_to_decision.median) : "not measured"}. From decision to firewall rule: ${t.decision_to_firewall ? seconds(t.decision_to_firewall.median) : "not measured"}.`)],
      a.evidence.length > 0 && [h("h3", {}, "Evidence"), refs(a.evidence)], a.report_id && h("div", { class: "row" }, h("button", { type: "button", onclick: () => reportDrawer(a.report_id) }, "View report")), mine.length > 0 && [h("h3", {}, "Messages"), h("ol", { class: "messages" }, mine.map((e) => message(e)))], a.last_at && !replay && h("p", { class: "sub" }, `Last active ${viewing ? stamp(a.last_at) : ago(a.last_at).toLowerCase()}`)].flat(Infinity).filter(Boolean); };
  drawer(view.agents[name].name, paint()).live = () => $("d-body").replaceChildren(...paint());
}

/* ---------------------------------------------------------------- nobody is capturing: say so, and make starting easy */
let checks = null, startKey = "", startNote = ["", ""], picked = {};
async function lookAtCapture() {
  if (!view || view.demonstration) return;
  try { capture = await api("/api/capture"); if (offline()) checks = (await api("/api/capture/readiness")).checks; } catch { return; }
  const x = capture.helper; $("b-stop").hidden = !(x.online && x.running && may("analyst")) || !!viewing || page !== "live"; if (!$("b-stop").dataset.sure) { $("b-stop").disabled = !!x.stopping; $("b-stop").textContent = x.stopping ? "Stopping" : "Stop monitoring"; }
  if (offline()) { drawHeader(); drawStart(); }
}
setInterval(lookAtCapture, 1500);
async function act(path, body, words) { startNote = [words, "good"]; startKey = ""; drawStart(); try { await post(path, body); } catch (error) { startNote = [error.message, "bad"]; } startKey = ""; drawStart(); lookAtCapture(); }
function drawStart() {
  if (!view || !offline()) return;
  const x = (capture && capture.helper) || { online: false }, last = view.session, i = view.incidents[0];
  const key = JSON.stringify([x.online, x.running, x.interfaces, x.target, x.max_respond, x.last_error, x.asking, checks, startNote, last, view.stats.alerts, me.role]); if (key === startKey) return; startKey = key;
  const typing = document.activeElement && $("start").contains(document.activeElement) ? document.activeElement.id : null;
  for (const id of ["f-iface", "f-resp", "f-device"]) if ($(id)) picked[id] = $(id).value;
  const levels = [["watch", "Watch only"], ["block", "Block, simulated"], ["firewall", "Block in the real firewall"]].slice(0, ["watch", "block", "firewall"].indexOf(may("administrator") ? x.max_respond : x.max_respond === "watch" ? "watch" : "block") + 1).reverse();
  const starting = x.running || (startNote[1] === "good" && startNote[0].startsWith("Starting"));
  const form = !may("analyst") ? h("p", { class: "why" }, "Your role can watch. A Security Analyst or an Administrator starts the capture.") : !x.online ? (may("administrator") ? h("form", { onsubmit: (e) => { e.preventDefault(); act("/api/capture/helper", {}, "Look at this laptop's screen: Windows asks whether the capture helper may run."); } }, h("button", { type: "submit", class: "primary big" }, "Start the capture helper")) : h("p", { class: "why" }, "An Administrator starts the capture helper first.")) : h("form", { onsubmit: (e) => { e.preventDefault(); act("/api/capture/start", { interface: $("f-iface").value, respond: $("f-resp").value }, "Starting. The agents need a few seconds to wake up."); } },
    h("div", { class: "pair" }, h("div", {}, h("label", { for: "f-iface" }, "Network"), h("select", { id: "f-iface" }, (x.interfaces || []).map((n) => h("option", { value: n.name, selected: n.name === picked["f-iface"] }, `${n.name} (${n.ip})`)))), h("div", {}, h("label", { for: "f-resp" }, "When a device keeps attacking"), h("select", { id: "f-resp" }, levels.map(([v, t]) => h("option", { value: v, selected: v === picked["f-resp"] }, t))))),
    h("button", { type: "submit", class: "primary big", disabled: starting || !x.target }, starting ? "Starting" : "Start monitoring"));
  const device = x.online && may("administrator") && h("form", { class: "device", onsubmit: (e) => { e.preventDefault(); act("/api/capture/device", { address: $("f-device").value.trim() }, "Look at this laptop's screen: Windows asks whether this device may be watched."); } },
    h("label", { for: "f-device" }, "Device to watch"), h("div", { class: "row" }, h("input", { id: "f-device", placeholder: "192.168.1.4", inputmode: "decimal", value: picked["f-device"] !== undefined ? picked["f-device"] : x.target || "", autocomplete: "off" }), h("button", { type: "submit", disabled: !!x.asking }, x.asking ? "Waiting for your Yes" : "Change")));
  $("start").replaceChildren(h("div", { class: "panel" }, h("h2", { class: "huge" }, view.status.state === "disconnected" ? "Capture disconnected" : view.status.state === "failed" ? "Capture failed" : "Capture stopped"), h("p", { class: "why" }, "Nobody is watching the network right now. That says nothing about whether it is safe."),
      h("ul", { class: "checks" }, (checks || []).map((c) => h("li", { class: c.ok ? "" : c.required ? "no" : "soft" }, h("b", {}, c.name), h("span", {}, c.text)))), device, form, h("p", { class: "msg " + (x.last_error && startNote[1] !== "bad" ? "bad" : startNote[1]) }, startNote[1] !== "bad" && x.last_error ? x.last_error : startNote[0])),
    h("div", { class: "panel past-card" }, h("h2", {}, "Last session"), last ? [h("p", { class: "verdict" }, last), h("p", { class: "why" }, `${stamp(view.status.last_traffic)}. ${plural(view.stats.flows || 0, "flow")}, ${plural(view.stats.alerts, "alert")}${i ? `, severity ${i.severity || "not assessed"}` : ""}.`), i && h("p", { class: "why" }, `${i.source}: ${i.response.toLowerCase()}.`), h("div", { class: "row" }, h("button", { type: "button", onclick: () => openSession(last) }, "Open"), h("button", { type: "button", onclick: async () => { await openSession(last); startReplay(); } }, "Replay"), h("button", { type: "button", onclick: () => go("history") }, "All attacks"))] : h("p", { class: "why" }, "No session has been recorded yet.")));
  if (typing && $(typing)) $(typing).focus();
}

/* ---------------------------------------------------------------- attack history */
const RANGES = ["Current session", "Today", "Yesterday", "Last 7 days", "All history"];
let range = memory.get("range") || "All history", past = null;
const day = (offset) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + offset); return d.getTime() / 1000; };
function within(at, session, isLive) {
  return range === "All history" || (range === "Current session" ? isLive : range === "Today" ? at >= day(0) : range === "Yesterday" ? at >= day(-1) && at < day(0) : at >= day(-6));
}
async function loadHistory() { try { past = await api("/api/live/history"); drawHistory(); } catch (error) { $("history").replaceChildren(h("p", { class: "bad" }, error.message)); } }
function drawHistory() {
  if (!past) { $("history").replaceChildren(h("p", { class: "why" }, "Loading")); return; }
  const list = past.attacks.filter((a) => within(toDate(a.end).getTime() / 1000, a.session, a.live)), sessions = past.sessions.filter((x) => within(x.ended_at || x.started_at || 0, x.session, x.state === "running")), demo = view && view.demonstration;
  const contained = (a) => a.block && !a.block.applied ? ["inactive", a.block.status_text] : a.block ? [a.block.status === "installed" ? "contained" : a.block.status === "removed" || a.block.status === "simulated" ? "contained" : "threat", a.block.status === "removed" ? `Contained, block lifted${a.block.undone_by ? ` by ${a.block.undone_by}` : ""}` : a.block.status_text] : ["inactive", "Logged and watched, not blocked"];
  $("history").replaceChildren(h("div", { class: "bar" }, h("h2", { class: "huge" }, "Attack history"), h("div", { class: "chips", role: "group", "aria-label": "Period" }, RANGES.map((r) => h("button", { type: "button", "aria-pressed": String(r === range), onclick: () => { range = r; memory.set("range", r); drawHistory(); } }, r)))),
    h("p", { class: "why" }, demo ? "Synthetic demo incidents." : `${plural(list.length, "suspicious incident")} in ${plural(sessions.length, "session")}. Suspicious does not mean confirmed. These are recordings. Nothing here is happening now unless it says Live.`),
    list.length ? h("div", { class: "panel scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["When", "From", "To", "What it could be", "Severity", "Detected in", "Decided in", "Containment", ""].map((x) => h("th", {}, x)))), h("tbody", {}, list.map((a) => { const [level, text] = contained(a); return h("tr", {},
      h("td", {}, a.live ? h("b", { class: "ok" }, "Live") : stamp(toDate(a.start).getTime() / 1000), h("small", {}, a.session || "Demo")), h("td", {}, a.source || "Unknown"), h("td", {}, a.targets.join(", ") || "Unknown", h("small", {}, `${a.ports.slice(0, 2).join(", ")}${a.ports_total > 2 ? ` and ${a.ports_total - 2} more ports` : ""}`)),
      h("td", {}, a.techniques.length ? a.techniques.map((t) => t.name).join(", ") : "No technique", h("small", {}, a.techniques.length ? `${a.techniques[0].support} evidence, ${plural(a.alerts, "alert")}` : plural(a.alerts, "alert"))), h("td", { class: "sev " + (a.severity || "") }, a.severity || "Not assessed", h("small", {}, { suspicious: "Suspicious", corroborated: "Two detectors agree", supported: "Supported", confirmed: "Confirmed" }[(a.evidence || {}).level] || "")), h("td", {}, seconds(a.detection_s) || "Not recorded"), h("td", {}, seconds(a.response_s) || "Not recorded"),
      h("td", {}, h("span", { class: "dot " + level }, text), a.block && h("small", {}, a.block.real ? `Real firewall, ${a.block.install_s != null ? seconds(a.block.install_s) + " to install" : "not installed"}` : "Simulated")),
      h("td", {}, h("div", { class: "row" }, h("button", { type: "button", onclick: () => openSession(a.session) }, "Open"), h("button", { type: "button", onclick: async () => { await openSession(a.session); startReplay(); } }, "Replay"), h("button", { type: "button", onclick: async () => { await openSession(a.session); incidentDrawer(a.incident_id); } }, "Why")))); })))) : h("p", { class: "quiet" }, range === "Current session" ? "No incident in a running session." : "No incident was recorded in this period."),
    ...(demo ? [] : [h("h2", {}, "Sessions"), h("ul", { class: "sessions" }, sessions.map((x) => h("li", {}, h("div", {}, h("b", {}, x.session), " ", h("span", { class: x.state === "running" ? "ok" : "sub" }, x.state === "running" ? "Live now" : x.state === "disconnected" ? "Ended without saying goodbye" : ""), h("small", {}, `${stamp(x.started_at)}. ${plural(x.flows || 0, "flow")}, ${plural(x.alerts, "alert")}, ${x.blocked ? plural(x.blocked, "real block") : "no real block"}`)), h("button", { type: "button", onclick: () => openSession(x.session) }, "Open"))))]));
}
async function openSession(name) {
  if (replay) { replay.stop = true; await new Promise((r) => setTimeout(r, 60)); }
  if (!name || (live && name === live.session && live.status.state === "running")) { go("live"); return; }
  let data; try { data = await api("/api/live/snapshot?session=" + encodeURIComponent(name)); } catch (error) { notice(error.message); return; }
  viewing = name; reset(data); view = data; data.events.forEach((e) => seen.add(e.id)); page = "live"; $("session").hidden = false; $("history").hidden = true; shape = "";
  tabsNow(); banner(); take(data.events, false); lookAtCapture();
}
function banner() {
  if (replay) return;
  if (!viewing) { notice(dataset() ? "This is a recorded public dataset (AIT) that the agents worked through. It is not your network and nothing here is happening now." : ""); return; }
  const on = live && live.status.state === "running", el = $("notice"); notice(`Attack history: session ${viewing}, ${stamp(view.status.last_traffic || view.status.heartbeat)}. ${on ? "A live capture is running right now." : "This is not live."}`, h("button", { type: "button", onclick: () => go("history") }, "Back to all attacks"), h("button", { type: "button", onclick: () => go("live") }, on ? "Go to Live now" : "Live now"));
  el.className = "notice past";
}
function tabsNow() { for (const [id, on] of [["t-live", page === "live" && !viewing], ["t-history", page === "history" || !!viewing]]) { if (on) $(id).setAttribute("aria-current", "page"); else $(id).removeAttribute("aria-current"); } for (const id of ["b-replay"]) $(id).hidden = page === "history"; }
function go(where) {
  if (replay) replay.stop = true;
  viewing = null; page = where; notice(""); closeDrawer(); clearToasts(); $("session").hidden = where === "history"; $("history").hidden = where !== "history"; tabsNow();
  if (where === "history") { drawHistory(); loadHistory(); }
  else if (live) { reset(live); view = live; shape = startKey = ""; live.recent.forEach((e) => seen.add(e.id)); take(live.recent, false); }
  lookAtCapture();
}
setInterval(() => { if (page === "history" && !document.hidden) loadHistory(); }, 5000);

/* ---------------------------------------------------------------- replay of a recorded session */
async function startReplay() {
  $("b-replay").disabled = true;
  let data; try { data = await api("/api/live/recording" + (view.session ? "?session=" + encodeURIComponent(view.session) : "")); } catch (error) { notice(error.message); return; } finally { $("b-replay").disabled = false; }
  if (!data.events.length) { notice("This session has no recorded events to replay."); setTimeout(() => notice(""), 4000); return; }
  const final = view; replay = { stop: false }; clearToasts(); closeDrawer(); seen = new Set(); history = []; queue.length = 0; for (const k in hold) delete hold[k];
  $("b-replay").textContent = "Stop replay";
  view = structuredClone(final);
  const flows = data.events.some((e) => e.kind === "flow") ? 0 : null;             // a dataset replay stores its alerts, not every flow
  Object.assign(view.stats, { packets: null, flows, alerts: 0, incidents: 0, incident_versions: 0, assessments: 0, reports: 0, blocked_real: 0, blocked_simulated: 0, blocked_ever: 0, detection_s: null, response_s: null, flow_rate: { value: null, basis: "" } });
  view.blocks = []; view.incidents = []; for (const d of view.devices) Object.assign(d, { level: "normal", state_text: "Normal traffic", held: false, flows: 0, bytes: 0, alerts: 0, incidents: [], block: null }); for (const l of view.links) l.alerts = 0; for (const [name, a] of Object.entries(view.agents)) Object.assign(a, { count: name === "capture" ? flows : 0, output: null, reason: null, input: null, evidence: [], last_at: null, report_id: null });
  const mine = replay, text = `REPLAY of ${final.demonstration ? "synthetic demo data" : `recorded session ${final.session || ""}, ${stamp(final.status.last_traffic)}`}. This is not live traffic.`, versions = {};
  notice(text); $("notice").className = "notice replay"; draw([]);
  if (data.total > data.events.length) notice(`${text} It shows the first ${num(data.events.length)} of ${num(data.total)} stored events.`), $("notice").className = "notice replay";
  // demo data is minutes apart, so it gets a steady pace; a capture keeps its own rhythm
  const pace = (e, gap) => final.demonstration ? (e.kind === "flow" ? 260 : e.kind === "Alert" ? 800 : 1000) : Math.min(900, Math.max(0, gap * 700));
  let last = data.events[0].at;
  for (const e of data.events) {
    await new Promise((r) => setTimeout(r, pace(e, e.at - last))); last = e.at;
    if (mine.stop) break;
    advance(e, final, versions); take([{ ...e, stored_at: null }], true);
  }
  if (!mine.stop) await new Promise((r) => setTimeout(r, 3500));
  replay = null; $("b-replay").textContent = "Replay"; clearToasts();
  if (view.session !== final.session || page !== "live") return;           // the person already went somewhere else
  if (viewing || final.demonstration) { reset(final); view = final; banner(); if (!viewing) notice(""); take(final.events, false); } else go("live");
}
function advance(e, final, versions) {                 // what was known at that moment, from the recorded event only
  const t = view.stats, A = view.agents, dev = (ip) => view.devices.find((d) => d.ip === ip);
  if (e.kind === "flow") {
    t.flows++; A.capture.count++; A.capture.output = `${num(t.flows)} flow records`; const l = view.links.find((x) => x.src === e.flow.src_ip && x.dst === e.flow.dst_ip);
    for (const ip of [e.flow.src_ip, e.flow.dst_ip]) { const d = dev(ip); if (d) { d.flows++; d.bytes += e.flow.bytes || 0; } } if (l && e.flow.flagged) l.alerts++;
  } else if (e.kind === "Alert") {
    t.alerts++; const d = dev(e.alert.src_ip); if (d) { d.alerts++; if (d.level === "normal") Object.assign(d, { level: "suspicious", state_text: "Suspicious, not confirmed" }); }
    Object.assign(A.detection, { count: t.alerts, input: `Flow ${e.alert.flow_id}`, output: e.text, reason: e.alert.why, evidence: e.alert.flow_id ? ["flow:" + e.alert.flow_id] : [], last_at: e.at });
  } else if (e.kind === "IncidentUpdate") {
    t.incident_versions++; const known = final.incidents.find((i) => i.incident_id === e.incident_id); versions[e.incident_id] = (versions[e.incident_id] || 0) + 1;
    if (known) { let i = view.incidents.find((x) => x.incident_id === e.incident_id); if (!i) { i = { ...known, severity: null, response: "Not assessed yet", report_id: null }; view.incidents.unshift(i); t.incidents++; } i.version = versions[e.incident_id]; i.alerts = Number((/: (\d+) related alert/.exec(e.text) || [])[1] || i.alerts); const d = dev(i.source); if (d && d.level === "suspicious" && i.severity && i.severity !== "Low") Object.assign(d, { level: "threat", state_text: "Threat", incidents: [e.incident_id] }); }
    Object.assign(A.investigation, { count: t.incidents, output: e.text, reason: final.agents.investigation.reason, last_at: e.at });
  } else if (e.kind === "Assessment") { t.assessments++; const i = view.incidents.find((x) => x.incident_id === e.incident_id); if (i) { i.severity = e.severity; if (i.response === "Not assessed yet") i.response = "Logged and watched"; } Object.assign(A.response, { count: t.assessments, output: e.text, reason: e.text, last_at: e.at });
  } else if (e.kind === "report") { t.reports++; Object.assign(A.reporting, { count: t.reports, output: e.text, reason: final.agents.reporting.reason, report_id: e.report_id, last_at: e.at }); const i = view.incidents.find((x) => x.incident_id === e.incident_id); if (i) i.report_id = e.report_id;
  }
  const ip = e.target || e.ip, full = final.blocks.find((b) => b.ip === ip);
  if (full && ((e.kind === "ContainmentAction" && e.action === "block_ip") || e.kind === "firewall")) {
    const waiting = e.operation === "hold", upTo = e.at + .002, done = full.steps.filter((x) => x.at && toDate(x.at).getTime() / 1000 <= upTo), off = e.kind === "firewall" ? e.event === "unblocked" : e.operation === "revert" && !full.real;
    const on = done.some((x) => x.key === "installed" && x.state === "done"), status = waiting ? "waiting" : off ? "removed" : e.event === "failed" ? "failed" : on ? "installed" : full.real ? "requested" : "simulated";
    const b = { ...full, status, status_text: { removed: "Block removed", failed: "Firewall rule failed", installed: "Firewall rule applied", requested: "Containment requested", simulated: "Blocked on the simulated layer", waiting: "Waiting for approval" }[status], install_s: on ? full.install_s : null, steps: done };
    view.blocks = [b, ...view.blocks.filter((x) => x.ip !== ip)]; t.blocked_real = +(status === "installed"); t.blocked_simulated = view.blocks.filter((x) => x.status === "simulated").length;
    const d = dev(ip); if (d) Object.assign(d, { level: status === "waiting" ? "suspicious" : ["installed", "simulated", "removed"].includes(status) ? "contained" : "threat", held: ["installed", "simulated"].includes(status), state_text: { installed: "Contained by the firewall", simulated: "Contained (simulated)", removed: "Previously contained", requested: "Threat, block requested", failed: "Threat, block failed", waiting: "Suspicious, block waits for approval" }[status], block: status, block_real: full.real }); const i = view.incidents.find((x) => x.incident_id === full.incident_id); if (i) i.response = b.status_text;
  }
}

/* ---------------------------------------------------------------- page */
function present(on) { document.body.classList.toggle("present", on); $("b-present").textContent = on ? "Exit presentation" : "Present"; shape = ""; if (view) requestAnimationFrame(drawNet); }
$("b-present").addEventListener("click", async () => {
  if (document.body.classList.contains("present")) { if (document.fullscreenElement) await document.exitFullscreen().catch(() => {}); present(false); return; }
  if (window !== top) { window.open("/monitor?present=1" + (viewing ? "&session=" + encodeURIComponent(viewing) : page === "history" ? "&view=history" : ""), "sentinelai-monitor"); return; }     // a page of its own, without the dashboard around it
  present(true); document.documentElement.requestFullscreen().catch(() => {});
});
document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) present(false); });
$("b-sound").addEventListener("click", () => { sound = !sound; memory.set("sound", sound); drawSound(); beep("cut"); });
$("b-clear").addEventListener("click", () => {
  if (!view || replay) return;
  baseline = baseline ? null : Object.fromEntries(["packets", "flows", "alerts", "incidents"].map((k) => [k, view.stats[k] || 0]));
  memory.set("baseline." + view.session, baseline); $("b-clear").textContent = baseline ? "Show full counters" : "Clear counters"; drawNumbers();
});
$("t-live").addEventListener("click", () => go("live")); $("t-history").addEventListener("click", () => go("history"));
$("b-stop").addEventListener("click", (e) => {
  const b = e.currentTarget; if (!b.dataset.sure) { b.dataset.sure = "1"; b.textContent = "Really stop?"; setTimeout(() => { delete b.dataset.sure; }, 3500); return; }
  delete b.dataset.sure; b.disabled = true; b.textContent = "Stopping"; startNote = ["", ""]; post("/api/capture/stop").catch((error) => { notice(error.message); setTimeout(() => notice(""), 4000); });
});
function motion(on) { Robot.calm(!on); document.body.classList.toggle("still", !on); $("b-motion").textContent = on ? "Motion on" : "Motion off"; $("b-motion").setAttribute("aria-pressed", String(on)); }
$("b-motion").addEventListener("click", () => { const on = Robot.calm(); memory.set("motion", on); motion(on); });
addEventListener("pointermove", (e) => { for (const r of Object.values(robots)) r.lookAt(e.clientX, e.clientY); clearTimeout(motion.t); motion.t = setTimeout(() => { for (const r of Object.values(robots)) r.gaze = null; }, 2500); });
$("b-replay").addEventListener("click", () => { if (replay) replay.stop = true; else if (view) startReplay(); });
$("d-close").addEventListener("click", closeDrawer);
addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
new ResizeObserver(() => { if (view) drawNet(); }).observe($("net"));
setInterval(() => {
  $("clock").textContent = new Date().toLocaleTimeString("en-GB");
  for (const [, t] of toasts) if (t.until < performance.now() && !t.el.matches(":hover, :focus-within")) t.close(); else if (t.fold < performance.now()) { t.small = true; t.el.classList.add("small"); }
  if (!live || !view) return;
  const lost = performance.now() - lastWord > 6000; if (lost) connected = false;
  document.body.classList.toggle("stale", lost && !viewing && !replay);
  if (!viewing && !replay) {
    if (lost && !$("notice").textContent.includes("signed out")) notice("The connection to SentinelAI was lost. The numbers below are the last known ones. Reconnecting."); else if (!lost && $("notice").textContent.startsWith("The connection")) notice("");
    if (view.status.state === "running" && now() - view.status.heartbeat > 6) { view.status.state = "disconnected"; draw([]); }
  }
  if (page === "history") return;
  drawGuide();
  drawHeader(); drawAgents();
  const side = document.querySelector(".side").getBoundingClientRect(), wide = innerWidth > 1240;     // over the side column, not the status
  $("toasts").style.top = wide ? `${Math.max(12, side.top)}px` : ""; $("toasts").style.width = wide ? `${side.width}px` : ""; $("toasts").style.right = wide ? `${document.documentElement.clientWidth - side.right}px` : "";
}, 500);
(async () => {
  const asked = new URLSearchParams(location.search);
  drawSound(); motion(memory.get("motion") === null ? !calm : memory.get("motion")); requestAnimationFrame(animate); tabsNow();
  if (asked.has("present")) present(true);
  try { me = await api("/api/auth/session"); } catch { return; }       // the notice says what to do
  connect(); if (asked.get("view") === "history") go("history"); else if (asked.get("session")) openSession(asked.get("session")); lookAtCapture();
})();
