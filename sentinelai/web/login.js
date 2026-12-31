"use strict";
const $ = (id) => document.getElementById(id);
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---- background: a quiet network ---- */
(function field() {
  const canvas = $("field"), ctx = canvas.getContext("2d"); let w, h, nodes = [];
  function size() {
    const ratio = Math.min(devicePixelRatio || 1, 2); w = innerWidth; h = innerHeight; canvas.width = w * ratio; canvas.height = h * ratio; ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    nodes = Array.from({ length: Math.min(60, Math.round(w * h / 26000)) }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .18, vy: (Math.random() - .5) * .18 })); if (calm) draw();
  }
  function draw() {
    ctx.clearRect(0, 0, w, h);
    nodes.forEach((a, i) => { a.x = (a.x + a.vx + w) % w; a.y = (a.y + a.vy + h) % h;
      for (const b of nodes.slice(i + 1)) { const d = Math.hypot(a.x - b.x, a.y - b.y); if (d < 130) { ctx.strokeStyle = `rgba(90,150,240,${(1 - d / 130) * .2})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); } }
      ctx.fillStyle = "rgba(125,211,252,.5)"; ctx.beginPath(); ctx.arc(a.x, a.y, 1.2, 0, 6.3); ctx.fill(); });
  }
  addEventListener("resize", size); size();
  if (!calm) (function loop() { if (!document.hidden) draw(); requestAnimationFrame(loop); })();
})();

/* ---- the four agents: they react to what the person really does with the form ---- */
const team = ["detection", "investigation", "response", "reporting"].map((k) => { const r = new Robot(k); $("team").append(r.el); return r; });
let override = null, greeting = true, pointer = null;
const mood = (name, sec) => { override = { name, until: performance.now() + sec * 1000 }; act(); };
function caret(input) {                                 // roughly where the text ends, so the eyes follow the typing
  const b = input.getBoundingClientRect(); return [b.left + Math.min(b.width - 20, 18 + input.value.length * 8.5), b.top + b.height / 2];
}
function act() {
  if (override && override.until < performance.now()) override = null;
  const el = document.activeElement, field = el && el.tagName === "INPUT" && el.type !== "checkbox" ? el : null, secret = field === $("password");
  team.forEach((r, i) => {
    if (override) { r.pose(override.name); if (override.name !== "away") r.gaze = null; return; }
    if (secret && field.type === "text") { r.pose("away"); return; }
    if (secret) { r.pose("cover"); r.look(0, 0); return; }
    if (field) { r.pose("lean"); r.lookAt(...caret(field)); return; }
    r.pose(greeting && i === 2 ? "wave" : "idle");
    if (pointer) r.lookAt(...pointer); else r.gaze = null;
  });
}
addEventListener("pointermove", (e) => { pointer = [e.clientX, e.clientY]; act(); });
document.addEventListener("pointerleave", () => { pointer = null; act(); });
for (const type of ["focusin", "focusout", "input"]) document.addEventListener(type, () => setTimeout(act, 0));
$("team").addEventListener("pointerdown", (e) => { const r = team.find((x) => x.el.contains(e.target)); if (r) r.hop(); });
setTimeout(() => { team[2].hop(.8); }, 500); setTimeout(() => { greeting = false; act(); }, 3600); setInterval(act, 400); act();

/* ---- forms ---- */
const form = $("form"), problem = $("problem"), go = $("go");
const fragment = new URLSearchParams(location.hash.slice(1)); if (location.hash) history.replaceState(null, "", location.pathname + location.search);   // a one-time code must not stay in the address
const next = new URLSearchParams(location.search).get("next"), PLACES = { monitor: "/monitor", account: "/account" };       // the only other places it may lead to
let view = "signin", accounts = "local", token = null, kind = null;
const VIEWS = {
  signin: ["Welcome back", "Sign in and meet your team of agents.", "Sign In"],
  register: ["Create your account", "New accounts can look around as Viewer. An administrator can give you more rights.", "Create Account"],
  forgot: ["Forgot your password?", "Enter your address and we will help you set a new one.", "Send reset link"],
  reset: ["Choose a new password", "This link works once.", "Save new password"],
  setup: ["Create the first administrator", "This account manages everything, so choose a strong password.", "Create administrator"],
};
function show(name, keep) {
  view = name; $("done").hidden = true; form.hidden = false; const [h, p, b] = VIEWS[name];
  $("heading").textContent = h; $("hint").textContent = p; $("go-text").textContent = b; problem.textContent = "";
  for (const el of form.querySelectorAll("[data-in]")) el.hidden = !el.dataset.in.split(" ").includes(name);
  $("who-label").textContent = name === "signin" ? "Email or username" : name === "setup" ? "Email or username" : "Email";
  $("password-label").textContent = name === "reset" ? "New password" : "Password"; $("rule").hidden = name === "signin";
  $("password").autocomplete = name === "signin" ? "current-password" : "new-password"; $("password").value = ""; hide();
  document.title = `${h} · SentinelAI`; if (!keep) (name === "reset" ? $("password") : name === "register" || name === "setup" ? $("full_name") : $("who")).focus();
}
function done(title, text) { form.hidden = true; $("done").hidden = false; $("done-title").textContent = title; $("done-text").textContent = text; $("done-title").focus(); mood("cheer", 2.2); }
function hide() { $("password").type = "password"; $("reveal").textContent = "Show"; $("reveal").setAttribute("aria-pressed", "false"); }
for (const b of document.querySelectorAll("[data-go]")) b.addEventListener("click", () => show(b.dataset.go));
$("reveal").addEventListener("click", () => { const input = $("password"), was = input.type === "password"; input.type = was ? "text" : "password"; $("reveal").textContent = was ? "Hide" : "Show"; $("reveal").setAttribute("aria-pressed", String(was)); input.focus(); act(); });
function busy(on) { go.disabled = on; form.classList.toggle("busy", on); }
function fail(text) { problem.textContent = text; mood("confused", 2.4); if (!calm) { form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); } }
function pause(seconds) {
  go.disabled = true; const tick = () => { if (seconds <= 0) { clearInterval(timer); go.disabled = false; $("go-text").textContent = VIEWS[view][2]; problem.textContent = ""; } else $("go-text").textContent = `Try again in ${seconds--} s`; }, timer = setInterval(tick, 1000); tick();
}
async function send(path, body) {
  let answer; try { answer = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); } catch { throw new Error("SentinelAI is not answering. Is it still running?"); }
  const data = await answer.json().catch(() => ({}));
  if (!answer.ok) throw Object.assign(new Error(typeof data.detail === "string" ? data.detail : data.errors ? "Check what you entered." : "That did not work. Try again."), { retry: answer.status === 429 ? data.retry_after : 0 });
  return data;
}
form.addEventListener("submit", async (e) => {
  e.preventDefault(); if (go.disabled) return;
  const who = $("who").value.trim(), password = $("password").value, full_name = $("full_name").value.trim(), needs = (id) => !$(id).closest("[data-in]").hidden;
  if (needs("who") && !who) { problem.textContent = "Enter your email address."; $("who").focus(); return; }
  if (needs("password") && !password) { problem.textContent = "Enter your password."; $("password").focus(); return; }
  if (needs("password") && view !== "signin" && password.length < 12) { problem.textContent = `Use at least 12 characters. You have ${password.length}.`; $("password").focus(); return; }
  problem.textContent = ""; busy(true);
  try {
    if (view === "signin") {
      const [me] = await Promise.all([send("/api/auth/login", { username: who, password, remember: $("remember").checked }), wait(350)]);
      $("password").value = ""; document.activeElement.blur(); $("stage").classList.add("granted"); $("go-text").textContent = "Welcome"; form.classList.remove("busy"); mood("cheer", 9); team.forEach((r, i) => setTimeout(() => r.hop(), i * 110));
      await wait(calm ? 200 : 1350); $("stage").classList.add("leaving"); await wait(calm ? 0 : 430); location.replace(PLACES[next] || me.dashboard); return;
    }
    if (view === "register") { const r = await send("/api/auth/register", { email: who, password, full_name }); done(r.confirm ? "Check your email" : "Your account is ready", r.confirm ? `Open the link we sent to ${who}. Then sign in.` : "You can sign in now. You start as Viewer."); }
    if (view === "forgot") done("Next step", (await send("/api/auth/forgot", { email: who })).message);
    if (view === "reset") { await send("/api/auth/reset", { token, password, kind }); done("Password changed", "Sign in with your new password. Older sessions were signed out."); }
    if (view === "setup") { await send("/api/auth/setup", { token, username: who, password, full_name }); done("Administrator created", "Sign in to open the security console."); }
    busy(false);
  } catch (error) {
    busy(false); fail(error.message);
    if (error.retry) pause(error.retry); else if (needs("password")) { $("password").select(); }
  }
});
(async () => {
  let state = { ready: true, accounts: "local" }; show("signin", true);
  try { state = await (await fetch("/api/auth/state", { cache: "no-store" })).json(); } catch { problem.textContent = "SentinelAI is not answering. Is it still running?"; }
  accounts = state.accounts;
  if (fragment.get("setup") && !state.ready) { token = fragment.get("setup"); show("setup", true); }
  else if (fragment.get("reset")) { token = fragment.get("reset"); kind = "local"; show("reset", true); }
  else if (fragment.get("type") === "recovery" && fragment.get("access_token")) { token = fragment.get("access_token"); kind = "supabase"; show("reset", true); }
  else if (fragment.get("type") === "signup") done("Email confirmed", "Your account is ready. You can sign in now.");
  else if (fragment.get("error_description")) { show("signin", true); problem.textContent = fragment.get("error_description"); }
  else if (!state.ready) { show("signin", true); $("hint").textContent = "No administrator exists yet. Close SentinelAI and start it again with Start-SentinelAI.bat: it opens the page to create one."; }
  else show("signin", true);
})();
