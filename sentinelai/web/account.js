"use strict";
const $ = (id) => document.getElementById(id);
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) { if (v == null || v === false) continue; if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else if (k === "class") el.className = v; else el.setAttribute(k, v === true ? "" : v); }
  el.append(...kids.flat(Infinity).filter((k) => k != null && k !== false)); return el;
}
const ROLE = { administrator: "Administrator", analyst: "Security Analyst", viewer: "Viewer" };
const CAN = { administrator: "Full access: people, roles, monitoring, the firewall and the settings.", analyst: "Monitoring, investigation, demo, incident reviews and reports.", viewer: "You can look at everything on the dashboard, but not change anything." };
// "POST /api/capture/start -> 202" in words; the exact request stays in the table for anything unknown
const DID = [[/capture\/start/, "Started monitoring"], [/capture\/stop/, "Stopped monitoring"], [/capture\/device/, "Asked to watch another device"], [/capture\/helper/, "Opened the capture helper"], [/containment\/(act-\S+)\/undo/, "Undid block $1"], [/containment\/(act-\S+)\/approve/, "Approved action $1"], [/\/api\/reports/, "Requested a report"], [/rules\/reset/, "Reset the detection thresholds"], [/alerts\/(\S+)\/feedback/, "Gave feedback on $1"], [/sessions\/select/, "Changed the shown session"], [/demo\/reset/, "Rebuilt the demo data"]];
function did(detail) {
  const m = /^POST (\S+) \S+ (\d+)$/.exec(detail || ""); if (!m) return detail;
  const [test, words] = DID.find(([t]) => t.test(m[1])) || []; if (!words) return detail;
  return words.replace("$1", (test.exec(m[1]) || [])[1] || "") + (Number(m[2]) >= 400 ? " (refused)" : "");
}
const EVENT = { login: "Signed in", logout: "Signed out", login_failed: "Failed sign-in", login_blocked: "Sign-in paused", admin_created: "Administrator created", account_created: "Account created", password_reset: "Password reset", password_changed: "Password changed", reset_requested: "Reset requested", role_changed: "Role changed", account_activated: "Account activated", account_deactivated: "Account deactivated", action: "Action", not_permitted: "Not permitted", csrf_refused: "Request refused", first_administrator: "First administrator" };
const when = (v) => v == null ? "Never" : new Date(typeof v === "number" ? v * 1000 : v).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
let me = null, bot = null;
// inside the dashboard's frame a browser may refuse to change the whole page: then a link does it
const login = () => {
  const to = location.origin + "/login";
  try { top.location.href = to; } catch { document.querySelector("main, body").replaceChildren(h("h1", {}, "You are signed out"), h("p", {}, h("a", { href: to, target: "_top" }, "Go to the login page"))); }
};
async function api(path, options) {
  const r = await fetch(path, { cache: "no-store", credentials: "same-origin", ...options });
  if (r.status === 401) { login(); throw new Error("Signed out."); }
  const body = await r.json().catch(() => ({})); if (!r.ok) throw new Error(typeof body.detail === "string" ? body.detail : "That did not work. Check what you entered."); return body;
}
const post = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": me.csrf || "" }, body: JSON.stringify(body || {}) });
function say(text, bad) { $("message").textContent = text || ""; $("message").classList.toggle("bad", !!bad); if (text && bot) { bot.pose(bad ? "confused" : "done"); setTimeout(() => bot.pose("idle"), 2200); } }
async function run(action, text) { say(""); try { const r = await action(); if (text) say(text); return r === undefined ? true : r; } catch (error) { say(error.message, true); return null; } }
const field = (id, label, type, extra) => [h("label", { for: id }, label), h("input", { id, type, maxlength: 200, ...extra })];

const TABS = {
  Profile() {
    return [h("div", { class: "two" }, h("section", {}, h("h2", {}, "Your profile"), h("dl", {}, h("dt", {}, "Account"), h("dd", {}, me.username), h("dt", {}, "Kept in"), h("dd", {}, me.provider === "supabase" ? "Supabase" : "This computer"), h("dt", {}, "Signed in"), h("dd", {}, when(me.signed_in_at)), h("dt", {}, "Signs out"), h("dd", {}, me.remember ? `Remembered on this device until ${when(me.expires_at)}` : `After 2 hours without activity, at the latest ${when(me.expires_at)}`)),
      me.offline && h("p", { class: "note" }, "Supabase cannot be reached right now. Your last known role is used for up to 4 hours."),
      h("form", { onsubmit: async (e) => { e.preventDefault(); const r = await run(() => post("/api/auth/profile", { full_name: $("p-name").value }), "Name saved."); if (r) { me.full_name = r.full_name; greet(); } } }, field("p-name", "Name", "text", { value: me.full_name, autocomplete: "name" }), h("button", { class: "primary" }, "Save name"))),
      h("section", {}, h("h2", {}, "Change password"), h("p", { class: "note" }, "You will sign in again with the new password. All other sessions end."), h("form", { onsubmit: async (e) => { e.preventDefault(); if ($("p-new").value.length < 12) return say("Use at least 12 characters.", true); if (await run(() => post("/api/auth/password", { current: $("p-now").value, new: $("p-new").value }))) login(); } }, field("p-now", "Current password", "password", { autocomplete: "current-password", required: true }), field("p-new", "New password", "password", { autocomplete: "new-password", required: true }), h("button", { class: "primary" }, "Change password"))))];
  },
  async People() {
    const data = await api("/api/users");
    const change = async (u, body, text) => { await run(() => post(`/api/users/${encodeURIComponent(u.id)}`, body), text); open("People", true); };
    return [h("p", { class: "note" }, "New accounts start as Viewer. A change takes effect at the person's next click, for Supabase accounts within a minute."),
      data.supabase && data.provider !== "supabase" && h("p", { class: "note" }, "You are signed in with an account of this computer. Sign in with your Supabase account to manage the people there."),
      h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Person", "Role", "Status", "Last sign-in", ""].map((x) => h("th", {}, x)))), h("tbody", {}, data.items.map((u) => {
        const own = u.id === data.me;
        return h("tr", {}, h("td", {}, u.full_name || u.email, h("small", {}, `${u.full_name ? u.email + ", " : ""}${u.source}`)), h("td", {}, own ? `${ROLE[u.role]} (you)` : h("select", { "aria-label": `Role of ${u.email}`, onchange: (e) => change(u, { role: e.target.value }, `${u.email} is now ${ROLE[e.target.value]}.`) }, Object.entries(ROLE).reverse().map(([v, t]) => h("option", { value: v, selected: v === u.role }, t)))),
          h("td", {}, u.is_active ? "Active" : h("span", { class: "off" }, "Deactivated")), h("td", {}, when(u.last_seen_at)), h("td", {}, !own && h("div", { class: "row" }, h("button", { type: "button", class: u.is_active ? "danger" : "", onclick: () => change(u, { is_active: !u.is_active }, `${u.email} was ${u.is_active ? "deactivated and signed out" : "activated"}.`) }, u.is_active ? "Deactivate" : "Activate"),
            u.id.startsWith("local:") && h("button", { type: "button", onclick: async () => { const r = await run(() => post(`/api/users/${encodeURIComponent(u.id)}/reset-link`)); if (r) { $("link").hidden = false; $("link").replaceChildren(h("h2", {}, "Reset link"), h("p", { class: "note" }, `Give this to ${u.email}. It works once, for ${r.minutes} minutes, on this computer.`), h("code", {}, r.link)); } } }, "Reset password"))));
      })))), h("section", { id: "link", hidden: true })];
  },
  async "Audit history"() {
    const { items } = await api("/api/auth/audit?limit=300");
    return [h("p", { class: "note" }, "Sign-ins and everything that was changed, newest first."), h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Event", "Account", "Detail"].map((x) => h("th", {}, x)))), h("tbody", {}, items.map((i) => h("tr", {}, h("td", {}, when(i.at)), h("td", {}, EVENT[i.event] || i.event), h("td", {}, i.username), h("td", {}, did(i.detail)))))))];
  },
  async "Cloud accounts"() {
    const c = await api("/api/accounts/supabase"), here = location.origin + "/login";
    const steps = (list) => h("ul", { class: "checks" }, list.map((x) => h("li", { class: x.ok ? "" : "no" }, x.text)));
    const links = h("div", { class: "links" }, Object.entries(c.links).map(([t, u]) => h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, t)), c.configured && h("a", { href: here, target: "_top" }, "Application sign-in page"));
    const out = h("div"), url = h("input", { id: "s-url", type: "url", value: c.url || "", placeholder: "https://abcdefgh.supabase.co", autocomplete: "off" }), key = h("input", { id: "s-key", type: "text", placeholder: c.configured ? "Enter it again to change or check" : "sb_publishable_...", autocomplete: "off" });
    const copy = h("button", { type: "button", onclick: async () => { try { await navigator.clipboard.writeText(c.sql); say("SQL copied. Paste it in the SQL Editor and press Run."); } catch { const b = URL.createObjectURL(new Blob([c.sql], { type: "text/plain" })); h("a", { href: b, download: "sentinelai_accounts.sql" }).click(); say("SQL downloaded. Open it, copy everything and run it in the SQL Editor."); } } }, "Copy the SQL");
    return [h("p", { class: "note" }, c.configured ? `Connected to ${c.url}. New people register and sign in with Supabase.` : "Accounts are kept on this computer at the moment, and everything works. Connect Supabase to keep them in your own cloud database, with password reset by email."), c.configured && [h("h2", {}, "Your links"), links],
      h("div", { class: "two" }, h("section", {}, h("h2", {}, "Set up once"), h("ol", { class: "steps" }, h("li", {}, "Create a free project at ", h("a", { href: "https://supabase.com/dashboard/new", target: "_blank", rel: "noopener noreferrer" }, "supabase.com/dashboard/new"), "."), h("li", {}, "In the project open SQL Editor, paste this and press Run. ", copy),
        h("li", {}, "Authentication, URL Configuration: set Site URL and add as Redirect URL ", h("code", {}, here), "."), h("li", {}, "Project Settings, API Keys: copy the Publishable key. Never the secret key."), h("li", {}, "Enter both values here, check and save."), h("li", {}, "Sign out, create your account, then run this in the SQL Editor to become its administrator: ", h("code", {}, "select private.make_first_administrator('you@example.com');")))),
      h("section", {}, h("h2", {}, "Connection"), c.from_env ? h("p", { class: "note" }, "The values come from the .env file of this project. Change them there.") : h("form", { onsubmit: async (e) => { e.preventDefault(); const r = await run(() => post("/api/accounts/supabase", { url: url.value, key: key.value }), "Saved. The sign-in page uses Supabase now."); if (r) { await open("Cloud accounts", true); $("view").querySelector("form").after(steps(r.steps)); } } }, h("label", { for: "s-url" }, "Project URL"), url, h("label", { for: "s-key" }, "Publishable key"), key,
        h("div", { class: "row" }, h("button", { type: "button", onclick: async () => { const r = await run(() => post("/api/accounts/supabase/check", { url: url.value, key: key.value })); if (r) out.replaceChildren(steps(r.steps)); } }, "Check"), h("button", { class: "primary" }, "Save"), c.configured && h("button", { type: "button", class: "danger", onclick: async () => { if (await run(() => post("/api/accounts/supabase/disconnect"), "Disconnected. Nothing was deleted in Supabase.")) open("Cloud accounts", true); } }, "Disconnect"))), out))];
  },
};
async function open(name, keepMessage) {
  if (!keepMessage) say(""); for (const b of $("tabs").children) b.setAttribute("aria-selected", String(b.textContent === name));
  try { const parts = await TABS[name](); $("view").replaceChildren(...parts.flat(Infinity).filter(Boolean)); } catch (error) { say(error.message, true); }
}
function greet() { $("hello").textContent = me.full_name || me.username; $("role").textContent = `${ROLE[me.role]}. ${CAN[me.role]}`; }
if (window !== top) $("signout").hidden = true;               // the sidebar has the button there
$("signout").addEventListener("click", async () => { await run(() => post("/api/auth/logout")); login(); });
(async () => {
  me = await api("/api/auth/session"); bot = new Robot("response", { head: true }); $("bot").append(bot.el); addEventListener("pointermove", (e) => bot.lookAt(e.clientX, e.clientY)); greet();
  const names = me.role === "administrator" ? Object.keys(TABS) : ["Profile"];
  $("tabs").append(...names.map((n) => h("button", { type: "button", role: "tab", onclick: () => open(n) }, n))); open(names[0]);
})();
