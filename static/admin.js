/* APEX PANEL — admin control room */
"use strict";

let state = { keys: {}, switches: {}, settings: {}, files: [] };
let resellers = [], plans = [], apiKeys = [], apiScopes = [];

/* ------------------------------------------------------------- boot / auth */
function showApp(on) {
  $("#loginView").classList.toggle("hidden", on);
  $("#appView").classList.toggle("hidden", !on);
  if (!on) {
    const d = $("#dlg");
    if (d && d.open) d.close();
    document.title = "APEX PANEL · Admin";
  }
}
onSignedOut = () => showApp(false);

const cleanKey = s => String(s || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
const cleanDev = s => String(s || "").split(",").map(x => x.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "")).filter(Boolean).join(",");

$("#loginForm").onsubmit = async e => {
  e.preventDefault();
  const key = $("#adminKey").value, btn = $("#loginBtn");
  if (!key) return say($("#loginErr"), "Enter your admin key.", false);
  busy(btn, true, "Verifying…");
  try {
    await api("/api/login", { method: "POST", body: { admin_key: key } });
    $("#adminKey").value = "";
    $("#loginErr").textContent = "";
    await loadState();
    showApp(true);
    toast("Welcome back. Panel unlocked.");
    checkHealth();
  } catch (err) { say($("#loginErr"), err.message, false); }
  finally { busy(btn, false); }
};
$("#toggleKey").onclick = () => {
  const input = $("#adminKey"), show = input.type === "password";
  input.type = show ? "text" : "password";
  $("#toggleKey").innerHTML = icon(show ? "eyeOff" : "eye");
  $("#toggleKey").setAttribute("aria-label", show ? "Hide admin key" : "Show admin key");
};
$$(".logout").forEach(b => b.onclick = async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (_) {}
  showApp(false);
  toast("Signed out.");
});

/* ------------------------------------------------------------------- data */
async function loadState() {
  const [s, r, ak] = await Promise.all([api("/api/admin/state"), api("/api/admin/resellers"), api("/api/admin/api-keys")]);
  state = s;
  resellers = r.resellers || [];
  plans = r.plans || [];
  apiKeys = ak.apiKeys || [];
  apiScopes = ak.availableScopes || [];
  renderEverything();
}
async function reload(parts) {
  const [s, r] = await Promise.all([api("/api/admin/state"), api("/api/admin/resellers")]);
  state = s; resellers = r.resellers || [];
  renderKeys(); renderResellers(); renderOverview(); syncCounts();
  if (parts === "plans") { plans = r.plans || []; renderPlans(); }
  if (parts === "switches") renderSwitches();
  if (parts === "memory") renderMemorySwitches();
  if (parts === "location") renderLocationSwitches();
  if (parts === "holo") renderHoloSwitches();
  if (parts === "files") renderFiles();
  if (parts === "api") { const ak = await api("/api/admin/api-keys"); apiKeys = ak.apiKeys || []; renderApiKeys(); syncCounts(); }
}
function renderEverything() {
  renderOverview();
  renderKeys();
  renderResellers();
  renderPlans();
  renderSwitches();
  renderMemorySwitches();
  renderLocationSwitches();
  renderHoloSwitches();
  fillSettings();
  fillUi();
  renderFiles();
  renderApiKeys();
  syncCounts();
}
function renderEverything() {
  renderOverview();
  renderKeys();
  renderResellers();
  renderPlans();
  renderSwitches();
  fillSettings();
  fillUi();
  renderFiles();
  renderApiKeys();
  syncCounts();
}

function syncCounts() {
  const set = (id, n) => { const el = $(id); if (el) el.textContent = n; };
  set("#navKeyCount", Object.keys(state.keys || {}).length);
  set("#navResCount", resellers.length);
  set("#navSwCount", Object.keys(state.switches || {}).length);
  const sw = state.switches || {};
  set("#navMemCount", Object.keys(sw).filter(id => String(sw[id].category || "").toLowerCase() === "memory").length);
  set("#navLocCount", Object.keys(sw).filter(id => String(sw[id].category || "").toLowerCase() === "location").length);
  set("#navHolCount", Object.keys(sw).filter(id => String(sw[id].category || "").toLowerCase() === "holo").length);
  set("#navFileCount", (state.files || []).length);
  set("#navApiCount", apiKeys.length);
}

async function checkHealth() {
  const pill = $("#serverPill"), txt = $("#serverPillText");
  const chip = $("#ovServerChip"), sub = $("#ovServerSub");
  if (!pill) return;
  pill.className = "status-pill checking"; if (txt) txt.textContent = "Checking…";
  if (chip) { chip.className = "chip"; chip.textContent = "…"; }
  if (sub) sub.textContent = "Checking /health…";
  try {
    const r = await fetch("/health", { cache: "no-store" });
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error("down");
    pill.className = "status-pill"; if (txt) txt.textContent = "Server online";
    if (chip) { chip.className = "chip on"; chip.textContent = "Online"; }
    if (sub) sub.textContent = "Responding normally";
  } catch (_) {
    pill.className = "status-pill off"; if (txt) txt.textContent = "Server offline";
    if (chip) { chip.className = "chip off"; chip.textContent = "Offline"; }
    if (sub) sub.textContent = "No response from /health";
  }
}
$("#refreshBtn").onclick = async () => {
  const btn = $("#refreshBtn");
  busy(btn, true);
  try { await loadState(); await checkHealth(); toast("Panel data refreshed."); }
  catch (err) { toast(err.message, false); }
  finally { busy(btn, false); }
};

/* --------------------------------------------------------------- overview */
function renderOverview() {
  const keys = Object.values(state.keys || {});
  const total = keys.length;
  const active = keys.filter(k => keyStatus(k)[2] === "active").length;
  const expired = keys.filter(k => keyStatus(k)[2] === "expired").length;
  const disabled = total - active - expired;
  const paid = keys.filter(k => k.tier === "paid").length;
  const credits = sum(resellers, r => r.credits);
  const switches = Object.values(state.switches || {});
  const files = state.files || [];
  const settings = state.settings || {};
  const update = settings.update || {};
  const remote = settings.remote || {};

  const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
  set("#ovKeysTotal", total);
  set("#ovKeysActive", active);
  set("#ovPaid", paid);
  set("#ovPaidPct", total ? Math.round(paid / total * 100) + "%" : "0%");
  set("#ovResellers", resellers.length);
  set("#ovResellersActive", resellers.filter(r => r.active).length);
  set("#ovCredits", credits.toLocaleString());
  set("#ovSwitches", switches.length);
  set("#ovSwitchesPaid", switches.filter(s => String(s.requiredTier || "").toLowerCase() === "paid").length);
  set("#ovFiles", files.length);
  set("#ovFilesSize", (sum(files, f => f.size) / 1048576).toFixed(1) + " MB stored");
  set("#ovApi", apiKeys.length);
  set("#ovApiActive", apiKeys.filter(k => k.active).length);
  const maintenance = settings.maintenance || {};
  set("#ovUpdate", maintenance.enabled ? "Maintenance" : (update.enabled ? "Live" : "Off"));
  set("#ovUpdateSub", maintenance.enabled ? "maintenance mode active" : (update.enabled ? `v${update.versionName || update.versionCode || "—"} · code ${update.versionCode ?? 0}` : "no update pushed"));

  const donut = $("#ovDonut");
  if (donut) {
    donut.style.setProperty("--on", total ? (active / total * 100).toFixed(1) : 0);
    donut.style.setProperty("--exp", total ? (expired / total * 100).toFixed(1) : 0);
    donut.style.setProperty("--off", total ? (disabled / total * 100).toFixed(1) : 0);
  }
  set("#ovDonutTotal", total);
  set("#ovDonutOn", active);
  set("#ovDonutExp", expired);
  set("#ovDonutOff", disabled);

  const recent = Object.keys(state.keys || {})
    .sort((a, b) => (state.keys[b].createdAt || 0) - (state.keys[a].createdAt || 0))
    .slice(0, 6);
  $("#ovRecent").innerHTML = recent.length ? recent.map(k => {
    const d = state.keys[k], [status, cls] = keyStatus(d);
    return `<div class="recent-row" data-open-key="${esc(k)}" role="button" tabindex="0">
      <span class="chip ${d.tier === "paid" ? "paid" : "free"}">${d.tier === "paid" ? "Paid" : "Free"}</span>
      <span class="rr-key">${esc(k)}</span>
      <span class="rr-side"><span class="chip ${cls}">${status}</span>${icon("chevronRight", "sm")}</span>
    </div>`;
  }).join("") : `<div class="empty" style="padding:22px 14px"><span class="empty-ico">${icon("key")}</span><b>No keys yet</b><span>Generate your first license to see it here.</span></div>`;

  const row = (ico, title, sub, chip, cls = "on") => `<div class="health-row">
    <span class="h-ico">${icon(ico)}</span>
    <div><b>${esc(title)}</b><small>${esc(sub)}</small></div>
    <span class="chip ${cls}">${esc(chip)}</span>
  </div>`;
  const liveRows = [
    row("layout", "floating.lua", remote.floating ? `${remote.floating.name || "floating.lua"} · ${(remote.floating.size / 1024).toFixed(1)} KB` : "Using the copy bundled in the APK", remote.floating ? "Custom" : "Bundled", remote.floating ? "on" : ""),
    row("code", "main.lua", remote.main ? `${remote.main.name || "main.lua"} · ${(remote.main.size / 1024).toFixed(1)} KB` : "Using the bundled app source", remote.main ? "Staged" : "Bundled", remote.main ? "on" : ""),
    row("palette", "Brand", settings.brand?.name ? settings.brand.name : "Default APEX identity", settings.brand?.name ? "Custom" : "Default", settings.brand?.name ? "on" : ""),
    row("rocket", "Update prompt", update.enabled ? `${update.title || "Update"} · version ${update.versionName || update.versionCode || "—"}` : "No update dialog is being shown", update.enabled ? "Live" : "Off", update.enabled ? "on" : "")
  ];
  const liveEl = $("#ovLiveCode");
  if (liveEl) liveEl.innerHTML = liveRows.join("");
}
$("#ovRecent").addEventListener("click", e => {
  const row = e.target.closest("[data-open-key]");
  if (!row) return;
  const k = row.dataset.openKey;
  filters["#kSummary"] = "all";
  $("#kSearch").value = k;
  activate("keys");
  renderKeys();
  setTimeout(() => $("#kSearch").focus(), 260);
});

/* ------------------------------------------------------------------- keys */
function actionBtn(act, label, ico, kind = "ghost") {
  return `<button class="btn sm ${kind}" data-act="${act}" title="${esc(label)}" aria-label="${esc(label)}">${icon(ico, "sm")}<span class="hide-xs">${esc(label)}</span></button>`;
}
function renderKeys() {
  const all = state.keys || {}, ids = filterKeys(all, "#kSummary", "#kSearch");
  const names = Object.fromEntries(resellers.map(r => [r.id, r.username]));
  $("#kShown").textContent = `${ids.length} shown`;
  $("#kList").innerHTML = ids.map(k => {
    const d = all[k];
    const actions = [
      actionBtn("copy", "Copy", "copy"),
      d.unlimited === false ? actionBtn("reset-device", "Reset", "reset") : "",
      actionBtn("edit", "Edit", "edit"),
      actionBtn("toggle", d.active ? "Disable" : "Enable", "power", d.active ? "ghost" : "success"),
      actionBtn("del", "Delete", "trash", "danger")
    ].join("");
    return ticket(k, d, actions, d.resellerId ? "Reseller: " + (names[d.resellerId] || "deleted account") : "");
  }).join("") || emptyBox(Object.keys(all).length ? "No keys match" : "No keys yet", Object.keys(all).length ? "Try a different filter or search term." : "Generate your first license above — it appears here instantly.", "key");
}
bindFilters("#kSummary", renderKeys);
$("#kSearch").oninput = renderKeys;

$("#keysJump").onclick = () => { $("#genCard").scrollIntoView({ behavior: "smooth", block: "center" }); setTimeout(() => $("#kPrefix").focus(), 300); };

function updateKeyPreview() {
  const prefix = cleanKey($("#kPrefix").value) || "NDX";
  const custom = cleanKey($("#kCustom").value);
  const count = Math.max(1, Math.min(100, parseInt($("#kCount").value) || 1));
  const days = Math.max(0, parseFloat($("#kDays").value) || 0);
  const tier = $("#kTier").value;
  const unlimited = $("#kUnl").checked;
  const device = cleanDev($("#kDev").value);
  $("#kPreview").textContent = custom || `${prefix}-????-????`;
  const tierChip = $("#kPrevTier");
  tierChip.textContent = tier === "paid" ? "Paid" : "Free";
  tierChip.className = "chip " + (tier === "paid" ? "paid" : "free");
  const devChip = $("#kPrevDevice");
  devChip.textContent = unlimited ? "Any device" : (device ? "Device locked" : "Needs a device");
  devChip.className = "chip " + (unlimited ? "" : (device ? "accent" : "exp"));
  $("#kSumCount").textContent = `${count} key${count > 1 ? "s" : ""}`;
  $("#kSumDays").textContent = days > 0 ? `${days} day${days === 1 ? "" : "s"}` : "Never expires";
  $("#kSumExpiry").textContent = days > 0 ? fmtDay(Date.now() + days * 86400000) : "Lifetime";
  $("#kSumDev").textContent = unlimited ? "Any device" : (device || "Not set");
  $("#kUnlRow").classList.toggle("on", unlimited);
  $("#kDev").disabled = unlimited;
}
["#kPrefix", "#kCount", "#kDays", "#kTier", "#kCustom", "#kDev"].forEach(s => {
  const el = $(s);
  if (el) { el.addEventListener("input", updateKeyPreview); el.addEventListener("change", updateKeyPreview); }
});
$("#kUnl").addEventListener("change", updateKeyPreview);
updateKeyPreview();

$("#kGen").onclick = async () => {
  const msg = $("#kMsg");
  const prefix = cleanKey($("#kPrefix").value) || "NDX";
  const count = Math.max(1, Math.min(100, parseInt($("#kCount").value) || 1));
  const days = Math.max(0, parseFloat($("#kDays").value) || 0);
  const custom = cleanKey($("#kCustom").value);
  const unlimited = $("#kUnl").checked;
  const deviceId = cleanDev($("#kDev").value);
  if (custom && count !== 1) return say(msg, "A custom key needs the quantity set to 1.", false);
  if (!unlimited && !deviceId) return say(msg, "Enter a device ID, or enable “Works on any device”.", false);
  const btn = $("#kGen");
  busy(btn, true, "Generating…");
  try {
    const r = await api("/api/keys/generate", { method: "POST", body: { prefix, count, days, tier: $("#kTier").value, note: $("#kNote").value.trim(), custom, unlimited, deviceId } });
    $("#kOutText").value = r.keys.join("\n");
    $("#kOut").classList.remove("hidden");
    say(msg, `${r.keys.length} key${r.keys.length > 1 ? "s" : ""} generated and saved.`);
    toast(`${r.keys.length} license${r.keys.length > 1 ? "s" : ""} created.`);
    await reload();
    updateKeyPreview();
  } catch (e) { say(msg, e.message, false); }
  finally { busy(btn, false); }
};
$("#kCopyAll").onclick = () => copyText($("#kOutText").value, "All keys copied");

$("#kList").addEventListener("click", async e => {
  const b = e.target.closest("[data-act]"); if (!b) return;
  const card = b.closest("[data-key]"); if (!card) return;
  const k = card.dataset.key, d = state.keys[k], url = "/api/keys/" + encodeURIComponent(k), act = b.dataset.act;
  if (act === "copy") return copyText(k, "License key copied");
  if (act === "reset-device") return ask({
    title: "Reset device binding?", icon: "reset", text: k + " will be unbound. The next device that verifies this key becomes its new device.", action: "Reset device", danger: true,
    submit: async () => { await api(url, { method: "PATCH", body: { resetDevice: true } }); toast("Device binding reset"); await reload(); }
  });
  if (act === "toggle") {
    try { await api(url, { method: "PATCH", body: { active: !d.active } }); toast(d.active ? "License disabled" : "License enabled"); await reload(); }
    catch (err) { toast(err.message, false); }
    return;
  }
  if (act === "del") return ask({
    title: "Delete this license?", icon: "trash", text: k + " will stop working immediately. This cannot be undone.", action: "Delete key", danger: true,
    submit: async () => { await api(url, { method: "DELETE" }); toast("License deleted"); await reload(); }
  });
  const daysLeft = d.expiresAt ? Math.max(0, Math.ceil((d.expiresAt - Date.now()) / 86400000)) : 0;
  ask({
    title: "Edit license", icon: "edit", text: k,
    fields: [
      { name: "note", label: "Note", value: d.note || "", placeholder: "Customer or order" },
      { name: "days", label: "Reset validity from today", type: "number", value: "", hint: `Leave empty to keep the current expiry${d.expiresAt ? ` (about ${daysLeft} days left)` : " (never)"}. 0 = never expires.` },
      { name: "deviceId", label: "Device IDs", value: d.unlimited === false ? d.deviceId : "", placeholder: "a1b2…, c3d4…", hint: "Leave empty to allow any device." }
    ],
    action: "Save changes",
    submit: async v => {
      const body = { note: v.note, deviceId: cleanDev(v.deviceId), unlimited: !cleanDev(v.deviceId) };
      if (v.days !== "") {
        if (!(Number(v.days) >= 0)) throw new Error("Days must be 0 or more.");
        body.days = Number(v.days);
      }
      await api(url, { method: "PATCH", body });
      toast("License saved");
      await reload();
    }
  });
});

/* -------------------------------------------------------------- resellers */
const resellerLink = location.origin + "/reseller/login";
$("#rLink").textContent = resellerLink;
$("#rLink").href = resellerLink;
$("#rCopyLink").onclick = () => copyText(resellerLink, "Reseller login link copied");

function renderResellers() {
  $("#rCount").textContent = resellers.length;
  $("#rList").innerHTML = resellers.map(r => `<div class="person" data-id="${esc(r.id)}">
    <div class="person-top">
      <span class="avatar">${esc(initials(r.username))}</span>
      <div class="p-id">
        <h4>${esc(r.username)}</h4>
        <small>${r.allowUnlimited ? "Any-device keys allowed" : "Device-locked keys only"}</small>
      </div>
      <span class="chip ${r.active ? "on" : "off"}">${r.active ? "Active" : "Disabled"}</span>
    </div>
    <div class="person-stats">
      <div><b>${r.keyCount}</b><span>Keys</span></div>
      <div><b>${r.allowUnlimited ? "Open" : "Locked"}</b><span>Devices</span></div>
      <div><b>${r.createdAt ? fmtDay(r.createdAt) : "—"}</b><span>Joined</span></div>
    </div>
    <div class="btn-row between" style="margin-top:12px">
      <span class="credit" title="Credit balance">${r.credits.toLocaleString()}<small>credits</small></span>
      <div class="btn-row">
        <button class="icon-btn sm" data-act="credit" title="Add credits" aria-label="Add credits">${icon("card", "sm")}</button>
        <button class="icon-btn sm" data-act="history" title="Credit history" aria-label="Credit history">${icon("history", "sm")}</button>
        <button class="icon-btn sm" data-act="password" title="Set a new password" aria-label="Set a new password">${icon("lock", "sm")}</button>
        <button class="icon-btn sm" data-act="unlimited" title="${r.allowUnlimited ? "Block" : "Allow"} any-device keys" aria-label="Toggle any-device keys">${icon("cpu", "sm")}</button>
        <button class="icon-btn sm ${r.active ? "danger" : "ok"}" data-act="toggle" title="${r.active ? "Disable" : "Enable"} account" aria-label="Toggle account">${icon("power", "sm")}</button>
        <button class="icon-btn sm danger" data-act="del" title="Delete reseller" aria-label="Delete reseller">${icon("trash", "sm")}</button>
      </div>
    </div>
  </div>`).join("")
    || `<div class="empty" style="grid-column:1/-1">${icon("users")}<b>No resellers yet</b><span>Add one above, then send the login link and password.</span></div>`;
}

$("#rForm").onsubmit = async e => {
  e.preventDefault();
  const btn = $("#rAdd");
  busy(btn, true, "Adding…");
  try {
    const username = $("#rUser").value.trim();
    await api("/api/admin/resellers", { method: "POST", body: { username, password: $("#rPass").value, credits: $("#rCredits").value || 0, allowUnlimited: $("#rUnl").checked } });
    say($("#rMsg"), `Added ${username.toLowerCase()}. Send them the login link and password.`);
    $("#rUser").value = ""; $("#rPass").value = "";
    toast("Reseller account created.");
    await reload();
  } catch (err) { say($("#rMsg"), err.message, false); }
  finally { busy(btn, false); }
};

$("#rList").addEventListener("click", async e => {
  const b = e.target.closest("[data-act]"); if (!b) return;
  const r = resellers.find(x => x.id === b.closest("[data-id]").dataset.id);
  if (!r) return;
  const url = "/api/admin/resellers/" + r.id;
  const patch = async (body, done) => { await api(url, { method: "PATCH", body }); toast(done); await reload(); };
  const act = b.dataset.act;
  try {
    if (act === "credit") return ask({
      title: "Add credits to " + r.username, icon: "card", text: `Current balance: ${r.credits} credits`, action: "Update balance",
      fields: [{ name: "n", label: "Credits to add", type: "number", placeholder: "100", hint: "Use a minus number to take credits back." }],
      submit: v => patch({ addCredits: v.n }, "Balance updated")
    });
    if (act === "password") return ask({
      title: "New password for " + r.username, icon: "lock", text: "They will be logged out everywhere.", action: "Set password",
      fields: [{ name: "password", label: "New password (8 or more characters)", type: "password" }],
      submit: v => patch({ password: v.password }, "Password changed")
    });
    if (act === "unlimited") return patch({ allowUnlimited: !r.allowUnlimited }, "Permission updated");
    if (act === "toggle") return patch({ active: !r.active }, r.active ? "Reseller disabled" : "Reseller enabled");
    if (act === "del") return ask({
      title: "Delete " + r.username + "?", icon: "trash", text: `The account, its ${r.credits} credits and credit history are removed. This cannot be undone.`, action: "Delete reseller", danger: true,
      fields: [{ name: "keys", label: `Also disable their ${r.keyCount} key(s)`, type: "checkbox" }],
      submit: async v => { await api(url + (v.keys ? "?disable_keys=1" : ""), { method: "DELETE" }); toast("Reseller deleted"); await reload(); }
    });
    if (act === "history") {
      const { ledger } = await api(url + "/ledger"), d = $("#dlg");
      d.innerHTML = `<form class="dlg-form" method="dialog">
        <header><span class="dlg-ico">${icon("history", "sm")}</span><div><h2>${esc(r.username)}: credit history</h2><p>Latest 100 movements</p></div><button class="icon-btn sm" data-cancel aria-label="Close">${icon("x", "sm")}</button></header>
        <div style="max-height:55vh;overflow:auto">${ledgerList(ledger)}</div>
        <div class="dlg-actions"><button class="btn ghost" data-cancel>Close</button></div>
      </form>`;
      d.querySelectorAll("[data-cancel]").forEach(x => x.onclick = () => d.close());
      d.showModal();
    }
  } catch (err) { toast(err.message, false); }
});

function planRow(p = { days: "", free: "", paid: "" }) {
  return `<div class="plan-row">${["days", "free", "paid"].map(f => `<input type="number" min="0" data-p="${f}" value="${esc(p[f])}" aria-label="${f}" placeholder="${f === "days" ? "Days" : "Credits"}">`).join("")}<button class="icon-btn sm danger" data-drop aria-label="Remove plan">${icon("x", "sm")}</button></div>`;
}
function renderPlans() {
  $("#pList").innerHTML = plans.map(planRow).join("") || `<div class="empty" style="padding:22px">${icon("card")}<b>No plans yet</b><span>Add a plan so resellers can create keys.</span></div>`;
}
$("#pAdd").onclick = () => {
  const empty = $("#pList .empty");
  if (empty) empty.remove();
  $("#pList").insertAdjacentHTML("beforeend", planRow());
};
$("#pList").addEventListener("click", e => {
  const b = e.target.closest("[data-drop]");
  if (b) b.parentElement.remove();
});
$("#pSave").onclick = async () => {
  const msg = $("#pMsg"), btn = $("#pSave");
  const list = $$("#pList .plan-row").map(row => Object.fromEntries([...row.querySelectorAll("[data-p]")].map(i => [i.dataset.p, i.value])));
  busy(btn, true, "Saving…");
  try { await api("/api/admin/reseller-plans", { method: "PUT", body: { plans: list } }); await reload("plans"); say(msg, "Prices saved."); toast("Reseller prices updated."); }
  catch (err) { say(msg, err.message, false); }
  finally { busy(btn, false); }
};

/* --------------------------------------------------------------- switches */
function switchTier(s) { return (String(s.requiredTier || "").toLowerCase() === "paid" || String(s.access || "").toLowerCase().includes("paid only")) ? "paid" : "free"; }
const SWITCH_CATS = [["memory", "Memory"], ["location", "Location"], ["holo", "Hologram"], ["", "General"]];
const SWITCH_ACTIONS = [["", "File install (default)"], ["mempatch", "mempatch — live memory patch"], ["locholo", "locholo — pdcache location hash"], ["holo", "holo — pdcache hologram hash"]];
const SWITCH_SECTION_DESC = {
  memory: "Built-in live memory patches · execution code: mempatch",
  location: "Location pdcache hash switches · execution code: locholo",
  holo: "Legacy hologram hash switches · execution code: holo"
};
const SWITCH_FIELDS = [
  ["label", "Label", "HIGH DAMAGE", 1], ["subtitle", "Subtitle", "Sniper Scope Lock", 1],
  ["url", "ON file URL", "https://…", 1], ["offUrl", "OFF file URL", "https://…", 1],
  ["offPath", "OFF destination path", "blank = same", 1], ["path", "Path", "/storage/emulated/0/…", 1],
  ["paidPath", "Paid-key path", "optional", 1], ["replaceName", "Replace name", "config.json", 2],
  ["pkg", "Game package", "com.dts.freefiremax", 1], ["holoOld", "Original hash (holoOld)", "legacy pdcache hash", 1]
];
function switchCatLabel(c) { return (SWITCH_CATS.find(x => x[0] === String(c || "").toLowerCase()) || [c, String(c || "General")])[1]; }
function openSwitch(id) {
  const el = $$("#sList details").find(d => d.dataset.id === id);
  if (el) el.open = true;
}
function renderSwitchCard(id, s) {
  const cat = String(s.category || "").toLowerCase(), act = String(s.action || "").toLowerCase();
  const catOpts = SWITCH_CATS.some(x => x[0] === cat) ? SWITCH_CATS : [...SWITCH_CATS, [cat, cat]];
  const actOpts = SWITCH_ACTIONS.some(x => x[0] === act) ? SWITCH_ACTIONS : [...SWITCH_ACTIONS, [act, act]];
  return `<details class="acc" data-id="${esc(id)}">
    <summary>
      <svg class="i a-chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"/></svg>
      <span class="a-title"><b>${esc(s.label || id)}</b><small>${esc(id)}</small></span>
      <span class="a-badges">
        <span class="chip mono">${esc(s.action || "file")}</span>
        <span class="chip ${switchTier(s) === "paid" ? "paid" : "free"}">${switchTier(s) === "paid" ? "Paid only" : "Free + paid"}</span>
        <span class="chip ${s.enabled !== false ? "on" : "off"}">${s.enabled !== false ? "Visible" : "Hidden"}</span>
      </span>
    </summary>
    <div class="acc-body">
      <div class="form-grid">
        <label class="switch span-2" style="margin-bottom:2px">
          <input type="checkbox" data-f="enabled" ${s.enabled !== false ? "checked" : ""}>
          <span class="track"></span>
          <span class="sw-text"><b>Visible in the app</b><small>Hidden switches stay saved but do not appear to users.</small></span>
        </label>
        <div class="field"><label class="field-label">Access</label>
          <select data-f="requiredTier"><option value="free" ${switchTier(s) !== "paid" ? "selected" : ""}>Free + paid keys</option><option value="paid" ${switchTier(s) === "paid" ? "selected" : ""}>Paid keys only</option></select>
        </div>
        <div class="field"><label class="field-label">App tab</label>
          <select data-f="tab"><option value="FFMAX" ${(s.tab || "FFMAX") !== "FFI" ? "selected" : ""}>FFMAX</option><option value="FFI" ${s.tab === "FFI" ? "selected" : ""}>FFI</option></select>
        </div>
        <div class="field"><label class="field-label">Section / category</label>
          <select data-f="category">${catOpts.map(([v, n]) => `<option value="${esc(v)}" ${v === cat ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>
        </div>
        <div class="field"><label class="field-label">Execution code (action)</label>
          <select data-f="action">${actOpts.map(([v, n]) => `<option value="${esc(v)}" ${v === act ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>
        </div>
        ${SWITCH_FIELDS.map(([k, n, p, sp]) => `<div class="field ${sp === 2 ? "span-2" : ""}"><label class="field-label">${n}</label><input data-f="${k}" value="${esc(s[k] || "")}" placeholder="${esc(p)}" spellcheck="false"></div>`).join("")}
      </div>
      <div class="btn-row">
        <button class="btn primary" data-save>Save switch</button>
        <button class="btn danger" data-remove>Delete</button>
      </div>
    </div>
  </details>`;
}
function renderSwitches() {
  const sw = state.switches || {}, ids = Object.keys(sw);
  $("#sCount").textContent = ids.length;
  if (!ids.length) {
    $("#sList").innerHTML = emptyBox("No switches yet", "Add a switch to make it available inside the app.", "sliders");
    return;
  }
  const groups = new Map();
  ids.forEach(id => {
    const cat = String((sw[id] || {}).category || "").toLowerCase();
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(id);
  });
  // Only show "General" category switches in the main list;
  // dedicated folders for Memory/Location/Hologram are rendered by their
  // own nav-panels below, so filter them out here.
  const generalIds = (ids || [])
    .map(id => String(id))
    .filter(id => {
      const cat = String((sw[id] || {}).category || "").toLowerCase();
      return cat !== "memory" && cat !== "location" && cat !== "holo";
    });
  const generalGroups = new Map();
  generalIds.forEach(id => {
    const cat = String((sw[id] || {}).category || "").toLowerCase();
    if (!generalGroups.has(cat)) generalGroups.set(cat, []);
    generalGroups.get(cat).push(id);
  });
  const generalKnown = SWITCH_CATS.map(x => x[0]);
  const generalKeys = [...generalKnown.filter(k => generalGroups.has(k)),
    ...[...generalGroups.keys()].filter(k => !generalKnown.includes(k)).sort()];
  const memoryIds   = (ids || []).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "memory");
  const locationIds = (ids || []).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "location");
  const holoIds     = (ids || []).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "holo");
  $("#sList").innerHTML = `
    <!-- General switches -->
    ${generalKeys.length
      ? `<div class="switch-section" data-section="general">
          <div class="section-title"><div><h3>General <span class="count">${generalKeys.length}</span></h3></div></div>
          ${generalKeys.map(cat =>
            renderSwitchSection(cat, generalGroups.get(cat) || [])
          ).join("")
        </div>`
      : ``}
    <!-- Memory folder -->
    ${memoryIds.length
      ? `<div class="switch-section" data-section="memory">
          <div class="section-title"><div><h3>Memory <span class="count">${memoryIds.length}</span></h3><p class="tiny faint" style="margin-top:3px">Built-in live memory patches · execution code: mempatch</p></div></div>
          ${memoryIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
        </div>`
      : ``}
    <!-- Location folder -->
    ${locationIds.length
      ? `<div class="switch-section" data-section="location">
          <div class="section-title"><div><h3>Location <span class="count">${locationIds.length}</span></h3><p class="tiny faint" style="margin-top:3px">Location pdcache hash switches · execution code: locholo</p></div></div>
          ${locationIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
        </div>`
      : ``}
    <!-- Hologram folder -->
    ${holoIds.length
      ? `<div class="switch-section" data-section="holo">
          <div class="section-title"><div><h3>Hologram <span class="count">${holoIds.length}</span></h3><p class="tiny faint" style="margin-top:3px">Legacy hologram hash switches · execution code: holo</p></div></div>
          ${holoIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
        </div>`
      : ``}
  `;
}
function renderSwitchSection(cat, ids) {
  return `<div class="switch-section" data-section="${esc(cat)}">
    <div class="section-title"><div><h3>${esc(switchCatLabel(cat))} <span class="count">${ids.length}</span></h3></div></div>
    ${ids.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
  </div>`;
}
$("#sAdd").onclick = () => ask({
  title: "Add a switch", icon: "sliders", action: "Add switch",
  fields: [{ name: "id", label: "Unique switch ID", placeholder: "HIGH_DAMAGE", hint: "Letters, numbers, dash and underscore." }],
  submit: async v => {
    const id = v.id.replace(/[^A-Za-z0-9_-]/g, "");
    if (!id) throw new Error("Enter an ID using letters or numbers.");
    if (state.switches[id]) throw new Error("A switch with this ID already exists.");
    await api("/api/switches/" + encodeURIComponent(id), { method: "PUT", body: { label: "NEW SWITCH", subtitle: "", url: "", offUrl: "", offPath: "", path: "", paidPath: "", requiredTier: "free", tab: "FFMAX", category: "", action: "", enabled: true } });
    await reload("switches");
    openSwitch(id);
    toast("Switch added.");
  }
});
$("#sList").addEventListener("click", async e => {
  const b = e.target.closest("button"); if (!b) return;
  const block = b.closest("[data-id]"), id = block.dataset.id, url = "/api/switches/" + encodeURIComponent(id);
  if (b.hasAttribute("data-remove")) return ask({
    title: "Delete switch " + id + "?", icon: "trash", text: "The switch disappears from the app immediately.", action: "Delete switch", danger: true,
    submit: async () => { await api(url, { method: "DELETE" }); delete state.switches[id]; await reload("switches"); toast("Switch deleted."); }
  });
  const obj = {};
  block.querySelectorAll("[data-f]").forEach(el => obj[el.dataset.f] = el.type === "checkbox" ? el.checked : el.value.trim());
  obj.requiredTier = obj.requiredTier === "paid" ? "paid" : "free";
  obj.access = obj.requiredTier === "paid" ? "PAID ONLY" : "FREE + PAID";
  busy(b, true, "Saving…");
  try { await api(url, { method: "PATCH", body: obj }); toast("Switch saved"); await reload("switches"); openSwitch(id); }
  catch (err) { toast(err.message, false); }
  finally { busy(b, false); }
});

function renderMemorySwitches() {
  const sw = state.switches || {};
  const memoryIds = Object.keys(sw).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "memory");
  const memoryCount = memoryIds.length;
  $("#navMemCount").textContent = memoryCount;
  if (!memoryCount) {
    $("#sList").innerHTML = `<div class="empty" style="padding:22px"><span class="empty-ico">${icon("database")}</span><b>No memory switches yet</b><br><span>Memory switches appear here once the server sends them.</span></div>`;
    return;
  }
  $("#sList").innerHTML = `<div class="switch-section">
    <div class="section-title"><div><h3>Memory <span class="count">${memoryCount}</span></h3><p class="tiny faint" style="margin-top:3px">Built-in live memory patches · execution code: mempatch</p></div></div>
    ${memoryIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
  </div>`;
}

function renderLocationSwitches() {
  const sw = state.switches || {};
  const locationIds = Object.keys(sw).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "location");
  const locationCount = locationIds.length;
  $("#navLocCount").textContent = locationCount;
  if (!locationCount) {
    $("#sList").innerHTML = `<div class="empty" style="padding:22px"><span class="empty-ico">${icon("map")}</span><b>No location switches yet</b><br><span>Location switches appear here once the server sends them.</span></div>`;
    return;
  }
  $("#sList").innerHTML = `<div class="switch-section">
    <div class="section-title"><div><h3>Location <span class="count">${locationCount}</span></h3><p class="tiny faint" style="margin-top:3px">Location pdcache hash switches · execution code: locholo</p></div></div>
    ${locationIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
  </div>`;
}

function renderHoloSwitches() {
  const sw = state.switches || {};
  const holoIds = Object.keys(sw).filter(id => String((sw[id] || {}).category || "").toLowerCase() === "holo");
  const holoCount = holoIds.length;
  $("#navHolCount").textContent = holoCount;
  if (!holoCount) {
    $("#sList").innerHTML = `<div class="empty" style="padding:22px"><span class="empty-ico">${icon("globe")}</span><b>No hologram switches yet</b><br><span>Hologram switches appear here once the server sends them.</span></div>`;
    return;
  }
  $("#sList").innerHTML = `<div class="switch-section">
    <div class="section-title"><div><h3>Hologram <span class="count">${holoCount}</span></h3><p class="tiny faint" style="margin-top:3px">Legacy hologram hash switches · execution code: holo</p></div></div>
    ${holoIds.map(id => renderSwitchCard(id, sw[id] || {})).join("")}
  </div>`;
}
$("#sList").addEventListener("click", async e => {
  const b = e.target.closest("button"); if (!b) return;
  const block = b.closest("[data-id]"), id = block.dataset.id, url = "/api/switches/" + encodeURIComponent(id);
  if (b.hasAttribute("data-remove")) return ask({
    title: "Delete switch " + id + "?", icon: "trash", text: "The switch disappears from the app immediately.", action: "Delete switch", danger: true,
    submit: async () => { await api(url, { method: "DELETE" }); delete state.switches[id]; await reload("switches"); toast("Switch deleted."); }
  });
  const obj = {};
  block.querySelectorAll("[data-f]").forEach(el => obj[el.dataset.f] = el.type === "checkbox" ? el.checked : el.value.trim());
  obj.requiredTier = obj.requiredTier === "paid" ? "paid" : "free";
  obj.access = obj.requiredTier === "paid" ? "PAID ONLY" : "FREE + PAID";
  busy(b, true, "Saving…");
  try { await api(url, { method: "PATCH", body: obj }); toast("Switch saved"); await reload("switches"); openSwitch(id); }
  catch (err) { toast(err.message, false); }
  finally { busy(b, false); }
});

/* --------------------------------------------------------------- settings */
let brandCur = { name: "", logo: "" }, brandNewLogo = null;
function fillSettings() {
  const s = state.settings || {}, u = s.update || {}, m = s.maintenance || {}, b = s.brand || {}, o = s.overlay || {}, g = s.global || {};
  $("#uEnabled").checked = !!u.enabled; $("#uForce").checked = !!u.force;
  $("#uCode").value = u.versionCode ?? 2; $("#uName").value = u.versionName || "";
  $("#uTitle").value = u.title || ""; $("#uMsg").value = u.message || "";
  $("#uBtn").value = u.buttonText || ""; $("#uUrl").value = u.url || "";
  $("#mEnabled").checked = !!m.enabled;
  $("#mTitle").value = m.title || ""; $("#mMsg").value = m.message || "";
  $("#mEnds").value = m.endsAt || "";
  if ($("#mBadge")) { $("#mBadge").textContent = m.enabled ? "Live" : "Off"; $("#mBadge").className = "chip " + (m.enabled ? "on" : "off"); }
  $("#gPath").value = g.destPath || "";
  $("#bName").value = b.name || ""; $("#bPin").checked = !!b.pin;
  brandCur = { name: b.name || "", logo: b.logo || "" };
  setPrev(brandCur.logo);
  $("#oEn").checked = o.enabled !== false;
  $("#oText").value = o.text ?? "APEX PANEL";
  $("#oColor").value = o.color || "#35d8ff";
  $("#oSize").value = o.size ?? 12;
  $("#oTop").value = o.top ?? 2;
  $("#oBold").checked = o.bold !== false;
  ovPrev();
  updatePreview();
  maintenancePreview();
  syncSwitchToggles();
}
function syncSwitchToggles() {
  $$(".switch input[type=checkbox]").forEach(input => {
    const label = input.closest(".switch");
    if (label) label.classList.toggle("on", input.checked);
  });
}
document.addEventListener("change", e => {
  const input = e.target;
  if (input.matches(".switch input[type=checkbox]")) input.closest(".switch").classList.toggle("on", input.checked);
});

async function saveSetting(section, data, msgEl) {
  try {
    await api("/api/settings/" + section, { method: "PUT", body: data });
    state.settings[section] = data;
    say(msgEl, "Saved and pushed live.");
    renderOverview();
    return true;
  } catch (e) { say(msgEl, e.message, false); return false; }
}
$("#gSave").onclick = () => saveSetting("global", { destPath: $("#gPath").value.trim() }, $("#gMsg"));

function updatePreview() {
  const title = $("#uTitle").value.trim() || "UPDATE AVAILABLE";
  const msg = $("#uMsg").value.trim() || "What is new in this build";
  const btn = $("#uBtn").value.trim() || "UPDATE NOW";
  if ($("#uPreviewTitle")) $("#uPreviewTitle").textContent = title;
  if ($("#uPreviewMsg")) $("#uPreviewMsg").textContent = msg;
  if ($("#uPreviewBtn")) $("#uPreviewBtn").textContent = btn;
}
["#uTitle", "#uMsg", "#uBtn"].forEach(s => $(s).addEventListener("input", updatePreview));
function saveUpdate(off) {
  if (off) $("#uEnabled").checked = false;
  syncSwitchToggles();
  return saveSetting("update", {
    enabled: $("#uEnabled").checked,
    versionCode: Math.max(0, parseInt($("#uCode").value) || 0),
    versionName: $("#uName").value.trim(),
    title: $("#uTitle").value.trim() || "UPDATE AVAILABLE",
    message: $("#uMsg").value.trim(),
    buttonText: $("#uBtn").value.trim() || "UPDATE NOW",
    url: $("#uUrl").value.trim(),
    force: $("#uForce").checked
  }, $("#uMsgOut")).then(ok => { if (ok) toast(off ? "Update dialog turned off." : "Update pushed live."); });
}
$("#uSave").onclick = () => saveUpdate(false);
$("#uOff").onclick = () => saveUpdate(true);
$("#uEnabled").addEventListener("change", syncSwitchToggles);

function maintenancePreview() {
  const title = $("#mTitle").value.trim() || "MAINTENANCE";
  const msg = $("#mMsg").value.trim() || "We are performing scheduled maintenance. Please try again shortly.";
  const ends = $("#mEnds").value.trim();
  if ($("#mPreviewTitle")) $("#mPreviewTitle").textContent = title;
  if ($("#mPreviewMsg")) $("#mPreviewMsg").textContent = ends ? `${msg}\n${ends}` : msg;
}
["#mTitle", "#mMsg", "#mEnds"].forEach(s => $(s).addEventListener("input", maintenancePreview));
function saveMaintenance(off) {
  if (off) $("#mEnabled").checked = false;
  syncSwitchToggles();
  return saveSetting("maintenance", {
    enabled: $("#mEnabled").checked,
    title: $("#mTitle").value.trim() || "MAINTENANCE",
    message: $("#mMsg").value.trim() || "We are performing scheduled maintenance. Please try again shortly.",
    endsAt: $("#mEnds").value.trim()
  }, $("#mMsgOut")).then(ok => {
    if (ok && $("#mBadge")) {
      $("#mBadge").textContent = $("#mEnabled").checked ? "Live" : "Off";
      $("#mBadge").className = "chip " + ($("#mEnabled").checked ? "on" : "off");
    }
    if (ok) toast(off ? "Maintenance mode turned off." : "Maintenance mode updated.");
  });
}
$("#mSave").onclick = () => saveMaintenance(false);
$("#mOff").onclick = () => saveMaintenance(true);
$("#mEnabled").addEventListener("change", syncSwitchToggles);

function setPrev(url) {
  const el = $("#bPrev");
  if (url) { el.style.backgroundImage = `url("${url}")`; el.textContent = ""; }
  else { el.style.backgroundImage = "none"; el.textContent = "APEX"; }
}
function resizeLogo(file, size = 256) {
  return new Promise((resolve, reject) => {
    const img = new Image(), url = URL.createObjectURL(file);
    img.onload = () => {
      const c = document.createElement("canvas"); c.width = c.height = size;
      const x = c.getContext("2d"), m = Math.min(img.width, img.height);
      x.drawImage(img, (img.width - m) / 2, (img.height - m) / 2, m, m, 0, 0, size, size);
      URL.revokeObjectURL(url);
      resolve(c.toDataURL("image/png"));
    };
    img.onerror = () => { URL.revokeObjectURL(url); reject(Error("That image could not be read. Try a PNG or JPG.")); };
    img.src = url;
  });
}
$("#bFile").onchange = async e => {
  const f = e.target.files[0]; if (!f) return;
  try { brandNewLogo = await resizeLogo(f); setPrev(brandNewLogo); say($("#bMsg"), "Preview ready. Save to publish."); }
  catch (err) { say($("#bMsg"), err.message, false); }
};
$("#bClearLogo").onclick = () => { brandNewLogo = ""; $("#bFile").value = ""; setPrev(""); say($("#bMsg"), "The logo will be removed when you save."); };
$("#bSave").onclick = async () => {
  const btn = $("#bSave"), name = $("#bName").value.trim();
  const logo = brandNewLogo === null ? brandCur.logo : brandNewLogo;
  if (!name && !logo) return say($("#bMsg"), "Enter an app name or choose a logo, or use Reset.", false);
  busy(btn, true, "Publishing…");
  try {
    if (await saveSetting("brand", { name, logo, pin: $("#bPin").checked }, $("#bMsg"))) {
      brandCur = { name, logo }; brandNewLogo = null;
      toast("Brand pushed live.");
    }
  } finally { busy(btn, false); }
};
$("#bReset").onclick = () => ask({
  title: "Reset name and logo?", icon: "reset", text: "The app returns to the built-in APEX identity.", action: "Reset brand", danger: true,
  submit: async () => {
    await api("/api/settings/brand", { method: "PUT", body: { name: "", logo: "", pin: false } });
    brandNewLogo = null; $("#bFile").value = ""; await loadState(); toast("Brand reset.");
  }
});

function ovPrev() {
  const el = $("#oPrev");
  el.textContent = $("#oText").value || "(empty)";
  el.style.color = $("#oColor").value;
  el.style.fontSize = Math.max(6, Math.min(40, +$("#oSize").value || 12)) + "px";
  el.style.fontWeight = $("#oBold").checked ? "800" : "400";
  el.style.opacity = $("#oEn").checked ? "1" : ".35";
}
["#oEn", "#oText", "#oColor", "#oSize", "#oTop", "#oBold"].forEach(id => {
  const el = $(id);
  el.addEventListener("input", () => { ovPrev(); syncSwitchToggles(); });
  el.addEventListener("change", () => { ovPrev(); syncSwitchToggles(); });
});
$("#oSave").onclick = async () => {
  const ok = await saveSetting("overlay", {
    enabled: $("#oEn").checked, text: $("#oText").value.trim(), color: $("#oColor").value,
    size: Math.max(6, Math.min(40, +$("#oSize").value || 12)),
    top: Math.max(-10, Math.min(300, +$("#oTop").value || 0)), bold: $("#oBold").checked
  }, $("#oMsg"));
  if (ok) toast("Overlay pushed live.");
};
$("#oReset").onclick = () => ask({
  title: "Reset overlay text?", icon: "reset", text: "This restores the default APEX PANEL overlay.", action: "Reset overlay", danger: true,
  submit: async () => {
    await api("/api/settings/overlay", { method: "PUT", body: { enabled: true, text: "APEX PANEL", color: "#35d8ff", size: 12, top: 2, bold: true } });
    await loadState(); toast("Overlay reset.");
  }
});

/* ------------------------------------------------------------------ files */
function renderFiles() {
  const files = state.files || [];
  $("#fCount").textContent = files.length;
  $("#fList").innerHTML = files.map(f => `<div class="file-row">
    <span class="f-ico">${icon("file", "sm")}</span>
    <span class="f-name"><b>${esc(f.name)}</b><small>${esc(f.size_label || "")} · ${esc(fmtDate(f.created_at))}</small></span>
    <span class="f-actions">
      <a class="icon-btn sm" href="${esc(f.url)}" target="_blank" rel="noopener" title="Download" aria-label="Download">${icon("download", "sm")}</a>
      <button class="icon-btn sm" data-file-copy="${esc(f.url)}" title="Copy link" aria-label="Copy link">${icon("link", "sm")}</button>
      <button class="icon-btn sm danger" data-file-del="${esc(f.id)}" title="Delete" aria-label="Delete">${icon("trash", "sm")}</button>
    </span>
  </div>`).join("") || emptyBox("No files uploaded yet", "Upload an update package or config file above.", "folder");
  renderRemote();
}
function renderRemote() {
  const remote = ((state.settings || {}).remote || {});
  const f = remote.floating, mainOn = !!(f && f.sha256);
  const m = remote.main, mOn = !!(m && m.sha256);
  $("#rfStatus").className = "status-banner" + (mainOn ? " live" : "");
  $("#rfStatus").innerHTML = `<span class="sb-ico">${icon(mainOn ? "sparkles" : "layout", "sm")}</span>
    <span class="sb-text"><strong>${mainOn ? "Custom live version" : "Built-in floating.lua"}</strong>
    <small>${mainOn ? `${esc(f.name || "floating.lua")} · ${(f.size / 1024).toFixed(1)} KB · ${esc(String(f.sha256).slice(0, 10))} · ${esc(fmtDate(Number(f.updatedAt)))}` : "Apps are using the floating.lua bundled inside the APK."}</small></span>
    <span class="chip ${mainOn ? "on" : ""}">${mainOn ? "Live" : "Default"}</span>`;
  $("#rfRevert").disabled = !mainOn;
  $("#rmStatus").className = "status-banner" + (mOn ? " live" : "");
  $("#rmStatus").innerHTML = `<span class="sb-ico">${icon(mOn ? "sparkles" : "code", "sm")}</span>
    <span class="sb-text"><strong>${mOn ? "Update staged" : "Bundled main.lua"}</strong>
    <small>${mOn ? `${esc(m.name || "main.lua")} · ${(m.size / 1024).toFixed(1)} KB · ${esc(String(m.sha256).slice(0, 10))} · ${esc(fmtDate(Number(m.updatedAt)))}` : "Apps are using the main.lua bundled inside the APK."}</small></span>
    <span class="chip ${mOn ? "on" : ""}">${mOn ? "Staged" : "Default"}</span>`;
  $("#rmRevert").disabled = !mOn;
}
$("#rfUpload").onclick = async () => {
  const file = $("#rfFile").files[0], btn = $("#rfUpload");
  if (!file) return say($("#rfMsg"), "Choose floating.lua first.", false);
  const fd = new FormData(); fd.append("file", file);
  busy(btn, true, "Uploading…"); say($("#rfMsg"), "Uploading and verifying…");
  try { await api("/api/remote/floating", { method: "POST", body: fd }); $("#rfFile").value = ""; await reload("files"); say($("#rfMsg"), "Live. Users receive it in about 10 seconds."); toast("floating.lua pushed live."); }
  catch (e) { say($("#rfMsg"), e.message, false); }
  finally { busy(btn, false); }
};
$("#rfRevert").onclick = () => ask({
  title: "Revert to the built-in floating.lua?", icon: "reset", text: "Apps go back to the floating.lua inside the APK within about 10 seconds.", action: "Revert", danger: true,
  submit: async () => { await api("/api/remote/floating", { method: "DELETE" }); await reload("files"); say($("#rfMsg"), "Reverted to built-in."); toast("Reverted to built-in code."); }
});
$("#rmUpload").onclick = async () => {
  const file = $("#rmFile").files[0], btn = $("#rmUpload");
  if (!file) return say($("#rmMsg"), "Choose the full app Lua source first.", false);
  const fd = new FormData(); fd.append("file", file);
  busy(btn, true, "Uploading…"); say($("#rmMsg"), "Uploading and verifying…");
  try {
    await api("/api/remote/main", { method: "POST", body: fd });
    $("#rmFile").value = ""; await reload("files");
    say($("#rmMsg"), "Uploaded. Supported apps activate it on their next launch.");
    toast("main.lua staged for the next launch.");
  } catch (e) { say($("#rmMsg"), e.message, false); }
  finally { busy(btn, false); }
};
$("#rmRevert").onclick = () => ask({
  title: "Revert to bundled main.lua?", icon: "reset", text: "The next app launch uses main_builtin.lua from the installed APK.", action: "Revert", danger: true,
  submit: async () => { await api("/api/remote/main", { method: "DELETE" }); await reload("files"); say($("#rmMsg"), "Reverted to bundled main.lua."); toast("Reverted to bundled main.lua."); }
});
$("#fUploadBtn").onclick = async () => {
  const file = $("#fUpload").files[0], btn = $("#fUploadBtn");
  if (!file) return say($("#fMsg"), "Choose a file first.", false);
  const fd = new FormData(); fd.append("file", file); fd.append("name", $("#fName").value.trim() || file.name);
  busy(btn, true, "Uploading…"); say($("#fMsg"), "Uploading…");
  try { await api("/api/files", { method: "POST", body: fd }); $("#fUpload").value = ""; $("#fName").value = ""; say($("#fMsg"), "File uploaded."); toast("File uploaded."); await reload("files"); }
  catch (e) { say($("#fMsg"), e.message, false); }
  finally { busy(btn, false); }
};
$("#fList").addEventListener("click", e => {
  const c = e.target.closest("[data-file-copy]");
  if (c) return copyText(location.origin + c.dataset.fileCopy, "File link copied");
  const b = e.target.closest("[data-file-del]"); if (!b) return;
  ask({
    title: "Delete this file?", icon: "trash", text: "Anyone using the link will no longer be able to download it.", action: "Delete file", danger: true,
    submit: async () => { await api("/api/files/" + encodeURIComponent(b.dataset.fileDel), { method: "DELETE" }); await reload("files"); toast("File deleted."); }
  });
});

/* -------------------------------------------------------------- UI & text */
const UI_TEXTS = [
  ["Login screen", [
    ["login.hint", "Key box hint", "APEX-XXXX"], ["login.paste", "Paste button", "PASTE"],
    ["login.remember", "Remember checkbox", "Remember my key on this device"], ["login.button", "Login button", "LOGIN"],
    ["login.logging", "Button while logging in", "Logging in..."], ["login.getkey", "Get key button", "GET KEY"],
    ["login.device", "Device ID label", "DEVICE ID"], ["login.copy", "Copy chip", "COPY"],
    ["login.empty", "Empty key message", "Please enter your license key."], ["login.contacting", "Contacting message", "Contacting..."],
    ["login.ok", "Success message", "License verified successfully."], ["login.notfound", "Key not found", "License key was not found."],
    ["login.disabled", "Key disabled", "This license is disabled or invalid."], ["login.expired", "Key expired", "This license has expired."],
    ["login.mismatch", "Locked to another device", "This key is locked to another device."], ["login.invalid", "Invalid key", "Invalid license key."]]],
  ["Floating panel", [
    ["float.tab.loc", "Tab 1 name", "LOCATION"], ["float.tab.max", "Tab 2 name", "FFMAX"], ["float.tab.ffi", "Tab 3 name", "FFI"],
    ["float.online", "Status word: online", "Online"], ["float.premium", "Status word: premium", "Premium"],
    ["float.ready", "Status: ready", "ready"], ["float.active", "Status: active (after number)", "active"],
    ["float.applying", "Row: applying", "Applying…"], ["float.failed", "Row: failed", "Failed  ·  tap to retry"], ["float.on", "Row: active", "Active"],
    ["float.noswitches", "No switches message", "No switches online yet"], ["float.overlayperm", "Overlay permission message", "Overlay permission is required."]]],
  ["Info card", [
    ["info.key", "Label 1", "LICENSE KEY"], ["info.owner", "Label 2", "OWNER NAME"], ["info.username", "Label 3", "OWNER USERNAME"],
    ["info.tier", "Label 4", "KEY TIER"], ["info.expiry", "Label 5", "KEY EXPIRY"]]]
];
const UI_COLORS = [["accentA", "Accent 1 (gold)", "#e6c068"], ["accentB", "Accent 2 (bronze)", "#c8963e"], ["text", "Text", "#f3f5fa"], ["muted", "Muted text", "#8b93a7"],
  ["green", "Active / green", "#3ddc97"], ["red", "Error / red", "#ff5c7a"], ["amber", "Busy / amber", "#f5b942"], ["glassA", "Panel top", "#111627"], ["glassB", "Panel bottom", "#090c16"], ["rim", "Panel edge", "#e6c068"], ["rowOff", "Switch row", "#131829"]];
let uiExtras = [];

function fillUi() {
  const u = (state.settings || {}).ui || {}, t = u.texts || {}, st = u.style || {};
  $("#uiTexts").innerHTML = UI_TEXTS.map(([grp, items], gi) => `<details class="ui-group" ${gi === 0 ? "open" : ""}>
    <summary>${icon("chevronRight")}${esc(grp)}<span class="count">${items.length} fields</span></summary>
    <div class="ug-body"><div class="form-grid">${items.map(([k, lab, def]) => `<div class="field"><label class="field-label">${esc(lab)}</label><input data-ui-text="${k}" maxlength="120" placeholder="${esc(def)}" value="${esc(t[k] || "")}"><span class="hint">Default: ${esc(def)}</span></div>`).join("")}</div></div>
  </details>`).join("");

  $("#uiStyle").innerHTML = UI_COLORS.map(([k, lab, def]) => `<div class="color-cell">
    <div class="cc-head"><span>${esc(lab)}</span><label class="chk" title="Use this custom colour"><input type="checkbox" data-ui-colon="${k}" ${st[k] ? "checked" : ""}></label></div>
    <div class="cc-row"><input type="color" data-ui-color="${k}" value="${esc(st[k] || def)}"><span class="mono tiny faint">${esc(st[k] || def)}</span></div>
  </div>`).join("");
  $("#uiW").value = st.panelWidth ?? "";
  $("#uiRows").value = st.visibleRows ?? "";
  uiExtras = (u.extras || []).map(e => ({ ...e }));
  renderUiExtras();
}
function renderUiExtras() {
  $("#uiExtras").innerHTML = uiExtras.map((e, i) => `<div class="extra-card" data-i="${i}">
    <div class="ex-head"><span class="chip ${e.type === "button" ? "accent" : ""}">${e.type === "button" ? "Button" : "Text"}</span><span class="chip">#${i + 1}</span><span class="chip">${esc(e.pos || "top")}</span></div>
    <div class="form-grid">
      <div class="field span-2"><label class="field-label">${e.type === "button" ? "Button text" : "Text"}</label><input data-f="text" maxlength="120" value="${esc(e.text || "")}"></div>
      ${e.type === "button" ? `<div class="field span-2"><label class="field-label">Link (https:// or tg://)</label><input data-f="url" maxlength="300" value="${esc(e.url || "")}" spellcheck="false"></div>` : ""}
      <div class="field"><label class="field-label">Where</label><select data-f="pos">${[["top", "Top (above tabs)"], ["bottom", "Bottom (below list)"], ["all", "Every tab"], ["LOCATION", "Tab 1"], ["FFMAX", "Tab 2"], ["FFI", "Tab 3"]].map(([v, n]) => `<option value="${v}" ${e.pos === v ? "selected" : ""}>${n}</option>`).join("")}</select></div>
      <div class="field"><label class="field-label">Align</label><select data-f="align">${["left", "center", "right"].map(v => `<option ${e.align === v ? "selected" : ""}>${v}</option>`).join("")}</select></div>
      <div class="field"><label class="field-label">Size (8–28)</label><input data-f="size" type="number" min="8" max="28" value="${e.size ?? 11}"></div>
      <div class="field"><label class="field-label">Colour</label><input data-f="color" type="color" value="${e.color || "#ffffff"}"></div>
      <label class="chk"><input data-f="bold" type="checkbox" ${e.bold !== false ? "checked" : ""}> Bold</label>
      <label class="chk"><input data-f="enabled" type="checkbox" ${e.enabled !== false ? "checked" : ""}> Show this item</label>
    </div>
    <div class="btn-row">
      <button class="icon-btn sm" data-mv="-1" title="Move up" aria-label="Move up">${icon("arrowUp", "sm")}</button>
      <button class="icon-btn sm" data-mv="1" title="Move down" aria-label="Move down">${icon("arrowDown", "sm")}</button>
      <span class="spacer"></span>
      <button class="btn sm danger" data-del="1">Delete</button>
    </div>
  </div>`).join("") || emptyBox("No extra text or buttons", "Add a label or link to personalise the floating panel.", "layout");
}
function readUiExtras() {
  $$("#uiExtras [data-i]").forEach(card => {
    const e = uiExtras[+card.dataset.i];
    if (!e) return;
    card.querySelectorAll("[data-f]").forEach(el => {
      const f = el.dataset.f;
      e[f] = el.type === "checkbox" ? el.checked : (f === "size" ? (parseInt(el.value) || 11) : el.value);
    });
  });
}
$("#uiAddText").onclick = () => { readUiExtras(); uiExtras.push({ type: "text", text: "New text", pos: "top", align: "center", size: 11, bold: true, enabled: true, color: "", url: "" }); renderUiExtras(); };
$("#uiAddBtn").onclick = () => { readUiExtras(); uiExtras.push({ type: "button", text: "Join Telegram", url: "https://t.me/", pos: "bottom", align: "center", size: 11, bold: true, enabled: true, color: "" }); renderUiExtras(); };
$("#uiExtras").addEventListener("click", e => {
  const card = e.target.closest("[data-i]"); if (!card) return;
  const i = +card.dataset.i; readUiExtras();
  const del = e.target.closest("[data-del]"), mv = e.target.closest("[data-mv]");
  if (del) uiExtras.splice(i, 1);
  else if (mv) {
    const j = i + Number(mv.dataset.mv);
    if (j >= 0 && j < uiExtras.length) [uiExtras[i], uiExtras[j]] = [uiExtras[j], uiExtras[i]];
  } else return;
  renderUiExtras();
});
function collectUi() {
  readUiExtras();
  const texts = {};
  $$("[data-ui-text]").forEach(el => { if (el.value.trim()) texts[el.dataset.uiText] = el.value.trim(); });
  const style = {};
  $$("[data-ui-color]").forEach(el => {
    const on = document.querySelector(`[data-ui-colon="${el.dataset.uiColor}"]`).checked;
    if (on) style[el.dataset.uiColor] = el.value;
  });
  if ($("#uiW").value) style.panelWidth = parseInt($("#uiW").value);
  if ($("#uiRows").value) style.visibleRows = parseInt($("#uiRows").value);
  return { texts, style, extras: uiExtras.filter(e => (e.text || "").trim()) };
}
$("#uiSave").onclick = async () => {
  const btn = $("#uiSave"), d = collectUi();
  busy(btn, true, "Publishing…");
  try {
    if (await saveSetting("ui", d, $("#uiMsg"))) {
      await loadState();
      say($("#uiMsg"), "Saved. Users receive it in about 10 seconds.");
      toast("App UI pushed live.");
    }
  } finally { busy(btn, false); }
};
$("#uiReset").onclick = () => ask({
  title: "Reset all custom UI?", icon: "reset", text: "Every custom text, colour and extra button is removed and the app returns to its defaults.", action: "Reset everything", danger: true,
  submit: async () => { await api("/api/settings/ui", { method: "PUT", body: { texts: {}, style: {}, extras: [] } }); await loadState(); toast("UI reset to default."); }
});

/* ------------------------------------------------------------ developer api */
function renderApiKeys() {
  const scopesBox = $("#apiScopes");
  if (scopesBox && !scopesBox.dataset.ready) {
    const list = apiScopes.length ? apiScopes : ["keys:read", "keys:write", "switches:read", "switches:write", "config:read", "config:write", "resellers:read", "resellers:write"];
    scopesBox.innerHTML = list.map(s => `<label class="scope"><input type="checkbox" value="${esc(s)}" checked><span class="sc-dot"></span>${esc(s)}</label>`).join("");
    scopesBox.dataset.ready = "1";
  }
  $("#apiCount").textContent = apiKeys.length;
  $("#apiList").innerHTML = apiKeys.map(k => `<div class="person" data-api-id="${esc(k.id)}" style="animation:none">
    <div class="person-top">
      <span class="avatar" style="font-family:var(--mono);font-size:11px">${esc((k.name || "API").slice(0, 2).toUpperCase())}</span>
      <div class="p-id"><h4>${esc(k.name)}</h4><small><code>${esc(k.prefix)}</code></small></div>
      <span class="chip ${k.active ? "on" : "off"}">${k.active ? "Active" : "Revoked"}</span>
    </div>
    <div class="badge-row" style="margin-bottom:10px">${(k.scopes || []).map(s => `<span class="chip mono">${esc(s)}</span>`).join("")}</div>
    <div class="tiny faint">Created ${k.createdAt ? esc(fmtDate(k.createdAt)) : "—"} · Last used ${k.lastUsedAt ? esc(fmtDate(k.lastUsedAt)) : "never"}</div>
    <div class="btn-row" style="margin-top:12px">
      <button class="btn sm ghost" data-api-act="toggle">${icon("power", "sm")}${k.active ? "Revoke" : "Activate"}</button>
      <button class="btn sm danger" data-api-act="del">${icon("trash", "sm")}Delete</button>
    </div>
  </div>`).join("") || emptyBox("No API keys yet", "Create one above to connect bots or external tools.", "code");

  const base = location.origin;
  const sampleCurl = `curl -X POST "${base}/api/v1/keys" \\
  -H "X-API-Key: YOUR_APEX_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"prefix":"APEX","count":1,"days":30,"tier":"paid","unlimited":true,"note":"API user"}'`;
  const docsEl = $("#apiDocs");
  if (docsEl) {
    docsEl.textContent = [
      `Base URL   ${base}`,
      `OpenAPI    ${base}/api/v1/openapi.json`,
      ``,
      `PUBLIC CLIENT`,
      `  GET   /api/v1/health`,
      `  POST  /api/v1/public/verify-key   {"key":"NDX-...","device_id":"..."}`,
      `  GET   /api/v1/public/config`,
      ``,
      `PROTECTED  (X-API-Key or Authorization: Bearer)`,
      `  GET    /api/v1/stats`,
      `  GET    /api/v1/keys?tier=paid&active=true&q=...`,
      `  POST   /api/v1/keys`,
      `  GET    /api/v1/keys/<key>`,
      `  PATCH  /api/v1/keys/<key>`,
      `  POST   /api/v1/keys/<key>/reset-device`,
      `  DELETE /api/v1/keys/<key>`,
      `  GET    /api/v1/switches`,
      `  PUT    /api/v1/switches/<switch_id>`,
      `  PATCH  /api/v1/switches/<switch_id>`,
      `  DELETE /api/v1/switches/<switch_id>`,
      `  GET    /api/v1/settings`,
      `  PUT    /api/v1/settings/<global|update|brand|overlay|ui>`,
      `  GET    /api/v1/resellers`,
      `  POST   /api/v1/resellers/<id>/credits`,
      ``,
      `EXAMPLE`,
      sampleCurl
    ].join("\n");
    docsEl.dataset.curl = sampleCurl;
  }
}
$("#apiCreate").onclick = async () => {
  const name = $("#apiName").value.trim(), msg = $("#apiMsg"), btn = $("#apiCreate");
  const scopes = [...$$("#apiScopes input:checked")].map(el => el.value);
  if (!name) return say(msg, "Enter a key name.", false);
  if (!scopes.length) return say(msg, "Select at least one permission scope.", false);
  busy(btn, true, "Creating…");
  try {
    const r = await api("/api/admin/api-keys", { method: "POST", body: { name, scopes } });
    $("#apiName").value = "";
    $("#apiOutText").value = r.apiKey;
    $("#apiOut").classList.remove("hidden");
    say(msg, "API key created. Copy it now — it is not shown again.");
    toast("API key created.");
    await reload("api");
  } catch (e) { say(msg, e.message, false); }
  finally { busy(btn, false); }
};
$("#apiCopyOut").onclick = () => copyText($("#apiOutText").value, "API key copied");
$("#apiCopyCurl").onclick = () => copyText($("#apiDocs").dataset.curl || "", "Example curl copied");
$("#apiList").addEventListener("click", async e => {
  const b = e.target.closest("[data-api-act]"); if (!b) return;
  const id = b.closest("[data-api-id]").dataset.apiId, act = b.dataset.apiAct;
  const item = apiKeys.find(x => x.id === id);
  if (act === "toggle" && item) {
    try { await api("/api/admin/api-keys/" + encodeURIComponent(id), { method: "PATCH", body: { active: !item.active } }); toast(item.active ? "API key revoked." : "API key activated."); await reload("api"); }
    catch (err) { toast(err.message, false); }
    return;
  }
  if (act === "del") {
    ask({
      title: "Delete this API key?", icon: "trash", text: "Integrations using this key stop working immediately.", action: "Delete API key", danger: true,
      submit: async () => { await api("/api/admin/api-keys/" + encodeURIComponent(id), { method: "DELETE" }); toast("API key deleted."); await reload("api"); }
    });
  }
});

/* ------------------------------------------------------------------- boot */
let activate = null;
function bootTabs() {
  activate = bindTabs(["overview", "keys", "resellers", "switches", "update", "brand", "ui", "files", "api", "memory", "location", "holo"]);
  document.addEventListener("ndx:tab", e => {
    if (e.detail.tab === "overview") renderOverview();
    if (e.detail.tab === "keys") renderKeys();
    if (e.detail.tab === "memory") renderMemorySwitches();
    if (e.detail.tab === "location") renderLocationSwitches();
    if (e.detail.tab === "holo") renderHoloSwitches();
  });
}
bootTabs();
syncSwitchToggles();

(async () => {
  try { await loadState(); showApp(true); checkHealth(); }
  catch (_) { showApp(false); }
})();

// Refresh the overview when the tab regains focus (credits may have changed).
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !$("#appView").classList.contains("hidden")) loadState().catch(() => {});
});
