/* APEX PANEL — reseller portal */
"use strict";

window.TAB_KEY = "ndx.reseller.tab";
window.APP_TITLE_PREFIX = "APEX PANEL Reseller";

let state = { me: null, plans: [], keys: {}, ledger: [] };
let activate = null;

function showApp(on) {
  $("#loginView").classList.toggle("hidden", on);
  $("#appView").classList.toggle("hidden", !on);
  history.replaceState(null, "", on ? "/reseller" : "/reseller/login");
  if (!on) {
    const d = $("#dlg");
    if (d && d.open) d.close();
    document.title = "APEX PANEL · Reseller";
  }
}

/* Clear everything from the previous account before showing the login form again. */
function signedOut() {
  state = { me: null, plans: [], keys: {}, ledger: [] };
  const d = $("#dlg");
  if (d && d.open) d.close();
  $("#genForm").reset();
  $("#out").classList.add("hidden");
  ["#outText", "#kSearch", "#pwCur", "#pwNew"].forEach(s => { const el = $(s); if (el) el.value = ""; });
  ["#kList", "#ledger", "#plans"].forEach(s => { const el = $(s); if (el) el.innerHTML = ""; });
  $("#genMsg").textContent = "";
  $("#pwMsg").textContent = "";
  ["#bal", "#balFoot", "#balTop", "#balHistory"].forEach(s => { const el = $(s); if (el) el.textContent = "0"; });
  syncSwitchToggles();
  if (activate) activate("create", false);
  showApp(false);
}
onSignedOut = signedOut;

async function loadState() {
  state = await api("/api/reseller/state");
  const credits = Number(state.me.credits || 0);
  ["#bal", "#balFoot", "#balTop", "#balHistory"].forEach(s => { const el = $(s); if (el) el.textContent = credits.toLocaleString(); });
  $("#who").textContent = state.me.username;
  $("#unlBox").classList.toggle("hidden", !state.me.allowUnlimited);
  if (!state.me.allowUnlimited) $("#unl").checked = false;
  syncSwitchToggles();
  renderPlans();
  renderKeys();
  $("#ledger").innerHTML = ledgerList(state.ledger || []);
}

function syncSwitchToggles() {
  $$(".switch input[type=checkbox]").forEach(input => {
    const label = input.closest(".switch");
    if (label) label.classList.toggle("on", input.checked);
  });
}
document.addEventListener("change", e => {
  const input = e.target;
  if (input.matches && input.matches(".switch input[type=checkbox]")) input.closest(".switch").classList.toggle("on", input.checked);
});

const tier = () => $("input[name=tier]:checked")?.value || "free";
const chosenPlan = () => state.plans.find(p => p.days === Number($("input[name=days]:checked")?.value));

function renderPlans() {
  const current = Number($("input[name=days]:checked")?.value) || state.plans[0]?.days;
  const selected = state.plans.some(p => p.days === current) ? current : state.plans[0]?.days;
  $("#plans").innerHTML = state.plans.map(p => {
    const price = p[tier()] ?? 0;
    return `<label><input type="radio" name="days" value="${p.days}" ${p.days === selected ? "checked" : ""}>
      <span class="choice"><b>${p.days} ${p.days === 1 ? "day" : "days"}</b><small>${price} credits</small></span></label>`;
  }).join("") || `<p class="hint" style="grid-column:1/-1">No plans are available yet. Ask your administrator to add one.</p>`;
  updateTotal();
}

function totals() {
  const unlimited = $("#unl").checked;
  const count = unlimited ? Number($("#count").value) : 1;
  const plan = chosenPlan();
  const valid = Number.isInteger(count) && count >= 1 && count <= 50;
  return { unlimited, count, plan, valid, cost: plan && valid ? Number(plan[tier()] || 0) * count : 0 };
}

/* The button always says exactly what will be created and what it costs. */
function updateTotal() {
  const { unlimited, count, plan, valid, cost } = totals(), btn = $("#genBtn");
  $("#devBox").classList.toggle("hidden", unlimited);
  $("#countBox").classList.toggle("hidden", !unlimited);
  const short = state.me && cost > Number(state.me.credits || 0);
  const costEl = $("#cost");
  if (costEl) costEl.innerHTML = `<span>${cost.toLocaleString()}</span><small>credits</small>`;
  btn.disabled = !plan || !valid || short;
  btn.textContent = !plan ? "No plan available" : !valid ? "Choose between 1 and 50 keys" : short ? `Not enough credits (needs ${cost})` : `Create ${count} key${count > 1 ? "s" : ""} for ${cost} credits`;
}

$("#genForm").addEventListener("change", e => {
  if (e.target.name === "tier") renderPlans();
  else updateTotal();
});
$("#count").oninput = updateTotal;

$("#genForm").onsubmit = async e => {
  e.preventDefault();
  const { unlimited, count, plan, valid, cost } = totals(), msg = $("#genMsg");
  if (!plan || !valid) return say(msg, "Choose a plan and a valid quantity.", false);
  if (!unlimited && !$("#dev").value.trim()) { $("#dev").focus(); return say(msg, "Enter the customer's device ID, or enable any-device keys.", false); }
  if (state.me && cost > Number(state.me.credits || 0)) return say(msg, `Not enough credits. This purchase needs ${cost}.`, false);
  const btn = $("#genBtn");
  busy(btn, true, "Creating…");
  try {
    const r = await api("/api/reseller/keys", {
      method: "POST",
      body: {
        tier: tier(), days: plan.days, count, unlimited,
        deviceId: unlimited ? "" : $("#dev").value,
        prefix: $("#prefix").value, note: $("#note").value.trim(), expectedCost: cost
      }
    });
    $("#outText").value = r.keys.join("\n");
    $("#out").classList.remove("hidden");
    $("#dev").value = ""; $("#note").value = "";
    say(msg, `Created ${r.keys.length} key${r.keys.length > 1 ? "s" : ""}. ${r.cost} credits used.`);
    toast(`${r.keys.length} key${r.keys.length > 1 ? "s" : ""} created.`);
    await loadState();
  } catch (err) { say(msg, err.message, false); }
  finally { busy(btn, false); updateTotal(); }
};
$("#copyAll").onclick = () => copyText($("#outText").value, "All keys copied");

function renderKeys() {
  const ids = filterKeys(state.keys, "#kSummary", "#kSearch");
  $("#kShown").textContent = `${ids.length} shown`;
  $("#kList").innerHTML = ids.map(k => {
    const d = state.keys[k];
    const actions = [
      `<button class="btn sm ghost" data-act="copy">${icon("copy", "sm")}<span class="hide-xs">Copy</span></button>`,
      d.unlimited === false ? `<button class="btn sm ghost" data-act="device">${icon("cpu", "sm")}<span class="hide-xs">Change device</span></button>` : "",
      d.unlimited === false ? `<button class="btn sm ghost" data-act="reset-device">${icon("reset", "sm")}<span class="hide-xs">Reset</span></button>` : "",
      `<button class="btn sm ghost" data-act="note">${icon("tag", "sm")}<span class="hide-xs">Note</span></button>`,
      d.adminLock ? "" : `<button class="btn sm ${d.active ? "danger" : "success"}" data-act="toggle">${icon("power", "sm")}<span class="hide-xs">${d.active ? "Disable" : "Enable"}</span></button>`
    ].filter(Boolean).join("");
    return ticket(k, d, actions, d.adminLock ? "Disabled by admin" : "");
  }).join("") || emptyBox(
    Object.keys(state.keys).length ? "No keys match" : "No keys yet",
    Object.keys(state.keys).length ? "Try a different filter or search term." : "Open Create to make your first key.",
    "key"
  );
}
bindFilters("#kSummary", renderKeys);
$("#kSearch").oninput = renderKeys;

$("#kList").addEventListener("click", async e => {
  const b = e.target.closest("[data-act]"); if (!b) return;
  const k = b.closest("[data-key]").dataset.key, d = state.keys[k], act = b.dataset.act;
  const patch = async (body, done) => { await api("/api/reseller/keys/" + encodeURIComponent(k), { method: "PATCH", body }); toast(done); await loadState(); };
  if (act === "copy") return copyText(k, "Key copied");
  if (act === "reset-device") return ask({
    title: "Reset device binding?", icon: "reset", text: k + " will be unbound. The next device to verify this key becomes its new bound device.", action: "Reset device", danger: true,
    submit: () => patch({ resetDevice: true }, "Device binding reset")
  });
  if (act === "device") return ask({
    title: "Change device", icon: "cpu", text: k, action: "Save device",
    fields: [{ name: "deviceId", label: "New device ID", value: d.deviceId }],
    submit: v => patch({ deviceId: v.deviceId }, "Device changed")
  });
  if (act === "note") return ask({
    title: "Edit note", icon: "tag", text: k, action: "Save note",
    fields: [{ name: "note", label: "Customer name or note", value: d.note }],
    submit: v => patch({ note: v.note }, "Note saved")
  });
  try { await patch({ active: !d.active }, d.active ? "Key disabled" : "Key enabled"); }
  catch (err) { toast(err.message, false); }
});

$("#loginForm").onsubmit = async e => {
  e.preventDefault();
  const username = $("#user").value.trim(), password = $("#pass").value, btn = $("#loginBtn");
  if (!username || !password) return say($("#loginErr"), "Enter your username and password.", false);
  busy(btn, true, "Checking…");
  try {
    await api("/api/reseller/login", { method: "POST", body: { username, password } });
    $("#pass").value = ""; $("#loginErr").textContent = "";
    await loadState();
    showApp(true);
    toast("Welcome back.");
  } catch (err) { say($("#loginErr"), err.message, false); }
  finally { busy(btn, false); }
};

$$(".logout").forEach(b => b.onclick = async () => {
  try { await api("/api/reseller/logout", { method: "POST" }); } catch (_) {}
  signedOut();
  toast("Signed out.");
});

$("#pwForm").onsubmit = async e => {
  e.preventDefault();
  const btn = e.target.querySelector('button[type="submit"]');
  busy(btn, true, "Changing…");
  try {
    await api("/api/reseller/password", { method: "POST", body: { current: $("#pwCur").value, new: $("#pwNew").value } });
    $("#pwForm").reset();
    say($("#pwMsg"), "Password changed.");
    toast("Password changed.");
  } catch (err) { say($("#pwMsg"), err.message, false); }
  finally { busy(btn, false); }
};

activate = bindTabs(["create", "keys", "history", "account"]);
syncSwitchToggles();

/* Pick up new credits from the admin when the reseller returns to the tab. */
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.me) loadState().catch(() => {});
});

(async () => {
  try { await loadState(); showApp(true); }
  catch (_) { showApp(false); }
})();
