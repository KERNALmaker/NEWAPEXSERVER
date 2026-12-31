/* NDX PANEL — shared UI toolkit (admin + reseller) */
"use strict";

const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const say = (el, text, ok = true) => { if (el) { el.textContent = text; el.className = "form-msg " + (ok ? "ok" : "err"); } };
const emptyBox = (title, text, ico = "key") =>
  `<div class="empty"><span class="empty-ico">${icon(ico)}</span><b>${esc(title)}</b><span>${esc(text)}</span></div>`;

/* ---------------------------------------------------------------- icons */
const ICON = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>',
  users: '<circle cx="9" cy="8" r="3.4"/><path d="M2.8 20c0-3.4 2.8-5.9 6.2-5.9s6.2 2.5 6.2 5.9"/><path d="M16 4.8a3 3 0 010 5.9M18 14c2 .9 3.2 3 3.2 6"/>',
  sliders: '<path d="M4 7h9M17 7h3M4 17h4M12 17h8"/><circle cx="15" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>',
  rocket: '<path d="M13.5 4.5c3-3 6.5-2.5 6.5-2.5s.5 3.5-2.5 6.5l-3.6 3.6-4-4z"/><path d="M9.9 8.1L6 12l6 6 3.9-3.9"/><path d="M6 16l-2 4 4-2"/>',
  palette: '<circle cx="12" cy="12" r="9"/><circle cx="8.4" cy="9.4" r="1.1"/><circle cx="12" cy="7.6" r="1.1"/><circle cx="15.6" cy="9.4" r="1.1"/><path d="M12 21a2.3 2.3 0 010-4.6h2.2a2 2 0 002-2"/>',
  layout: '<rect x="3.5" y="4" width="17" height="16" rx="3"/><path d="M8 9h8M8 13h5"/>',
  folder: '<path d="M3 6.5h6l2 3h10V19H3z"/>',
  code: '<path d="M8 7l-5 5 5 5M16 7l5 5-5 5M13.2 5l-2.4 14"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/>',
  trash: '<path d="M3 6h18M8 6V4a1 1 0 011-1h6a1 1 0 011 1v2M6 6l1 14h10l1-14M10 11v6M14 11v6"/>',
  power: '<path d="M12 3v9"/><path d="M6.2 6.2a8 8 0 1011.6 0"/>',
  reset: '<path d="M3 12a9 9 0 109-9 9 9 0 00-7.5 4"/><path d="M3 4v5h5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M4 12.5l5 5L20 6.5"/>',
  alert: '<path d="M12 8v5M12 17h.01"/><circle cx="12" cy="12" r="9"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  logout: '<path d="M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3"/><path d="M10 17l5-5-5-5M15 12H3"/>',
  shield: '<path d="M12 3l7 3v5.5c0 4.4-3 8-7 9.5-4-1.5-7-5.1-7-9.5V6z"/><path d="M9.2 12l2 2 3.6-4"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.2 1.9"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  database: '<ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 018 0v3"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M3 3l18 18"/><path d="M10.6 6.1A9.8 9.8 0 0112 6c6 0 9.5 6 9.5 6a17 17 0 01-3.2 3.9M6.6 6.7A17.4 17.4 0 002.5 12S6 18 12 18a10 10 0 004.4-1"/>',
  arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chevronRight: '<path d="M9 5l7 7-7 7"/>',
  download: '<path d="M12 3v12M7 10l5 5 5-5"/><path d="M4 21h16"/>',
  upload: '<path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 20h16"/>',
  link: '<path d="M10 13a5 5 0 007.5.5l2-2a5 5 0 00-7-7l-1.2 1.2"/><path d="M14 11a5 5 0 00-7.5-.5l-2 2a5 5 0 007 7l1.2-1.2"/>',
  history: '<path d="M3 12a9 9 0 109-9 9 9 0 00-7.4 4"/><path d="M3 3v5h5"/><path d="M12 8v4.5l3 1.8"/>',
  card: '<rect x="2.5" y="5" width="19" height="14" rx="3"/><path d="M2.5 10h19M6 15h4"/>',
  tag: '<path d="M3 3h8l10 10-8 8L3 11z"/><circle cx="7.5" cy="7.5" r="1.3"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M19 14v5a2 2 0 01-2 2H5a2 2 0 01-2-2V7a2 2 0 012-2h5"/>',
  trend: '<path d="M3 17l6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
  sparkles: '<path d="M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6z"/><path d="M18.5 15l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 010 18M12 3a15 15 0 000 18"/>',
  cpu: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M4 10h3M4 14h3M17 10h3M17 14h3M10 4v3M14 4v3M10 17v3M14 17v3"/>',
  rocketLaunch: '<path d="M5 15l-1 5 5-1M14 4c3 0 6 3 6 6-2.5 5-6.5 7-9.5 8L6 14C7 11 9 6.5 14 4z"/><circle cx="14.5" cy="9.5" r="1.6"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M4 7l8 6 8-6"/>',
  arrowUp: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  arrowDown: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  file: '<path d="M13 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V10z"/><path d="M13 3v7h7"/>'
};
function icon(name, cls = "") {
  return `<svg class="i ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICON[name] || ICON.info}</svg>`;
}

/* ------------------------------------------------------------------ api */
let onSignedOut = () => {};
async function api(url, options = {}) {
  const opts = { credentials: "same-origin", ...options, headers: { ...(options.headers || {}) } };
  if (opts.body && !(opts.body instanceof FormData)) {
    if (typeof opts.body !== "string") opts.body = JSON.stringify(opts.body);
    opts.headers["Content-Type"] = "application/json";
  }
  const r = await fetch(url, opts);
  let data = {};
  try { data = await r.json(); } catch (_) {}
  if (!r.ok) {
    if (r.status === 401 && !String(url).endsWith("/login")) onSignedOut();
    throw new Error(data.error || `Request failed (${r.status}). Try again.`);
  }
  return data;
}

/* ---------------------------------------------------------------- toast */
function toast(text, ok = true) {
  let host = $("#toasts");
  if (!host) { host = document.createElement("div"); host.id = "toasts"; host.className = "toasts"; document.body.appendChild(host); }
  const el = document.createElement("div");
  el.className = "toast" + (ok ? "" : " err");
  el.setAttribute("role", "status");
  el.innerHTML = `<span class="t-ico">${icon(ok ? "check" : "alert", "sm")}</span><span class="t-body">${esc(text)}</span>`;
  host.appendChild(el);
  setTimeout(() => { el.classList.add("leaving"); setTimeout(() => el.remove(), 260); }, 3600);
}

/* --------------------------------------------------------------- clipboard */
async function copyText(text, done = "Copied") {
  if (!text) return;
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
    else {
      const ta = document.createElement("textarea");
      ta.value = text; ta.setAttribute("readonly", ""); ta.style.cssText = "position:fixed;left:-9999px;top:0";
      document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove();
    }
    toast(done);
  } catch (_) { toast("Copy is blocked here. Select the text and copy it.", false); }
}

/* ---------------------------------------------------------------- dialog */
function ask({ title, text = "", fields = [], action = "Save", danger = false, icon: ico = null, submit }) {
  const d = $("#dlg");
  if (!d) return;
  const fieldHtml = fields.map(f => {
    if (f.type === "checkbox") {
      return `<label class="switch ${f.value ? "on" : ""}" data-sw>
        <input type="checkbox" name="${esc(f.name)}" ${f.value ? "checked" : ""}>
        <span class="track"></span>
        <span class="sw-text"><b>${esc(f.label)}</b>${f.hint ? `<small>${esc(f.hint)}</small>` : ""}</span>
      </label>`;
    }
    if (f.type === "select") {
      return `<label class="field"><span class="field-label">${esc(f.label)}</span>
        <select name="${esc(f.name)}">${(f.options || []).map(o => `<option value="${esc(o.value)}" ${String(o.value) === String(f.value) ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select>
        ${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ""}</label>`;
    }
    if (f.type === "textarea") {
      return `<label class="field"><span class="field-label">${esc(f.label)}</span>
        <textarea name="${esc(f.name)}" placeholder="${esc(f.placeholder || "")}">${esc(f.value ?? "")}</textarea>
        ${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ""}</label>`;
    }
    return `<label class="field"><span class="field-label">${esc(f.label)}</span>
      <input name="${esc(f.name)}" type="${esc(f.type || "text")}" value="${esc(f.value ?? "")}" autocomplete="off" spellcheck="false" placeholder="${esc(f.placeholder || "")}">
      ${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ""}</label>`;
  }).join("");

  d.innerHTML = `<form class="dlg-form" novalidate>
    <header>
      <span class="dlg-ico">${icon(ico || (danger ? "alert" : "sparkles"), "sm")}</span>
      <div style="min-width:0"><h2>${esc(title)}</h2>${text ? `<p>${esc(text)}</p>` : ""}</div>
      <button type="button" class="icon-btn sm" data-cancel aria-label="Close">${icon("x", "sm")}</button>
    </header>
    ${fieldHtml}
    <div class="msg err" role="alert"></div>
    <div class="dlg-actions">
      <button type="button" class="btn ghost" data-cancel>Cancel</button>
      <button type="submit" class="btn ${danger ? "danger" : "primary"}">${esc(action)}</button>
    </div>
  </form>`;

  const form = d.querySelector("form");
  d.querySelectorAll("[data-cancel]").forEach(b => b.onclick = () => d.close());
  d.querySelectorAll("[data-sw] input").forEach(input => input.onchange = () => input.closest("[data-sw]").classList.toggle("on", input.checked));
  form.onsubmit = async e => {
    e.preventDefault();
    const values = {};
    fields.forEach(f => {
      const el = form.elements[f.name];
      values[f.name] = f.type === "checkbox" ? !!el.checked : String(el.value || "").trim();
    });
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try { await submit(values); d.close(); }
    catch (err) { say(form.querySelector(".msg"), err.message, false); button.disabled = false; }
  };
  d.showModal();
  const first = d.querySelector("input,select,textarea");
  if (first) setTimeout(() => first.focus(), 30);
}

/* ------------------------------------------------------------- key state */
function keyStatus(d) {
  if (!d.active) return ["Disabled", "off", "off"];
  if (d.expiresAt && Date.now() >= d.expiresAt) return ["Expired", "exp", "expired"];
  return ["Active", "on", "active"];
}
const fmtDate = ms => new Date(ms).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const fmtDay = ms => new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

/* A license rendered as a vault card: progress ring, status rail, action bar. */
function ticket(key, d, actions, extra = "") {
  const [status, cls, id] = keyStatus(d), paid = d.tier === "paid";
  let big = "∞", unit = "forever", share = 100, expiry = "No expiry";
  if (d.expiresAt) {
    const left = Math.max(0, d.expiresAt - Date.now());
    const total = Math.max(1, d.expiresAt - (d.createdAt || 0));
    share = Math.min(100, Math.max(0, left / total * 100));
    if (left >= 86400000) { big = Math.ceil(left / 86400000); unit = "days"; }
    else if (left > 0) { big = Math.ceil(left / 3600000); unit = "hrs"; }
    else { big = "0"; unit = "over"; share = 0; }
    expiry = "Ends " + fmtDay(d.expiresAt);
  }
  const device = d.unlimited !== false ? "Any device" : "Device · " + (d.deviceId || "not bound");
  const meta = [
    `<span class="mi">${icon("cpu")}${esc(device)}</span>`,
    d.expiresAt ? `<span class="mi">${icon("clock")}${esc(expiry)}</span>` : `<span class="mi">${icon("clock")}Lifetime</span>`,
    d.note ? `<span class="mi">${icon("tag")}${esc(d.note)}</span>` : "",
    extra ? `<span class="mi">${icon("users")}${esc(extra)}</span>` : ""
  ].filter(Boolean);

  return `<article class="lic ${paid ? "is-paid" : ""} ${id === "active" ? "is-active" : "is-dead"}" data-key="${esc(key)}">
    <div class="lic-main">
      <div class="lic-top">
        <code class="lic-key">${esc(key)}</code>
        <div class="lic-badges">
          <span class="chip ${cls}"><i class="dot" style="width:5px;height:5px;border-radius:50%;background:currentColor"></i>${status}</span>
          <span class="chip ${paid ? "paid" : "free"}">${paid ? "Paid" : "Free"}</span>
        </div>
      </div>
      <div class="lic-meta">${meta.join("")}</div>
      <div class="lic-actions">${actions}</div>
    </div>
    <div class="lic-side">
      <div class="ring ${paid ? "gold" : ""} ${id === "active" ? "" : "dead"}" style="--p:${share}"><b>${big}</b><small>${unit}</small></div>
      <div class="lic-scale">${d.expiresAt ? (share > 0 ? Math.round(share) + "% left" : "expired") : "no expiry"}</div>
    </div>
    <div class="lic-bar"><i style="width:${share}%"></i></div>
  </article>`;
}

/* Filters: the four summary blocks act as tabs. */
const filters = {};
function filterKeys(all, boxId, searchId) {
  const box = $(boxId), chosen = filters[boxId] || "all";
  const ids = Object.keys(all);
  const count = s => ids.filter(k => keyStatus(all[k])[2] === s).length;
  if (box) {
    box.innerHTML = [["all", "All keys", ids.length], ["active", "Active", count("active")], ["expired", "Expired", count("expired")], ["off", "Disabled", count("off")]]
      .map(([f, name, n]) => `<button type="button" data-filter="${f}" aria-pressed="${f === chosen}"><b>${n}</b><span>${name}</span></button>`).join("");
  }
  const q = ($(searchId)?.value || "").trim().toUpperCase();
  return ids.filter(k => (chosen === "all" || keyStatus(all[k])[2] === chosen) && (!q || k.includes(q) || (all[k].note || "").toUpperCase().includes(q)))
    .sort((a, b) => (all[b].createdAt || 0) - (all[a].createdAt || 0));
}
function bindFilters(boxId, redraw) {
  const box = $(boxId);
  if (!box) return;
  box.addEventListener("click", e => {
    const b = e.target.closest("[data-filter]");
    if (b) { filters[boxId] = b.dataset.filter; redraw(); }
  });
}

function ledgerList(rows) {
  if (!rows.length) return `<div class="empty"><span class="empty-ico">${icon("history")}</span><b>No credit activity yet</b><span>Credits you add or spend will appear here.</span></div>`;
  return `<ul class="ledger">${rows.map(r => {
    const inFlow = r.delta > 0;
    return `<li>
      <span class="lg-ico ${inFlow ? "in" : "out"}">${icon(inFlow ? "arrowDown" : "arrowUp", "sm")}</span>
      <span class="lg-text">${esc(r.reason)}</span>
      <b class="lg-amt ${inFlow ? "in" : "out"}">${inFlow ? "+" : ""}${r.delta}</b>
      <span class="lg-date">${esc(fmtDate(r.created_at))}</span>
      <span class="lg-bal">balance ${r.balance}</span>
    </li>`;
  }).join("")}</ul>`;
}

/* ----------------------------------------------------------------- tabs */
function bindTabs(names) {
  const items = $$(".nav-item[data-tab]");
  const activate = (tab, persist = true) => {
    const btn = items.find(b => b.dataset.tab === tab) || items[0];
    if (!btn) return;
    const id = btn.dataset.tab;
    items.forEach(b => { b.classList.toggle("on", b === btn); b.toggleAttribute("aria-current", b === btn); });
    names.forEach(n => { const sec = $("#tab-" + n); if (sec) sec.classList.toggle("hidden", n !== id); });
    const title = btn.dataset.title || btn.textContent.trim();
    if ($("#pageTitle")) $("#pageTitle").textContent = title;
    if ($("#crumbSection")) $("#crumbSection").textContent = btn.dataset.group || "Workspace";
    document.title = (window.APP_TITLE_PREFIX || "APEX PANEL") + " · " + title;
    if (persist) { try { localStorage.setItem(window.TAB_KEY || "ndx.tab", id); } catch (_) {} }
    closeDrawer();
    window.scrollTo({ top: 0, behavior: "smooth" });
    document.dispatchEvent(new CustomEvent("ndx:tab", { detail: { tab: id } }));
  };
  items.forEach(b => b.onclick = () => activate(b.dataset.tab));
  $$("[data-goto]").forEach(b => b.addEventListener("click", () => activate(b.dataset.goto)));
  let saved = null;
  try { saved = localStorage.getItem(window.TAB_KEY || "ndx.tab"); } catch (_) {}
  activate(names.includes(saved) ? saved : names[0], false);
  return activate;
}

/* --------------------------------------------------------------- drawer */
function openDrawer() { $("#sidebar")?.classList.add("open"); $("#scrim")?.classList.add("show"); }
function closeDrawer() { $("#sidebar")?.classList.remove("open"); $("#scrim")?.classList.remove("show"); }
function initDrawer() {
  $("#menuBtn")?.addEventListener("click", openDrawer);
  $("#sideClose")?.addEventListener("click", closeDrawer);
  $("#scrim")?.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") { closeDrawer(); const d = $("#dlg"); if (d?.open) d.close(); }
  });
}

/* -------------------------------------------------------------- helpers */
function busy(btn, on, label) {
  if (!btn) return;
  if (on) { btn.dataset.label = btn.innerHTML; btn.disabled = true; if (label) btn.innerHTML = `<span class="spinner"></span>${esc(label)}`; }
  else { btn.disabled = false; if (btn.dataset.label) { btn.innerHTML = btn.dataset.label; delete btn.dataset.label; } }
}
const initials = name => String(name || "?").trim().slice(0, 2).toUpperCase();
const sum = (list, fn) => list.reduce((t, x) => t + (Number(fn(x)) || 0), 0);

document.addEventListener("DOMContentLoaded", initDrawer);
if (document.readyState !== "loading") initDrawer();
