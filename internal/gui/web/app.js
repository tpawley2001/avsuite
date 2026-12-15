// AVSuite dashboard.
//
// Every string that came from the scanner (file names, paths, detection
// names) is attacker-controlled: a malware sample picks its own file name.
// So the DOM is only ever built with the h() helper below, which sets text
// with textContent and never parses HTML.
"use strict";

/* ------------------------------------------------------------- helpers -- */

const SVG_NS = "http://www.w3.org/2000/svg";

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked" || k === "disabled" || k === "hidden") el[k] = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  append(el, kids);
  return el;
}

function append(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

function icon(id, cls) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", id.startsWith("i-") ? "0 0 24 24" : "0 0 32 32");
  if (cls) svg.setAttribute("class", cls);
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", "#" + id);
  svg.append(use);
  return svg;
}

// The hero badge: a shield with a status glyph.
function badge(level) {
  const glyph = { ok: "g-check", warn: "g-warn", alert: "g-alert", paused: "g-pause" }[level] || "g-check";
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 32 32");
  svg.setAttribute("aria-hidden", "true");
  for (const id of ["shield", glyph]) {
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", "#" + id);
    svg.append(use);
  }
  return svg;
}

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, credentials: "same-origin" };
  if (init.method !== "GET") init.headers["X-AVSuite"] = "1";
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    throw new Error("AVSuite is not responding. It may have been closed from the tray.");
  }
  if (res.status === 401) {
    showExpired();
    throw new Error("session expired");
  }
  let data = null;
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (!res.ok) throw new Error((data && data.error) || res.statusText);
  return data;
}

function showExpired() {
  const main = document.getElementById("main");
  main.replaceChildren(h("div", { class: "page" },
    h("div", { class: "empty" }, icon("shield"),
      h("p", {}, "This window has lost its connection to AVSuite."),
      h("p", { class: "muted" }, "Open AVSuite again from the Start menu or the tray icon."))));
  stopPolling();
}

function toast(msg, bad) {
  const t = h("div", { class: "toast" + (bad ? " bad" : "") }, msg);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), bad ? 7000 : 3800);
}

function fail(e) {
  if (e && e.message !== "session expired") toast(e.message || String(e), true);
}

const fmt = {
  num: (n) => (n || 0).toLocaleString(),
  bytes(n) {
    n = n || 0;
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + " " + u[i];
  },
  dur(ms) {
    const s = Math.round((ms || 0) / 1000);
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60);
    if (m < 60) return m + "m " + (s % 60) + "s";
    return Math.floor(m / 60) + "h " + (m % 60) + "m";
  },
  ago(t) {
    if (!t) return "never";
    const d = (Date.now() - new Date(t).getTime()) / 1000;
    if (d < 45) return "just now";
    if (d < 3600) return Math.round(d / 60) + " min ago";
    if (d < 86400) return Math.round(d / 3600) + " h ago";
    const days = Math.round(d / 86400);
    if (days < 14) return days + (days === 1 ? " day ago" : " days ago");
    return new Date(t).toLocaleDateString();
  },
  until(t) {
    const m = Math.max(1, Math.round((new Date(t).getTime() - Date.now()) / 60000));
    return m >= 60 ? Math.floor(m / 60) + " h " + (m % 60) + " min" : m + " min";
  },
  when(t) {
    const d = new Date(t);
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) + ", " +
      d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  },
};

function baseName(p) {
  const m = String(p || "").match(/[^\\/]+$/);
  return m ? m[0] : p;
}

function dirName(p) {
  p = String(p || "");
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return i > 0 ? p.slice(0, i) : p;
}

/* -------------------------------------------------------------- dialog -- */

function dialog({ title, body, actions }) {
  const dlg = document.getElementById("dialog");
  return new Promise((resolve) => {
    const close = (v) => { dlg.close(); resolve(v); };
    const foot = h("div", { class: "dlg-foot" },
      (actions || [{ label: "OK", value: true, primary: true }]).map((a) =>
        h("button", {
          class: "btn" + (a.primary ? " primary" : "") + (a.danger ? " danger solid" : ""),
          onclick: () => close(a.value),
        }, a.label)));
    dlg.replaceChildren(h("div", { class: "dlg-body" }, h("h2", {}, title), body), foot);
    dlg.onclose = () => resolve(undefined);
    dlg.oncancel = () => resolve(undefined);
    dlg.showModal();
    const primary = foot.querySelector(".primary, .solid");
    if (primary) primary.focus();
  });
}

/* --------------------------------------------------------------- state -- */

let state = null;
let view = "overview";
let pollTimer = null;
const ui = { scanKind: "quick", customPaths: [], historyFilter: "all", settings: null, settingsDirty: false };

function stopPolling() {
  clearTimeout(pollTimer);
  pollTimer = null;
}

async function poll() {
  clearTimeout(pollTimer);
  try {
    state = await api("/api/state");
    renderChrome();
    if (view === "overview") renderOverview();
    if (view === "scan") await refreshScan();
    if (view === "quarantine" && ui.qPending) renderQuarantine(true);
  } catch (e) {
    if (e.message === "session expired") return;
    document.getElementById("brand-status").textContent = "Not responding";
  }
  const busy = state && ((state.scan && state.scan.running) || (state.update && state.update.running));
  pollTimer = setTimeout(poll, document.hidden ? 10000 : busy ? 900 : 3000);
}

document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

function renderChrome() {
  if (!state) return;
  document.getElementById("version").textContent = "AVSuite " + state.version;
  const bs = document.getElementById("brand-status");
  const short = { ok: "Protected", warn: "Needs attention", alert: "Threats found", paused: state.protection.state === "off" ? "Real-time off" : "Paused" };
  bs.textContent = short[state.health.level] || state.health.title;
  bs.className = "brand-sub " + (state.health.level === "paused" ? "warn" : state.health.level);

  const sb = document.getElementById("nav-scan-badge");
  if (state.scan && state.scan.running) {
    sb.hidden = false; sb.className = "nav-badge live"; sb.textContent = "…";
  } else if (state.unseen_threats > 0) {
    sb.hidden = false; sb.className = "nav-badge"; sb.textContent = state.unseen_threats;
  } else sb.hidden = true;
  const qb = document.getElementById("nav-q-badge");
  qb.hidden = !state.quarantine_count;
  qb.textContent = state.quarantine_count;
}

/* -------------------------------------------------------------- router -- */

const views = {
  overview: () => renderOverview(),
  scan: () => renderScan(),
  quarantine: () => renderQuarantine(),
  history: () => renderHistory(),
  settings: () => renderSettings(),
};

async function route() {
  const next = (location.hash || "#overview").slice(1);
  if (view === "settings" && next !== "settings" && ui.settingsDirty) {
    const leave = await dialog({
      title: "Discard changes?",
      body: h("p", {}, "Your settings changes have not been saved."),
      actions: [{ label: "Keep editing", value: false }, { label: "Discard", value: true, danger: true }],
    });
    if (!leave) { history.replaceState(null, "", "#settings"); return; }
    ui.settingsDirty = false;
    ui.settings = null;
  }
  view = views[next] ? next : "overview";
  for (const a of document.querySelectorAll(".nav")) a.classList.toggle("active", a.dataset.view === view);
  document.getElementById("main").replaceChildren();
  await views[view]();
  document.getElementById("main").focus({ preventScroll: true });
}

window.addEventListener("hashchange", route);

function page(title, sub, ...rest) {
  return h("div", { class: "page" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, title), sub ? h("p", { class: "sub" }, sub) : null), rest.shift()),
    rest);
}

function mount(node) {
  const main = document.getElementById("main");
  const y = main.scrollTop;
  main.replaceChildren(node);
  main.scrollTop = y;
}

/* ------------------------------------------------------------- actions -- */

async function startScan(kind, paths) {
  try {
    await api("/api/scan", { method: "POST", body: { kind, paths } });
    if (view !== "scan") location.hash = "#scan";
    else poll();
  } catch (e) { fail(e); }
}

async function updateDefinitions() {
  try {
    await api("/api/update", { method: "POST", body: {} });
    toast("Updating virus definitions…");
    poll();
  } catch (e) { fail(e); }
}

async function repairServices() {
  const ok = await dialog({
    title: "Repair the ClamAV service",
    body: [h("p", {}, "AVSuite will re-register and start the ClamAV scanning and update services."),
      h("p", { class: "muted" }, "Windows will ask for administrator permission.")],
    actions: [{ label: "Cancel", value: false }, { label: "Repair", value: true, primary: true }],
  });
  if (!ok) return;
  try {
    await api("/api/repair", { method: "POST", body: {} });
    toast("Repair started. The status updates once the service answers.");
  } catch (e) { fail(e); }
}

async function setProtection(action, minutes) {
  try {
    state = await api("/api/protection", { method: "POST", body: { action, minutes } });
    renderChrome();
    if (view === "overview") renderOverview();
  } catch (e) { fail(e); }
}

async function pauseDialog() {
  const choice = await dialog({
    title: "Pause real-time protection?",
    body: [h("p", {}, "New and changed files will not be checked while protection is paused. It turns back on by itself."),
      h("p", { class: "muted" }, "Windows Defender keeps running either way.")],
    actions: [{ label: "Cancel", value: 0 }, { label: "15 minutes", value: 15 }, { label: "1 hour", value: 60 }, { label: "4 hours", value: 240, primary: true }],
  });
  if (choice) setProtection("pause", choice);
}

async function acknowledge() {
  try { await api("/api/ack", { method: "POST", body: {} }); poll(); } catch (e) { fail(e); }
}

async function openFolder(what, path) {
  try { await api("/api/open", { method: "POST", body: { what, path } }); } catch (e) { fail(e); }
}

/* ------------------------------------------------------------ overview -- */

function renderOverview() {
  if (!state) { mount(page("Overview", "Loading…")); return; }
  const s = state;
  const hl = s.health;
  const prot = s.protection;
  const eng = s.engines || {};

  // Hero: what is wrong, and the one button that fixes it.
  const actions = [];
  if (s.unseen_threats > 0) {
    actions.push(h("button", { class: "btn primary lg", onclick: () => { location.hash = "#history"; } }, "Review threats"));
    actions.push(h("button", { class: "btn lg", onclick: acknowledge }, "Dismiss"));
  }
  if (prot.state === "paused") actions.push(h("button", { class: "btn primary lg", onclick: () => setProtection("resume") }, "Turn on now"));
  if (prot.state === "off") actions.push(h("button", { class: "btn primary lg", onclick: () => { location.hash = "#settings"; } }, "Open settings"));
  if (s.config.clamav && !eng.clamd_reachable) actions.push(h("button", { class: "btn lg", onclick: repairServices }, "Repair ClamAV service"));
  if (s.config.clamav && s.signatures.known && s.signatures.age_hours > 72 && !s.update.running) actions.push(h("button", { class: "btn lg", onclick: updateDefinitions }, "Update definitions"));
  const au = s.app_update;
  if (au && au.available && !au.auto_install && !["downloading", "installing"].includes(au.state)) {
    actions.push(h("button", { class: "btn lg", onclick: () => appUpdate("install") }, "Install AVSuite " + au.available.version));
  }
  if (!actions.length || hl.level === "ok") {
    const scanning = s.scan && s.scan.running;
    actions.unshift(h("button", { class: "btn primary lg", disabled: scanning, onclick: () => startScan("quick") }, scanning ? "Scan in progress…" : "Quick scan"));
  }
  let reasons = hl.reasons || [];
  if (!reasons.length && hl.level === "ok") {
    reasons = [prot.state === "on"
      ? `Real-time protection is watching ${fmt.num(prot.directories)} folder${prot.directories === 1 ? "" : "s"}, with Windows Defender alongside.`
      : "Checking which engines are available…"];
  }
  if (prot.state === "paused" && prot.paused_until) reasons = [`Turns back on automatically in ${fmt.until(prot.paused_until)}.`, ...reasons];

  const hero = h("section", { class: "hero " + hl.level },
    h("div", { class: "hero-icon" }, badge(hl.level)),
    h("div", { class: "hero-body" },
      h("h1", { class: "hero-title" }, hl.title),
      h("ul", { class: "hero-reasons" }, reasons.map((r) => h("li", {}, r))),
      h("div", { class: "hero-actions" }, actions)));

  // Tiles.
  const protDot = { on: "ok", paused: "warn", off: "off", error: "bad", starting: "off" }[prot.state] || "off";
  const protMain = { on: "On", paused: "Paused", off: "Off", error: "Not running", starting: "Starting…" }[prot.state];
  const protDetail = prot.state === "on"
    ? `${fmt.num(prot.directories)} folder${prot.directories === 1 ? "" : "s"} watched · ${prot.action === "report" ? "report only" : "quarantines threats"}`
    : prot.state === "paused" ? `Resumes in ${fmt.until(prot.paused_until)}`
    : prot.state === "error" ? prot.error : prot.state === "off" ? "Turned off in settings"
    : prot.state === "starting" ? `Setting up folder watches (${fmt.num(prot.directories)} so far)…` : "";
  const tProt = tile("i-home", "Real-time protection", protDot, protMain, protDetail,
    prot.state === "on" ? h("button", { class: "btn sm", onclick: pauseDialog }, "Pause")
      : prot.state === "paused" ? h("button", { class: "btn sm primary", onclick: () => setProtection("resume") }, "Resume")
      : prot.state === "off" ? h("button", { class: "btn sm", onclick: () => { location.hash = "#settings"; } }, "Settings") : null);

  const sig = s.signatures;
  const up = s.update;
  let sigDot = "ok", sigMain = "Up to date", sigDetail = "";
  if (!s.config.clamav) { sigDot = "off"; sigMain = "ClamAV off"; }
  else if (!sig.known) { sigDot = "warn"; sigMain = "Unknown"; sigDetail = "No signature database found yet"; }
  else {
    sigDetail = `Released ${fmt.ago(sig.updated_at)}` + (sig.version ? ` · version ${sig.version}` : "");
    if (sig.age_hours > 72) { sigDot = "warn"; sigMain = Math.floor(sig.age_hours / 24) + " days old"; }
  }
  if (up.running) { sigMain = "Updating…"; sigDot = "off"; }
  else if (up.finished && !up.ok) sigDetail = "Last update failed: " + (up.error || "unknown error");
  const tSig = tile("i-vault", "Virus definitions", sigDot, sigMain, sigDetail,
    h("button", { class: "btn sm", disabled: up.running || !s.config.clamav, onclick: updateDefinitions },
      up.running ? [h("span", { class: "spin" }), "Updating"] : "Update now"));

  const ls = s.last_scan;
  const scanning = s.scan && s.scan.running;
  let lsDot = "off", lsMain = "Never", lsDetail = "Run a quick scan to check the usual hiding places.";
  if (scanning) { lsMain = "Scanning…"; lsDetail = `${fmt.num(s.scan.files)} files checked so far`; lsDot = "ok"; }
  else if (ls) {
    lsMain = fmt.ago(ls.time);
    lsDetail = ls.title + " · " + ls.detail;
    lsDot = ls.threats > 0 ? "bad" : ls.level === "warn" ? "warn" : "ok";
  }
  const tScan = tile("i-scan", "Last scan", lsDot, lsMain, lsDetail,
    h("button", { class: "btn sm", onclick: () => { location.hash = "#scan"; } }, scanning ? "View progress" : "Scan options"));

  const tQ = tile("i-vault", "Quarantine", s.quarantine_count ? "warn" : "ok",
    s.quarantine_count ? `${s.quarantine_count} file${s.quarantine_count === 1 ? "" : "s"}` : "Empty",
    s.quarantine_count ? "Encrypted and harmless. Every file can be restored." : "Nothing has been quarantined.",
    h("button", { class: "btn sm", onclick: () => { location.hash = "#quarantine"; } }, "Open"));

  // Engines.
  const engines = h("div", { class: "card rows" },
    engineRow("ClamAV signatures", s.config.clamav,
      eng.clamd_reachable ? ["ok", "Running"] : ["bad", "Not responding"],
      eng.clamd_reachable ? eng.clamd_version : (eng.clamd_error || "The clamd service is not answering."),
      !eng.clamd_reachable && s.config.clamav ? h("button", { class: "btn sm", onclick: repairServices }, "Repair") : null),
    engineRow("YARA rules", s.config.yara,
      eng.yara_available ? ["ok", "Loaded"] : ["bad", "Unavailable"],
      eng.yara_available ? `${eng.yara_rule_count} rule file${eng.yara_rule_count === 1 ? "" : "s"}` : (eng.yara_error || "")),
    engineRow("Executable heuristics", s.config.heuristics, ["ok", "On"],
      "Flags packed, injected or tampered Windows programs."),
    engineRow("Hash reputation", s.config.reputation, ["ok", "On"],
      s.config.reputation ? "File hashes are checked against MalwareBazaar." : "Off by default: it sends file hashes to abuse.ch."),
    engineRow("VirusTotal second opinion", s.virustotal && s.virustotal.enabled,
      s.virustotal && s.virustotal.last_error ? ["bad", "Problem"] : ["ok", "On"], vtOverviewSub(s.virustotal),
      !(s.virustotal && s.virustotal.enabled) ? h("button", { class: "btn sm", onclick: () => { location.hash = "#settings"; } }, "Set up") : null));

  const feed = s.recent && s.recent.length
    ? h("div", { class: "card feed" }, s.recent.map(feedItem))
    : h("div", { class: "card empty" }, "No activity yet.");

  mount(h("div", { class: "page" },
    hero,
    h("div", { class: "tiles" }, tProt, tSig, tScan, tQ),
    h("div", { class: "section" }, h("div", { class: "section-head" }, h("h2", {}, "Detection engines"),
      h("button", { class: "btn ghost sm", onclick: async () => { try { state = await api("/api/refresh", { method: "POST", body: {} }); renderOverview(); toast("Status refreshed"); } catch (e) { fail(e); } } }, "Check again")), engines),
    h("div", { class: "section" }, h("div", { class: "section-head" }, h("h2", {}, "Recent activity"),
      h("a", { class: "btn ghost sm", href: "#history" }, "View all")), feed)));
}

function tile(ic, label, dot, main, detail, action) {
  return h("div", { class: "card tile" },
    h("div", { class: "tile-head" }, label, h("span", { class: "dot " + dot })),
    h("div", { class: "tile-main" }, main),
    h("div", { class: "tile-detail" }, detail || ""),
    action ? h("div", { class: "tile-actions" }, action) : null);
}

function engineRow(name, enabled, [cls, label], sub, action) {
  return h("div", { class: "row" },
    h("span", { class: "dot " + (enabled ? cls : "off") }),
    h("div", { class: "row-main" }, h("div", { class: "row-title" }, name), h("div", { class: "row-sub" }, enabled ? sub : "Turned off in settings")),
    action,
    h("span", { class: "pill " + (enabled ? (cls === "ok" ? "ok" : "bad") : "") }, enabled ? label : "Off"));
}

const kindIcon = { scan: "i-scan", detection: "g-alert", quarantine: "i-vault", restore: "i-vault", delete: "i-vault", update: "i-clock", protection: "i-home", settings: "i-gear", opinion: "i-scan" };

function feedItem(ev) {
  let cls = ev.level === "alert" ? "alert" : ev.level === "warn" ? "warn" : "info";
  if (ev.kind === "scan" && ev.level === "info") cls = "ok";
  const ic = ev.kind === "detection" ? alertIcon() : icon(kindIcon[ev.kind] || "i-clock");
  return h("div", { class: "feed-item" },
    h("div", { class: "feed-icon " + cls }, ic),
    h("div", { class: "feed-body" },
      h("div", { class: "feed-title" }, ev.title),
      ev.detail && !(ev.kind === "quarantine") ? h("div", { class: "feed-detail" }, ev.detail) : null,
      ev.path && ev.kind !== "scan" ? h("div", { class: "feed-path" }, ev.path) : null),
    h("div", { class: "feed-time", title: new Date(ev.time).toLocaleString() }, fmt.ago(ev.time)));
}

function alertIcon() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  const p = document.createElementNS(SVG_NS, "path");
  p.setAttribute("d", "M12 3.5 2.8 19.5h18.4zM12 10v4.5M12 17.2v.3");
  p.setAttribute("fill", "none");
  p.setAttribute("stroke", "currentColor");
  p.setAttribute("stroke-width", "1.9");
  p.setAttribute("stroke-linejoin", "round");
  p.setAttribute("stroke-linecap", "round");
  svg.append(p);
  return svg;
}

/* ---------------------------------------------------------------- scan -- */

let scanData = null;

async function refreshScan() {
  try {
    scanData = await api("/api/scan");
    // Don't rebuild the page under someone typing a path.
    const a = document.activeElement;
    if (a && a.tagName === "INPUT" && document.getElementById("main").contains(a)) return;
    renderScan(true);
  } catch (e) { fail(e); }
}

async function renderScan(fromPoll) {
  if (!fromPoll) {
    if (!scanData) mount(page("Scan", "Loading…"));
    await refreshScan();
    return;
  }
  const sc = scanData.scan;
  const running = sc && sc.running;

  const choice = (kind, title, desc, meta) => h("button", {
    class: "choice" + (ui.scanKind === kind ? " on" : ""), disabled: running,
    onclick: () => { ui.scanKind = kind; renderScan(true); },
  }, h("div", { class: "choice-title" }, title, h("span", { class: "radio" })), h("div", { class: "choice-desc" }, desc), h("div", { class: "choice-meta" }, meta));

  const quick = scanData.quick_paths || [];
  const full = scanData.full_paths || [];
  const choices = h("div", { class: "choices" },
    choice("quick", "Quick scan", "Downloads, Desktop, temporary files and startup folders: where malware usually lands first.", `${quick.length} locations · usually a few minutes`),
    choice("full", "Full scan", "Every file on your local drives, apart from Windows system folders that are excluded.", `${full.join("  ") || "all drives"} · can take hours`),
    choice("custom", "Custom scan", "Pick the folders or files to check.", ui.customPaths.length ? `${ui.customPaths.length} selected` : "Choose below"));

  let custom = null;
  if (ui.scanKind === "custom" && !running) {
    custom = h("div", { class: "card section" }, h("h2", {}, "Locations to scan"),
      listEditor(ui.customPaths, (v) => { ui.customPaths = v; renderScan(true); }, "C:\\Users\\you\\Downloads\\setup.exe"));
  }

  const startBtn = h("button", {
    class: "btn primary lg", disabled: running || (ui.scanKind === "custom" && !ui.customPaths.length),
    onclick: () => startScan(ui.scanKind, ui.scanKind === "custom" ? ui.customPaths : []),
  }, "Scan now");

  const parts = [choices, custom, running ? null : h("div", { class: "scan-bar" }, startBtn,
    h("span", { class: "muted" }, state && state.config.auto_quarantine
      ? "Threats will be moved to quarantine automatically."
      : "Nothing is moved without asking: you choose what to quarantine."))];

  if (sc) parts.push(scanProgress(sc));
  if (sc && (sc.findings || []).length) parts.push(findingsTable(sc));
  else if (sc && !running && !sc.cancelled && !sc.error) {
    parts.push(h("div", { class: "card section empty" }, icon("shield"), h("div", {}, `No threats found in ${fmt.num(sc.files)} files.`)));
  }
  mount(page("Scan", "Check files on demand. Real-time protection keeps running meanwhile.", null, parts));
}

function scanProgress(sc) {
  const running = sc.running;
  const threats = sc.threats || 0;
  const title = running ? `${kindLabel(sc.kind)} in progress`
    : sc.cancelled ? `${kindLabel(sc.kind)} stopped`
    : sc.error ? `${kindLabel(sc.kind)} failed`
    : `${kindLabel(sc.kind)} complete`;
  const bar = h("div", { class: "progress" + (running ? "" : sc.cancelled ? " stopped" : threats ? " done bad" : " done") }, h("div"));
  const rate = sc.elapsed_ms > 2000 ? Math.round(sc.files / (sc.elapsed_ms / 1000)) : null;
  return h("div", { class: "card section" },
    h("div", { class: "section-head" },
      h("div", {}, h("h2", {}, title),
        h("div", { class: "muted" }, running ? `Started ${fmt.ago(sc.started)} · ${sc.roots.length} location${sc.roots.length === 1 ? "" : "s"}`
          : `${fmt.when(sc.finished)} · took ${fmt.dur(sc.elapsed_ms)}`)),
      running ? h("button", { class: "btn danger", onclick: async () => { try { await api("/api/scan/cancel", { method: "POST", body: {} }); } catch (e) { fail(e); } } }, "Stop scan") : null),
    bar,
    h("div", { class: "stats" },
      stat(fmt.num(sc.files), "files checked"),
      stat(fmt.bytes(sc.bytes), "scanned"),
      stat(fmt.num(threats), threats === 1 ? "threat" : "threats", threats ? "bad" : ""),
      stat(running ? (rate ? fmt.num(rate) + "/s" : "…") : fmt.num(sc.errors), running ? "speed" : "could not be read")),
    running && sc.current ? h("div", { class: "current", title: sc.current }, h("bdi", {}, sc.current)) : null,
    sc.error ? h("div", { class: "banner bad section" }, sc.error) : null,
    !running && sc.errors > 0 ? h("p", { class: "muted" }, `${fmt.num(sc.errors)} file${sc.errors === 1 ? "" : "s"} could not be scanned (locked or unreadable). That is not the same as clean; check the Overview if the count is high.`) : null);
}

function stat(n, l, cls) {
  return h("div", { class: "stat " + (cls || "") }, h("div", { class: "stat-n" }, n), h("div", { class: "stat-l" }, l));
}

function kindLabel(k) { return { quick: "Quick scan", full: "Full scan" }[k] || "Custom scan"; }

function verdictPill(v) {
  return v === "malicious" ? h("span", { class: "pill bad" }, "Threat") : h("span", { class: "pill warn" }, "Suspicious");
}

function findingsTable(sc) {
  const pending = sc.findings.filter((f) => !f.quarantined && f.verdict === "malicious").length;
  const rows = sc.findings.map((f) => h("tr", {},
    h("td", {}, verdictPill(f.verdict)),
    h("td", {}, h("div", { class: "file-name" }, baseName(f.path)), h("div", { class: "file-path" }, dirName(f.path)),
      f.error ? h("div", { class: "det-engine" }, "⚠ " + f.error) : null),
    h("td", { class: "det" }, (f.detections || []).map((d) => h("div", {}, d.name, " ", h("span", { class: "det-engine" }, d.engine))),
      (f.detections || []).filter((d) => d.detail).slice(0, 1).map((d) => h("div", { class: "det-engine" }, d.detail)),
      vtLine(f.sha256, f.virustotal, f.virustotal_pending, refreshScan)),
    h("td", { class: "actions-cell" }, h("div", { class: "actions" },
      f.quarantined ? h("span", { class: "pill ok" }, "Quarantined")
        : [h("button", { class: "btn sm", onclick: () => openFolder("path", f.path) }, "Show"),
          h("button", { class: "btn sm primary", onclick: () => quarantineFinding(f.path) }, "Quarantine")]))));
  return h("div", { class: "card section" },
    h("div", { class: "section-head" }, h("h2", {}, `Found ${sc.findings.length + (sc.findings_dropped || 0)}`),
      pending > 1 && !sc.running ? h("button", { class: "btn primary", onclick: () => quarantineFinding("") }, `Quarantine all ${pending} threats`) : null),
    sc.findings.some((f) => f.verdict === "suspicious")
      ? h("p", { class: "muted" }, "“Suspicious” comes from heuristics only, which are the layer most likely to be wrong. Check those files before quarantining them.") : null,
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Verdict"), h("th", {}, "File"), h("th", {}, "Detection"), h("th", {}))),
      h("tbody", {}, rows))),
    sc.findings_dropped ? h("p", { class: "muted" }, `${sc.findings_dropped} more not shown.`) : null);
}

async function quarantineFinding(path) {
  try {
    const r = await api("/api/scan/quarantine", { method: "POST", body: path ? { path } : { all: true } });
    if (r.error) toast(r.error, true);
    else toast(r.quarantined === 1 ? "Moved to quarantine" : `Moved ${r.quarantined} files to quarantine`);
    poll();
  } catch (e) { fail(e); }
}

/* ---------------------------------------------------------- virustotal -- */

// vtLine is the VirusTotal second opinion for one file: the answer if there
// is one, a "Check" button if the feature is on, nothing if it is off.
function vtLine(sha, rep, pending, refresh) {
  if (!sha) return null;
  const vt = state && state.virustotal;
  const link = h("a", { href: "#", class: "vt-link", title: "Open this file's VirusTotal page in your browser",
    onclick: (ev) => { ev.preventDefault(); vtOpen(sha); } }, "VirusTotal ↗");
  if (rep) {
    const pill = {
      malicious: ["bad", "VirusTotal: malicious"],
      few: ["warn", "VirusTotal: few engines"],
      clean: ["ok", "VirusTotal: clean"],
      unknown: ["", "VirusTotal: not seen"],
    }[rep.assessment] || ["", "VirusTotal"];
    let text;
    if (!rep.found) text = "No one has submitted this file to VirusTotal.";
    else {
      text = `${rep.malicious} of ${rep.engines} engines flag it`;
      if (rep.malicious === 0 && rep.suspicious) text += `, ${rep.suspicious} call it suspicious`;
      if (rep.label && rep.malicious) text += ` · ${rep.label}`;
    }
    return h("div", { class: "vt", title: "Checked " + new Date(rep.checked_at).toLocaleString() },
      h("span", { class: "pill " + pill[0] }, pill[1]), h("span", { class: "vt-text" }, text), link);
  }
  if (pending) return h("div", { class: "vt muted" }, h("span", { class: "spin" }), "Asking VirusTotal…");
  if (vt && vt.enabled) {
    return h("div", { class: "vt" },
      h("button", { class: "btn sm ghost", onclick: (ev) => vtCheck(sha, ev.currentTarget, refresh) }, "Check on VirusTotal"));
  }
  return null;
}

async function vtCheck(sha, btn, refresh) {
  btn.disabled = true;
  btn.replaceChildren(h("span", { class: "spin" }), "Checking…");
  try {
    const r = await api("/api/virustotal", { method: "POST", body: { sha256: sha } });
    toast("VirusTotal: " + r.summary);
  } catch (e) { fail(e); }
  if (refresh) refresh();
}

async function vtOpen(sha) {
  try { await api("/api/virustotal/open", { method: "POST", body: { sha256: sha } }); } catch (e) { fail(e); }
}

async function vtTestKey(key, btn) {
  btn.disabled = true;
  const label = btn.textContent;
  btn.replaceChildren(h("span", { class: "spin" }), "Testing…");
  try {
    const r = await api("/api/virustotal/test", { method: "POST", body: { api_key: key } });
    toast("Key works. Test file: " + r.summary);
  } catch (e) { fail(e); }
  btn.disabled = false;
  btn.textContent = label;
}

function vtOverviewSub(vt) {
  if (!vt) return "";
  if (!vt.enabled) return "Off: a second opinion from about 70 engines on files AVSuite flags. Needs a free API key.";
  if (vt.last_error) return vt.last_error;
  const u = vt.usage || {};
  let s = (vt.auto_check ? "Flagged files are checked automatically." : "Checked when you ask.") +
    ` ${u.used_today || 0} of ${u.daily_limit || 500} lookups used today.`;
  if (vt.pending) s += ` ${vt.pending} waiting.`;
  return s;
}

/* ---------------------------------------------------------- quarantine -- */

async function renderQuarantine(quiet) {
  if (!quiet) mount(page("Quarantine", "Loading…"));
  let entries;
  try { entries = (await api("/api/quarantine")).entries || []; } catch (e) { fail(e); return; }
  if (view !== "quarantine") return;
  ui.qPending = entries.some((e) => e.virustotal_pending);
  const active = entries.filter((e) => !e.restored);
  const restored = entries.filter((e) => e.restored);

  const body = active.length
    ? h("div", { class: "card table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "Detection"), h("th", {}, "Quarantined"), h("th", {}))),
      h("tbody", {}, active.map(qRow))))
    : h("div", { class: "card empty" }, icon("i-vault"), h("div", {}, "Quarantine is empty."));

  mount(page("Quarantine",
    "Quarantined files are encrypted, so they cannot run. Each one can be restored exactly as it was.", null,
    body,
    restored.length ? h("div", { class: "section" }, h("h2", {}, "Restored"),
      h("div", { class: "card table-wrap" }, h("table", {}, h("tbody", {}, restored.map(qRow))))) : null));
}

function qRow(e) {
  return h("tr", {},
    h("td", {}, h("div", { class: "file-name" }, baseName(e.original_path)), h("div", { class: "file-path" }, dirName(e.original_path)),
      h("div", { class: "det-engine" }, fmt.bytes(e.size), " · ", h("span", { class: "mono", title: "SHA-256 " + e.sha256 }, (e.sha256 || "").slice(0, 16) + "…"))),
    h("td", { class: "det" }, h("div", {}, e.detection), h("div", { class: "det-engine" }, e.engine + (e.severity ? " · " + e.severity : "")),
      vtLine(e.sha256, e.virustotal, e.virustotal_pending, () => renderQuarantine(true))),
    h("td", { title: new Date(e.quarantined_at).toLocaleString() }, fmt.when(e.quarantined_at)),
    h("td", { class: "actions-cell" }, h("div", { class: "actions" },
      e.restored ? h("span", { class: "pill" }, "Restored") : h("button", { class: "btn sm", onclick: () => restoreEntry(e) }, "Restore"),
      h("button", { class: "btn sm", onclick: () => verifyEntry(e) }, "Verify"),
      h("button", { class: "btn sm danger", onclick: () => deleteEntry(e) }, "Delete"))));
}

async function restoreEntry(e) {
  const exclude = h("input", { type: "checkbox", checked: true });
  const ok = await dialog({
    title: "Restore " + baseName(e.original_path) + "?",
    body: [
      h("p", {}, "Only restore a file you trust. AVSuite flagged it as ", h("strong", {}, e.detection), "."),
      h("p", { class: "mono" }, e.original_path),
      h("label", { class: "check" }, exclude, h("span", {}, "Don't scan this file again",
        h("small", {}, "Without this, real-time protection would quarantine it again as soon as it reappears."))),
      h("p", { class: "muted" }, "If a file already exists at that path, the restored copy is saved next to it."),
    ],
    actions: [{ label: "Cancel", value: false }, { label: "Restore", value: true, primary: true }],
  });
  if (!ok) return;
  try {
    const r = await api("/api/quarantine/restore", { method: "POST", body: { id: e.id, exclude: exclude.checked } });
    toast("Restored to " + r.path);
    renderQuarantine();
    poll();
  } catch (err) { fail(err); }
}

async function verifyEntry(e) {
  try {
    const r = await api("/api/quarantine/verify", { method: "POST", body: { id: e.id } });
    if (r.ok) toast("Intact: decrypts to the original SHA-256.");
    else toast("Verification failed: " + r.error, true);
  } catch (err) { fail(err); }
}

async function deleteEntry(e) {
  const ok = await dialog({
    title: "Delete permanently?",
    body: [h("p", {}, baseName(e.original_path) + " will be gone for good. This cannot be undone."),
      h("p", { class: "muted" }, "Keeping it in quarantine is harmless: the file is encrypted and cannot run.")],
    actions: [{ label: "Keep it", value: false }, { label: "Delete forever", value: true, danger: true }],
  });
  if (!ok) return;
  try {
    await api("/api/quarantine/delete", { method: "POST", body: { id: e.id } });
    toast("Deleted");
    renderQuarantine();
    poll();
  } catch (err) { fail(err); }
}

/* ------------------------------------------------------------- history -- */

async function renderHistory() {
  mount(page("History", "Loading…"));
  let evs;
  try { evs = (await api("/api/events?limit=500")).events || []; } catch (e) { fail(e); return; }
  if (state && state.unseen_threats) acknowledge();

  const filters = {
    all: () => true,
    threats: (e) => e.kind === "detection" || e.kind === "opinion" || e.kind === "quarantine" || e.kind === "restore" || e.kind === "delete",
    scans: (e) => e.kind === "scan",
    updates: (e) => e.kind === "update",
    changes: (e) => e.kind === "settings" || e.kind === "protection",
  };
  const labels = { all: "All", threats: "Threats", scans: "Scans", updates: "Updates", changes: "Changes" };
  const shown = evs.filter(filters[ui.historyFilter]);
  const chips = h("div", { class: "chips" }, Object.keys(filters).map((k) =>
    h("button", { class: "chip" + (ui.historyFilter === k ? " on" : ""), onclick: () => { ui.historyFilter = k; renderHistory(); } }, labels[k])));

  mount(page("History", "Everything AVSuite has done on this PC: scans, detections and changes.", chips,
    shown.length ? h("div", { class: "card feed" }, shown.map(feedItem)) : h("div", { class: "card empty" }, "Nothing here yet."),
    h("p", { class: "muted section" }, "Detailed logs: ", h("a", { href: "#", onclick: (ev) => { ev.preventDefault(); openFolder("logs"); } }, "open the log folder"), ".")));
}

/* ------------------------------------------------------------ settings -- */

async function renderSettings() {
  if (!ui.settings) {
    mount(page("Settings", "Loading…"));
    try { ui.settings = await api("/api/settings"); } catch (e) { fail(e); return; }
    ui.settingsDirty = false;
  }
  const s = ui.settings;
  const set = (k, v) => { s[k] = v; ui.settingsDirty = true; renderSettings(); };

  const sw = (k) => h("label", { class: "switch" }, h("input", { type: "checkbox", checked: s[k], onchange: (e) => set(k, e.target.checked) }), h("span"));
  const row = (title, desc, control) => h("div", { class: "set-row" },
    h("div", { class: "set-label" }, h("div", { class: "set-title" }, title), desc ? h("div", { class: "set-desc" }, desc) : null),
    h("div", { class: "set-control" }, control));
  const stack = (title, desc, control) => h("div", { class: "set-row stack" },
    h("div", { class: "set-label" }, h("div", { class: "set-title" }, title), desc ? h("div", { class: "set-desc" }, desc) : null), control);

  const seg = (k, opts) => h("div", { class: "seg" }, opts.map(([v, l]) =>
    h("button", { class: s[k] === v ? "on" : "", onclick: () => set(k, v) }, l)));

  const num = (k, min, max) => h("input", {
    type: "number", min, max, value: s[k],
    onchange: (e) => set(k, Math.max(min, Math.min(max, parseInt(e.target.value, 10) || min))),
  });

  const rt = h("div", { class: "card set-group" }, h("h2", {}, "Real-time protection"),
    row("Real-time protection", "Scans new and changed files in your watched folders as soon as they settle.", sw("realtime_enabled")),
    row("When a threat is found", "Quarantine is reversible. “Report only” leaves the file in place and just tells you; it is a good way to trial AVSuite for a few days.",
      seg("realtime_action", [["quarantine", "Quarantine"], ["report", "Report only"]])),
    stack("Watched folders", "Subfolders are included.", listEditor(s.watch_paths, (v) => set("watch_paths", v), "C:\\Users\\you\\Downloads")));

  const scanning = h("div", { class: "card set-group section" }, h("h2", {}, "Scanning"),
    row("Quarantine threats found by manual scans", "When off, a scan lists what it found and you decide.", sw("auto_quarantine")),
    row("Skip files larger than", "Very large files are slow to scan and rarely malware.", h("span", { class: "set-control" }, num("max_file_size_mb", 1, 4096), "MB")),
    stack("Exclusions", "Files and folders that are never scanned. Exclude only things you trust.",
      listEditor(s.exclude_paths, (v) => set("exclude_paths", v), "C:\\path\\to\\trusted\\folder")));

  const engines = h("div", { class: "card set-group section" }, h("h2", {}, "Detection engines"),
    row("ClamAV signatures", "Millions of known-malware signatures, updated every two hours by the freshclam service.", sw("clamav_enabled")),
    row("YARA rules", "Pattern rules for injection, macro malware, ransomware notes and miners.", sw("yara_enabled")),
    row("Executable heuristics", "Static checks of Windows programs: packers, injection imports, forged timestamps.", sw("heuristics_enabled")),
    s.heuristics_enabled ? row("Heuristic sensitivity", "The score at which a program is flagged as suspicious. Lower catches more and is wrong more often.",
      h("span", { class: "set-control" }, h("input", { type: "range", min: 10, max: 90, step: 5, value: s.heuristics_threshold, onchange: (e) => set("heuristics_threshold", parseInt(e.target.value, 10)) }),
        h("span", { class: "mono" }, String(s.heuristics_threshold)))) : null,
    row("Hash reputation (MalwareBazaar)", "Looks up each file’s SHA-256 at abuse.ch. This discloses the hashes of your files to a third party.", sw("reputation_enabled")),
    s.reputation_enabled ? row("abuse.ch Auth-Key", "Required by the MalwareBazaar API. Free from auth.abuse.ch.",
      h("input", { type: "password", value: s.reputation_auth_key, placeholder: "Auth-Key", autocomplete: "off", onchange: (e) => set("reputation_auth_key", e.target.value) })) : null,
    row("VirusTotal second opinion", "Asks VirusTotal how about 70 other engines see the files AVSuite flags. Only the file's SHA-256 is sent, never the file, and VirusTotal's answer never changes AVSuite's verdict.", sw("virustotal_enabled")),
    s.virustotal_enabled ? row("VirusTotal API key", "Free with a VirusTotal account (Profile → API key). The free key allows 4 lookups a minute and 500 a day, for personal use.",
      h("span", { class: "set-control" },
        h("input", { type: "password", value: s.virustotal_api_key, placeholder: "API key", autocomplete: "off", onchange: (e) => set("virustotal_api_key", e.target.value) }),
        h("button", { class: "btn", disabled: !s.virustotal_api_key, onclick: (ev) => vtTestKey(s.virustotal_api_key, ev.currentTarget) }, "Test"))) : null,
    s.virustotal_enabled ? row("Check flagged files automatically", "Every threat or suspicious file a scan or real-time protection finds is looked up in the background. When off, use the “Check on VirusTotal” button.", sw("virustotal_auto_check")) : null);

  const au = state ? state.app_update : null;
  const updates = h("div", { class: "card set-group section" }, h("h2", {}, "Updates"),
    h("div", { class: "set-row" },
      h("div", { class: "set-label" },
        h("div", { class: "set-title" }, "AVSuite " + (state ? state.version : "")),
        h("div", { class: "set-desc" }, appUpdateLine(au))),
      h("div", { class: "set-control" },
        au && au.available && !["downloading", "installing"].includes(au.state)
          ? h("button", { class: "btn primary", onclick: () => appUpdate("install") }, "Install " + au.available.version) : null,
        h("button", { class: "btn", disabled: !au || au.state === "checking", onclick: () => appUpdate("check") }, "Check now"))),
    au && au.available && au.available.notes ? h("div", { class: "set-row" },
      h("div", { class: "set-label" }, h("div", { class: "set-title" }, "What's new in " + au.available.version),
        h("div", { class: "set-desc" }, au.available.notes))) : null,
    row("Check for updates automatically", "Every few hours. Every release is checked against the AVSuite signing key before anything is installed.", sw("update_enabled")),
    s.update_enabled ? row("Install updates automatically", "Installs in the background. AVSuite closes for a few seconds and comes back on its own. When off, you are asked first.", sw("update_auto_install")) : null);

  const up = state ? state.update : null;
  const maint = h("div", { class: "card set-group section" }, h("h2", {}, "Maintenance"),
    row("Update virus definitions", "The freshclam service already checks every two hours.",
      h("span", { class: "set-control" },
        h("button", { class: "btn", disabled: up && up.running, onclick: updateDefinitions }, up && up.running ? "Updating…" : "Update now"),
        h("button", { class: "btn ghost", onclick: showUpdateLog }, "Log"))),
    row("Repair the ClamAV service", "Re-registers and starts the scanning service. Needs administrator approval.",
      h("button", { class: "btn", onclick: repairServices }, "Repair")),
    row("Logs and data", s.config_path, h("span", { class: "set-control" },
      h("button", { class: "btn", onclick: () => openFolder("logs") }, "Logs"),
      h("button", { class: "btn", onclick: () => openFolder("data") }, "Data folder"))));

  const bar = ui.settingsDirty ? h("div", { class: "savebar" },
    h("span", { class: "grow" }, "You have unsaved changes."),
    h("button", { class: "btn", onclick: () => { ui.settings = null; ui.settingsDirty = false; renderSettings(); } }, "Discard"),
    h("button", { class: "btn primary", onclick: saveSettings }, "Save changes")) : null;

  mount(page("Settings", null, null, rt, scanning, engines, updates, maint, bar));
}

function appUpdateLine(au) {
  if (!au) return "The AVSuite Update service is not running, so updates are not checked. Reinstalling AVSuite sets it up.";
  const parts = [];
  if (au.state === "checking") parts.push("Checking for updates…");
  else if (au.state === "downloading") parts.push(`Downloading ${au.available ? au.available.version : "the update"}…`);
  else if (au.state === "installing") parts.push("Installing the update. AVSuite will restart in a moment.");
  else if (au.available) parts.push(`Version ${au.available.version} is available.`);
  else if (au.last_check) parts.push("Up to date.");
  else parts.push("Not checked yet.");
  if (au.last_check) parts.push(`Last checked ${fmt.ago(au.last_check)}.`);
  if (au.last_error) parts.push("Last check failed: " + au.last_error);
  return parts.join(" ");
}

async function appUpdate(action) {
  try {
    await api("/api/app-update", { method: "POST", body: { action } });
    toast(action === "install" ? "Installing the update. AVSuite will restart by itself." : "Checking for updates…");
    setTimeout(() => { poll().then(() => { if (view === "settings" && !ui.settingsDirty) renderSettings(); }); }, 6500);
  } catch (e) { fail(e); }
}

async function saveSettings() {
  try {
    ui.settings = await api("/api/settings", { method: "PUT", body: ui.settings });
    ui.settingsDirty = false;
    toast("Settings saved");
    renderSettings();
    poll();
  } catch (e) { fail(e); }
}

async function showUpdateLog() {
  let u;
  try { u = (await api("/api/update")).update; } catch (e) { fail(e); return; }
  const status = u.running ? "Running…" : !u.finished ? "No update has run since AVSuite started." : u.ok ? `Finished ${fmt.ago(u.finished)}` : `Failed ${fmt.ago(u.finished)}: ${u.error}`;
  const choice = await dialog({
    title: "Definition update",
    body: [h("p", {}, status), (u.log || []).length ? h("div", { class: "logbox" }, u.log.join("\n")) : null,
      u.finished && !u.ok ? h("p", { class: "muted" }, "If it failed with a permission error, try running it as administrator.") : null],
    actions: u.finished && !u.ok
      ? [{ label: "Close", value: false }, { label: "Run as administrator", value: "elevate", primary: true }]
      : [{ label: "Close", value: false, primary: true }],
  });
  if (choice === "elevate") {
    try { await api("/api/update", { method: "POST", body: { elevated: true } }); toast("Update started in an administrator window"); } catch (e) { fail(e); }
  }
}

// listEditor edits a list of paths, typed or picked with the folder dialog.
function listEditor(list, onChange, placeholder) {
  const input = h("input", { type: "text", placeholder, spellcheck: "false" });
  const add = () => {
    const v = input.value.trim().replace(/^"|"$/g, "");
    if (!v) return;
    if (!list.some((x) => x.toLowerCase() === v.toLowerCase())) onChange([...list, v]);
    input.value = "";
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
  return h("div", { class: "list-edit" },
    list.map((p, i) => h("div", { class: "list-item" }, h("span", { class: "mono" }, p),
      h("button", { class: "btn ghost sm", "aria-label": "Remove " + p, onclick: () => onChange(list.filter((_, j) => j !== i)) }, "Remove"))),
    h("div", { class: "list-add" }, input,
      h("button", {
        class: "btn", onclick: async () => {
          try {
            const r = await api("/api/browse", { method: "POST", body: {} });
            if (r.path && !list.some((x) => x.toLowerCase() === r.path.toLowerCase())) onChange([...list, r.path]);
          } catch (e) { fail(e); }
        },
      }, "Browse…"),
      h("button", { class: "btn", onclick: add }, "Add")));
}

/* ---------------------------------------------------------------- boot -- */

route().then(poll);
