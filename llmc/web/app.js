"use strict";
// The key arrives in the address fragment (never sent to a server), moves to this tab's storage and leaves the bar.
(function () {
  const m = location.hash.match(/key=([A-Za-z0-9_-]+)/);
  if (m) { sessionStorage.setItem("llmc-key", m[1]); history.replaceState(null, "", location.pathname); }
})();
const KEY = sessionStorage.getItem("llmc-key") || "";
const $ = (id) => document.getElementById(id);
let S = null;          // last state from the server
let busy = false;

// Every piece of text from the server goes in as text, never as markup: folder names and the model's own
// request reasons are shown here.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "checked" || k === "disabled") e[k] = !!v;
    else e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return e;
}

async function api(path, body) {
  const opt = { headers: { "X-LLMC-Token": KEY } };
  if (body !== undefined) { opt.method = "POST"; opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch("/api/" + path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

let noticeTimer = null;
function notice(text, kind) {
  const n = $("notice");
  n.textContent = text; n.className = "notice " + (kind || ""); n.hidden = !text;
  clearTimeout(noticeTimer);
  if (text && kind !== "bad") noticeTimer = setTimeout(() => { n.hidden = true; }, 6000);
}

async function act(path, body, okText) {
  try {
    const res = await api(path, body);
    if (res.warnings && res.warnings.length) notice(res.warnings.join(" "), "");
    else if (okText) notice(okText, "good");
    else notice("");
    await refresh();
    return res;
  } catch (e) { notice(e.message, "bad"); return null; }
}

const short = (p) => (S && p.startsWith(S.home + "/")) ? "~" + p.slice(S.home.length) : p;
const ago = (t) => { const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? "just now" : s < 5400 ? Math.round(s / 60) + " min ago" : Math.round(s / 3600) + " h ago"; };
const LABEL = { rw: "Read and write", ro: "Read only", none: "Blocked" };

function seg(current, onPick) {
  return h("div", { class: "seg", role: "group" }, ["rw", "ro", "none"].map((a) =>
    h("button", { type: "button", class: a + (a === current ? " on" : ""), "aria-pressed": String(a === current), onclick: () => a !== current && onPick(a) }, LABEL[a])));
}

function toggle(on, onChange, label, disabled) {
  return h("label", { class: "switch" },
    h("input", { type: "checkbox", checked: on, disabled: disabled, "aria-label": label, onchange: (e) => onChange(e.target.checked) }), h("i"));
}

function renderFolders() {
  const box = $("folders");
  const rows = S.folders.map((f) => h("div", { class: "row wraps" },
    h("div", { class: "grow" },
      h("div", { class: "path", title: f.path }, short(f.path)),
      f.inside && f.access === "none" ? h("div", { class: "note" }, "hidden inside " + short(f.inside)) : null,
      f.warnings.map((w) => h("div", { class: "warn" }, w))),
    seg(f.access, (a) => act("folder", { path: f.path, access: a })),
    h("button", { class: "x", title: "Remove from the list", "aria-label": "Remove " + f.path, onclick: () => act("folder-remove", { path: f.path }) }, "×")));
  box.replaceChildren(...(rows.length ? rows : [h("div", { class: "empty" }, "No folders yet: the sandbox sees none of your files. Add a project folder below, or just run llmc inside one and answer its question.")]));
  $("always").textContent = "Always out of reach, whatever is listed: the rest of " + S.home + ", " + short(S.llmc_home) +
    " (these settings) and " + short(S.freehand_home) + " (your real Freehand sign-in and hooks).";
}

function renderBackends() {
  const c = S.container, n = S.native;
  const engine = c.engine || "podman";             // a server started before engines could be chosen says nothing
  let cState, cClass = "";
  if (c.build.state === "building") cState = "Building the image…";
  else if (c.machine === "missing") { cState = c.engine_setting === "auto" ? "Neither podman nor docker is installed" : engine + " is not installed"; cClass = "bad"; }
  else if (c.machine === "none") { cState = "Needs a one-time setup"; cClass = "bad"; }
  else if (c.machine === "stopped" && engine === "docker") { cState = "docker is not running: start Docker Desktop (or OrbStack, colima)"; cClass = "bad"; }
  else if (c.machine === "stopped") { cState = "The podman machine is stopped (llmc starts it when needed)"; }
  else if (c.machine === "checking") cState = "Checking…";
  else if (!c.image) cState = "Image not built for these tools yet (built on first start)";
  else { cState = "Ready"; cClass = "ok"; }
  const opts = [
    h("button", { type: "button", class: "opt" + (S.backend === "container" ? " on" : ""), "aria-pressed": String(S.backend === "container"), onclick: () => S.backend !== "container" && act("backend", { name: "container" }) },
      h("b", null, "Container"), h("span", null, "A Linux container (" + engine + "). Folders you did not grant do not exist inside. Strongest separation; tools are Linux packages, not your Mac's."),
      h("div", { class: "state " + cClass }, cState)),
    h("button", { type: "button", class: "opt" + (S.backend === "native" ? " on" : ""), "aria-pressed": String(S.backend === "native"), disabled: !n.available, onclick: () => S.backend !== "native" && act("backend", { name: "native" }) },
      h("b", null, "macOS sandbox"), h("span", null, "Runs directly on this Mac under the system sandbox. Uses the tools you already have (Homebrew, node, Xcode); starts instantly."),
      h("div", { class: "state " + (n.available ? "ok" : "bad") }, n.available ? "Ready" : "Needs macOS")),
  ];
  const below = [];
  if (S.backend === "container") {
    if (c.build.state === "failed") below.push(h("div", { class: "notice bad" }, c.build.error, c.build.log ? h("pre", null, c.build.log) : null));
    const engines = [["auto", "Automatic"], ["podman", "podman"], ["docker", "docker"]];
    if (c.engines) below.push(h("div", { class: "below" }, h("span", null, "Run it with"),
      h("div", { class: "seg", role: "group" }, engines.map(([id, label]) =>
        h("button", { type: "button", class: "pick" + (id === c.engine_setting ? " on" : ""), "aria-pressed": String(id === c.engine_setting),
          title: id === "auto" ? "podman if it is installed, otherwise docker" : (c.engines[id] ? null : id + " is not installed on this machine"),
          onclick: () => id !== c.engine_setting && act("engine", { name: id }) }, label))),
      c.engine_setting === "auto" && c.machine !== "missing" ? h("span", { class: "about" }, "now: " + engine) : null));
    if (c.machine === "none" || (c.machine === "stopped" && engine === "podman") || (c.machine === "ready" && !c.image))
      below.push(h("div", { class: "below" },
        h("button", { disabled: c.build.state === "building", onclick: () => act("build", {}) },
          c.machine === "none" ? "Set up now (downloads about 1 GB)" : "Build the image now")));
  }
  $("backends").replaceChildren(...opts);
  const old = document.querySelector("#backends + .after"); if (old) old.remove();
  if (below.length) $("backends").after(h("div", { class: "after" }, below));
}

function renderTools() {
  const b = S.backend;
  const list = (b === "native" ? S.native.tools : S.container.tools);
  $("tools-hint").textContent = b === "native"
    ? "The sandbox runs programs from this Mac. macOS's own (/usr/bin, the Xcode command line tools) are always available; each location below is readable, never writable, when switched on."
    : "The sandbox image always has: " + S.container.base.join(", ") + " and Python. Switch on what your projects need; the image is rebuilt on the next start.";
  const rows = list.filter((t) => t.present).map((t) => h("div", { class: "row" },
    h("div", { class: "grow" }, h("div", null, t.label), h("div", { class: "about" }, t.about)),
    toggle(t.enabled, (on) => act("tool", { backend: b, id: t.id, on }), t.label)));
  const extra = [];
  if (b === "native") {
    for (const c of S.native.custom) rows.push(h("div", { class: "row" },
      h("div", { class: "grow" }, h("div", { class: "path" }, short(c.path)), h("div", { class: "about" }, "Added by you: readable and on PATH.")),
      toggle(c.enabled, (on) => act("custom-tool", { path: c.path, on }), c.path),
      h("button", { class: "x", title: "Remove", "aria-label": "Remove " + c.path, onclick: () => act("custom-tool", { path: c.path, remove: true }) }, "×")));
    const missing = list.filter((t) => !t.present).map((t) => t.label);
    if (S.native.suggestions.length) {
      extra.push(h("div", { class: "subhead" }, "Also on your PATH, not available inside"));
      extra.push(h("div", { class: "chips" }, S.native.suggestions.map((p) => h("span", { class: "chip" }, short(p),
        h("button", { class: "add", title: "Make this readable in the sandbox", onclick: () => act("custom-tool", { path: p, on: true }) }, "Allow")))));
    }
    if (missing.length) extra.push(h("p", { class: "foot" }, "Not installed on this Mac: " + missing.join(", ") + "."));
  } else {
    extra.push(h("div", { class: "subhead" }, "Extra Debian packages"));
    extra.push(h("div", { class: "chips" }, S.container.packages.length
      ? S.container.packages.map((p) => h("span", { class: "chip" }, p, h("button", { class: "x", "aria-label": "Remove " + p, onclick: () => act("package", { name: p, remove: true }) }, "×")))
      : h("span", { class: "empty" }, "None.")));
    const input = h("input", { type: "text", placeholder: "package name, e.g. ffmpeg", autocomplete: "off", spellcheck: "false", "aria-label": "Package name" });
    extra.push(h("form", { class: "addrow narrow", onsubmit: async (e) => { e.preventDefault(); const v = input.value.trim(); if (v && await act("package", { name: v })) input.value = ""; } }, input, h("button", { type: "submit" }, "Add")));
  }
  // Keep a half-typed package name: only rebuild this part when what it shows has changed.
  const sig = JSON.stringify([b, list, S.native.custom, S.native.suggestions, S.container.packages]);
  if ($("tools").dataset.sig !== sig) {
    $("tools").dataset.sig = sig;
    $("tools").replaceChildren(...rows);
    $("tools-extra").replaceChildren(...extra);
  }
}

function renderSkills() {
  const rows = S.skills.map((s) => h("div", { class: "row wraps" },
    h("div", { class: "grow" },
      h("div", { class: "path", title: s.path }, short(s.path)),
      s.skills.length ? h("div", { class: "about" }, s.skills.join(", ")) : h("div", { class: "warn" }, "No SKILL.md in this folder or directly below it: nothing is copied from here."),
      s.left_out.length ? h("div", { class: "note" }, "left out, another entry has the same name: " + s.left_out.join(", ")) : null),
    h("button", { class: "x", title: "Remove from the list", "aria-label": "Remove " + s.path, onclick: () => act("skill", { path: s.path, remove: true }) }, "×")));
  $("skills").replaceChildren(...(rows.length ? rows : [h("div", { class: "empty" }, "None: Freehand inside knows only the skills of the project it is started in.")]));
}

function renderOptions() {
  $("options").replaceChildren(...S.options.map((o) => h("div", { class: "row" },
    h("div", { class: "grow" }, h("div", null, o.label), h("div", { class: "about" }, o.about)),
    toggle(o.on, (on) => act("option", { id: o.id, on }), o.label))));
  const chips = S.login_env.map((n) => h("span", { class: "chip fixed", title: "Handed in while \u201cShare your Freehand API keys\u201d is on" }, n))
    .concat(S.env.map((n) => h("span", { class: "chip" }, n, h("button", { class: "x", "aria-label": "Remove " + n, onclick: () => act("env", { name: n, remove: true }) }, "×"))));
  $("env").replaceChildren(...(chips.length ? chips : [h("span", { class: "empty" }, "None.")]));
}

function renderRuns() {
  const rows = S.runs.map((r) => h("div", { class: "row" },
    h("div", { class: "grow" }, h("div", { class: "path" }, short(r.cwd)), h("div", { class: "about" }, r.what + " · " + (r.backend === "native" ? "macOS sandbox" : "container") + " · started " + ago(r.started))),
    r.stale ? h("span", { class: "tag stale", title: "Restart it to apply the current settings" }, "started before your last change") : h("span", { class: "tag" }, "current settings")));
  $("runs").replaceChildren(...(rows.length ? rows : [h("div", { class: "empty" }, "No sandbox is running.")]));
  const n = S.runs.length;
  $("summary").replaceChildren(h("b", null, S.backend === "native" ? "macOS sandbox" : "Container"), n === 0 ? "nothing running" : n === 1 ? "1 sandbox running" : n + " sandboxes running");
}

function renderRequests() {
  $("requests-card").hidden = S.requests.length === 0;
  $("requests").replaceChildren(...S.requests.map((r) => h("div", { class: "rows" }, h("div", { class: "row req wraps" },
    h("div", { class: "grow" },
      h("div", null, (r.access === "rw" ? "Read and write" : "Read only") + " access to ", h("span", { class: "path" }, short(r.path))),
      r.path !== r.asked ? h("div", { class: "note" }, "asked for as " + r.asked) : null,
      r.reason ? h("div", { class: "about reason" }, "\u201c" + r.reason + "\u201d") : null,
      r.problem ? h("div", { class: "warn" }, r.problem) : null,
      h("div", { class: "note" }, ago(r.time))),
    h("div", { class: "btns" },
      r.problem ? null : h("button", { onclick: () => act("request", { id: r.id, action: "ro" }, "Granted read-only. It applies when the sandbox is restarted.") }, "Allow read only"),
      r.problem || r.access !== "rw" ? null : h("button", { onclick: () => act("request", { id: r.id, action: "rw" }, "Granted read and write. It applies when the sandbox is restarted.") }, "Allow read and write"),
      h("button", { class: "ghost", onclick: () => act("request", { id: r.id, action: "dismiss" }) }, "Dismiss"))))));
}

function renderAudit() {
  $("audit").replaceChildren(...(S.audit.length ? S.audit.map((l) => h("div", null, l.replaceAll("\t", "  ·  "))) : [h("div", null, "Nothing yet.")]));
}

async function loadPreview() {
  if (!$("preview-box").open || !S) return;
  try { $("preview").textContent = (await api("preview?backend=" + S.backend)).text; } catch (e) { $("preview").textContent = e.message; }
}

async function refresh() {
  if (busy) return;
  busy = true;
  try {
    S = await api("state");
    $("offline").hidden = true;
    renderRequests(); renderFolders(); renderBackends(); renderTools(); renderSkills(); renderOptions(); renderRuns(); renderAudit();
    loadPreview();
  } catch (e) {
    $("offline").hidden = false;
    if (!KEY) $("offline").textContent = "This address is missing its key. Open the page with: llmc ui";
  } finally { busy = false; }
}

$("add-folder").addEventListener("submit", async (e) => {
  e.preventDefault();
  const path = $("folder-path").value.trim();
  if (!path) return;
  if (await act("folder", { path, access: $("folder-access").value })) $("folder-path").value = "";
});
$("pick").addEventListener("click", async () => {
  $("pick").disabled = true;
  try { const r = await api("pick", {}); if (r.path) { $("folder-path").value = r.path; $("folder-path").focus(); } }
  catch (e) { notice(e.message, "bad"); }
  $("pick").disabled = false;
});
$("add-skill").addEventListener("submit", async (e) => {
  e.preventDefault();
  const path = $("skill-path").value.trim();
  if (path && await act("skill", { path })) $("skill-path").value = "";
});
$("pick-skill").addEventListener("click", async () => {
  $("pick-skill").disabled = true;
  try { const r = await api("pick", {}); if (r.path) { $("skill-path").value = r.path; $("skill-path").focus(); } }
  catch (e) { notice(e.message, "bad"); }
  $("pick-skill").disabled = false;
});
$("add-env").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("env-name").value.trim();
  if (!name) return;
  const r = await act("env", { name });
  if (r) { $("env-name").value = ""; if (r.set === false) notice(name + " is not set in the shell this page was started from; it is handed in whenever the shell you run llmc in has it.", ""); }
});
$("doctor").addEventListener("click", async () => {
  const out = $("doctor-out"), btn = $("doctor");
  btn.disabled = true; out.replaceChildren(h("div", { class: "line" }, "Trying to get out…"));
  try {
    const r = await api("doctor", { backend: S.backend });
    if (r.error) out.replaceChildren(h("div", { class: "line bad" }, "Could not run: " + r.error));
    else out.replaceChildren(...r.results.map((x) => h("div", { class: "line " + (x.ok ? "" : "bad") }, h("span", { class: x.ok ? "ok" : "bad" }, x.ok ? "✓" : "✗"), x.name + (x.detail ? " (" + x.detail + ")" : ""))),
      h("div", { class: "verdict " + (r.ok ? "ok" : "bad") }, r.ok ? "The sandbox holds (" + (r.backend === "native" ? "macOS sandbox" : "container" + (r.engine ? ", " + r.engine : "")) + ")." : "Something is not contained. Do not rely on this backend until it is fixed."));
  } catch (e) { out.replaceChildren(h("div", { class: "line bad" }, e.message)); }
  btn.disabled = false;
});
$("preview-box").addEventListener("toggle", loadPreview);
$("quit").addEventListener("click", async () => { try { await api("quit", {}); } catch (e) { /* it is going away */ } $("offline").hidden = false; $("offline").textContent = "Stopped. Run llmc ui to open it again."; });

refresh();
setInterval(() => { if (document.visibilityState === "visible") refresh(); }, 2500);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refresh(); });
