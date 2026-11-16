/* i'm_me_AI — client web (vanilla JS, aucune dépendance).
   Tout contenu dynamique passe par textContent, sauf le Markdown de l'agent,
   qui est d'abord entièrement échappé puis mis en forme (voir renderMarkdown). */
"use strict";

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};

const state = { conversationId: null, busy: false };

// ---------------------------------------------------------------- API
async function api(path, options = {}) {
  const opts = { credentials: "same-origin", ...options };
  if (opts.body !== undefined) {
    opts.headers = { "Content-Type": "application/json" };
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, opts);
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error("Session expirée.");
  }
  if (!res.ok) {
    let detail = `Erreur ${res.status}`;
    try { detail = (await res.json()).detail || detail; } catch { /* corps non JSON */ }
    throw new Error(typeof detail === "string" ? detail : "Requête invalide.");
  }
  return res;
}
const getJSON = async (path) => (await api(path)).json();

// ---------------------------------------------------------------- Markdown (sûr)
const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => (
  { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function inline(text) {
  // `text` est déjà échappé : on n'insère que des balises produites ici.
  const codes = [];
  text = text.replace(/`([^`\n]+)`/g, (_, c) => { codes.push(c); return `\u0000${codes.length - 1}\u0000`; });
  text = text
    .replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>")
    .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  return text.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[i]}</code>`);
}

const listKind = (line) => (/^\s*[-*]\s+/.test(line) ? "ul" : /^\s*\d+[.)]\s+/.test(line) ? "ol" : null);

function renderMarkdown(source) {
  const lines = escapeHtml(source).split("\n");
  const out = [];
  let list = null;           // "ul" | "ol" | null
  let para = [];
  const flushPara = () => { if (para.length) { out.push(`<p>${inline(para.join("<br>"))}</p>`); para = []; } };
  const closeList = () => { if (list) { out.push(`</${list}>`); list = null; } };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^```/.test(line)) {                               // bloc de code
      flushPara(); closeList();
      const body = [];
      for (i++; i < lines.length && !/^```/.test(lines[i]); i++) body.push(lines[i]);
      out.push(`<pre><code>${body.join("\n")}</code></pre>`);
      continue;
    }
    if (/^\|.*\|\s*$/.test(line) && /^\|[\s:|-]+\|\s*$/.test(lines[i + 1] || "")) {   // tableau
      flushPara(); closeList();
      const cells = (row) => row.trim().replace(/^\||\|$/g, "").split("|").map((c) => inline(c.trim()));
      let html = `<table><thead><tr>${cells(line).map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>`;
      for (i += 2; i < lines.length && /^\|.*\|\s*$/.test(lines[i]); i++) {
        html += `<tr>${cells(lines[i]).map((c) => `<td>${c}</td>`).join("")}</tr>`;
      }
      i--;
      out.push(html + "</tbody></table>");
      continue;
    }
    const heading = line.match(/^(#{1,3})\s+(.*)$/);
    const bullet = line.match(/^\s*[-*]\s+(.*)$/);
    const numbered = line.match(/^\s*(\d+)[.)]\s+(.*)$/);
    const quote = line.match(/^&gt;\s?(.*)$/);
    if (heading) {
      flushPara(); closeList();
      out.push(`<h${heading[1].length}>${inline(heading[2])}</h${heading[1].length}>`);
    } else if (bullet || numbered) {
      flushPara();
      const kind = bullet ? "ul" : "ol";
      if (list !== kind) {
        closeList();
        // Une liste numérotée qui reprend après un texte garde son vrai numéro (pas « 1. 1. 1. »).
        const start = numbered && Number(numbered[1]) !== 1 ? ` start="${Number(numbered[1])}"` : "";
        out.push(`<${kind}${start}>`);
        list = kind;
      }
      out.push(`<li>${inline(bullet ? bullet[1] : numbered[2])}</li>`);
    } else if (quote) {
      flushPara(); closeList();
      out.push(`<blockquote>${inline(quote[1])}</blockquote>`);
    } else if (!line.trim()) {
      flushPara();
      // Ligne vide entre deux items de la même liste : la liste continue (Markdown « lâche »).
      let next = i + 1;
      while (next < lines.length && !lines[next].trim()) next++;
      if (listKind(lines[next] || "") !== list) closeList();
    } else if (list && /^\s{2,}\S/.test(line)) {
      // Ligne indentée sous un item : suite de cet item, pas un nouveau paragraphe.
      out[out.length - 1] = out[out.length - 1].replace(/<\/li>$/, `<br>${inline(line.trim())}</li>`);
    } else {
      closeList();
      para.push(line);
    }
  }
  flushPara(); closeList();
  return out.join("");
}

// ---------------------------------------------------------------- Vues
function showLogin() {
  $("#app-view").hidden = true;
  $("#login-view").hidden = false;
  $("#login-user").focus();
}

async function showApp(info) {
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  $("#model-label").textContent = `// ${info.username}@${info.model}`;
  if (!$("#messages").children.length) welcome();
  loadSkills();
  loadTargets();
  $("#chat-input").focus();
}

function welcome() {
  const box = addMessage("agent", "");
  box.innerHTML = renderMarkdown(
    "## session ouverte\n" +
    "Agent de cyberdéfense en ligne. Donne-moi de la matière :\n" +
    "- une **CVE** (`CVE-2021-44228`) ou un produit à surveiller\n" +
    "- un **log** (auth, nginx, syslog) à analyser\n" +
    "- du **code** ou un fichier de dépendances à auditer\n" +
    "- une **config** (sshd, nginx, pare-feu) à durcir\n" +
    "- une **technique d'attaque** à comprendre pour mieux la bloquer\n\n" +
    "Les tools appelés s'affichent en direct dans la console.");
}

function addMessage(role, text) {
  const wrap = el("article", `msg ${role}`);
  wrap.append(el("div", "msg-head", role === "user" ? "root@local:~$" : role === "error" ? "[erreur]" : "i'm_me_AI >"));
  const body = el("div", "msg-body", text);
  if (role === "user" && text.length > 1500) {          // gros collage : replié par défaut
    body.classList.add("clip");
    body.title = "Cliquer pour déplier";
    body.addEventListener("click", () => body.classList.toggle("clip"));
  }
  wrap.append(body);
  $("#messages").append(wrap);
  scrollDown();
  return body;
}

function scrollDown() {
  const box = $("#messages");
  box.scrollTop = box.scrollHeight;
}

function setBusy(busy) {
  state.busy = busy;
  $("#chat-send").disabled = busy;
  document.querySelector(".dot").classList.toggle("busy", busy);
}

// ---------------------------------------------------------------- Console des tools
const now = () => new Date().toLocaleTimeString("fr-FR");
const consoleEntries = new Map();

function consoleLog(kind, name, detail) {
  const box = $("#console");
  if (box.querySelector(".dim")) box.textContent = "";
  const entry = el("div", `log ${kind}`);
  const head = el("p");
  head.append(el("span", "ts", `[${now()}] `), el("span", "name", name), el("span", "state", ""));
  entry.append(head);
  if (detail) entry.append(el("pre", "io", detail));
  box.append(entry);
  box.scrollTop = box.scrollHeight;
  if ($("#side .tabs .active").dataset.tab !== "console") {
    document.querySelector('[data-tab="console"]').classList.add("alert");
  }
  return entry;
}

function onToolStart(ev) {
  const entry = consoleLog("run", `▶ ${ev.skill}::${ev.name}`, JSON.stringify(ev.input, null, 1));
  entry.querySelector(".state").textContent = "  …";
  consoleEntries.set(ev.id, entry);
}

function onToolEnd(ev) {
  const entry = consoleEntries.get(ev.id);
  if (!entry) return;
  const label = { ok: "✔ ok", blocked: "✖ BLOQUÉ", error: "✖ erreur", pending: "⏸ à valider" }[ev.status] || ev.status;
  const stateEl = entry.querySelector(".state");
  stateEl.textContent = `  ${label} ${ev.duration_ms}ms`;
  stateEl.classList.add(ev.status);
  if (ev.status !== "ok") {
    entry.classList.add(ev.status);
    entry.append(el("pre", "io", String(ev.preview)));
  }
}

function onAuthRequired(ev) {
  const entry = consoleLog("guard", "⛔ GARDE-FOU", `Cible non déclarée : ${ev.target}`);
  const btn = el("button", "small", "déclarer cette cible");
  btn.type = "button";
  btn.addEventListener("click", () => {
    selectTab("targets");
    $("#target-input").value = ev.target;
    $("#target-check").focus();
  });
  entry.append(btn);
}

function onConfirmRequired(ev) {
  const entry = consoleLog("guard", "⏸ VALIDATION REQUISE", `${ev.tool} — ${ev.summary}`);
  const btn = el("button", "small", "voir dans ACTIONS");
  btn.type = "button";
  btn.addEventListener("click", () => selectTab("actions"));
  entry.append(btn);
  document.querySelector('[data-tab="actions"]').classList.add("alert");
  if ($("#side .tabs .active").dataset.tab === "actions") loadActions();
}

// ---------------------------------------------------------------- Chat (SSE sur fetch)
async function sendMessage(text) {
  if (state.busy || !text.trim()) return;
  setBusy(true);
  addMessage("user", text);
  let body = null;      // bulle de réponse courante
  let buffer = "";      // texte accumulé de la bulle courante
  const closeBubble = () => { if (body) body.classList.remove("cursor"); body = null; buffer = ""; };

  const handle = (ev) => {
    switch (ev.type) {
      case "conversation": state.conversationId = ev.id; break;
      case "text":
        if (!body) { body = addMessage("agent", ""); body.classList.add("cursor"); }
        buffer += ev.delta;
        body.innerHTML = renderMarkdown(buffer);
        scrollDown();
        break;
      case "tool_start": closeBubble(); onToolStart(ev); break;
      case "tool_end": onToolEnd(ev); break;
      case "auth_required": onAuthRequired(ev); break;
      case "confirm_required": onConfirmRequired(ev); break;
      case "guardrail": consoleLog("guard", "⛔ GARDE-FOU", `Demande bloquée (${ev.rule})`); break;
      case "notice": closeBubble(); addMessage("agent", `// ${ev.message}`); break;
      case "error": closeBubble(); addMessage("error", ev.message); break;
      default: break;
    }
  };

  try {
    const res = await api("/api/chat", { method: "POST", body: { message: text, conversation_id: state.conversationId } });
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let pending = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      pending += decoder.decode(value, { stream: true });
      let cut;
      while ((cut = pending.indexOf("\n\n")) !== -1) {
        const frame = pending.slice(0, cut);
        pending = pending.slice(cut + 2);
        if (frame.startsWith("data: ")) handle(JSON.parse(frame.slice(6)));
      }
    }
  } catch (err) {
    addMessage("error", err.message || "Connexion interrompue.");
  } finally {
    closeBubble();
    setBusy(false);
    $("#chat-input").focus();
  }
}

// ---------------------------------------------------------------- Onglets
function selectTab(name) {
  document.querySelectorAll("#side .tabs button").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
    if (b.dataset.tab === name) b.classList.remove("alert");
  });
  document.querySelectorAll("#side .tab-body").forEach((p) => { p.hidden = p.dataset.panel !== name; });
  $("#side").classList.add("open");
  if (name === "audit") loadAudit();
  if (name === "sessions") loadSessions();
  if (name === "targets") loadTargets();
  if (name === "actions") loadActions();
  if (name === "memory") loadMemory();
}

async function loadActions() {
  const box = $("#actions-list");
  box.textContent = "";
  const list = await getJSON("/api/actions");
  if (!list.length) { box.append(el("p", "dim", "// aucune action en attente")); return; }
  for (const a of list) {
    const card = el("div", "card");
    card.append(el("div", "card-title", a.tool), el("p", "", a.summary));
    const row = el("div", "row");
    const ok = el("button", "small", "valider");
    const no = el("button", "small danger", "refuser");
    ok.type = no.type = "button";
    ok.addEventListener("click", () => resolveAction(a.id, true));
    no.addEventListener("click", () => resolveAction(a.id, false));
    row.append(ok, no);
    card.append(row);
    box.append(card);
  }
}

async function resolveAction(id, approve) {
  try {
    const res = await (await api(`/api/actions/${id}/resolve`, { method: "POST", body: { approve } })).json();
    if (approve) consoleLog("run", `⚙ action ${id} validée`, String(res.result || "").slice(0, 2000));
    else consoleLog("guard", `✖ action ${id} refusée`, "");
  } catch (err) {
    consoleLog("error", "action", err.message);
  }
  loadActions();
}

async function loadMemory() {
  const box = $("#memory-list");
  box.textContent = "";
  const data = await getJSON("/api/memory");
  if (!data.memories.length) { box.append(el("p", "dim", "// mémoire vide")); return; }
  for (const m of data.memories) {
    const row = el("div", "row");
    const txt = el("span", "grow", m.content + (m.tags ? `  [${m.tags}]` : ""));
    const del = el("button", "small danger", "oublier");
    del.type = "button";
    del.addEventListener("click", async () => {
      await api(`/api/memory/${m.id}`, { method: "DELETE" });
      loadMemory();
    });
    row.append(txt, del);
    box.append(row);
  }
}

async function loadSkills() {
  const box = $("#skills-list");
  box.textContent = "";
  for (const skill of await getJSON("/api/skills")) {
    const card = el("div", "card");
    const title = el("div", "card-title");
    title.append(el("span", "", skill.title),
      el("span", `badge ${skill.status === "ready" ? "" : "skeleton"}`, skill.status === "ready" ? "actif" : "squelette"));
    card.append(title, el("p", "", skill.description));
    const tools = el("p", "tools");
    skill.tools.forEach((t) => {
      tools.append(el("span", "", `· ${t.name} `));
      if (t.active) tools.append(el("span", "badge active", "cible requise"), " ");
      if (t.confirm) tools.append(el("span", "badge active", "validation"), " ");
    });
    card.append(tools);
    box.append(card);
  }
}

async function loadTargets() {
  const data = await getJSON("/api/targets");
  $("#target-statement").textContent = data.statement;
  const box = $("#targets-list");
  box.textContent = "";
  if (!data.targets.length) box.append(el("p", "dim", "// aucune cible déclarée"));
  for (const t of data.targets) {
    const row = el("div", "row");
    const btn = el("button", "small danger", "révoquer");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      await api(`/api/targets/${encodeURIComponent(t.target)}`, { method: "DELETE" });
      loadTargets();
    });
    row.append(el("span", "grow", t.target), btn);
    box.append(row);
  }
}

async function loadAudit() {
  const box = $("#audit-list");
  box.textContent = "";
  for (const e of await getJSON("/api/audit?limit=150")) {
    const entry = el("div", "entry");
    const warn = /guardrail|failed|throttled|refusal|crash/.test(e.event);
    entry.append(
      el("span", "dim", new Date(e.ts * 1000).toLocaleString("fr-FR") + " "),
      el("span", `ev ${warn ? "warn" : ""}`, e.event),
      el("span", "", ` ${e.actor} `),
      el("span", "dim", JSON.stringify(e.detail)));
    box.append(entry);
  }
}

async function loadSessions() {
  const box = $("#sessions-list");
  box.textContent = "";
  const list = await getJSON("/api/conversations");
  if (!list.length) box.append(el("p", "dim", "// aucune session enregistrée"));
  for (const c of list) {
    const row = el("div", "row");
    const open = el("span", "grow link", c.title);
    open.title = new Date(c.created_at * 1000).toLocaleString("fr-FR");
    open.addEventListener("click", () => openSession(c.id));
    const del = el("button", "small danger", "suppr.");
    del.type = "button";
    del.addEventListener("click", async () => {
      await api(`/api/conversations/${c.id}`, { method: "DELETE" });
      if (state.conversationId === c.id) newSession();
      loadSessions();
    });
    row.append(open, del);
    box.append(row);
  }
}

async function openSession(id) {
  if (state.busy) return;
  const history = await getJSON(`/api/conversations/${id}`);
  state.conversationId = id;
  $("#messages").textContent = "";
  for (const m of history) {
    if (!m.text) continue;
    const body = addMessage(m.role === "user" ? "user" : "agent", m.role === "user" ? m.text : "");
    if (m.role !== "user") body.innerHTML = renderMarkdown(m.text);
  }
  $("#side").classList.remove("open");
}

function newSession() {
  if (state.busy) return;
  state.conversationId = null;
  $("#messages").textContent = "";
  welcome();
}

// ---------------------------------------------------------------- Événements
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#login-error").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: {
      username: $("#login-user").value, password: $("#login-pass").value, master_key: $("#login-key").value } });
    $("#login-pass").value = "";
    $("#login-key").value = "";
    showApp(await getJSON("/api/me"));
  } catch (err) {
    $("#login-error").textContent = `✖ ${err.message}`;
  }
});

$("#btn-logout").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch { /* déjà déconnecté */ }
  state.conversationId = null;
  $("#messages").textContent = "";
  showLogin();
});

$("#btn-new").addEventListener("click", newSession);
$("#btn-panel").addEventListener("click", () => $("#side").classList.toggle("open"));
document.querySelectorAll("#side .tabs button").forEach((b) => b.addEventListener("click", () => selectTab(b.dataset.tab)));
$("#audit-refresh").addEventListener("click", loadAudit);

const input = $("#chat-input");
const autosize = () => { input.style.height = "auto"; input.style.height = `${Math.min(input.scrollHeight, 220)}px`; };
input.addEventListener("input", autosize);
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("#chat-form").requestSubmit(); }
});
$("#chat-form").addEventListener("submit", (e) => {
  e.preventDefault();
  if (state.busy) return;
  const text = input.value;
  if (!text.trim()) return;
  input.value = "";
  autosize();
  sendMessage(text);
});

$("#target-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#target-error").textContent = "";
  try {
    await api("/api/targets", { method: "POST", body: {
      target: $("#target-input").value, i_own_or_am_authorized: $("#target-check").checked } });
    $("#target-input").value = "";
    $("#target-check").checked = false;
    loadTargets();
  } catch (err) {
    $("#target-error").textContent = `✖ ${err.message}`;
  }
});

// ---------------------------------------------------------------- Démarrage
(async () => {
  try { showApp(await getJSON("/api/me")); } catch { showLogin(); }
})();
