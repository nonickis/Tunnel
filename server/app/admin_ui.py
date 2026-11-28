"""Server-rendered admin shell (vanilla JS, same-origin, no CDN)."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import HTMLResponse

PAGE = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Cloudflare Picker — администрирование</title>
<style>
  :root { color-scheme: dark; --bg:#0f1115; --panel:#171a21; --line:#262b36;
          --text:#e6e9ef; --muted:#8b93a7; --accent:#5b9dff; --ok:#3ecf8e; --bad:#ff6b6b; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 system-ui, -apple-system, Segoe UI, sans-serif;
         background:var(--bg); color:var(--text); }
  header { display:flex; gap:16px; align-items:center; padding:14px 20px;
           border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; }
  header h1 { font-size:16px; margin:0; font-weight:600; }
  nav { display:flex; gap:6px; flex-wrap:wrap; }
  nav button { background:transparent; border:1px solid transparent; color:var(--muted);
               padding:6px 10px; border-radius:6px; cursor:pointer; font:inherit; }
  nav button.active, nav button:hover { color:var(--text); border-color:var(--line);
               background:#12151b; }
  main { padding:20px; max-width:1200px; margin:0 auto; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:10px;
          padding:16px; margin-bottom:16px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; }
  .stat { background:#12151b; border:1px solid var(--line); border-radius:8px; padding:12px; }
  .stat b { display:block; font-size:22px; margin-bottom:2px; }
  .stat span { color:var(--muted); font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }
  th { color:var(--muted); font-weight:500; }
  tr:hover td { background:#12151b; }
  input, select, textarea { background:#0d1014; border:1px solid var(--line); color:var(--text);
          padding:8px 10px; border-radius:6px; font:inherit; }
  button.primary { background:var(--accent); color:#08101f; border:0; padding:9px 14px;
          border-radius:7px; font-weight:600; cursor:pointer; }
  button.ghost { background:transparent; color:var(--text); border:1px solid var(--line);
          padding:8px 12px; border-radius:7px; cursor:pointer; }
  button.danger { background:transparent; color:var(--bad); border:1px solid #4a2b2b;
           padding:6px 10px; border-radius:6px; cursor:pointer; }
  .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:12px; }
  .muted { color:var(--muted); }
  .ok { color:var(--ok); } .bad { color:var(--bad); }
  code, .mono { font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; }
  #login { max-width:420px; margin:12vh auto; }
  #login input { width:100%; margin:10px 0; }
  .hidden { display:none; }
  .toast { position:fixed; right:16px; bottom:16px; background:#1d2430; border:1px solid var(--line);
           padding:10px 14px; border-radius:8px; max-width:420px; }
  .tag { display:inline-block; padding:1px 7px; border-radius:20px; background:#232a36; font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>Cloudflare Picker</h1>
  <nav id="nav" class="hidden">
    <button data-view="overview" class="active">Обзор</button>
    <button data-view="users">Пользователи</button>
    <button data-view="invites">Инвайты</button>
    <button data-view="nodes">Узлы</button>
    <button data-view="xui">X-UI</button>
    <button data-view="audit">Аудит</button>
    <button id="logout">Выйти</button>
  </nav>
</header>
<main>
  <section id="login" class="card">
    <h2 style="margin-top:0">Вход администратора</h2>
    <p class="muted">Токен передаётся только по HTTPS и хранится в HttpOnly cookie.</p>
    <form id="login-form">
      <input id="token" type="password" autocomplete="current-password" placeholder="CFP_ADMIN_TOKEN" required>
      <button class="primary" type="submit">Войти</button>
    </form>
    <p id="login-error" class="bad"></p>
  </section>
  <div id="app" class="hidden"></div>
</main>
<script>
const S = { view: "overview", users: [], invites: [], selectedUser: null };
const app = document.getElementById("app");
const nav = document.getElementById("nav");
const login = document.getElementById("login");

function el(tag, props, children) {
  const node = document.createElement(tag);
  Object.assign(node, props || {});
  for (const child of (children || [])) {
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
function h(tag, props, ...children) { return el(tag, props, children); }
function toast(message, isError) {
  const box = h("div", { className: "toast" + (isError ? " bad" : "") }, message);
  document.body.append(box);
  setTimeout(() => box.remove(), 6000);
}
async function api(path, options) {
  const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
  opts.headers = Object.assign({ "X-CSRF": "1", "Accept": "application/json" }, opts.headers);
  if (opts.body && !opts.headers["Content-Type"]) opts.headers["Content-Type"] = "application/json";
  const res = await fetch(path, opts);
  if (res.status === 401) { showLogin(); throw new Error("unauthorized"); }
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok) throw new Error((data && (data.detail || data.message)) || ("HTTP " + res.status));
  return data;
}
function showLogin() { login.classList.remove("hidden"); nav.classList.add("hidden"); app.classList.add("hidden"); }
function showApp() { login.classList.add("hidden"); nav.classList.remove("hidden"); app.classList.remove("hidden"); }
function fmt(value) { if (!value) return "—"; return String(value).replace("T", " ").replace("+00:00", ""); }

document.getElementById("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = document.getElementById("token").value;
  const error = document.getElementById("login-error");
  error.textContent = "";
  try {
    await api("/admin/api/login", { method: "POST", body: JSON.stringify({ token }) });
    document.getElementById("token").value = "";
    showApp(); go("overview");
  } catch (e) { error.textContent = e.message; }
});
document.getElementById("logout").addEventListener("click", async () => {
  await api("/admin/api/logout", { method: "POST" });
  showLogin();
});
nav.addEventListener("click", (event) => {
  const view = event.target.dataset && event.target.dataset.view;
  if (view) go(view);
});

function go(view) {
  S.view = view;
  for (const btn of nav.querySelectorAll("button[data-view]")) {
    btn.classList.toggle("active", btn.dataset.view === view);
  }
  app.replaceChildren(h("p", { className: "muted" }, "Загрузка…"));
  ({overview, users, invites, nodes, xui, audit})[view]().catch((e) => {
    app.replaceChildren(h("div", { className: "card bad" }, "Ошибка: " + e.message));
  });
}

function stat(label, value) {
  return h("div", { className: "stat" }, h("b", {}, value), h("span", {}, label));
}
function table(headers, rows) {
  const table = h("table", {}, h("thead", {}, h("tr", {}, ...headers.map((x) => h("th", {}, x)))));
  const body = h("tbody", {});
  if (!rows.length) body.append(h("tr", {}, h("td", { colSpan: headers.length, className: "muted" }, "Нет данных")));
  for (const row of rows) body.append(h("tr", {}, ...row.map((cell) =>
    h("td", {}, cell instanceof Node ? cell : String(cell ?? "—")))));
  table.append(body);
  return table;
}

async function overview() {
  const data = await api("/admin/api/overview");
  const xui = data.xui || {};
  app.replaceChildren(
    h("div", { className: "card" },
      h("div", { className: "grid" },
        stat("Пользователи", data.users), stat("Активны за 24 ч", data.active_users_24h),
        stat("Заблокированы", data.blocked_users), stat("Активные узлы", data.active_nodes),
        stat("Сканирования", data.scans), stat("Доступные инвайты", data.usable_invites),
        stat("API версия", "v" + data.api_version), stat("TTL узлов, ч", data.node_ttl_hours))),
    h("div", { className: "card" },
      h("h3", { style: "margin-top:0" }, "Состояние"),
      h("p", {}, "X-UI: ", h("span", { className: xui.status === "ok" ? "ok" : "bad" }, xui.status || "unknown"),
        xui.inbounds != null ? " · inbounds: " + xui.inbounds : ""),
      xui.error ? h("p", { className: "bad" }, "X-UI: " + xui.error) : h("span", {}),
      data.warnings.length ? h("p", { className: "bad" }, "Предупреждения: " + data.warnings.join("; ")) : h("span", {})));
}

async function users() {
  const data = await api("/admin/api/users?limit=100");
  S.users = data.users;
  const search = h("input", { placeholder: "поиск по имени / id / email" });
  const run = async () => {
    const found = await api("/admin/api/users?search=" + encodeURIComponent(search.value));
    S.users = found.users; renderUsers();
  };
  search.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  const container = h("div", {});
  const renderUsers = () => {
    container.replaceChildren(table(
      ["Пользователь", "Статус", "Узлы", "Сканы", "Создан", "Последний визит", "Действия"],
      S.users.map((u) => [
        h("span", {}, h("b", {}, u.display_name), h("br"), h("span", { className: "mono muted" }, u.id)),
        h("span", { className: u.status === "active" ? "ok" : "bad" }, u.status),
        String(u.node_count ?? 0), String(u.scan_count ?? 0),
        fmt(u.created_at), fmt(u.last_seen_at),
        h("button", { className: "ghost", onclick: () => userDetail(u.id) }, "Профиль"),
      ])));
  };
  renderUsers();
  app.replaceChildren(
    h("div", { className: "card" }, h("div", { className: "row" }, search,
      h("button", { className: "ghost", onclick: run }, "Найти")), container));
}

async function userDetail(userId) {
  const data = await api("/admin/api/users/" + encodeURIComponent(userId));
  const u = data.user;
  const nodes = data.nodes.slice(0, 50);
  const blockBtn = h("button", { className: "ghost" },
    u.status === "active" ? "Заблокировать" : "Разблокировать");
  blockBtn.addEventListener("click", async () => {
    try {
      await api("/admin/api/users/" + u.id, { method: "PATCH",
        body: JSON.stringify({ status: u.status === "active" ? "blocked" : "active" }) });
      toast("Статус обновлён"); userDetail(u.id);
    } catch (e) { toast(e.message, true); }
  });
  const rotateApi = h("button", { className: "ghost" }, "Ротировать API-токен");
  rotateApi.addEventListener("click", async () => {
    if (!confirm("Старый API-токен перестанет работать. Продолжить?")) return;
    try {
      const r = await api("/admin/api/users/" + u.id + "/rotate", { method: "POST",
        body: JSON.stringify({ kind: "api" }) });
      prompt("Новый API-токен (показывается один раз):", r.api_token);
      userDetail(u.id);
    } catch (e) { toast(e.message, true); }
  });
  const rotateSub = h("button", { className: "ghost" }, "Ротировать подписку");
  rotateSub.addEventListener("click", async () => {
    if (!confirm("Старая ссылка подписки перестанет работать. Продолжить?")) return;
    try {
      const r = await api("/admin/api/users/" + u.id + "/rotate", { method: "POST",
        body: JSON.stringify({ kind: "subscription" }) });
      prompt("Новая ссылка подписки:", r.subscription_url);
      userDetail(u.id);
    } catch (e) { toast(e.message, true); }
  });
  app.replaceChildren(h("div", { className: "card" },
    h("div", { className: "row" },
      h("button", { className: "ghost", onclick: users }, "← Назад"),
      h("h3", { style: "margin:0" }, u.display_name),
      h("span", { className: "tag" }, u.status), blockBtn, rotateApi, rotateSub),
    h("p", { className: "mono muted" }, "user_id: " + u.id + "   email: " + u.client_email),
    h("p", {}, "UUID: ", h("span", { className: "mono" }, u.vless_uuid.slice(0, 8) + "…" + u.vless_uuid.slice(-4)),
      " · лимит узлов: " + u.max_nodes + " · max IP: " + u.max_ips + " · TTL IP: " + u.ip_ttl_seconds + " c",
      " · сканирований: " + data.scans.total),
    h("h4", {}, "Узлы (" + data.nodes.length + ")"),
    table(["Транспорт", "IP", "Задержка", "Статус", "Проверен", "Истекает"],
      nodes.map((n) => [n.transport, n.ip, n.latency_ms != null ? Math.round(n.latency_ms) + " ms" : "—",
        n.status, fmt(n.last_checked_at), fmt(n.expires_at)])),
    h("h4", {}, "Токены"),
    table(["Тип", "Префикс", "Создан", "Использован"],
      data.tokens.map((t) => [t.kind, t.prefix, fmt(t.created_at), fmt(t.last_used_at)])),
    h("h4", {}, "X-UI"),
    h("p", { className: "muted" }, data.xui ? (data.xui.state + " · " + (data.xui.last_error || "ok")) : "не синхронизирован")));
}

async function invites() {
  const data = await api("/admin/api/invites");
  S.invites = data.invites;
  const uses = h("input", { type: "number", min: "1", max: "1000", value: "1", style: "width:90px" });
  const ttl = h("input", { type: "number", min: "1", max: "8760", value: "72", style: "width:100px" });
  const note = h("input", { placeholder: "комментарий", maxLength: "200" });
  const create = h("button", { className: "primary" }, "Создать инвайт");
  create.addEventListener("click", async () => {
    try {
      const r = await api("/admin/api/invites", { method: "POST",
        body: JSON.stringify({ max_uses: Number(uses.value), ttl_hours: Number(ttl.value), note: note.value }) });
      prompt("Инвайт-код (показывается один раз):", r.code);
      invites();
    } catch (e) { toast(e.message, true); }
  });
  const list = table(["Префикс", "Статус", "Использовано", "Истекает", "Создан", "Заметка", "Действия"],
    S.invites.map((i) => [i.code_prefix, i.state, i.used_count + "/" + i.max_uses,
      fmt(i.expires_at), fmt(i.created_at), i.note || "—",
      i.state === "active" ? h("button", { className: "danger", onclick: async () => {
        if (!confirm("Отозвать инвайт?")) return;
        try { await api("/admin/api/invites/" + i.id + "/revoke", { method: "POST" }); invites(); }
        catch (e) { toast(e.message, true); }
      }}, "Отозвать") : "—"]));
  app.replaceChildren(
    h("div", { className: "card" }, h("h3", { style: "margin-top:0" }, "Новый инвайт"),
      h("div", { className: "row" }, h("label", {}, "Применений ", uses),
        h("label", {}, "Срок, ч ", ttl), note, create)),
    h("div", { className: "card" }, list));
}

async function nodes() {
  const transport = h("select", {}, h("option", { value: "" }, "все"), h("option", { value: "xhttp" }, "xhttp"),
    h("option", { value: "ws" }, "ws"));
  const status = h("select", {}, h("option", { value: "" }, "все"), h("option", { value: "active" }, "active"),
    h("option", { value: "quarantine" }, "quarantine"), h("option", { value: "expired" }, "expired"));
  const load = async () => {
    const data = await api("/admin/api/nodes?transport=" + transport.value + "&status=" + status.value);
    app.querySelector("#nodes-table").replaceChildren(table(
      ["Пользователь", "Транспорт", "IP", "Задержка", "Статус", "Проверен", "Истекает"],
      data.nodes.map((n) => [n.display_name, n.transport, n.ip,
        n.latency_ms != null ? Math.round(n.latency_ms) + " ms" : "—", n.status,
        fmt(n.last_checked_at), fmt(n.expires_at)])));
  };
  transport.addEventListener("change", load);
  status.addEventListener("change", load);
  app.replaceChildren(h("div", { className: "card" },
    h("div", { className: "row" }, transport, status,
      h("button", { className: "ghost", onclick: load }, "Обновить")),
    h("div", { id: "nodes-table" })));
  await load();
}

async function xui() {
  const status = await api("/admin/api/xui/status");
  const log = await api("/admin/api/xui/sync-log");
  app.replaceChildren(
    h("div", { className: "card" }, h("h3", { style: "margin-top:0" }, "Интеграция 3x-ui"),
      h("p", {}, "Состояние: ", h("span", { className: status.status === "ok" ? "ok" : "bad" }, status.status)),
      h("p", { className: "muted" }, "Base URL: " + (status.base_url || "—") +
        " · режим: " + (status.write_actions || "—")),
      status.error ? h("p", { className: "bad" }, status.error) : h("span", {})),
    h("div", { className: "card" }, h("h3", { style: "margin-top:0" }, "Журнал синхронизации"),
      table(["Пользователь", "Действие", "OK", "Детали", "Время"],
        log.entries.map((e) => [e.user_id || "—", e.action, e.ok ? "да" : "нет", e.detail || "—", fmt(e.created_at)]))));
}

async function audit() {
  const data = await api("/admin/api/audit?limit=200");
  app.replaceChildren(h("div", { className: "card" }, table(
    ["Время", "Кто", "Действие", "Объект", "Детали"],
    data.entries.map((e) => [fmt(e.created_at), e.actor, e.action, e.target || "—", e.details || "—"]))));
}

api("/admin/api/overview").then(() => { showApp(); go("overview"); }).catch(() => showLogin());
</script>
</body>
</html>
"""


def render(_: Request | None = None) -> HTMLResponse:
    return HTMLResponse(
        PAGE,
        headers={
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )
