"use strict";
const TOKEN = document.querySelector('meta[name="sglab-token"]').content;
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n, d = 0) => (n == null ? "—" : Number(n).toLocaleString("ru-RU", { maximumFractionDigits: d }));
const STATUS = { Running: "работает", Stopped: "остановлен", Frozen: "заморожен", Error: "ошибка" };

let state = { overview: null, settings: null, view: "dashboard", watchedJobs: new Set() };

async function api(path, body) {
  const opt = { headers: { "X-SGLab-Token": TOKEN }, credentials: "same-origin" };
  if (body !== undefined) {
    opt.method = "POST";
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = err ? "err" : "";
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), err ? 8000 : 3500);
}

async function run(fn, okMsg) {
  try {
    const r = await fn();
    if (r && r.job) watchJob(r.job);
    else if (okMsg) toast(okMsg);
    await refresh();
    return r;
  } catch (e) {
    toast(e.message, true);
  }
}

function watchJob(id) {
  state.watchedJobs.add(id);
  toast("Операция запущена, ход — в разделе Logs");
  const tick = async () => {
    try {
      const j = await api(`/api/jobs/${id}`);
      if (j.status === "running") return setTimeout(tick, 2000);
      state.watchedJobs.delete(id);
      toast(`${j.title}: ${j.status === "done" ? "готово" : "ошибка — " + (j.lines.at(-1) || "")}`, j.status !== "done");
      refresh();
    } catch (e) { toast(e.message, true); }
  };
  setTimeout(tick, 1500);
}

// ------------------------------------------------------------ rendering
function bar(pct) {
  const p = Math.max(0, Math.min(100, pct || 0));
  return `<div class="bar ${p > 90 ? "bad" : p > 70 ? "warn" : ""}"><i style="width:${p}%"></i></div>`;
}
function tile(k, v, s = "", pct = null) {
  return `<div class="tile"><div class="k">${esc(k)}</div><div class="v">${v}</div><div class="s">${s}</div>${pct == null ? "" : bar(pct)}</div>`;
}
function labTiles(l) {
  return [
    tile("Запущено серверов", `${l.running} / ${l.max_running}`, "лимит одновременно работающих", (l.running / l.max_running) * 100),
    tile("RAM лаборатории", `${fmt(l.ram_used_mib)} МиБ`, `используется · выделено ${fmt(l.ram_allocated_mib)} из ${fmt(l.lab_ram_limit_mib)} МиБ`, (l.ram_allocated_mib / l.lab_ram_limit_mib) * 100),
    tile("Свободная RAM хоста", `${fmt(l.host_mem_avail_mib / 1024, 1)} ГиБ`, `из ${fmt(l.host_mem_total_mib / 1024, 1)} ГиБ · резерв ${fmt(l.host_ram_reserve_mib / 1024, 1)} ГиБ`, 100 - (l.host_mem_avail_mib / l.host_mem_total_mib) * 100),
    tile("Пул btrfs", `${fmt(l.pool_used_mib / 1024, 2)} ГиБ`, `занято из ${fmt(l.pool_total_gib)} ГиБ · выделено дисков ${fmt(l.disk_allocated_gib)} ГиБ`, (l.pool_used_mib / 1024 / l.pool_total_gib) * 100),
    tile("Свободно на SSD (/)", `${fmt(l.root_free_gib, 1)} ГиБ`, `запас сверх резерва и роста пула: ${fmt(l.disk_headroom_gib, 1)} ГиБ`),
  ].join("");
}
function uptime(s) {
  if (s == null) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} д ${h} ч` : h ? `${h} ч ${m} мин` : `${m} мин`;
}
function badge(srv) {
  const busy = srv._busy;
  return `<span class="badge ${busy ? "busy" : esc(srv.status)}">${busy ? "выполняется…" : esc(STATUS[srv.status] || srv.status)}</span>`;
}
function actionButtons(s) {
  const run = s.status === "Running";
  const dis = s._busy ? "disabled" : "";
  return `
    ${run ? `<button data-act="stop" data-name="${esc(s.name)}" ${dis}>Остановить</button>
             <button data-act="restart" data-name="${esc(s.name)}" ${dis}>Перезапустить</button>`
          : `<button class="primary" data-act="start" data-name="${esc(s.name)}" ${dis}>Запустить</button>`}
    <button data-act="limits" data-name="${esc(s.name)}" ${dis}>Ресурсы</button>
    <button data-act="ssh" data-name="${esc(s.name)}" ${run ? "" : "disabled"}>SSH</button>
    <button class="danger" data-act="reset" data-name="${esc(s.name)}" ${dis}>Сбросить</button>
    <button class="danger" data-act="delete" data-name="${esc(s.name)}" ${dis}>Удалить</button>`;
}

function renderDashboard(o) {
  $("#lab-tiles").innerHTML = labTiles(o.lab);
  $("#dash-servers").innerHTML = o.servers.length ? o.servers.map((s) => `
    <div class="card">
      <h3>${esc(s.name)} ${badge(s)}</h3>
      <div class="meta">Ubuntu ${esc(s.version)} · ${esc(s.ip || s.ip_fixed || "нет IP")}${s.ip_fixed ? " (постоянный)" : ""} · id ${esc(s.id)}</div>
      <div>RAM ${fmt(s.ram_used_mib)} / ${fmt(s.ram_limit_mib)} МиБ ${bar((s.ram_used_mib / s.ram_limit_mib) * 100)}</div>
      <div style="margin-top:6px">Диск ${fmt(s.disk_used_mib)} МиБ / ${fmt(s.disk_gib)} ГиБ ${bar((s.disk_used_mib / 1024 / s.disk_gib) * 100)}</div>
      <div class="meta" style="margin-top:6px">CPU ${s.cpu_pct == null ? "—" : fmt(s.cpu_pct, 1) + " %"} · процессов ${fmt(s.processes)} · работает ${uptime(s.uptime_s)}</div>
      <div class="btns">${actionButtons(s)}</div>
    </div>`).join("") : `<p class="hint">Серверов пока нет. Создайте первый в разделе Mini Servers.</p>`;
}

function renderServers(o) {
  $("#servers-table").innerHTML = `<tr><th>Имя</th><th>ID</th><th>Ubuntu</th><th>Состояние</th><th>IP</th><th>RAM, МиБ</th><th>CPU</th><th>Диск</th><th>ПО</th><th>Действия</th></tr>` +
    o.servers.map((s) => `<tr>
      <td><b>${esc(s.name)}</b></td><td class="muted">${esc(s.id)}</td><td>${esc(s.version)}</td><td>${badge(s)}</td>
      <td>${esc(s.ip || "—")}${s.ip_fixed ? (s.ip && s.ip !== s.ip_fixed ? ` <span class="bad" title="применится при перезапуске">→ ${esc(s.ip_fixed)}</span>` : ` <span class="muted" title="постоянный">📌</span>`) : ` <span class="muted">(DHCP)</span>`}</td><td>${fmt(s.ram_used_mib)} / ${fmt(s.ram_limit_mib)}</td><td>${esc(s.cpus)}</td>
      <td>${fmt(s.disk_used_mib)} МиБ / ${fmt(s.disk_gib)} ГиБ</td><td class="muted">${esc(s.provision.join(", "))}</td>
      <td class="btns">${actionButtons(s)}</td></tr>`).join("");
}

function renderMonitor(o) {
  $("#mon-tiles").innerHTML = labTiles(o.lab);
  $("#mon-table").innerHTML = `<tr><th>Сервер</th><th>Состояние</th><th>RAM исп.</th><th>RAM своб.</th><th>CPU</th><th>Диск исп.</th><th>Сеть ↓ / ↑</th><th>Процессы</th><th>SSH</th><th>Агент</th><th>Uptime</th></tr>` +
    o.servers.map((s) => `<tr><td><b>${esc(s.name)}</b></td><td>${badge(s)}</td>
      <td>${fmt(s.ram_used_mib)} МиБ</td><td>${s.ram_free_mib == null ? "—" : fmt(s.ram_free_mib) + " МиБ"}</td>
      <td>${s.cpu_pct == null ? "—" : fmt(s.cpu_pct, 1) + " %"}</td><td>${fmt(s.disk_used_mib)} МиБ</td>
      <td>${fmt(s.net_rx_mib, 2)} / ${fmt(s.net_tx_mib, 2)} МиБ</td><td>${fmt(s.processes)}</td>
      <td data-svc="ssh" data-name="${esc(s.name)}">—</td><td data-svc="agent" data-name="${esc(s.name)}">—</td>
      <td>${uptime(s.uptime_s)}</td></tr>`).join("");
  // service states: one exec per running server, only on this view
  o.servers.filter((s) => s.status === "Running" && !s._busy).forEach(async (s) => {
    try {
      const i = await api(`/api/servers/${s.name}`);
      for (const k of ["ssh", "agent"]) {
        const td = $(`td[data-svc="${k}"][data-name="${s.name}"]`);
        if (td) td.innerHTML = `<span class="${i[k] === "active" ? "ok" : "muted"}">${esc(i[k] === "inactive" && k === "agent" ? "не установлен/стоп" : i[k])}</span>`;
      }
    } catch (_) { /* ignore */ }
  });
}

function fillServerPicks(o) {
  $$(".server-pick").forEach((sel) => {
    const cur = sel.value;
    const running = o.servers.filter((s) => s.status === "Running");
    sel.innerHTML = running.map((s) => `<option>${esc(s.name)}</option>`).join("") || `<option value="">нет запущенных</option>`;
    if (running.some((s) => s.name === cur)) sel.value = cur;
  });
}

async function renderPorts() {
  const name = $("#ports-server").value;
  if (!name) { $("#ports-listen").innerHTML = ""; $("#ports-conn").innerHTML = ""; $("#ports-ufw").textContent = ""; return; }
  try {
    const p = await api(`/api/servers/${name}/ports`);
    const rows = (list) => list.map((r) => `<tr><td>${esc(r.proto)}</td><td>${esc(r.state)}</td><td>${esc(r.local)}</td><td>${esc(r.peer)}</td><td class="muted">${esc(r.process)}</td></tr>`).join("");
    const head = `<tr><th>Протокол</th><th>Состояние</th><th>Локальный адрес</th><th>Удалённый</th><th>Процесс</th></tr>`;
    $("#ports-listen").innerHTML = head + rows(p.listening);
    $("#ports-conn").innerHTML = head + (rows(p.connections.filter((c) => c.state !== "UNCONN" && c.state !== "LISTEN")) || "");
    $("#ports-ufw").textContent = p.ufw;
  } catch (e) { toast(e.message, true); }
}

async function renderLogs() {
  const [jobs, log] = await Promise.all([api("/api/jobs"), api("/api/log")]);
  $("#jobs-list").innerHTML = jobs.map((j) => `<details class="job" ${j.status === "running" ? "open" : ""}>
    <summary><b>${esc(j.title)}</b> — <span class="${j.status === "error" ? "bad" : j.status === "done" ? "ok" : ""}">${esc(j.status)}</span>
      <span class="muted">${new Date(j.started * 1000).toLocaleTimeString("ru-RU")}</span></summary>
    <pre>${esc(j.lines.join("\n"))}</pre></details>`).join("") || `<p class="hint">Операций пока не было.</p>`;
  $("#lab-log").textContent = log.filter((l) => l.level !== "debug").map((l) =>
    `${new Date(l.t * 1000).toLocaleTimeString("ru-RU")} ${l.server ? "[" + l.server + "] " : ""}${l.msg}`).join("\n");
  const dj = $("#dash-jobs");
  if (dj) dj.innerHTML = jobs.slice(0, 5).map((j) => `<div class="hint">${esc(new Date(j.started * 1000).toLocaleTimeString("ru-RU"))} — ${esc(j.title)}: <span class="${j.status === "error" ? "bad" : j.status === "done" ? "ok" : ""}">${esc(j.status)}</span></div>`).join("");
}

const SETTINGS_META = {
  container_ram_mib: ["RAM нового сервера, МиБ", "по умолчанию 512"],
  container_ram_min_mib: ["Минимум RAM сервера, МиБ", ""],
  container_ram_max_mib: ["Максимум RAM сервера, МиБ", "1024 = 1 ГиБ"],
  container_cpus: ["CPU нового сервера", "ядер на контейнер"],
  container_disk_gib: ["Диск нового сервера, ГиБ", "квота btrfs"],
  max_running: ["Максимум запущенных серверов", ""],
  lab_ram_total_mib: ["Общий лимит RAM лаборатории, МиБ", "сумма лимитов запущенных"],
  host_ram_reserve_mib: ["Резерв RAM хоста, МиБ", "запуск отклоняется, если останется меньше"],
  pool_size_gib: ["Размер пула btrfs, ГиБ", "только для справки: меняется скриптом"],
  host_disk_reserve_gib: ["Резерв SSD, ГиБ", "защита от ENOSPC"],
  monitor_interval_s: ["Интервал мониторинга, с", "только пока открыт интерфейс"],
};
async function renderSettings() {
  const s = await api("/api/settings");
  state.settings = s;
  $("#settings-form").innerHTML = Object.entries(SETTINGS_META).map(([k, [t, h]]) =>
    `<label>${esc(t)}<input type="number" name="${k}" value="${esc(s[k])}" ${k === "pool_size_gib" ? "disabled" : ""}><span class="hint">${esc(h)}</span></label>`).join("") +
    `<div class="wide"><button class="primary">Сохранить</button></div>`;
}

// ------------------------------------------------------------ agent
const HEALTH = {
  "ok": ["работает, связь с Central есть", "ok"],
  "stopped": ["служба остановлена", "warn"],
  "no-central": ["Central недоступен из сервера", "err"],
  "heartbeat-failing": ["heartbeat не проходит", "err"],
  "enrolling": ["ожидает регистрации в Central", "warn"],
  "not-installed": ["не установлен", ""],
};
const dt = (t) => (t ? new Date(t * 1000).toLocaleString("ru-RU") : "—");
const ago = (t, now) => (t ? uptime(Math.max(0, Math.round((now || Date.now() / 1000) - t))) + " назад" : "—");
const bytes = (n) => (n == null || n === "" || n === "[not set]" ? "—" : +n >= 1048576 ? fmt(+n / 1048576, 1) + " МиБ" : fmt(+n / 1024, 1) + " КиБ");
const healthBadge = (h) => `<span class="badge ${(HEALTH[h] || ["", ""])[1]}">${esc((HEALTH[h] || [h || "—"])[0])}</span>`;
let agentSel = null;

async function renderAgents() {
  $("#agents-table").innerHTML = `<tr><td class="hint">Собираю сведения…</td></tr>`;
  try {
    const rows = await api("/api/agents");
    $("#agents-table").innerHTML = `<tr><th>Сервер</th><th>Агент</th><th>Версия</th><th>Установлен</th><th>Запущен</th><th>RAM</th><th>Диск</th><th>Central</th><th>Очередь событий</th><th></th></tr>` +
      rows.map((r) => {
        if (r.status !== "Running") return `<tr><td><b>${esc(r.name)}</b></td><td colspan="9" class="muted">сервер ${esc(STATUS[r.status] || r.status)}: запустите его, чтобы увидеть агента</td></tr>`;
        if (r.error) return `<tr><td><b>${esc(r.name)}</b></td><td colspan="9" class="bad">${esc(r.error)}</td></tr>`;
        const sv = r.service || {};
        return `<tr class="${agentSel === r.name ? "sel" : ""}"><td><b>${esc(r.name)}</b></td><td>${healthBadge(r.health)}</td>
          <td>${esc(r.version || "—")}</td><td>${dt(r.installed_at)}</td>
          <td>${sv.ActiveState === "active" ? ago(sv.ExecMainStartTimestampEpoch) : "—"}</td>
          <td>${sv.ActiveState === "active" ? bytes(sv.MemoryCurrent) : "—"}</td><td>${r.installed ? bytes(r.disk_bytes) : "—"}</td>
          <td>${r.central ? `<span class="${r.central_reachable ? "ok" : "bad"}">${esc(r.central)}</span>` : "—"}</td>
          <td>${r.installed ? fmt(r.events_pending) : "—"}</td>
          <td class="btns">${r.installed ? `<button data-agent-open="${esc(r.name)}">Подробно</button>` : ""}</td></tr>`;
      }).join("");
    if (agentSel && rows.some((r) => r.name === agentSel && r.installed)) renderAgentDetail(agentSel);
    else $("#agent-detail").hidden = true;
  } catch (e) { $("#agents-table").innerHTML = ""; toast(e.message, true); }
}

async function renderAgentDetail(name) {
  agentSel = name;
  $$("#agents-table tr").forEach((tr) => tr.classList.toggle("sel", !!tr.querySelector(`[data-agent-open="${name}"]`)));
  const d = await api(`/api/servers/${name}/agent`).catch((e) => (toast(e.message, true), null));
  if (!d) return;
  $("#agent-detail").hidden = false;
  $("#ad-title").innerHTML = `Агент на ${esc(name)} ${healthBadge(d.health)}`;
  const sv = d.service, c = d.config || {}, hb = d.heartbeat || {}, pr = d.process || {};
  const active = sv.ActiveState === "active";
  $("#ad-tiles").innerHTML = [
    tile("Версия", esc(d.version || "—"), `установлен ${dt(d.installed_at)}`),
    tile("Работает", active ? ago(sv.ExecMainStartTimestampEpoch, d.now).replace(" назад", "") : "остановлен",
         active ? `запущен ${dt(sv.ExecMainStartTimestampEpoch)}` : `остановлен ${dt(sv.InactiveEnterTimestampEpoch)}`),
    tile("RAM агента", active ? bytes(sv.MemoryCurrent) : "—", active ? `пик ${bytes(sv.MemoryPeak)} · RSS ${esc(pr.VmRSS || "—")}` : ""),
    tile("CPU агента", active ? fmt(+sv.CPUUsageNSec / 1e9, 1) + " с" : "—", "процессорного времени с запуска"),
    tile("Диск агента", bytes(d.disk_bytes), "код, конфигурация и состояние"),
    tile("События в очереди", fmt(d.events_pending), d.events_pending ? "ещё не отправлены в Central" : "всё отправлено"),
  ].join("");
  const kv = (rows) => rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join("");
  $("#ad-service").innerHTML = kv([
    ["Служба systemd", `${esc(sv.ActiveState)} / ${esc(sv.SubState)}`],
    ["Автозапуск", sv.UnitFileState === "enabled" ? "включён" : esc(sv.UnitFileState || "—")],
    ["PID", esc(+sv.MainPID ? sv.MainPID : "—")],
    ["Команда", `<code>${esc(pr.cmdline || "—")}</code>`],
    ["Перезапусков systemd", esc(sv.NRestarts)],
    ["Потоков / задач", `${esc(pr.Threads || "—")} / ${esc(sv.TasksCurrent || "—")}`],
    ["Результат последнего запуска", esc(sv.Result)],
  ]);
  $("#ad-central").innerHTML = kv([
    ["Адрес Central", `<code>${esc(c.central_api_url || "—")}</code>`],
    ["Доступен из сервера", c.central_reachable == null ? "—" : c.central_reachable ? `<span class="ok">да, ${fmt(c.central_connect_ms)} мс</span>` : `<span class="bad">нет: ${esc(c.central_error)}</span>`],
    ["Зарегистрирован", c.enrolled ? `да, токен с ${dt(c.agent_token_since)}` : c.enrollment_pending ? "ожидает регистрации" : "нет"],
    ["Сертификат закреплён", c.certificate_pinned ? "да" : "нет"],
    ["Интервал heartbeat", c.interval_seconds ? `${fmt(c.interval_seconds)} с` : "по умолчанию (5 с)"],
    ["Heartbeat", hb.last_failure && !(hb.last_recovery && hb.last_recovery > hb.last_failure.t) ? `<span class="bad">ошибка с ${esc(hb.last_failure.t)}: ${esc(hb.last_failure.text)}</span>` : `<span class="ok">ошибок нет</span>`],
    ["Регистрация", esc(hb.last_enroll || "—")],
    ["Последняя конфигурация", hb.last_config ? `${esc(hb.last_config.text)} (${esc(hb.last_config.t)})` : "—"],
    ["Предупреждений в журнале", fmt(hb.warnings)],
  ]);
  const NAMES = { entry: "Точка входа", package: "Пакет агента", config: "Конфигурация", state: "Состояние", unit: "Служба systemd" };
  $("#ad-paths").innerHTML = `<tr><th>Что</th><th>Путь в сервере</th><th>Размер</th><th>Изменён</th></tr>` +
    Object.entries(d.paths).map(([k, p]) => `<tr><td>${esc(NAMES[k] || k)}</td><td><code>${esc(p.path)}</code></td>
      <td>${p.exists ? bytes(p.bytes) : '<span class="muted">нет</span>'}</td><td>${dt(p.mtime)}</td></tr>`).join("") +
    `<tr><td><b>Всего</b></td><td></td><td><b>${bytes(d.disk_bytes)}</b></td><td></td></tr>`;
  $("#ad-modules").innerHTML = `<tr><th>Модуль</th><th>Состояние</th><th>Описание</th><th></th></tr>` +
    d.modules.map((line) => {
      const m = line.match(/^(\S+)\s+(\S+)\s+(.*)$/);
      if (!m) return `<tr><td colspan="4">${esc(line)}</td></tr>`;
      const on = m[2] === "on";
      return `<tr><td><code>${esc(m[1])}</code></td><td class="${on ? "ok" : "muted"}">${on ? "включён" : esc(m[2])}</td><td>${esc(m[3])}</td>
        <td class="btns"><button data-module="${esc(m[1])}" data-on="${on ? "0" : "1"}">${on ? "Выключить" : "Включить"}</button></td></tr>`;
    }).join("");
  loadAgentLogs();
}

async function loadAgentLogs() {
  if (!agentSel) return;
  const q = new URLSearchParams({ lines: $("#al-lines").value, level: $("#al-level").value });
  if ($("#al-since").value) q.set("since", $("#al-since").value);
  try {
    const r = await api(`/api/servers/${agentSel}/agent/logs?${q}`);
    const pre = $("#ad-logs");
    pre.textContent = r.text || "(записей нет)";
    pre.scrollTop = pre.scrollHeight;
  } catch (e) { toast(e.message, true); }
}

document.addEventListener("click", async (ev) => {
  const open = ev.target.closest("button[data-agent-open]");
  if (open) return renderAgentDetail(open.dataset.agentOpen);
  const mod = ev.target.closest("button[data-module]");
  if (mod && agentSel) {
    try {
      await api(`/api/servers/${agentSel}/agent/module`, { module: mod.dataset.module, enabled: mod.dataset.on === "1" });
      toast(`Модуль ${mod.dataset.module} ${mod.dataset.on === "1" ? "включён" : "выключен"}`);
      renderAgentDetail(agentSel);
    } catch (e) { toast(e.message, true); }
    return;
  }
  const b = ev.target.closest("button[data-agent]");
  if (!b || !agentSel) return;
  const act = b.dataset.agent, name = agentSel;
  if (act === "refresh") return renderAgents();
  if (act === "uninstall") {
    const c = await confirmName("Удалить агента?",
      `Агент на ${name} будет остановлен, его служба, код, конфигурация (с токеном) и состояние будут удалены. Сам сервер останется. Запись сервера в Central не удаляется — удалите её в ServerGuard, если она больше не нужна.`, name);
    if (c === null) return;
    try { watchJob((await api(`/api/servers/${name}/agent/uninstall`, { confirm: c })).job); agentSel = null; setTimeout(renderAgents, 4000); }
    catch (e) { toast(e.message, true); }
    return;
  }
  b.disabled = true;
  try {
    const r = await api(`/api/servers/${name}/agent/${act}`, {});
    toast(`Агент на ${name}: ${{ start: "запущен", stop: "остановлен", restart: "перезапущен", enable: "автозапуск включён", disable: "автозапуск выключен" }[act]} (${r.state})`);
    await renderAgents();
  } catch (e) { toast(e.message, true); }
  b.disabled = false;
});
$("#agents-refresh").addEventListener("click", renderAgents);
$("#al-refresh").addEventListener("click", loadAgentLogs);

// ------------------------------------------------------------ refresh loop
async function refresh() {
  try {
    const [o, jobs] = await Promise.all([api("/api/overview"), api("/api/jobs")]);
    const busy = new Set(jobs.filter((j) => j.status === "running").map((j) => j.server));
    o.servers.forEach((s) => (s._busy = busy.has(s.name)));
    state.overview = o;
    fillServerPicks(o);
    if (state.view === "dashboard") { renderDashboard(o); renderLogs(); }
    if (state.view === "servers") renderServers(o);
    if (state.view === "monitor") renderMonitor(o);
  } catch (e) { toast(e.message, true); }
}

let timer = null;
function schedule() {
  clearTimeout(timer);
  const sec = (state.settings && state.settings.monitor_interval_s) || 10;
  $$(".interval").forEach((x) => (x.textContent = sec));
  timer = setTimeout(async () => {
    if (!document.hidden && ["dashboard", "servers", "monitor"].includes(state.view)) await refresh();
    schedule();
  }, sec * 1000);
}

function show(view) {
  state.view = view;
  $$(".view").forEach((v) => (v.hidden = v.id !== `v-${view}`));
  $$(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  refresh().then(() => {
    if (view === "ports") renderPorts();
    if (view === "logs") renderLogs();
    if (view === "settings") renderSettings();
    if (view === "agent") renderAgents();
  });
}

// ------------------------------------------------------------ actions
function confirmName(title, text, name) {
  return new Promise((resolve) => {
    const d = $("#confirm");
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    $("#confirm-input").value = "";
    d.onclose = () => resolve(d.returnValue === "ok" ? $("#confirm-input").value : null);
    d.showModal();
  });
}

document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-act]");
  if (!b) return;
  const name = b.dataset.name, act = b.dataset.act;
  if (act === "start" || act === "stop" || act === "restart") {
    b.disabled = true;
    return run(() => api(`/api/servers/${name}/${act}`, {}), `${name}: ${{ start: "запущен", stop: "остановлен", restart: "перезапущен" }[act]}`);
  }
  if (act === "reset" || act === "delete") {
    const text = act === "reset"
      ? `Сервер ${name} будет удалён и создан заново из кэшированного образа с теми же ресурсами и ПО. Все данные внутри, включая агента и его журналы, будут потеряны.`
      : `Сервер ${name} и его диск будут удалены безвозвратно.`;
    const c = await confirmName(act === "reset" ? "Сбросить сервер?" : "Удалить сервер?", text, name);
    if (c === null) return;
    return run(() => api(`/api/servers/${name}/${act}`, { confirm: c }));
  }
  if (act === "limits") {
    const s = state.overview.servers.find((x) => x.name === name);
    $("#limits-name").textContent = name;
    $("#lim-ram").value = s.ram_limit_mib; $("#lim-cpu").value = s.cpus; $("#lim-disk").value = s.disk_gib;
    $("#lim-ip").value = s.ip_fixed || s.ip || "";
    const d = $("#limits");
    d.onclose = () => {
      if (d.returnValue !== "ok") return;
      run(async () => {
        await api(`/api/servers/${name}/limits`, { ram_mib: +$("#lim-ram").value, cpus: +$("#lim-cpu").value, disk_gib: +$("#lim-disk").value });
        const ip = $("#lim-ip").value.trim();
        if (ip && ip !== s.ip_fixed) await api(`/api/servers/${name}/ip`, { ip });
      }, "Сохранено");
    };
    return d.showModal();
  }
  if (act === "ssh") {
    try {
      const i = await api(`/api/servers/${name}`);
      await navigator.clipboard.writeText(i.ssh_command).catch(() => {});
      toast(`Команда SSH скопирована: ${i.ssh_command}`);
    } catch (e) { toast(e.message, true); }
  }
});

$("#create-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const body = { name: f.get("name"), version: f.get("version"), ram_mib: +f.get("ram_mib"), cpus: +f.get("cpus"), disk_gib: +f.get("disk_gib"), groups: f.getAll("g") };
  if (f.get("ip").trim()) body.ip = f.get("ip").trim();
  run(() => api("/api/servers", body));
});

$("#port-form").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-op]");
  if (!b) return;
  ev.preventDefault();
  const name = $("#ports-server").value;
  const f = new FormData($("#port-form"));
  const body = { port: +f.get("port"), proto: f.get("proto") };
  if (!name || !body.port) return toast("Выберите сервер и порт", true);
  api(`/api/servers/${name}/ports/${b.dataset.op}`, body).then((r) => {
    if (b.dataset.op === "probe") toast(`${body.port}/${body.proto}: ${r.reachable_from_host ? "доступен с хоста" : "недоступен (закрыт UFW или никто не слушает)"}`, !r.reachable_from_host);
    else toast(`${body.port}/${body.proto} ${b.dataset.op === "open" ? "открыт" : "закрыт"} в UFW`);
    renderPorts();
  }).catch((e) => toast(e.message, true));
});
$("#ports-refresh").addEventListener("click", renderPorts);
$("#ports-server").addEventListener("change", renderPorts);

$("#py-versions").addEventListener("click", async () => {
  const name = $("#py-server").value;
  if (!name) return;
  try {
    const v = await api(`/api/servers/${name}/versions`);
    $("#py-table").innerHTML = `<tr><th>Компонент</th><th>Версия</th></tr>` + Object.entries(v).map(([k, x]) =>
      `<tr><td>${esc(k)}</td><td class="${x ? "" : "bad"}">${esc(x || "не установлен")}</td></tr>`).join("");
  } catch (e) { toast(e.message, true); }
});
$("#py-install-btn").addEventListener("click", () => {
  const name = $("#py-server").value;
  const groups = $$("#py-install input:checked").map((x) => x.value);
  if (!name || !groups.length) return toast("Выберите сервер и пакеты", true);
  run(() => api(`/api/servers/${name}/install`, { groups }));
});

function splitArgs(line) {
  const out = []; let cur = "", q = null, any = false;
  for (const ch of line) {
    if (q) { if (ch === q) q = null; else cur += ch; }
    else if (ch === '"' || ch === "'") { q = ch; any = true; }
    else if (/\s/.test(ch)) { if (cur || any) out.push(cur); cur = ""; any = false; }
    else cur += ch;
  }
  if (cur || any) out.push(cur);
  return out;
}
$("#exec-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = $("#py-server").value;
  const argv = splitArgs(new FormData(ev.target).get("cmd"));
  if (!name || !argv.length) return;
  $("#exec-out").textContent = `$ ${argv.join(" ")}\n…`;
  try {
    const r = await api(`/api/servers/${name}/exec`, { argv });
    $("#exec-out").textContent = `$ ${argv.join(" ")}\n${r.stdout}${r.stderr ? "\n[stderr]\n" + r.stderr : ""}\n[exit ${r.rc}]`;
  } catch (e) { $("#exec-out").textContent = e.message; }
});

$("#settings-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = {};
  $$("#settings-form input:not([disabled])").forEach((i) => (body[i.name] = +i.value));
  try {
    state.settings = await api("/api/settings", body);
    toast("Настройки сохранены");
    schedule();
  } catch (e) { toast(e.message, true); }
});

window.addEventListener("hashchange", () => show(location.hash.slice(1) || "dashboard"));
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
api("/api/settings").then((s) => { state.settings = s; schedule(); }).catch(() => schedule());
show(location.hash.slice(1) || "dashboard");
