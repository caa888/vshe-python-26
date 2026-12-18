WEB_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>TMH — Threat Monitor &amp; Hunter</title>
  <style>
    :root {
      --bg: #07090c;
      --panel: #12181f;
      --panel-alt: #0d1117;
      --text: #d7e0ea;
      --muted: #7d8b99;
      --border: #1e2833;
      --accent: #3ee0b0;
      --accent-ink: #04110c;
      --ok: #3ee0b0;
      --warn: #e3b341;
      --err: #f07178;
      --radius: 12px;
      --pad: clamp(12px, 2.2vw, 28px);
      --max: min(100%, 88rem);
      --shadow: 0 8px 28px rgba(0,0,0,.28);
    }
    [data-theme="light"] {
      --bg: #f3f5f8;
      --panel: #ffffff;
      --panel-alt: #eef2f6;
      --text: #1c2430;
      --muted: #5b6875;
      --border: #d0d7de;
      --accent: #0969da;
      --accent-ink: #fff;
      --shadow: 0 8px 24px rgba(28,36,48,.08);
    }
    * { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0;
      min-height: 100dvh;
      background: var(--bg);
      color: var(--text);
      font: 14px/1.45 "IBM Plex Sans", "Segoe UI", system-ui, sans-serif;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      padding: 12px var(--pad);
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 8;
    }
    header h1 { margin: 0; font-size: 13px; font-weight: 650; letter-spacing: 0.14em; text-transform: uppercase; }
    .header-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    main {
      width: var(--max);
      margin: 0 auto;
      padding: var(--pad);
      display: grid;
      gap: clamp(14px, 2vw, 22px);
    }
    .intro {
      display: grid;
      gap: 10px;
    }
    .steps {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr));
      gap: 10px;
    }
    .step {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 12px 14px;
    }
    .step b { display: block; margin-bottom: 4px; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: clamp(14px, 2vw, 20px);
      box-shadow: var(--shadow);
    }
    .card h2 { margin: 0 0 8px; font-size: clamp(1rem, 2vw, 1.15rem); }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 28rem), 1fr));
      gap: clamp(12px, 2vw, 20px);
      align-items: start;
    }
    label { display: block; margin: 10px 0 4px; color: var(--muted); font-size: 0.88rem; }
    input[type="text"], select, textarea {
      width: 100%;
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 1rem;
    }
    textarea { min-height: 5.5rem; resize: vertical; font-family: ui-monospace, Consolas, monospace; }
    .checks { display: flex; flex-wrap: wrap; gap: 10px 16px; margin: 12px 0; }
    .checks label { display: inline-flex; align-items: center; gap: 8px; margin: 0; color: var(--text); cursor: pointer; min-height: 44px; }
    button {
      background: var(--accent);
      color: var(--accent-ink);
      border: none;
      border-radius: 8px;
      padding: 11px 16px;
      font-weight: 650;
      cursor: pointer;
      font-size: 0.95rem;
      min-height: 44px;
    }
    button.secondary {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
    }
    button:disabled { opacity: .55; cursor: wait; }
    button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, a:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .muted { color: var(--muted); font-size: 0.86rem; }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.78rem;
      border: 1px solid var(--border);
      background: var(--panel-alt);
    }
    .badge.running, .badge.queued { color: #ffd166; border-color: var(--warn); }
    .badge.completed { color: #3dba72; border-color: var(--ok); }
    .badge.failed { color: #ff8a8a; border-color: var(--err); }
    .table-wrap { overflow: auto; -webkit-overflow-scrolling: touch; }
    table { width: 100%; min-width: 36rem; border-collapse: collapse; font-size: 0.92rem; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .file-list {
      max-height: 11rem;
      overflow-y: auto;
      border: 1px dashed var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      background: var(--panel-alt);
    }
    .file-list label { display: flex; gap: 8px; align-items: center; margin: 4px 0; color: var(--text); min-height: 36px; }
    #notice {
      display: none;
      padding: 12px 14px;
      border-radius: 8px;
      border-left: 4px solid var(--accent);
      background: color-mix(in srgb, var(--accent) 12%, transparent);
    }
    #notice.error { border-left-color: var(--err); background: color-mix(in srgb, var(--err) 14%, transparent); }
    .form-errors, .form-warnings {
      margin: 10px 0 0;
      border-radius: 8px;
      padding: 12px 14px;
      font-size: 0.9rem;
    }
    .form-errors { display: none; border-left: 4px solid var(--err); background: color-mix(in srgb, var(--err) 14%, transparent); }
    .form-warnings { display: none; border-left: 4px solid var(--warn); background: color-mix(in srgb, var(--warn) 14%, transparent); }
    .form-errors:not([hidden]), .form-warnings:not([hidden]) { display: block; }
    .form-errors h3, .form-warnings h3 { margin: 0 0 6px; font-size: 1rem; }
    .form-errors ul, .form-warnings ul { margin: 0; padding-left: 20px; }
    .form-errors li, .form-warnings li { margin: 3px 0; }
    .field-error { border-color: var(--err) !important; }
    .help-text { color: var(--muted); font-size: 0.84rem; margin: 4px 0 0; }
    code { background: var(--panel-alt); padding: 1px 6px; border-radius: 4px; font-family: ui-monospace, Consolas, monospace; font-size: 0.85em; word-break: break-all; }
    details { margin-top: 8px; }
    summary { cursor: pointer; color: var(--muted); }
    .row-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    .overlay {
      position: fixed;
      inset: 0;
      z-index: 100;
      display: grid;
      place-items: center;
      padding: 16px;
      background: rgba(3, 6, 10, 0.82);
      backdrop-filter: blur(4px);
    }
    .overlay[hidden] { display: none !important; }
    .overlay-card {
      width: min(100%, 46rem);
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: clamp(20px, 4vw, 34px);
      box-shadow: var(--shadow);
    }
    .overlay-card h2 { margin: 0 0 8px; font-size: clamp(1.4rem, 3vw, 2rem); }
    .overlay-card p { color: var(--muted); }
    .overlay-card ul { color: var(--text); padding-left: 20px; }
    .overlay-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; }
    .eyebrow { color: var(--accent); font-size: 0.78rem; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; }
    .run-overlay { background: #020503; overflow: hidden; }
    #matrix-canvas { position: absolute; inset: 0; width: 100%; height: 100%; opacity: 0.62; }
    .run-card {
      position: relative;
      z-index: 1;
      width: min(100%, 38rem);
      background: rgba(8, 14, 12, 0.92);
      border: 1px solid rgba(62, 224, 176, 0.35);
      border-radius: 16px;
      padding: clamp(20px, 4vw, 30px);
      box-shadow: 0 20px 80px rgba(0, 0, 0, 0.65);
    }
    .run-card h2 { margin: 0 0 6px; font-size: clamp(1.3rem, 3vw, 1.9rem); }
    .run-status { color: var(--muted); min-height: 2.4em; }
    .run-status-dot {
      display: inline-block;
      width: 10px;
      height: 10px;
      margin-right: 8px;
      border-radius: 50%;
      background: var(--warn);
      box-shadow: 0 0 12px currentColor;
      vertical-align: middle;
    }
    .run-status-dot.running, .run-status-dot.queued { color: var(--warn); }
    .run-status-dot.completed { color: var(--ok); }
    .run-status-dot.failed { color: var(--err); }
    .progress { height: 8px; margin: 16px 0 10px; overflow: hidden; border-radius: 999px; background: var(--panel-alt); }
    .progress span { display: block; width: 8%; height: 100%; border-radius: inherit; background: var(--accent); transition: width .3s ease; }
    .progress.failed span { background: var(--err); }
    #run-result { margin-top: 14px; padding: 12px; border-radius: 8px; background: var(--panel-alt); border: 1px solid var(--border); }
    .tg-badge { display: inline-block; margin-top: 6px; padding: 4px 10px; border-radius: 999px; font-size: 0.82rem; border: 1px solid var(--border); }
    .tg-badge.ok { color: var(--ok); border-color: var(--ok); }
    .tg-badge.warn { color: var(--warn); border-color: var(--warn); }
    .tg-badge.err { color: var(--err); border-color: var(--err); }
    .dash-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 18rem), 1fr)); gap: 16px; margin: 14px 0; }
    .dash-box { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
    .dash-box h3 { margin: 0 0 10px; font-size: 0.95rem; }
    .bar-row { display: grid; grid-template-columns: 5.2rem 1fr 2.2rem; align-items: center; gap: 8px; margin: 6px 0; font-size: 0.85rem; }
    .bar-track { height: 12px; border-radius: 6px; background: var(--panel); overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 6px; min-width: 2px; transition: width .35s ease; }
    .lvl-critical { background: #d64545; }
    .lvl-high { background: #e67e22; }
    .lvl-medium { background: #d4a017; }
    .lvl-low { background: #2e9e5b; }
    .lvl-related { background: #9b59b6; }
    .matrix { display: grid; gap: 4px; font-size: 0.78rem; }
    .matrix-row { display: grid; grid-template-columns: 7.5rem repeat(4, 1fr); gap: 4px; align-items: center; }
    .matrix-cell { padding: 4px 6px; border-radius: 5px; text-align: center; background: var(--panel); border: 1px solid var(--border); }
    .matrix-cell.ok { color: var(--ok); border-color: var(--ok); }
    .matrix-cell.warn { color: var(--warn); border-color: var(--warn); }
    .matrix-cell.err { color: var(--err); border-color: var(--err); }
    .matrix-cell.muted { color: var(--muted); }
    .filter-bar { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }
    .filter-bar input, .filter-bar select { max-width: 16rem; }
    tr.ioc-row { cursor: pointer; }
    tr.ioc-row:hover { background: color-mix(in srgb, var(--accent) 7%, transparent); }
    tr.ioc-detail td { background: var(--panel-alt); font-size: 0.85rem; }
    .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr)); gap: 12px; }
    .pill { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 0.75rem; border: 1px solid var(--border); margin: 1px 3px 1px 0; }
    @media (prefers-reduced-motion: reduce) {
      #matrix-canvas { opacity: 0.16; }
      .progress span { transition: none; }
    }
    @media (max-width: 720px) {
      table { min-width: 28rem; }
      header { padding-top: max(12px, env(safe-area-inset-top)); }
    }
    @media (prefers-reduced-motion: reduce) {
      * { transition: none !important; }
    }
  </style>
</head>
<body>
<header>
  <div>
    <h1>Threat Monitor &amp; Hunter</h1>
  </div>
  <div class="header-actions">
    <span class="badge">Локальный веб-режим</span>
    <span class="badge" id="busy-badge">Готов к запуску</span>
    <button type="button" class="secondary" id="theme-toggle">Светлая тема</button>
  </div>
</header>
<div id="onboarding" class="overlay" role="dialog" aria-modal="true" aria-labelledby="onboarding-title">
  <div class="overlay-card">
    <div class="eyebrow">TMH · Threat Monitor &amp; Hunter</div>
    <h2 id="onboarding-title">Threat Monitor &amp; Hunter</h2>
    <p>TMH — локальная утилита для пассивного разбора сетевых журналов и дампов: находит подозрительные IOC, обогащает их внешними источниками, считает учебный Risk Score и готовит HTML-отчёт. Сеть не сканируется; блокировка в отчёте — имитация.</p>
    <ul>
      <li><b>Вход:</b> EVE JSON, PCAP/PCAPNG, Zeek, инвентарь или ручной IOC.</li>
      <li><b>Выход:</b> отчёт с корреляцией, риском, топологией и проверками Suricata.</li>
      <li><b>DEMO:</b> синтетические данные без внешних ключей и без сети.</li>
    </ul>
    <p class="muted">Окно показывается один раз в этом браузере. Данные остаются на вашей машине; внешние запросы — только к выбранным TI-источникам по разрешённым IOC.</p>
    <div class="overlay-actions">
      <button type="button" id="btn-next">Начать, к работе</button>
    </div>
  </div>
</div>
<div id="run-overlay" class="overlay run-overlay" hidden>
  <canvas id="matrix-canvas" aria-hidden="true"></canvas>
  <div class="run-card" role="dialog" aria-modal="true" aria-labelledby="run-title">
    <span class="run-status-dot running" id="run-dot"></span>
    <h2 id="run-title">Анализ выполняется</h2>
    <p class="run-status" id="run-status" role="status" aria-live="polite">Инициализация…</p>
    <div class="progress" id="run-progress"><span></span></div>
    <div id="run-result" hidden></div>
    <div class="overlay-actions">
      <button type="button" class="secondary" id="btn-open-report" hidden>Открыть отчёт</button>
      <button type="button" class="secondary" id="btn-show-dashboard" hidden>Дашборд</button>
      <button type="button" id="btn-close-run" disabled>Закрыть</button>
    </div>
  </div>
</div>
<main>
  <section class="intro">
    <p class="muted" style="margin:0">Пассивный разбор журналов и IOC. Сеть не сканируется. Блокировка в отчёте — имитация. Risk Score — учебный приоритет, не CVSS.</p>
  </section>
  <div id="notice" role="status"></div>
  <div id="form-errors" class="form-errors" role="alert" aria-live="assertive" hidden></div>
  <div id="form-warnings" class="form-warnings" role="status" aria-live="polite" hidden></div>

  <div class="grid">
    <section class="card">
      <h2>Демонстрация без сети</h2>
      <p class="muted">Синтетические логи Suricata и фикстуры шести TI API. Внешние запросы и Telegram не выполняются.</p>
      <label for="demo-model">Модель риска</label>
      <select id="demo-model">
        <option value="baseline_v1">baseline_v1 — для сдачи ДЗ (Suricata + VirusTotal)</option>
        <option value="multi_v1">multi_v1 — все оцениваемые источники</option>
      </select>
      <div class="checks">
        <label><input type="checkbox" id="demo-full"> Полный отчёт (карты, GIF, draw.io)</label>
        <label><input type="checkbox" id="demo-malware"> Добавить сгенерированный Python-образец и проверить Suricata</label>
      </div>
      <div class="row-actions">
        <button id="btn-demo" type="button">Запустить DEMO</button>
      </div>
    </section>

    <section class="card">
      <h2>Анализ своих файлов и IOC</h2>
      <label for="run-mode">Режим</label>
      <select id="run-mode">
        <option value="offline">OFFLINE — только локальный разбор, без сети</option>
        <option value="live">LIVE — запросы к TI API только по разрешённым IOC</option>
      </select>
      <label for="file-upload">Загрузить EVE / PCAP / Zeek / список IOC</label>
      <input type="file" id="file-upload" multiple>
      <label for="file-kind">Тип загруженных файлов</label>
      <select id="file-kind">
        <option value="auto">Определить автоматически</option>
        <option value="eve">EVE JSON</option>
        <option value="pcap">PCAP / PCAPNG</option>
        <option value="zeek">Zeek (набор логов)</option>
        <option value="ioc">Список IOC</option>
      </select>
      <p class="help-text">«auto» определяет тип по расширению и содержимому. Если выбрали Zeek, все выбранные файлы будут собраны в один набор.</p>
      <label>Файлы в workspace/input (отметьте нужные)</label>
      <div class="file-list" id="input-files"><span class="muted">Загрузка списка…</span></div>
      <label for="manual-iocs">Ручные IOC (IP, домен, URL или хеш — с новой строки)</label>
      <textarea id="manual-iocs" placeholder="8.8.8.8&#10;example.com"></textarea>
      <label for="allowlist">Allowlist для LIVE (не нужен, если IOC введены выше; если заполнен — сужает список)</label>
      <textarea id="allowlist" placeholder="8.8.8.8&#10;example.com"></textarea>
      <div class="checks">
        <label><input type="checkbox" id="opt-full"> Полный отчёт</label>
        <label><input type="checkbox" id="opt-deep"> Глубокий контекст (--deep)</label>
        <label><input type="checkbox" id="opt-related-pass"> Повторный цикл по связанным IOC (--related-pass)</label>
        <label><input type="checkbox" id="opt-urls"> Передавать полный URL</label>
        <label><input type="checkbox" id="opt-hashes" checked> Передавать хеши файлов <span class="muted">(включено; снятие — запрет)</span></label>
        <label><input type="checkbox" id="opt-notify"> Telegram (только LIVE)</label>
        <label><input type="checkbox" id="opt-notify-all"> Telegram для всех уровней (--notify-all)</label>
      </div>
      <label for="run-model">Модель риска</label>
      <select id="run-model">
        <option value="baseline_v1">baseline_v1</option>
        <option value="multi_v1">multi_v1</option>
      </select>
      <details>
        <summary>Когда что выбирать</summary>
        <p class="muted">OFFLINE — свои логи без ключей. LIVE — нужны ключи в <code>.env</code> и публичный IOC. RFC1918 и учебные диапазоны <code>203.0.113.0/24</code> наружу не уходят.</p>
      </details>
      <div class="row-actions">
        <button id="btn-validate" type="button" class="secondary">Проверить поля</button>
        <button id="btn-run" type="button">Запустить анализ</button>
      </div>
    </section>
  </div>

  <section class="card" id="dashboard-card" hidden>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
      <h2 style="margin:0">Дашборд результатов</h2>
      <button type="button" class="secondary" id="btn-close-dashboard">Скрыть</button>
    </div>
    <p class="muted" id="dash-meta"></p>
    <div class="dash-grid">
      <div class="dash-box">
        <h3>Уровни риска</h3>
        <div id="dash-risk"></div>
        <div id="dash-states" style="margin-top:10px"></div>
      </div>
      <div class="dash-box">
        <h3>Топ-5 IOC по наблюдениям</h3>
        <div id="dash-top"></div>
      </div>
      <div class="dash-box">
        <h3>Матрица провайдеров</h3>
        <div id="dash-providers"></div>
      </div>
    </div>
    <div class="filter-bar">
      <input type="text" id="dash-search" placeholder="Поиск по IOC (IP, домен, хеш)">
      <select id="dash-level">
        <option value="">Все уровни</option>
        <option value="critical">critical</option>
        <option value="high">high</option>
        <option value="medium">medium</option>
        <option value="low">low</option>
      </select>
      <span class="muted" id="dash-count"></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>IOC</th><th>Origin</th><th>Alerts</th><th>Аномалии</th><th>Score</th><th>Уровень</th><th>Состояние</th><th>Полнота</th><th>Telegram</th></tr></thead>
        <tbody id="dash-iocs"></tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Задачи</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>ID</th><th>Режим</th><th>Статус</th><th>Начало</th><th>Результат</th><th>Отчёт</th></tr></thead>
        <tbody id="jobs-body"><tr><td colspan="6" class="muted">Задач пока нет</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Сохранённые отчёты</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Кейс / запуск</th><th>Режим</th><th>Статус</th><th>IOC</th><th>Модель</th><th>Файлы</th></tr></thead>
        <tbody id="reports-body"><tr><td colspan="6" class="muted">Отчётов пока нет</td></tr></tbody>
      </table>
    </div>
  </section>
</main>
<script>
(function () {
  "use strict";
  var STATUS_RU = {queued: "в очереди", running: "выполняется", completed: "готово", failed: "ошибка"};
  var token = new URLSearchParams(window.location.search).get("token") || "";
  if (token) {
    sessionStorage.setItem("tmh_web_token", token);
    window.history.replaceState({}, "", "/");
  }
  token = token || sessionStorage.getItem("tmh_web_token") || "";

  var themeBtn = document.getElementById("theme-toggle");
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    themeBtn.textContent = theme === "dark" ? "Светлая тема" : "Тёмная тема";
    try { localStorage.setItem("tmh_theme", theme); } catch (e) {}
  }
  applyTheme((function () {
    try { return localStorage.getItem("tmh_theme") || "dark"; } catch (e) { return "dark"; }
  })());
  themeBtn.addEventListener("click", function () {
    applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  function headers(extra) {
    var h = {"X-Requested-With": "XMLHttpRequest"};
    if (token) h["X-TMH-Token"] = token;
    if (extra) Object.keys(extra).forEach(function (k) { h[k] = extra[k]; });
    return h;
  }
  function el(tag, attrs, text) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "class") n.className = attrs[k];
      else if (k.slice(0, 2) === "on") n.addEventListener(k.slice(2), attrs[k]);
      else n.setAttribute(k, attrs[k]);
    });
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function notice(msg, isError) {
    var box = document.getElementById("notice");
    box.textContent = msg;
    box.className = isError ? "error" : "";
    box.style.display = msg ? "block" : "none";
  }
  function api(url, opts) {
    opts = opts || {};
    opts.headers = headers(opts.headers || {});
    return fetch(url, opts).then(function (r) {
      return r.json().then(function (data) {
        if (!r.ok) {
          var err = new Error(data.error || ("HTTP " + r.status));
          err.errors = data.errors || [data.error || ("HTTP " + r.status)];
          err.warnings = data.warnings || [];
          throw err;
        }
        return data;
      });
    });
  }

  function setFormMessages(errors, warnings) {
    errors = errors || [];
    warnings = warnings || [];
    var errBox = document.getElementById("form-errors");
    var warnBox = document.getElementById("form-warnings");
    errBox.textContent = "";
    warnBox.textContent = "";
    if (errors.length) {
      errBox.hidden = false;
      errBox.appendChild(el("h3", {}, "Проверьте поля"));
      var list = el("ul");
      errors.forEach(function (message) { list.appendChild(el("li", {}, message)); });
      errBox.appendChild(list);
    }
    if (warnings.length) {
      warnBox.hidden = false;
      warnBox.appendChild(el("h3", {}, "Внимание"));
      var wlist = el("ul");
      warnings.forEach(function (message) { wlist.appendChild(el("li", {}, message)); });
      warnBox.appendChild(wlist);
    }
    errBox.hidden = errors.length === 0;
    warnBox.hidden = warnings.length === 0;
  }

  function clearFieldErrors() {
    document.querySelectorAll(".field-error").forEach(function (node) {
      node.classList.remove("field-error");
      node.removeAttribute("aria-invalid");
    });
  }

  function markFieldErrors(errors) {
    clearFieldErrors();
    var text = (errors || []).join(" ");
    function mark(id) {
      var node = document.getElementById(id);
      if (!node) return;
      node.classList.add("field-error");
      node.setAttribute("aria-invalid", "true");
    }
    if (/allowlist|LIVE/i.test(text)) mark("allowlist");
    if (/IOC/i.test(text)) mark("manual-iocs");
    if (/тип файла|file_kind|files/i.test(text)) mark("file-kind");
    if (/файл|Файл|upload/i.test(text)) mark("file-upload");
    if (/режим|mode/i.test(text)) mark("run-mode");
  }

  function collectRunPayload() {
    return {
      mode: document.getElementById("run-mode").value,
      files: Array.prototype.slice.call(document.querySelectorAll(".input-file-cb:checked")).map(function (cb) { return cb.value; }),
      file_kind: document.getElementById("file-kind").value,
      iocs: document.getElementById("manual-iocs").value,
      allowlist: document.getElementById("allowlist").value,
      full: document.getElementById("opt-full").checked,
      deep: document.getElementById("opt-deep").checked,
      related_pass: document.getElementById("opt-related-pass").checked,
      allow_full_urls: document.getElementById("opt-urls").checked,
      allow_file_hashes: document.getElementById("opt-hashes").checked,
      notify: document.getElementById("opt-notify").checked,
      notify_all: document.getElementById("opt-notify-all").checked,
      risk_model: document.getElementById("run-model").value
    };
  }

  function syncRunMode() {
    var live = document.getElementById("run-mode").value === "live";
    ["allowlist", "opt-notify", "opt-notify-all"].forEach(function (id) {
      document.getElementById(id).disabled = !live;
    });
    if (!live) {
      document.getElementById("opt-notify").checked = false;
      document.getElementById("opt-notify-all").checked = false;
    }
  }

  async function validateRunPayload(payload) {
    try {
      return await api("/api/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
    } catch (error) {
      return { errors: error.errors && error.errors.length ? error.errors : [error.message], warnings: error.warnings || [] };
    }
  }

  async function validateAndRun(payload) {
    setFormMessages([], []);
    var result = await validateRunPayload(payload);
    if (result.errors && result.errors.length) {
      setFormMessages(result.errors, result.warnings || []);
      markFieldErrors(result.errors);
      return;
    }
    if (result.warnings && result.warnings.length) setFormMessages([], result.warnings);
    submitRun(payload);
  }

  document.getElementById("btn-next").addEventListener("click", function () {
    try { localStorage.setItem("tmh_onboarding_seen", "1"); } catch (e) {}
    document.getElementById("onboarding").hidden = true;
  });

  (function initOnboarding() {
    var onboarding = document.getElementById("onboarding");
    var seen = false;
    try { seen = localStorage.getItem("tmh_onboarding_seen") === "1"; } catch (e) {}
    onboarding.hidden = seen;
    if (!seen) {
      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape" && !onboarding.hidden) {
          try { localStorage.setItem("tmh_onboarding_seen", "1"); } catch (e) {}
          onboarding.hidden = true;
        }
      });
    }
  })();

  document.getElementById("run-mode").addEventListener("change", function () {
    syncRunMode();
    setFormMessages([], []);
  });

  var runOverlay = document.getElementById("run-overlay");
  var matrixCanvas = document.getElementById("matrix-canvas");
  var matrixCtx = matrixCanvas ? matrixCanvas.getContext("2d") : null;
  var matrixRaf = 0;
  var matrixRunning = false;
  var matrixColumns = [];
  var jobPollTimer = 0;
  var activeJobId = null;
  var jobFailures = 0;
  var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function sizeMatrix() {
    if (!matrixCanvas || !matrixCtx) return;
    var width = matrixCanvas.clientWidth;
    var height = matrixCanvas.clientHeight;
    if (!width || !height) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    matrixCanvas.width = Math.floor(width * dpr);
    matrixCanvas.height = Math.floor(height * dpr);
    matrixCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var cols = Math.max(1, Math.floor(width / 18));
    matrixColumns = Array.from({ length: cols }, function (_, index) {
      return { x: index * 18 + 8, y: Math.random() * height, speed: 0.4 + Math.random() * 1.2 };
    });
  }

  function drawMatrixFrame() {
    if (!matrixRunning || !matrixCtx) return;
    var width = matrixCanvas.clientWidth;
    var height = matrixCanvas.clientHeight;
    matrixCtx.fillStyle = "rgba(2, 5, 3, 0.1)";
    matrixCtx.fillRect(0, 0, width, height);
    matrixCtx.font = "16px ui-monospace, Consolas, monospace";
    matrixColumns.forEach(function (dot) {
      matrixCtx.fillStyle = dot.y > height - 90 ? "rgba(62, 224, 176, 0.28)" : "#3ee0b0";
      matrixCtx.shadowColor = "#3ee0b0";
      matrixCtx.shadowBlur = 6;
      matrixCtx.fillText(String.fromCharCode(0x30a2 + Math.floor(Math.random() * 0x5a)), dot.x, dot.y);
      dot.y += dot.speed;
      if (dot.y > height) dot.y = -20 - Math.random() * 40;
    });
    matrixCtx.shadowBlur = 0;
    matrixRaf = requestAnimationFrame(drawMatrixFrame);
  }

  function drawStaticMatrix() {
    if (!matrixCtx) return;
    var width = matrixCanvas.clientWidth;
    var height = matrixCanvas.clientHeight;
    matrixCtx.fillStyle = "#020503";
    matrixCtx.fillRect(0, 0, width, height);
    matrixCtx.font = "16px ui-monospace, Consolas, monospace";
    matrixColumns.forEach(function (dot) {
      matrixCtx.fillStyle = "rgba(62, 224, 176, 0.6)";
      matrixCtx.fillText(String.fromCharCode(0x30a2 + Math.floor(Math.random() * 0x5a)), dot.x, dot.y);
    });
  }

  function startMatrix() {
    if (!matrixCanvas || matrixRunning) return;
    matrixRunning = true;
    runOverlay.hidden = false;
    requestAnimationFrame(sizeMatrix);
    if (reducedMotion) {
      sizeMatrix();
      drawStaticMatrix();
    } else {
      drawMatrixFrame();
    }
  }

  function stopMatrix() {
    matrixRunning = false;
    if (matrixRaf) cancelAnimationFrame(matrixRaf);
    matrixRaf = 0;
    if (matrixCtx) matrixCtx.clearRect(0, 0, matrixCanvas.width, matrixCanvas.height);
  }

  function setRunState(kind, title, status) {
    document.getElementById("run-title").textContent = title;
    document.getElementById("run-status").textContent = status;
    var dot = document.getElementById("run-dot");
    dot.className = "run-status-dot " + kind;
    var progress = document.getElementById("run-progress");
    progress.classList.toggle("failed", kind === "failed");
    progress.firstElementChild.style.width = kind === "running" || kind === "queued" ? "18%" : "100%";
  }

  var lastSummaryUrl = "";

  function telegramSummaryText(notifications) {
    if (!notifications || !Object.keys(notifications).length) return null;
    var parts = [];
    var cls = "ok";
    if (notifications.sent) parts.push("отправлено: " + notifications.sent);
    if (notifications.failed) { parts.push("ошибок: " + notifications.failed); cls = "err"; }
    Object.keys(notifications).forEach(function (k) {
      if (k.indexOf("skipped") === 0 || k === "disabled") {
        parts.push("пропущено: " + notifications[k]);
        if (cls === "ok") cls = "warn";
      }
    });
    if (notifications.simulated_demo_offline) parts.push("имитация: " + notifications.simulated_demo_offline);
    return { text: "Telegram — " + parts.join(", "), cls: cls };
  }

  function showRunOverlay(jobId) {
    activeJobId = jobId;
    jobFailures = 0;
    lastSummaryUrl = "";
    document.getElementById("btn-show-dashboard").hidden = true;
    document.getElementById("run-result").hidden = true;
    runOverlay.hidden = false;
    document.body.classList.add("run-open");
    setRunState("running", "Анализ выполняется", "Инициализация…");
    startMatrix();
    pollJob(jobId);
    jobPollTimer = setInterval(function () { pollJob(jobId); }, 700);
  }

  async function pollJob(jobId) {
    if (activeJobId !== jobId) return;
    try {
      var data = await api("/api/jobs");
      var job = data.jobs.find(function (item) { return item.id === jobId; });
      if (!job) {
        document.getElementById("run-status").textContent = "Статус задачи ещё не отображается…";
        return;
      }
      jobFailures = 0;
      if (job.status === "completed" || job.status === "failed") {
        stopMatrix();
        clearInterval(jobPollTimer);
        jobPollTimer = 0;
        activeJobId = null;
        lastSummaryUrl = job.summary_url || "";
        if (job.status === "completed") {
          setRunState("completed", "Задача завершена", job.message || "Отчёт сформирован");
          var result = document.getElementById("run-result");
          result.hidden = false;
          while (result.firstChild) result.removeChild(result.firstChild);
          result.appendChild(el("div", {}, job.report_url ? "Готово. Отчёт готов к открытию или просмотру на дашборде." : "Готово."));
          var tg = telegramSummaryText(job.notifications);
          if (tg) result.appendChild(el("span", {"class": "tg-badge " + tg.cls}, tg.text));
          document.getElementById("btn-open-report").hidden = !job.report_url;
          document.getElementById("btn-open-report").href = job.report_url || "#";
          document.getElementById("btn-show-dashboard").hidden = !lastSummaryUrl;
          if (lastSummaryUrl) loadDashboard(lastSummaryUrl, false);
        } else {
          setRunState("failed", "Задача завершилась с ошибкой", job.message || "См. лог задачи");
          var errorResult = document.getElementById("run-result");
          errorResult.hidden = false;
          errorResult.textContent = job.log_url ? "Подробности — по ссылке [лог] в списке задач." : "Отчёт не сформирован.";
          document.getElementById("btn-open-report").hidden = true;
          document.getElementById("btn-show-dashboard").hidden = true;
        }
        document.getElementById("btn-close-run").disabled = false;
        return;
      }
      var stageText = job.status === "queued" ? "Ожидание запуска…" : (job.stage || "Анализ выполняется…");
      document.getElementById("run-status").textContent = stageText + " · " + job.id;
      if (typeof job.progress === "number") {
        document.getElementById("run-progress").firstElementChild.style.width = Math.max(8, job.progress) + "%";
      }
    } catch (error) {
      jobFailures += 1;
      if (jobFailures >= 5) {
        stopMatrix();
        clearInterval(jobPollTimer);
        jobPollTimer = 0;
        activeJobId = null;
        setRunState("failed", "Нет ответа сервера", error.message);
        document.getElementById("run-result").hidden = false;
        document.getElementById("run-result").textContent = "Задача могла выполняться; проверьте список задач.";
        document.getElementById("btn-close-run").disabled = false;
      }
    }
  }

  async function submitRun(payload) {
    notice("", false);
    try {
      var data = await api("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      showRunOverlay(data.job_id);
      refresh();
    } catch (error) {
      notice(error.message, true);
    }
  }

  function loadInfo() {
    api("/api/info").then(function (d) {
      var saved = d.allowlist || "";
      if (saved && !document.getElementById("allowlist").value) document.getElementById("allowlist").value = saved;
    }).catch(function (e) { notice(e.message, true); });
  }
  function loadFiles() {
    api("/api/input-files").then(function (d) {
      var box = document.getElementById("input-files");
      while (box.firstChild) box.removeChild(box.firstChild);
      if (!d.files.length) {
        box.appendChild(el("span", {"class": "muted"}, "Каталог пуст — загрузите файл выше"));
        return;
      }
      d.files.forEach(function (f) {
        var lbl = el("label");
        var cb = el("input", {type: "checkbox", value: f.name, "class": "input-file-cb"});
        lbl.appendChild(cb);
        lbl.appendChild(el("span", {}, f.name + " (" + Math.ceil(f.size / 1024) + " КБ)"));
        box.appendChild(lbl);
      });
    }).catch(function () {});
  }
  function refresh() {
    api("/api/jobs").then(function (d) {
      var anyRunning = d.jobs.some(function (j) { return j.status === "running" || j.status === "queued"; });
      document.getElementById("busy-badge").textContent = anyRunning ? "Выполняется анализ…" : "Готов к запуску";
      document.getElementById("btn-demo").disabled = anyRunning;
      document.getElementById("btn-run").disabled = anyRunning;
      var tbody = document.getElementById("jobs-body");
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!d.jobs.length) {
        var tr0 = el("tr"); var td0 = el("td", {colspan: "6", "class": "muted"}, "Задач пока нет");
        tr0.appendChild(td0); tbody.appendChild(tr0);
      }
      d.jobs.slice().reverse().forEach(function (j) {
        var tr = el("tr");
        tr.appendChild(el("td", {}, j.id));
        tr.appendChild(el("td", {}, j.mode + (j.full ? " · полный" : "")));
        var tdSt = el("td"); tdSt.appendChild(el("span", {"class": "badge " + j.status}, STATUS_RU[j.status] || j.status)); tr.appendChild(tdSt);
        tr.appendChild(el("td", {}, j.started_at || "—"));
        var tdMsg = el("td");
        tdMsg.appendChild(el("span", {}, j.message || "…"));
        if (j.log_url) {
          tdMsg.appendChild(document.createTextNode(" "));
          tdMsg.appendChild(el("a", {href: j.log_url, target: "_blank", rel: "noopener"}, "[лог]"));
        }
        tr.appendChild(tdMsg);
        var tdLink = el("td");
        if (j.report_url) {
          var a = el("a", {href: j.report_url, target: "_blank", rel: "noopener"}, "Открыть HTML");
          tdLink.appendChild(a);
        } else { tdLink.textContent = "—"; }
        var jtg = telegramSummaryText(j.notifications);
        if (jtg) {
          tdLink.appendChild(el("div", {}, el("span", {"class": "tg-badge " + jtg.cls}, jtg.text)));
        }
        if (j.summary_url) {
          var dBtn = el("button", {"class": "secondary", type: "button", style: "min-height:30px;padding:3px 10px;margin-top:4px"}, "Дашборд");
          dBtn.addEventListener("click", function () { loadDashboard(j.summary_url, true); });
          tdLink.appendChild(dBtn);
        }
        tr.appendChild(tdLink);
        tbody.appendChild(tr);
      });
      if (anyRunning) setTimeout(refresh, 2000);
    }).catch(function () {});
    api("/api/reports").then(function (d) {
      var tbody = document.getElementById("reports-body");
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!d.reports.length) {
        var tr0 = el("tr"); var td0 = el("td", {colspan: "6", "class": "muted"}, "Отчётов пока нет");
        tr0.appendChild(td0); tbody.appendChild(tr0);
        return;
      }
      d.reports.forEach(function (r) {
        var tr = el("tr");
        tr.appendChild(el("td", {}, r.case_id + " / " + r.run_id));
        tr.appendChild(el("td", {}, r.mode));
        tr.appendChild(el("td", {}, r.status));
        tr.appendChild(el("td", {}, String(r.iocs)));
        tr.appendChild(el("td", {}, r.risk_model));
        var td = el("td");
        var dashBtn = el("button", {"class": "secondary", type: "button", style: "min-height:30px;padding:3px 10px;margin-right:8px"}, "Дашборд");
        dashBtn.addEventListener("click", function () {
          loadDashboard("/api/report-summary?path=" + encodeURIComponent(r.base_url.replace(/^\/reports\//, "") + "/report.json"), true);
        });
        td.appendChild(dashBtn);
        ["report.html", "report.csv", "report.json", "manifest.json"].forEach(function (name, idx) {
          if (idx) td.appendChild(document.createTextNode(" · "));
          td.appendChild(el("a", {href: r.base_url + "/" + name, target: "_blank", rel: "noopener"}, name));
        });
        tr.appendChild(td);
        tbody.appendChild(tr);
      });
    }).catch(function () {});
  }

  document.getElementById("file-upload").addEventListener("change", function (ev) {
    var files = Array.prototype.slice.call(ev.target.files || []);
    if (!files.length) return;
    notice("Загрузка " + files.length + " файл(ов)…", false);
    var chain = Promise.resolve();
    files.forEach(function (f) {
      chain = chain.then(function () {
        return api("/api/upload?name=" + encodeURIComponent(f.name), {method: "POST", body: f});
      });
    });
    chain.then(function () {
      notice("Файлы загружены в workspace/input", false);
      ev.target.value = "";
      loadFiles();
    }).catch(function (e) { notice("Ошибка загрузки: " + e.message, true); });
  });

  var dashboardData = null;

  function barRow(label, value, max, cls) {
    var row = el("div", {"class": "bar-row"});
    row.appendChild(el("span", {}, label));
    var track = el("div", {"class": "bar-track"});
    var fill = el("div", {"class": "bar-fill " + cls});
    fill.style.width = (max > 0 ? Math.max(2, Math.round(value / max * 100)) : 0) + "%";
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("strong", {}, String(value)));
    return row;
  }

  function renderDashboard() {
    if (!dashboardData) return;
    var d = dashboardData;
    document.getElementById("dash-meta").textContent =
      "Кейс " + d.case_id + " · режим " + d.mode + " · модель " + d.risk_model +
      " · окно " + ((d.time_range && d.time_range.risk_window_start) || "—");
    var riskBox = document.getElementById("dash-risk");
    while (riskBox.firstChild) riskBox.removeChild(riskBox.firstChild);
    var levels = ["critical", "high", "medium", "low"];
    var maxLvl = Math.max(1, levels.reduce(function (m, k) { return Math.max(m, d.risk_levels[k] || 0); }, 0));
    levels.forEach(function (k) { riskBox.appendChild(barRow(k, d.risk_levels[k] || 0, maxLvl, "lvl-" + k)); });
    var stBox = document.getElementById("dash-states");
    while (stBox.firstChild) stBox.removeChild(stBox.firstChild);
    Object.keys(d.states || {}).forEach(function (k) {
      stBox.appendChild(el("span", {"class": "pill"}, k + ": " + d.states[k]));
    });

    var topBox = document.getElementById("dash-top");
    while (topBox.firstChild) topBox.removeChild(topBox.firstChild);
    if (!d.top_iocs.length) topBox.appendChild(el("span", {"class": "muted"}, "Нет наблюдений"));
    var maxObs = Math.max(1, d.top_iocs.reduce(function (m, x) { return Math.max(m, x.observations); }, 0));
    d.top_iocs.forEach(function (x) {
      topBox.appendChild(barRow(x.ioc_id.split(":").slice(1).join(":").slice(0, 18), x.observations, maxObs, "lvl-" + x.level));
    });

    var provBox = document.getElementById("dash-providers");
    while (provBox.firstChild) provBox.removeChild(provBox.firstChild);
    var statuses = ["ok", "not_found", "missing_key", "policy_skipped"];
    var head = el("div", {"class": "matrix-row muted"});
    head.appendChild(el("span", {}, "Провайдер"));
    ["ok", "не найден", "нет ключа", "политика"].forEach(function (h) { head.appendChild(el("span", {style: "text-align:center"}, h)); });
    provBox.appendChild(head);
    Object.keys(d.provider_matrix || {}).forEach(function (pname) {
      var row = el("div", {"class": "matrix-row"});
      row.appendChild(el("span", {}, pname));
      statuses.forEach(function (st) {
        var cnt = (d.provider_matrix[pname] && d.provider_matrix[pname][st]) || 0;
        var cls = st === "ok" ? "ok" : (st === "not_found" ? "muted" : "warn");
        row.appendChild(el("div", {"class": "matrix-cell " + (cnt ? cls : "muted")}, String(cnt)));
      });
      provBox.appendChild(row);
    });
    renderIocRows();
  }

  function tgCell(notifications) {
    if (!notifications || !notifications.length) return el("span", {"class": "muted"}, "—");
    var n = notifications[0];
    var st = n.notification_status || n.status;
    var cls = st === "sent" ? "ok" : (st.indexOf("failed") === 0 || st === "failed" ? "err" : "warn");
    var label = st === "sent" ? "отправлено" : (st === "skipped_below_threshold" ? "пропущено (low/medium)" : (st === "skipped_insufficient_data" ? "пропущено (insufficient)" : st));
    var span = el("span", {"class": "pill", style: "color:var(--" + (cls === "ok" ? "ok" : cls === "err" ? "err" : "warn") + ")"}, label);
    if (n.reason) span.title = n.reason;
    return span;
  }

  function renderIocRows() {
    if (!dashboardData) return;
    var q = document.getElementById("dash-search").value.trim().toLowerCase();
    var lv = document.getElementById("dash-level").value;
    var tbody = document.getElementById("dash-iocs");
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    var shown = 0;
    dashboardData.findings.forEach(function (f) {
      if (lv && f.level !== lv) return;
      if (q && f.ioc_id.toLowerCase().indexOf(q) === -1) return;
      shown++;
      var tr = el("tr", {"class": "ioc-row", tabindex: "0"});
      tr.appendChild(el("td", {}, f.ioc_id.replace(/\./g, "[.]")));
      tr.appendChild(el("td", {}, f.origin));
      tr.appendChild(el("td", {}, String(f.alerts)));
      tr.appendChild(el("td", {}, String(f.anomalies)));
      tr.appendChild(el("td", {}, el("span", {"class": "pill lvl-" + f.level, style: "color:#fff"}, String(f.score))));
      tr.appendChild(el("td", {}, f.level));
      tr.appendChild(el("td", {}, f.state));
      tr.appendChild(el("td", {}, f.scoring));
      tr.appendChild(el("td", {}, tgCell(f.notifications)));
      var detailTr = el("tr", {"class": "ioc-detail", hidden: ""});
      var detailTd = el("td", {colspan: "9"});
      var grid = el("div", {"class": "detail-grid"});
      var pBox = el("div");
      pBox.appendChild(el("strong", {}, "Провайдеры"));
      var ul = el("ul");
      f.providers.forEach(function (p) {
        ul.appendChild(el("li", {}, p.provider + ": " + p.status + " / " + p.verdict + " (" + p.directness + ")"));
      });
      pBox.appendChild(ul);
      grid.appendChild(pBox);
      var cBox = el("div");
      cBox.appendChild(el("strong", {}, "Вклад в риск"));
      var cul = el("ul");
      Object.keys(f.contributions || {}).forEach(function (k) {
        cul.appendChild(el("li", {}, k + ": +" + f.contributions[k]));
      });
      cBox.appendChild(cul);
      grid.appendChild(cBox);
      var nBox = el("div");
      nBox.appendChild(el("strong", {}, "Telegram"));
      if (!f.notifications.length) nBox.appendChild(el("p", {"class": "muted"}, "Уведомление не запрашивалось (--notify)"));
      f.notifications.forEach(function (n) {
        nBox.appendChild(el("p", {}, (n.notification_status || n.status) + " — " + n.reason));
      });
      grid.appendChild(nBox);
      detailTd.appendChild(grid);
      detailTr.appendChild(detailTd);
      function toggle() { detailTr.hidden = !detailTr.hidden; }
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", function (ev) { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } });
      tbody.appendChild(tr);
      tbody.appendChild(detailTr);
    });
    document.getElementById("dash-count").textContent = "Показано IOC: " + shown + " из " + dashboardData.findings.length + " (нажмите на строку для деталей)";
  }

  async function loadDashboard(summaryUrl, scrollTo) {
    try {
      var data = await api(summaryUrl);
      dashboardData = data;
      renderDashboard();
      var card = document.getElementById("dashboard-card");
      card.hidden = false;
      if (scrollTo) card.scrollIntoView({behavior: "smooth", block: "start"});
    } catch (e) {
      notice("Не удалось загрузить дашборд: " + e.message, true);
    }
  }

  document.getElementById("dash-search").addEventListener("input", renderIocRows);
  document.getElementById("dash-level").addEventListener("change", renderIocRows);
  document.getElementById("btn-close-dashboard").addEventListener("click", function () {
    document.getElementById("dashboard-card").hidden = true;
  });
  document.getElementById("btn-show-dashboard").addEventListener("click", function () {
    document.getElementById("run-overlay").hidden = true;
    document.body.classList.remove("run-open");
    stopMatrix();
    if (lastSummaryUrl) loadDashboard(lastSummaryUrl, true);
  });

  document.getElementById("btn-open-report").addEventListener("click", function () {
    var href = document.getElementById("btn-open-report").href;
    if (href && href !== "#") window.open(href, "_blank", "noopener");
  });
  document.getElementById("btn-close-run").addEventListener("click", function () {
    runOverlay.hidden = true;
    document.body.classList.remove("run-open");
    stopMatrix();
    clearInterval(jobPollTimer);
    jobPollTimer = 0;
    activeJobId = null;
  });

  document.getElementById("btn-demo").addEventListener("click", function () {
    submitRun({
      mode: "demo",
      full: document.getElementById("demo-full").checked,
      demo_malware: document.getElementById("demo-malware").checked,
      risk_model: document.getElementById("demo-model").value
    });
  });

  document.getElementById("btn-run").addEventListener("click", function () {
    validateAndRun(collectRunPayload());
  });

  document.getElementById("btn-validate").addEventListener("click", async function () {
    var payload = collectRunPayload();
    var result = await validateRunPayload(payload);
    if (result.errors && result.errors.length) {
      setFormMessages(result.errors, result.warnings || []);
      markFieldErrors(result.errors);
      return;
    }
    if (result.warnings && result.warnings.length) {
      setFormMessages([], result.warnings);
    } else {
      setFormMessages([], []);
      notice("Поля в порядке. Можно запускать анализ.", false);
    }
  });

  loadInfo();
  loadFiles();
  syncRunMode();
  refresh();
  setInterval(refresh, 5000);
})();
</script>
</body>
</html>
"""
