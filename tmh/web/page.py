WEB_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>TMH — Threat Monitor &amp; Hunter</title>
  <style>
    :root {
      --bg: #0b0f14;
      --panel: #131a23;
      --panel-alt: #0e141c;
      --text: #dbe3ec;
      --muted: #8492a3;
      --border: #223041;
      --accent: #4da3ff;
      --accent-ink: #06121f;
      --ok: #3dba72;
      --warn: #e3b341;
      --err: #f07178;
      --radius: 10px;
      --pad: clamp(12px, 2.2vw, 28px);
      --max: min(100%, 72rem);
      --shadow: 0 4px 16px rgba(0,0,0,.22);
    }
    [data-theme="light"] {
      --bg: #f5f7fa;
      --panel: #ffffff;
      --panel-alt: #eef2f6;
      --text: #1c2430;
      --muted: #5b6875;
      --border: #d0d7de;
      --accent: #1f6feb;
      --accent-ink: #fff;
      --shadow: 0 2px 8px rgba(28,36,48,.06);
    }
    * { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0;
      min-height: 100dvh;
      background: var(--bg);
      color: var(--text);
      font: 14px/1.5 "Segoe UI", system-ui, -apple-system, sans-serif;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 12px var(--pad);
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 8;
    }
    header h1 { margin: 0; font-size: 15px; font-weight: 650; }
    .header-sub { color: var(--muted); font-size: 12px; margin-top: 2px; }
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
    .overlay-card h2 { margin: 0 0 8px; font-size: clamp(1.3rem, 3vw, 1.7rem); }
    .overlay-card p { color: var(--muted); }
    .overlay-card ol { color: var(--text); padding-left: 22px; }
    .overlay-card li { margin: 4px 0; }
    .overlay-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; }
    .wizard-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
    .wizard-head h2 { margin: 0; }
    .switch-label { display: inline-flex; align-items: center; gap: 8px; margin: 0; color: var(--muted); cursor: pointer; }
    .wizard-steps { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .wizard-step-indicator { padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }
    .wizard-step-indicator.active { color: var(--text); border-color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, transparent); }
    .scenario-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr)); gap: 10px; }
    .scenario-card { display: grid; gap: 4px; align-content: start; padding: 12px 14px; border: 1px solid var(--border); border-radius: 8px; background: var(--panel-alt); cursor: pointer; margin: 0; color: var(--text); }
    .scenario-card:has(input:checked) { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 8%, var(--panel-alt)); }
    .scenario-card input { margin: 0 0 4px; }
    .wizard-nav { border-top: 1px solid var(--border); padding-top: 12px; }
    .keys-status { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
    .provider-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr)); gap: 8px; margin: 8px 0 12px; }
    .provider-item { display: grid; gap: 3px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--panel-alt); margin: 0; color: var(--text); }
    .provider-item-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .provider-item-head input { margin: 0; }
    .info-box { padding: 10px 12px; border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 6px; background: var(--panel-alt); margin: 10px 0; font-size: 0.88rem; }
    .grid.wizard-mode { display: block; }
    .grid.wizard-mode #pane-demo, .grid.wizard-mode #pane-custom { max-width: 54rem; }
    details.advanced { margin-top: 12px; border-top: 1px solid var(--border); padding-top: 10px; }
    details.advanced summary { font-size: 0.88rem; color: var(--muted); }
    details.advanced[open] summary { margin-bottom: 8px; color: var(--text); }
    .command-hint { margin: 10px 0 0; font-size: 0.86rem; color: var(--muted); }
    .run-card {
      position: relative;
      z-index: 1;
      width: min(100%, 34rem);
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: clamp(20px, 4vw, 28px);
      box-shadow: var(--shadow);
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
    <div class="header-sub">Мониторинг угроз: Suricata, VirusTotal и Vulners</div>
  </div>
  <div class="header-actions">
    <span class="badge" id="busy-badge">Готов к запуску</span>
    <button type="button" class="secondary" id="theme-toggle">Светлая тема</button>
  </div>
</header>
<div id="onboarding" class="overlay" role="dialog" aria-modal="true" aria-labelledby="onboarding-title">
  <div class="overlay-card">
    <h2 id="onboarding-title">Threat Monitor &amp; Hunter</h2>
    <p>Инструмент выполняет четыре этапа задания:</p>
    <ol>
      <li><b>Сбор данных:</b> читает логи Suricata EVE и запрашивает VirusTotal и Vulners.</li>
      <li><b>Анализ:</b> выделяет подозрительные IP, домены, хеши и уязвимости CVE с высоким CVSS.</li>
      <li><b>Реагирование:</b> записывает в журнал, предупреждает, имитирует блокировку и отправляет уведомление в Telegram.</li>
      <li><b>Отчёт:</b> сохраняет JSON/CSV, HTML-отчёт и графики PNG (топ IOC и уровни риска).</li>
    </ol>
    <p class="muted">Для проверки без интернета и ключей нажмите «Запустить DEMO» на главной странице или выполните <code>python main.py --demo</code> в терминале. Сеть не сканируется; блокировка — имитация.</p>
    <div class="overlay-actions">
      <button type="button" id="btn-next">Начать работу</button>
    </div>
  </div>
</div>
<div id="run-overlay" class="overlay" hidden>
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

  <div class="grid wizard-mode" id="launch-grid">
    <section class="card" id="launch-card">
      <div class="wizard-head">
        <h2>Новый запуск</h2>
        <label class="switch-label"><input type="checkbox" id="wizard-toggle" checked> Пошаговый режим</label>
      </div>
      <div class="wizard-steps" id="wizard-steps" aria-label="Этапы запуска">
        <span class="wizard-step-indicator active" data-step-dot="1">1. Сценарий</span>
        <span class="wizard-step-indicator" data-step-dot="2">2. Параметры</span>
        <span class="wizard-step-indicator" data-step-dot="3">3. Запуск и отчёт</span>
      </div>

      <div id="wizard-step-1">
        <p class="muted">Выберите задачу — на следующем шаге будут только нужные для неё поля.</p>
        <div class="scenario-grid" role="radiogroup" aria-label="Сценарий запуска">
          <label class="scenario-card">
            <input type="radio" name="scenario" value="demo" checked>
            <strong>Тест (DEMO)</strong>
            <span class="muted">Учебные данные Suricata и фикстуры всех 7 TI API. Без сети и ключей.</span>
          </label>
          <label class="scenario-card">
            <input type="radio" name="scenario" value="offline">
            <strong>Свои логи (OFFLINE)</strong>
            <span class="muted">Локальный разбор Suricata EVE, PCAP (TShark), Zeek и инвентаризации. Внешние API не вызываются.</span>
          </label>
          <label class="scenario-card">
            <input type="radio" name="scenario" value="live">
            <strong>Проверка через API (LIVE)</strong>
            <span class="muted">Запросы к выбранным TI API: VirusTotal, Vulners, OpenTIP, urlscan.io, Hybrid Analysis, OTX, ThreatFox.</span>
          </label>
        </div>
      </div>

      <div id="wizard-step-2" hidden>
        <div id="pane-demo">
          <h3 style="margin-top:0">Тест на учебных данных</h3>
          <p class="muted">Синтетические логи Suricata и ответы VirusTotal и Vulners. Работает без интернета, ключей API и сторонних программ.</p>
          <label for="demo-model">Модель риска</label>
          <select id="demo-model">
            <option value="baseline_v1">baseline_v1 — Suricata + VirusTotal + Vulners</option>
            <option value="multi_v1">multi_v1 — все оцениваемые источники</option>
          </select>
          <div class="row-actions">
            <button id="btn-demo" type="button">Запустить DEMO</button>
          </div>
          <p class="command-hint">То же самое в терминале: <code>python main.py --demo</code></p>
          <details class="advanced">
            <summary>Дополнительные параметры DEMO</summary>
            <div class="checks">
              <label><input type="checkbox" id="demo-full"> Полный отчёт (карты, GIF, draw.io)</label>
              <label><input type="checkbox" id="demo-malware"> Проверить синтетический Python-образец в Suricata</label>
            </div>
          </details>
        </div>

        <div id="pane-custom" hidden>
          <div id="run-mode-wrap">
            <label for="run-mode">Режим</label>
            <select id="run-mode">
              <option value="offline">OFFLINE — только локальный разбор, без сети</option>
              <option value="live">LIVE — запросы к API по разрешённым IOC</option>
            </select>
          </div>
          <div id="offline-sources-info" class="info-box" hidden>
            <b>Локальные источники:</b> Suricata EVE, PCAP/PCAPNG (через TShark), Zeek, инвентаризация.<br>
            <span class="muted">Внешние API (VirusTotal, Vulners, OpenTIP, urlscan.io, Hybrid Analysis, OTX, ThreatFox) и Telegram в OFFLINE отключены.</span>
          </div>

          <div id="ti-integrations-block" hidden>
            <label>Интеграции TI для проверки (отметьте нужные)</label>
            <div class="provider-grid" id="provider-grid"></div>
            <div class="keys-status" id="keys-status"></div>
          </div>

          <div id="files-block">
            <label for="file-upload">Загрузить EVE JSON, PCAP, Zeek или список IOC</label>
            <input type="file" id="file-upload" multiple>
            <label for="file-kind">Тип загруженных файлов</label>
            <select id="file-kind">
              <option value="auto">Определить автоматически</option>
              <option value="eve">EVE JSON (Suricata)</option>
              <option value="pcap">PCAP / PCAPNG</option>
              <option value="zeek">Zeek (набор логов)</option>
              <option value="ioc">Список IOC</option>
            </select>
            <label>Файлы в workspace/input (отметьте нужные)</label>
            <div class="file-list" id="input-files"><span class="muted">Загрузка списка…</span></div>
          </div>

          <div id="manual-block">
            <label for="manual-iocs" id="manual-iocs-label">Что проверить сейчас (ручные IOC и CVE)</label>
            <textarea id="manual-iocs" placeholder="8.8.8.8&#10;CVE-2026-3909"></textarea>
            <p class="help-text" id="manual-iocs-help">IP, домен, URL, хеш или CVE с новой строки. Если список заполнен, allowlist не нужен — проверяются только эти значения.</p>
          </div>

          <div id="allowlist-block" hidden>
            <label for="allowlist">Какие находки из логов разрешено отправлять в API (allowlist)</label>
            <textarea id="allowlist" placeholder="203.0.113.10&#10;CVE-2026-3909&#10;198.51.100.0/24"></textarea>
            <p class="help-text">Заполняйте, только если загрузили логи: в API уйдут <b>только</b> найденные там IOC из этого списка. Если поле пустое, наружу уйдут только ручные IOC выше, а находки из логов получат <code>policy_skipped</code>. Заполненный список сужает общий набор разрешённых IOC.</p>
          </div>

          <label for="run-model">Модель риска</label>
          <select id="run-model">
            <option value="baseline_v1">baseline_v1</option>
            <option value="multi_v1">multi_v1</option>
          </select>
          <details class="advanced">
            <summary>Дополнительные параметры анализа</summary>
            <div class="checks">
              <label><input type="checkbox" id="opt-full"> Полный отчёт</label>
              <label><input type="checkbox" id="opt-deep"> Глубокий контекст (--deep)</label>
              <label><input type="checkbox" id="opt-related-pass"> Повторный цикл по связанным IOC (--related-pass)</label>
              <label><input type="checkbox" id="opt-urls"> Передавать полный URL</label>
              <label><input type="checkbox" id="opt-hashes" checked> Передавать хеши файлов</label>
              <label><input type="checkbox" id="opt-notify"> Telegram (только LIVE)</label>
              <label><input type="checkbox" id="opt-notify-all"> Telegram для всех уровней (--notify-all)</label>
            </div>
            <p class="help-text">Приватные адреса RFC1918 и учебные диапазоны наружу не уходят даже при записи в allowlist.</p>
          </details>
          <div class="row-actions">
            <button id="btn-validate" type="button" class="secondary">Проверить поля</button>
            <button id="btn-run" type="button">Запустить анализ</button>
          </div>
        </div>
      </div>

      <div class="row-actions wizard-nav" id="wizard-nav">
        <button type="button" class="secondary" id="btn-step-back" hidden>Назад</button>
        <button type="button" id="btn-step-next">Далее</button>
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
    var mode = document.getElementById("run-mode").value;
    return {
      mode: mode,
      providers: mode === "live"
        ? Array.prototype.slice.call(document.querySelectorAll(".provider-cb:checked")).map(function (cb) { return cb.value; })
        : undefined,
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

  var wizardToggle = document.getElementById("wizard-toggle");
  var wizardStep = 1;

  function selectedScenario() {
    var checked = document.querySelector('input[name="scenario"]:checked');
    return checked ? checked.value : "demo";
  }

  function setStepDot(step) {
    wizardStep = step;
    document.querySelectorAll("[data-step-dot]").forEach(function (dot) {
      dot.classList.toggle("active", Number(dot.getAttribute("data-step-dot")) === step);
    });
  }

  function syncWizard() {
    var enabled = wizardToggle.checked;
    var grid = document.getElementById("launch-grid");
    grid.classList.toggle("wizard-mode", enabled);
    grid.classList.toggle("all-fields", !enabled);
    document.getElementById("wizard-steps").hidden = !enabled;
    document.getElementById("wizard-nav").hidden = !enabled;
    document.getElementById("run-mode-wrap").hidden = enabled;
    if (!enabled) {
      document.getElementById("wizard-step-1").hidden = true;
      document.getElementById("wizard-step-2").hidden = false;
      document.getElementById("pane-demo").hidden = false;
      document.getElementById("pane-custom").hidden = false;
      setStepDot(2);
      return;
    }
    var scenario = selectedScenario();
    if (scenario !== "demo") {
      document.getElementById("run-mode").value = scenario;
    }
    document.getElementById("wizard-step-1").hidden = wizardStep !== 1;
    document.getElementById("wizard-step-2").hidden = wizardStep !== 2;
    document.getElementById("pane-demo").hidden = scenario !== "demo";
    document.getElementById("pane-custom").hidden = scenario === "demo";
    document.getElementById("btn-step-back").hidden = wizardStep !== 2;
    document.getElementById("btn-step-next").hidden = wizardStep !== 1;
    setStepDot(wizardStep);
    syncRunMode();
  }

  function syncRunMode() {
    var live = document.getElementById("run-mode").value === "live";
    ["allowlist", "opt-notify", "opt-notify-all"].forEach(function (id) {
      document.getElementById(id).disabled = !live;
    });
    document.getElementById("allowlist-block").hidden = !live;
    document.getElementById("ti-integrations-block").hidden = !live;
    document.getElementById("offline-sources-info").hidden = live;
    document.getElementById("manual-iocs-label").textContent = live
      ? "Что проверить сейчас (ручные IOC и CVE)"
      : "Дополнительные IOC и CVE для локального поиска в логах (необязательно)";
    document.getElementById("manual-iocs-help").textContent = live
      ? "IP, домен, URL, хеш или CVE с новой строки. Если список заполнен, allowlist не нужен — проверяются только эти значения."
      : "В OFFLINE сеть не используется: вписанные сюда значения просто добавляются к находкам из логов.";
    document.getElementById("btn-run").textContent = live ? "Запустить проверку" : "Запустить анализ";
    if (!live) {
      document.getElementById("opt-notify").checked = false;
      document.getElementById("opt-notify-all").checked = false;
    }
  }

  var defaultCatalog = [
    {name: "virustotal", title: "VirusTotal", role: "scoring", description: "Репутация IP, доменов, URL и хешей файлов"},
    {name: "vulners", title: "Vulners", role: "scoring", description: "Уязвимости CVE: CVSS, EPSS, CISA KEV"},
    {name: "opentip", title: "Kaspersky OpenTIP", role: "scoring", description: "Зоны репутации IP, доменов и хешей"},
    {name: "urlscan", title: "urlscan.io", role: "scoring", description: "Архивные сканы URL, доменов и IP"},
    {name: "hybrid_analysis", title: "Hybrid Analysis", role: "scoring", description: "Поведенческие отчёты по хешам"},
    {name: "otx", title: "AlienVault OTX", role: "context", description: "Контекст угроз (без баллов в score v1)"},
    {name: "threatfox", title: "ThreatFox (abuse.ch)", role: "context", description: "IOC вредоносного ПО (без баллов в score v1)"}
  ];
  var catalogRendered = false;

  function renderKeyStatus(keys, catalog) {
    var grid = document.getElementById("provider-grid");
    var box = document.getElementById("keys-status");
    while (box.firstChild) box.removeChild(box.firstChild);
    if (!catalogRendered) {
      while (grid.firstChild) grid.removeChild(grid.firstChild);
      (catalog && catalog.length ? catalog : defaultCatalog).forEach(function (p) {
        var lbl = el("label", {"class": "provider-item"});
        var head = el("div", {"class": "provider-item-head"});
        var cb = el("input", {type: "checkbox", value: p.name, "class": "provider-cb"});
        cb.checked = true;
        head.appendChild(cb);
        head.appendChild(el("strong", {}, p.title));
        head.appendChild(el("span", {
          "class": "badge " + (keys[p.name] ? "completed" : ""),
          title: keys[p.name] ? "Ключ найден в .env" : "Ключ не задан — статус будет missing_key"
        }, keys[p.name] ? "ключ настроен" : "нет ключа"));
        lbl.appendChild(head);
        lbl.appendChild(el("span", {"class": "muted"}, p.description));
        grid.appendChild(lbl);
      });
      catalogRendered = true;
    } else {
      Array.prototype.slice.call(grid.querySelectorAll(".provider-item")).forEach(function (item, idx) {
        var list = catalog && catalog.length ? catalog : defaultCatalog;
        var p = list[idx];
        if (!p) return;
        var badge = item.querySelector(".badge");
        if (badge) {
          badge.className = "badge " + (keys[p.name] ? "completed" : "");
          badge.textContent = keys[p.name] ? "ключ настроен" : "нет ключа";
        }
      });
    }
    var tgOk = Boolean(keys.telegram);
    box.appendChild(el("span", {
      "class": "badge " + (tgOk ? "completed" : ""),
      title: "Уведомления включаются в дополнительных параметрах (флаг --notify)"
    }, "Telegram-уведомления: " + (tgOk ? "настроены" : "не настроены")));
  }

  wizardToggle.addEventListener("change", function () {
    try { localStorage.setItem("tmh_wizard_mode", wizardToggle.checked ? "1" : "0"); } catch (e) {}
    wizardStep = 1;
    setFormMessages([], []);
    syncWizard();
  });
  document.querySelectorAll('input[name="scenario"]').forEach(function (radio) {
    radio.addEventListener("change", function () {
      setFormMessages([], []);
      syncWizard();
    });
  });
  document.getElementById("btn-step-next").addEventListener("click", function () {
    wizardStep = 2;
    syncWizard();
  });
  document.getElementById("btn-step-back").addEventListener("click", function () {
    wizardStep = 1;
    setFormMessages([], []);
    syncWizard();
  });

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
  var jobPollTimer = 0;
  var activeJobId = null;
  var jobFailures = 0;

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
    if (wizardToggle.checked) setStepDot(3);
    setRunState("running", "Анализ выполняется", "Инициализация…");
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
      renderKeyStatus(d.keys || {}, d.catalog || []);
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
    if (wizardToggle.checked) setStepDot(2);
    if (lastSummaryUrl) loadDashboard(lastSummaryUrl, true);
  });

  document.getElementById("btn-open-report").addEventListener("click", function () {
    var href = document.getElementById("btn-open-report").href;
    if (href && href !== "#") window.open(href, "_blank", "noopener");
  });
  document.getElementById("btn-close-run").addEventListener("click", function () {
    runOverlay.hidden = true;
    document.body.classList.remove("run-open");
    if (wizardToggle.checked) setStepDot(2);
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

  try { wizardToggle.checked = localStorage.getItem("tmh_wizard_mode") !== "0"; } catch (e) {}
  loadInfo();
  loadFiles();
  syncWizard();
  refresh();
  setInterval(refresh, 5000);
})();
</script>
</body>
</html>
"""
