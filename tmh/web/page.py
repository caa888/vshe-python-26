WEB_PAGE_HTML = """<!DOCTYPE html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>TMH — Threat Monitor &amp; Hunter</title>
  <style>
    :root {
      --bg: #0e1218;
      --panel: #171e27;
      --panel-alt: #1f2833;
      --text: #e8eef4;
      --muted: #8b98a5;
      --border: #2c3948;
      --accent: #4da3ff;
      --accent-ink: #06121f;
      --ok: #2e9e5b;
      --warn: #d4a017;
      --err: #d64545;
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
      font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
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
    header h1 { margin: 0; font-size: clamp(1.05rem, 2.4vw, 1.35rem); font-weight: 700; }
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
    code { background: var(--panel-alt); padding: 1px 6px; border-radius: 4px; font-family: ui-monospace, Consolas, monospace; font-size: 0.85em; word-break: break-all; }
    details { margin-top: 8px; }
    summary { cursor: pointer; color: var(--muted); }
    .row-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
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
    <div class="muted">Рабочий каталог: <code id="workdir">…</code></div>
  </div>
  <div class="header-actions">
    <span class="badge">Локальный веб-режим</span>
    <span class="badge" id="busy-badge">Готов к запуску</span>
    <button type="button" class="secondary" id="theme-toggle">Светлая тема</button>
  </div>
</header>
<main>
  <section class="intro">
    <p class="muted" style="margin:0">Пассивный анализ журналов и IOC. Сеть не сканируется. Блокировка в отчёте — всегда имитация. Risk Score — учебный приоритет, не CVSS.</p>
    <div class="steps">
      <div class="step"><b>1. Выберите сценарий</b><span class="muted">DEMO без сети, OFFLINE по своим файлам или LIVE по разрешённым IOC.</span></div>
      <div class="step"><b>2. Дождитесь задачи</b><span class="muted">Статус появится в таблице ниже. Одновременно выполняется один анализ.</span></div>
      <div class="step"><b>3. Откройте отчёт</b><span class="muted">HTML, CSV и JSON открываются в новой вкладке и работают без сервера.</span></div>
    </div>
  </section>
  <div id="notice" role="status"></div>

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
      <label>Файлы в workspace/input (отметьте нужные)</label>
      <div class="file-list" id="input-files"><span class="muted">Загрузка списка…</span></div>
      <label for="manual-iocs">Ручные IOC (IP, домен, URL или хеш — с новой строки)</label>
      <textarea id="manual-iocs" placeholder="8.8.8.8&#10;example.com"></textarea>
      <label for="allowlist">Allowlist для LIVE (не нужен, если IOC введены выше; если заполнен — сужает список)</label>
      <textarea id="allowlist" placeholder="8.8.8.8&#10;example.com"></textarea>
      <div class="checks">
        <label><input type="checkbox" id="opt-full"> Полный отчёт</label>
        <label><input type="checkbox" id="opt-deep"> Связанные IOC (--deep)</label>
        <label><input type="checkbox" id="opt-urls"> Передавать полный URL</label>
        <label><input type="checkbox" id="opt-hashes"> Передавать хеши файлов</label>
        <label><input type="checkbox" id="opt-notify"> Telegram (только LIVE)</label>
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
        <button id="btn-run" type="button">Запустить анализ</button>
      </div>
    </section>
  </div>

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
        if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
        return data;
      });
    });
  }

  function loadInfo() {
    api("/api/info").then(function (d) {
      document.getElementById("workdir").textContent = d.workdir;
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

  document.getElementById("btn-demo").addEventListener("click", function () {
    notice("", false);
    api("/api/run", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        mode: "demo",
        full: document.getElementById("demo-full").checked,
        risk_model: document.getElementById("demo-model").value
      })
    }).then(function () { refresh(); }).catch(function (e) { notice(e.message, true); });
  });

  document.getElementById("btn-run").addEventListener("click", function () {
    notice("", false);
    var files = Array.prototype.slice.call(document.querySelectorAll(".input-file-cb:checked")).map(function (cb) { return cb.value; });
    api("/api/run", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        mode: document.getElementById("run-mode").value,
        files: files,
        iocs: document.getElementById("manual-iocs").value,
        allowlist: document.getElementById("allowlist").value,
        full: document.getElementById("opt-full").checked,
        deep: document.getElementById("opt-deep").checked,
        allow_full_urls: document.getElementById("opt-urls").checked,
        allow_file_hashes: document.getElementById("opt-hashes").checked,
        notify: document.getElementById("opt-notify").checked,
        risk_model: document.getElementById("run-model").value
      })
    }).then(function () { loadFiles(); refresh(); }).catch(function (e) { notice(e.message, true); });
  });

  loadInfo();
  loadFiles();
  refresh();
  setInterval(refresh, 5000);
})();
</script>
</body>
</html>
"""
