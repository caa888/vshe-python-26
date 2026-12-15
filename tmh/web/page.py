WEB_PAGE_HTML = """<!DOCTYPE html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TMH — Threat Monitor &amp; Hunter</title>
  <style>
    :root {
      --bg: #0f1419; --panel: #171e26; --panel-alt: #1f2935; --text: #e6edf3;
      --muted: #8b98a5; --border: #2d3a48; --accent: #4da3ff;
      --ok: #2e9e5b; --warn: #d4a017; --err: #d64545;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; padding: 14px 22px; background: var(--panel); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 5; }
    header h1 { margin: 0; font-size: 18px; }
    main { max-width: 1200px; margin: 0 auto; padding: 20px; display: grid; gap: 16px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .card h2 { margin: 0 0 12px; font-size: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
    label { display: block; margin: 8px 0 4px; color: var(--muted); font-size: 13px; }
    input[type="text"], select, textarea { width: 100%; background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 13px; }
    textarea { min-height: 80px; resize: vertical; font-family: Consolas, monospace; }
    .checks { display: flex; flex-wrap: wrap; gap: 14px; margin: 10px 0; }
    .checks label { display: inline-flex; align-items: center; gap: 6px; margin: 0; color: var(--text); cursor: pointer; }
    button { background: var(--accent); color: #06121f; border: none; border-radius: 6px; padding: 9px 16px; font-weight: 600; cursor: pointer; font-size: 13px; }
    button.secondary { background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); }
    button:disabled { opacity: .5; cursor: wait; }
    button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .muted { color: var(--muted); font-size: 12px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 12px; border: 1px solid var(--border); background: var(--panel-alt); }
    .badge.running { color: #ffd166; border-color: var(--warn); }
    .badge.completed { color: #6ee7a0; border-color: var(--ok); }
    .badge.failed { color: #ff8a8a; border-color: var(--err); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .file-list { max-height: 160px; overflow-y: auto; border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; background: var(--panel-alt); }
    .file-list label { display: flex; gap: 8px; align-items: center; margin: 4px 0; color: var(--text); }
    #notice { display: none; padding: 10px 14px; border-radius: 6px; border-left: 4px solid var(--accent); background: rgba(77,163,255,.1); }
    #notice.error { border-left-color: var(--err); background: rgba(214,69,69,.12); }
    code { background: var(--panel-alt); padding: 1px 5px; border-radius: 4px; font-family: Consolas, monospace; font-size: 12px; }
  </style>
</head>
<body>
<header>
  <div>
    <h1>Threat Monitor &amp; Hunter</h1>
    <div class="muted">Рабочий каталог: <code id="workdir">…</code></div>
  </div>
  <div>
    <span class="badge">Локальный веб-режим · токен-сессия</span>
    <span class="badge" id="busy-badge">Готов к запуску</span>
  </div>
</header>
<main>
  <div id="notice" role="status"></div>

  <div class="grid">
    <section class="card">
      <h2>1. Демонстрация (без сети)</h2>
      <p class="muted">Синтетические логи Suricata и фикстуры всех шести TI API. Внешние запросы и Telegram не выполняются.</p>
      <label for="demo-model">Модель риска</label>
      <select id="demo-model">
        <option value="baseline_v1">baseline_v1 (по умолчанию, P0)</option>
        <option value="multi_v1">multi_v1 (многофакторная)</option>
      </select>
      <div class="checks">
        <label><input type="checkbox" id="demo-full"> Полный отчёт (--full: карты, GIF, draw.io)</label>
      </div>
      <button id="btn-demo" type="button">Запустить DEMO</button>
    </section>

    <section class="card">
      <h2>2. Анализ файлов и ручных IOC</h2>
      <label for="run-mode">Режим</label>
      <select id="run-mode">
        <option value="offline">OFFLINE — только локальный анализ, без сети</option>
        <option value="live">LIVE — обогащение через TI API по allowlist</option>
      </select>
      <label for="file-upload">Загрузить EVE / PCAP / Zeek / IOC в workspace/input</label>
      <input type="file" id="file-upload" multiple>
      <label>Файлы в workspace/input (отметьте для анализа)</label>
      <div class="file-list" id="input-files"><span class="muted">Загрузка списка…</span></div>
      <label for="manual-iocs">Ручные IOC (IP, домен, URL, MD5/SHA1/SHA256 — через пробел, запятую или с новой строки; пути к файлам будут пропущены, для файла укажите его хеш)</label>
      <textarea id="manual-iocs" placeholder="8.8.8.8&#10;example.com"></textarea>
      <label for="allowlist">Allowlist для LIVE (IP, CIDR, домены — необязателен при вводе IOC выше; если заполнен, сужает список разрешённых IOC)</label>
      <textarea id="allowlist" placeholder="8.8.8.8&#10;example.com"></textarea>
      <div class="checks">
        <label><input type="checkbox" id="opt-full"> --full</label>
        <label><input type="checkbox" id="opt-deep"> --deep</label>
        <label><input type="checkbox" id="opt-urls"> --allow-full-urls</label>
        <label><input type="checkbox" id="opt-hashes"> --allow-file-hashes</label>
        <label><input type="checkbox" id="opt-notify"> --notify (Telegram, LIVE)</label>
      </div>
      <label for="run-model">Модель риска</label>
      <select id="run-model">
        <option value="baseline_v1">baseline_v1</option>
        <option value="multi_v1">multi_v1</option>
      </select>
      <div style="margin-top:12px"><button id="btn-run" type="button">Запустить анализ</button></div>
    </section>
  </div>

  <section class="card">
    <h2>3. Задачи</h2>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>ID</th><th>Режим</th><th>Статус</th><th>Начало</th><th>Результат / ошибка</th><th>Отчёт</th></tr></thead>
        <tbody id="jobs-body"><tr><td colspan="6" class="muted">Задач пока нет</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>4. Сохранённые отчёты</h2>
    <div style="overflow-x:auto">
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
  var token = new URLSearchParams(window.location.search).get("token") || "";
  if (token) {
    sessionStorage.setItem("tmh_web_token", token);
    window.history.replaceState({}, "", "/");
  }
  token = token || sessionStorage.getItem("tmh_web_token") || "";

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
        box.appendChild(el("span", {"class": "muted"}, "Каталог workspace/input пуст — загрузите файл выше"));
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
        tr.appendChild(el("td", {}, j.mode + (j.full ? " --full" : "")));
        var tdSt = el("td"); tdSt.appendChild(el("span", {"class": "badge " + j.status}, j.status)); tr.appendChild(tdSt);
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
          var a = el("a", {href: j.report_url, target: "_blank", rel: "noopener"}, "Открыть report.html");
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
