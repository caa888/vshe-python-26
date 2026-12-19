(function () {
  "use strict";

  function loadData(id) {
    var el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent || "null"); } catch (e) { return null; }
  }

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else if (k.slice(0, 2) === "on") node.addEventListener(k.slice(2), attrs[k]);
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function initTheme() {
    var saved = "dark";
    try {
      saved = localStorage.getItem("tmh-theme") ||
        (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    } catch (e) {}
    document.documentElement.setAttribute("data-theme", saved);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.textContent = saved === "dark" ? "Светлая тема" : "Тёмная тема";
      btn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme");
        var next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        btn.textContent = next === "dark" ? "Светлая тема" : "Тёмная тема";
        try { localStorage.setItem("tmh-theme", next); } catch (e) {}
      });
    }
  }

  function initTabs() {
    var tabs = Array.prototype.slice.call(document.querySelectorAll("nav.tabs button"));
    var panels = Array.prototype.slice.call(document.querySelectorAll("section.panel"));
    var more = document.querySelector(".tabs-more");
    var moreSummary = more ? more.querySelector("summary") : null;
    if (!tabs.length) return;
    function activate(id, focus, updateHash) {
      var inMore = false;
      tabs.forEach(function (t) {
        var on = t.getAttribute("data-target") === id;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
        if (on && more && more.contains(t)) inMore = true;
        if (on && focus) t.focus();
      });
      if (moreSummary) moreSummary.classList.toggle("more-active", inMore);
      if (more && !inMore) more.open = false;
      panels.forEach(function (p) {
        p.classList.toggle("active", p.id === id);
      });
      if (updateHash && window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "#" + id);
      }
    }
    if (moreSummary) {
      moreSummary.addEventListener("click", function () {
        if (!more.querySelector('button[aria-selected="true"]')) {
          activate("tab-rel", false, true);
        }
      });
      document.addEventListener("click", function (ev) {
        if (more.open && !more.contains(ev.target)) more.open = false;
      });
    }
    window.addEventListener("hashchange", function () {
      var id = window.location.hash.slice(1);
      if (tabs.some(function (t) { return t.getAttribute("data-target") === id; })) {
        activate(id, false, false);
      }
    });
    tabs.forEach(function (t, idx) {
      t.addEventListener("click", function () {
        activate(t.getAttribute("data-target"), false, true);
        if (window.scrollY > 120) window.scrollTo({ top: 0, behavior: "smooth" });
      });
      t.addEventListener("keydown", function (ev) {
        var next = null;
        if (ev.key === "ArrowRight") next = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") next = 0;
        else if (ev.key === "End") next = tabs.length - 1;
        if (next !== null) {
          ev.preventDefault();
          activate(tabs[next].getAttribute("data-target"), true, true);
        }
      });
    });
    var hash = window.location.hash.slice(1);
    var initial = tabs.some(function (t) { return t.getAttribute("data-target") === hash; })
      ? hash : tabs[0].getAttribute("data-target");
    activate(initial, false, false);
  }

  function defang(s) {
    return String(s || "").replace(/https:\/\//g, "hxxps://").replace(/http:\/\//g, "hxxp://").replace(/\./g, "[.]");
  }

  function riskBadge(level) {
    return el("span", { "class": "badge " + (level || "") }, level || "n/a");
  }

  function statusBadge(status) {
    var okStates = { ok: 1, sent: 1, enabled: 1, simulated: 1, complete: 1 };
    var badStates = { error: 1, failed: 1, missing_key: 1, auth_error: 1 };
    var warnStates = { partial: 1, preliminary: 1, rate_limited: 1, timeout: 1 };
    var cls = okStates[status] ? "ok" : (badStates[status] ? "failed" : (warnStates[status] ? "warn" : ""));
    return el("span", { "class": "badge " + cls }, status || "n/a");
  }

  function initIOCExplorer() {
    var data = loadData("tmh-report-data");
    var tbody = document.getElementById("ioc-tbody");
    if (!data || !tbody) return;
    var search = document.getElementById("ioc-search");
    var levelFilter = document.getElementById("ioc-level-filter");
    var originFilter = document.getElementById("ioc-origin-filter");
    var detail = document.getElementById("ioc-detail");
    var sortKey = "score";
    var sortDir = -1;
    var selectedId = null;

    function getVal(f, key) {
      if (key === "score") return f.risk ? f.risk.score : 0;
      if (key === "obs") return f.alert_count + f.anomaly_count;
      if (key === "ioc") return f.ioc.id;
      return f.ioc[key] || "";
    }

    function syncSortHeaders() {
      Array.prototype.forEach.call(document.querySelectorAll("#ioc-table th[data-sort]"), function (th) {
        var active = th.getAttribute("data-sort") === sortKey;
        th.setAttribute("aria-sort", active ? (sortDir === 1 ? "ascending" : "descending") : "none");
        var mark = th.querySelector(".sort-mark");
        if (mark) mark.textContent = active ? (sortDir === 1 ? "▲" : "▼") : "";
      });
    }

    function render() {
      var q = (search && search.value || "").toLowerCase();
      var lv = levelFilter ? levelFilter.value : "";
      var og = originFilter ? originFilter.value : "";
      var list = (data.findings || []).filter(function (f) {
        if (lv && (!f.risk || f.risk.level !== lv)) return false;
        if (og && f.ioc.origin !== og) return false;
        if (q && f.ioc.id.toLowerCase().indexOf(q) === -1) return false;
        return true;
      });
      list.sort(function (a, b) {
        var va = getVal(a, sortKey), vb = getVal(b, sortKey);
        return (va < vb ? -1 : va > vb ? 1 : 0) * sortDir;
      });
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!list.length) {
        var trEmpty = el("tr");
        var tdEmpty = el("td", { colspan: "8", "class": "empty-state" }, "Нет IOC, соответствующих фильтру");
        trEmpty.appendChild(tdEmpty);
        tbody.appendChild(trEmpty);
        if (detail) {
          while (detail.firstChild) detail.removeChild(detail.firstChild);
          detail.appendChild(el("p", { "class": "empty-state" }, "Измените фильтр или поисковый запрос"));
        }
        return;
      }
      if (!list.some(function (f) { return f.ioc.id === selectedId; })) {
        selectedId = list[0].ioc.id;
        renderDetail(list[0]);
      }
      list.forEach(function (f) {
        var tr = el("tr", {
          "class": "row-clickable" + (f.ioc.id === selectedId ? " selected" : ""),
          tabindex: "0",
          "aria-selected": f.ioc.id === selectedId ? "true" : "false"
        });
        var r = f.risk || {};
        var cov = r.coverage ? (r.coverage.scoring_informative + "/" + r.coverage.scoring_applicable) : "n/a";
        var tdIoc = el("td"); tdIoc.appendChild(el("code", {}, defang(f.ioc.value))); tr.appendChild(tdIoc);
        tr.appendChild(el("td", {}, f.ioc.type));
        tr.appendChild(el("td", {}, f.ioc.origin));
        tr.appendChild(el("td", {}, String(f.alert_count)));
        tr.appendChild(el("td", { "class": "num" }, String(f.anomaly_count)));
        var tdRisk = el("td");
        tdRisk.appendChild(riskBadge(r.level));
        tdRisk.appendChild(document.createTextNode(" " + (r.score !== undefined ? r.score : 0)));
        tr.appendChild(tdRisk);
        var tdState = el("td");
        if (r.assessment_state) tdState.appendChild(statusBadge(r.assessment_state));
        tr.appendChild(tdState);
        tr.appendChild(el("td", {}, cov));
        function open() {
          selectedId = f.ioc.id;
          renderDetail(f);
          Array.prototype.forEach.call(tbody.querySelectorAll("tr.row-clickable"), function (row) {
            row.classList.remove("selected");
            row.setAttribute("aria-selected", "false");
          });
          tr.classList.add("selected");
          tr.setAttribute("aria-selected", "true");
        }
        tr.addEventListener("click", open);
        tr.addEventListener("keydown", function (ev) { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
        tbody.appendChild(tr);
      });
      syncSortHeaders();
    }

    function renderDetail(f) {
      if (!detail) return;
      while (detail.firstChild) detail.removeChild(detail.firstChild);
      var r = f.risk || {};
      var title = el("h3", {});
      title.appendChild(el("code", {}, defang(f.ioc.id)));
      detail.appendChild(title);
      var scoreP = el("p");
      scoreP.appendChild(riskBadge(r.level));
      scoreP.appendChild(document.createTextNode(" Risk Score: " + (r.score || 0) + "/100"));
      detail.appendChild(scoreP);

      var kv = el("dl", { "class": "detail-kv" });
      [
        ["Тип / origin", f.ioc.type + " / " + f.ioc.origin],
        ["Состояние", (r.assessment_state || "n/a") + " (" + (r.model_version || "") + ")"],
        ["Первое локальное", f.ioc.first_local_seen || "—"],
        ["Последнее локальное", f.ioc.last_local_seen || "—"]
      ].forEach(function (pair) {
        kv.appendChild(el("dt", {}, pair[0]));
        kv.appendChild(el("dd", {}, pair[1]));
      });
      detail.appendChild(kv);
      detail.appendChild(el("p", { "class": "muted" }, r.basis || ""));

      if (r.contribution_details && r.contribution_details.length) {
        detail.appendChild(el("h4", {}, "Вклад в Risk Score"));
        var ul = el("ul");
        r.contribution_details.forEach(function (c) {
          if (c.points > 0 || c.source === "suricata" || c.source === "vulners") {
            ul.appendChild(el("li", {}, c.source + ": +" + c.points + " — " + c.reason));
          }
        });
        detail.appendChild(ul);
      }

      (f.providers || []).forEach(function (p) {
        var d = p.details || {};
        if (p.provider === "vulners" && p.status === "ok") {
          detail.appendChild(el("h4", {}, "Уязвимость (Vulners)"));
          var vList = el("ul");
          vList.appendChild(el("li", {}, "CVSS: " + (d.cvss_score || 0) + " (" + (d.cvss_severity || "NONE") + ", v" + (d.cvss_version || "—") + ")"));
          if (d.cvss_vector) vList.appendChild(el("li", {}, "Вектор: " + d.cvss_vector));
          if (d.epss_score !== undefined && d.epss_score !== null) vList.appendChild(el("li", {}, "EPSS: " + d.epss_score));
          if (d.vulners_ai_score !== undefined && d.vulners_ai_score !== null) vList.appendChild(el("li", {}, "AI-скор Vulners: " + d.vulners_ai_score));
          vList.appendChild(el("li", {}, "CISA KEV: " + (d.cisa_kev ? "да, эксплуатируется" : "нет")));
          if (d.description) vList.appendChild(el("li", {}, d.description));
          detail.appendChild(vList);
        }
      });

      detail.appendChild(el("h4", {}, "Провайдеры"));
      var pWrap = el("div", { "class": "table-wrap" });
      var tbl = el("table");
      var thead = el("thead");
      var head = el("tr");
      ["Провайдер", "Статус", "Вердикт", "Кэш"].forEach(function (h) { head.appendChild(el("th", { scope: "col" }, h)); });
      thead.appendChild(head);
      tbl.appendChild(thead);
      var tbodyP = el("tbody");
      (f.providers || []).forEach(function (p) {
        var tr = el("tr");
        tr.appendChild(el("td", {}, p.provider));
        var tdSt = el("td");
        tdSt.appendChild(statusBadge(p.status));
        if (p.error_code && p.status !== "unsupported") tdSt.appendChild(el("div", { "class": "muted" }, p.error_code));
        tr.appendChild(tdSt);
        tr.appendChild(el("td", {}, p.verdict));
        tr.appendChild(el("td", {}, p.cache_state));
        tbodyP.appendChild(tr);
      });
      tbl.appendChild(tbodyP);
      pWrap.appendChild(tbl);
      detail.appendChild(pWrap);

      if (f.actions && f.actions.length) {
        detail.appendChild(el("h4", {}, "Реагирование"));
        var aList = el("ul");
        f.actions.forEach(function (a) {
          aList.appendChild(el("li", {}, a.type + " (" + a.status + "): " + a.reason));
        });
        detail.appendChild(aList);
      }
    }

    if (search) search.addEventListener("input", render);
    if (levelFilter) levelFilter.addEventListener("change", render);
    if (originFilter) originFilter.addEventListener("change", render);
    Array.prototype.forEach.call(document.querySelectorAll("#ioc-table th[data-sort]"), function (th) {
      if (!th.querySelector(".sort-mark")) th.appendChild(el("span", { "class": "sort-mark" }, ""));
      th.addEventListener("click", function () {
        var key = th.getAttribute("data-sort");
        if (sortKey === key) sortDir = -sortDir; else { sortKey = key; sortDir = -1; }
        render();
      });
    });
    render();
  }

  function initReplay() {
    var timeline = loadData("tmh-timeline-data");
    var slider = document.getElementById("replay-slider");
    var list = document.getElementById("replay-events");
    if (!timeline || !slider || !list) return;
    var items = (timeline.items || []).filter(function (i) { return i.timestamp; });
    var idx = items.length ? items.length - 1 : 0;
    var playing = false;
    var timer = null;
    var speedSel = document.getElementById("replay-speed");
    var modeSel = document.getElementById("replay-mode");
    var label = document.getElementById("replay-time");
    var playBtn = document.getElementById("replay-play");
    slider.max = String(Math.max(0, items.length - 1));

    function render() {
      while (list.firstChild) list.removeChild(list.firstChild);
      slider.value = String(idx);
      var cur = items[idx];
      if (label) label.textContent = cur ? cur.timestamp : "Нет событий";
      if (cur && cur.timestamp) {
        try { localStorage.setItem("tmh_selected_time", cur.timestamp); } catch (e) {}
        Array.prototype.forEach.call(document.querySelectorAll("a.tmh-time-link"), function (link) {
          var base = link.getAttribute("data-base") || link.getAttribute("href").split("?")[0];
          link.setAttribute("href", base + "?until=" + encodeURIComponent(cur.timestamp));
        });
      }
      var cumulative = !modeSel || modeSel.value === "cumulative";
      var visible = 0;
      items.forEach(function (item, i) {
        if (!cumulative && Math.abs(i - idx) > 3) return;
        if (i > idx && cumulative) return;
        visible++;
        var div = el("div", { "class": "event-item" + (i === idx ? " active" : ""), tabindex: "0" });
        div.appendChild(el("span", { "class": "muted" }, item.timestamp));
        var body = el("div");
        body.appendChild(el("strong", {}, "[" + item.kind + "] "));
        body.appendChild(document.createTextNode(item.description));
        if (item.evidence_ref) body.appendChild(el("div", { "class": "muted" }, "Источник: " + item.evidence_ref));
        div.appendChild(body);
        div.addEventListener("click", function () { idx = i; stop(); render(); });
        list.appendChild(div);
      });
      if (!visible) list.appendChild(el("div", { "class": "notice" }, "Нет событий до выбранной отметки времени"));
    }
    function stop() {
      playing = false;
      if (timer) clearInterval(timer);
      timer = null;
      if (playBtn) playBtn.textContent = "▶ Воспроизвести";
    }
    if (playBtn) playBtn.addEventListener("click", function () {
      if (playing) { stop(); return; }
      if (!items.length) return;
      playing = true;
      playBtn.textContent = "⏸ Пауза";
      var mult = speedSel ? parseFloat(speedSel.value) : 1;
      timer = setInterval(function () {
        if (idx >= items.length - 1) { idx = 0; }
        else { idx++; }
        render();
      }, Math.max(80, 600 / mult));
    });
    var prev = document.getElementById("replay-prev");
    var next = document.getElementById("replay-next");
    var start = document.getElementById("replay-start");
    var end = document.getElementById("replay-end");
    if (prev) prev.addEventListener("click", function () { stop(); idx = Math.max(0, idx - 1); render(); });
    if (next) next.addEventListener("click", function () { stop(); idx = Math.min(items.length - 1, idx + 1); render(); });
    if (start) start.addEventListener("click", function () { stop(); idx = 0; render(); });
    if (end) end.addEventListener("click", function () { stop(); idx = Math.max(0, items.length - 1); render(); });
    slider.addEventListener("input", function () { stop(); idx = parseInt(slider.value, 10) || 0; render(); });
    if (modeSel) modeSel.addEventListener("change", render);
    var jump = document.getElementById("replay-jump");
    if (jump) jump.addEventListener("click", function () {
      var inp = document.getElementById("replay-date");
      if (!inp || !inp.value) return;
      var target = new Date(inp.value).getTime();
      if (isNaN(target)) return;
      stop();
      idx = 0;
      items.forEach(function (it, i) { if (new Date(it.timestamp).getTime() <= target) idx = i; });
      render();
    });
    render();
  }

  function initCopyButtons() {
    Array.prototype.forEach.call(document.querySelectorAll("button[data-copy-target]"), function (btn) {
      btn.addEventListener("click", function () {
        var target = document.getElementById(btn.getAttribute("data-copy-target"));
        if (!target) return;
        var text = target.textContent || "";
        function done() {
          var old = btn.textContent;
          btn.textContent = "Скопировано";
          setTimeout(function () { btn.textContent = old; }, 1500);
        }
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(done);
          return;
        }
        var ta = el("textarea", { style: "position:fixed;left:-9999px;top:0" });
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand("copy"); done(); } catch (e) {}
        document.body.removeChild(ta);
      });
    });
  }

  function initGenericFilter() {
    var input = document.getElementById("generic-search");
    var table = document.getElementById("generic-table");
    if (!input || !table) return;
    input.addEventListener("input", function () {
      var q = input.value.toLowerCase();
      Array.prototype.forEach.call(table.querySelectorAll("tbody tr"), function (tr) {
        tr.style.display = tr.textContent.toLowerCase().indexOf(q) !== -1 ? "" : "none";
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initTabs();
    initIOCExplorer();
    initReplay();
    initCopyButtons();
    initGenericFilter();
  });
})();
