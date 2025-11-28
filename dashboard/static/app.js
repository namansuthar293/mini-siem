// static/app.js - frontend behavior: charts, logs, manage modal, theme toggle

(() => {
  const API = "/public/api";
  const AUTH = "/api";
  const AUTO_REFRESH_MS = 4000;
  const THEME_KEY = "mini_siem_theme";
  const SEV_COLORS = { High: "#ff6b6b", Medium: "#ffcf52", Low: "#8cd3ff" };
  const EVENT_PALETTE = ['#b6f5dd','#a8d8ff','#d7c8ff','#ffd6bf','#ffb3c1'];

  let lastLogs = [], lastAlerts = [], autoRefresh = true;

  function toast(msg) {
    const c = document.getElementById("toastContainer") || (() => {
      const d = document.createElement("div");
      d.id = "toastContainer";
      d.style.position = "fixed";
      d.style.right = "20px";
      d.style.bottom = "20px";
      d.style.zIndex = 5000;
      document.body.appendChild(d);
      return d;
    })();
    const el = document.createElement("div");
    el.style.background = "rgba(0,0,0,0.75)";
    el.style.color = "#fff";
    el.style.padding = "8px 12px";
    el.style.borderRadius = "8px";
    el.style.marginTop = "8px";
    el.textContent = msg;
    c.appendChild(el);
    setTimeout(() => { el.style.opacity = 0; setTimeout(() => el.remove(), 300); }, 2600);
  }

  function escapeHtml(s) { if (s === null || s === undefined) return ""; return String(s).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;"); }

  async function fetchJson(url, opts = {}) {
    opts.credentials = opts.credentials || "same-origin";
    opts.headers = opts.headers || {};
    if (!opts.headers["Accept"]) opts.headers["Accept"] = "application/json";
    const res = await fetch(url, opts);
    const ct = res.headers.get("content-type") || "";
    const body = ct.includes("application/json") ? await res.json().catch(() => null) : await res.text().catch(() => null);
    if (!res.ok) {
      const err = new Error(body && (body.msg || JSON.stringify(body)) || res.statusText || res.status);
      err.status = res.status;
      err.body = body;
      throw err;
    }
    return body;
  }

  function getSavedTheme() { try { const t = localStorage.getItem(THEME_KEY); if (t === "light" || t === "dark") return t; } catch { } return "dark"; }
  function applyTheme(t) { if (t === "light") document.body.classList.add("light-theme"); else document.body.classList.remove("light-theme"); const btn = document.getElementById("themeToggle"); if (btn) btn.textContent = t === "light" ? "🌙 Dark Mode" : "☀️ Light Mode"; try { localStorage.setItem(THEME_KEY, t); } catch { } }
  function toggleTheme() { const cur = document.body.classList.contains("light-theme") ? "light" : "dark"; applyTheme(cur === "light" ? "dark" : "light"); }

  function roundRect(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath(); }

  function drawEventChart(eventTypes) {
    const canvas = document.getElementById("eventChart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    canvas.width = canvas.clientWidth;
    canvas.height = 240;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const labels = Object.keys(eventTypes || {}), vals = labels.map(k => eventTypes[k] || 0);
    const total = vals.reduce((a, b) => a + b, 0);
    if (total === 0) { ctx.fillStyle = getComputedStyle(document.body).color || "#999"; ctx.font = "14px sans-serif"; ctx.fillText("No events", 20, 20); return; }
    const margin = 12, itemH = Math.min(28, (240 - margin * 2) / labels.length), maxVal = Math.max(...vals);
    labels.forEach((label, i) => {
      const y = margin + i * (itemH + 8);
      const width = Math.round((vals[i] / maxVal) * (canvas.width - 220));
      ctx.fillStyle = EVENT_PALETTE[i % EVENT_PALETTE.length];
      roundRect(ctx, margin, y, width, itemH, 6);
      ctx.fill();
      ctx.fillStyle = getComputedStyle(document.body).color;
      ctx.font = "12px sans-serif";
      ctx.fillText(`${label} (${vals[i]})`, margin + 8, y + itemH / 1.6);
    });
    const legend = document.getElementById("eventLegend");
    if (legend) {
      legend.innerHTML = "";
      labels.forEach((l, i) => {
        const row = document.createElement("div");
        row.className = "legend-row";
        row.innerHTML = `<span class="swatch" style="background:${EVENT_PALETTE[i % EVENT_PALETTE.length]}"></span> ${l} (${eventTypes[l]})`;
        legend.appendChild(row);
      });
    }
  }

  async function drawAlertsTimeline() {
    try {
      const obj = await fetchJson(`${API}/alerts_timeseries?hours=24&interval_minutes=60`);
      const { buckets, series } = obj;
      const canvas = document.getElementById("alertsTimeline");
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      canvas.width = canvas.clientWidth;
      canvas.height = 180;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const left = 20, right = 8, top = 12, bottom = 18;
      const plotW = canvas.width - left - right, plotH = canvas.height - top - bottom;
      const n = buckets.length;
      const all = [].concat(series.High || [], series.Medium || [], series.Low || []);
      const maxVal = Math.max(1, ...all);
      ["Low", "Medium", "High"].forEach(k => {
        const arr = series[k] || [];
        ctx.beginPath();
        ctx.lineWidth = 2;
        ctx.strokeStyle = SEV_COLORS[k] || "#888";
        for (let i = 0; i < arr.length; i++) {
          const x = left + (plotW * i / Math.max(1, arr.length - 1));
          const y = top + plotH - (plotH * arr[i] / maxVal);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
      });
      const tl = document.getElementById("timelineLegend");
      if (tl) {
        tl.innerHTML = "";
        ["High", "Medium", "Low"].forEach(k => {
          const d = document.createElement("div"); d.className = "legend-row";
          d.innerHTML = `<span class="swatch" style="background:${SEV_COLORS[k]}"></span> ${k}`;
          tl.appendChild(d);
        });
      }
    } catch (e) {
      console.warn("timeline error", e);
    }
  }

  function renderLogs(logs) {
    lastLogs = logs || [];
    const tbody = document.getElementById("logTableBody");
    if (!tbody) return;
    tbody.innerHTML = "";
    const q = (document.getElementById("logSearch")?.value || "").toLowerCase();
    const sf = document.getElementById("severityFilter")?.value || "";
    (lastLogs.slice().reverse()).filter(l => {
      if (sf && l._severity !== sf) return false;
      if (!q) return true;
      return JSON.stringify(l).toLowerCase().includes(q);
    }).forEach(log => {
      const tr = document.createElement("tr");
      const ts = log.timestamp ?? "-", sev = log._severity ?? "Low", src = log.src_ip ?? log.src ?? "-", ev = log.event_type ?? log.type ?? "-", details = JSON.stringify(log.details ?? log, null, 0);
      tr.innerHTML = `<td>${escapeHtml(ts)}</td>
                      <td><span class="sev-badge" style="background:${SEV_COLORS[sev] || '#999'}">${escapeHtml(sev)}</span></td>
                      <td>${escapeHtml(src)}</td>
                      <td>${escapeHtml(ev)}</td>
                      <td><pre class="small">${escapeHtml(details)}</pre></td>`;
      tbody.appendChild(tr);
    });
  }

  function renderAlerts(alerts) {
    lastAlerts = alerts || [];
    const el = document.getElementById("alertList");
    if (!el) return;
    el.innerHTML = "";
    (lastAlerts.slice().reverse()).forEach(a => {
      const sev = a.severity ? String(a.severity).replace(/^./, s => s.toUpperCase()) : (a.level || "Medium");
      const node = document.createElement("div"); node.className = "alert-card"; node.dataset.severity = sev;
      node.innerHTML = `<div style="font-weight:700">${escapeHtml(a.alert ?? a.name ?? a.message ?? "Alert")}</div>
                        <div class="small" style="margin-top:6px">${escapeHtml(String(a.timestamp ?? a.time ?? ""))} • ${escapeHtml(sev)}</div>
                        <div class="small" style="margin-top:6px">${escapeHtml(JSON.stringify(a, null, 0))}</div>`;
      el.appendChild(node);
    });
  }

  // Manage modal helpers
  function createRuleRow(obj) {
    const wrap = document.createElement("div"); wrap.className = "rule-row"; wrap.style.display = "flex"; wrap.style.flexDirection = "column";
    const hdr = document.createElement("div"); hdr.style.display = "flex"; hdr.style.justifyContent = "space-between";
    hdr.innerHTML = `<strong>${escapeHtml(obj.alert || obj.id || "Rule")}</strong><div><button class="btn small" data-action="edit">Edit</button> <button class="btn small danger" data-action="del">Delete</button></div>`;
    const ta = document.createElement("textarea"); ta.className = "code-area"; ta.style.marginTop = "8px"; ta.value = JSON.stringify(obj, null, 2);
    wrap.appendChild(hdr); wrap.appendChild(ta);
    hdr.querySelector('[data-action="del"]').addEventListener("click", () => { if (confirm("Delete this rule from editor?")) wrap.remove(); });
    hdr.querySelector('[data-action="edit"]').addEventListener("click", () => ta.focus());
    return wrap;
  }

  async function populateRulesEditor() {
    const editor = document.getElementById("rulesEditor");
    if (!editor) return;
    editor.innerHTML = "<div class='muted'>Loading rules...</div>";
    try {
      const rules = await fetchJson(`${API}/rules`);
      editor.innerHTML = "";
      if (!rules || (Array.isArray(rules) && rules.length === 0)) { editor.innerHTML = "<div class='muted'>No rules loaded - add rules below.</div>"; return; }
      (Array.isArray(rules) ? rules : [rules]).forEach(r => editor.appendChild(createRuleRow(r)));
    } catch (e) {
      editor.innerHTML = `<div class='muted'>Failed to load rules: ${escapeHtml(e.message || String(e))}</div>`;
    }
  }

  async function saveRules() {
    const editor = document.getElementById("rulesEditor");
    if (!editor) return toast("Editor not ready");
    const rows = Array.from(editor.querySelectorAll(".rule-row textarea"));
    const out = [];
    for (const ta of rows) {
      const text = ta.value.trim();
      if (!text) continue;
      try { out.push(JSON.parse(text)); continue; } catch (e) { }
      // fallback to server validate (YAML)
      try {
        const res = await fetchJson(`${AUTH}/rules/validate`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
        out.push(res.parsed);
      } catch (err) {
        if (err.status === 401 || err.status === 403) { if (confirm("Saving requires login. Open login page?")) window.location.href = "/login"; return; }
        toast("Validation error: " + (err.body?.msg || err.message || String(err)));
        return;
      }
    }
    try {
      const r = await fetch(`${AUTH}/rules/save`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rules: out }) });
      if (!r.ok) {
        if (r.status === 401 || r.status === 403) { if (confirm("Saving requires login. Open login page?")) window.location.href = "/login"; return; }
        const txt = await r.text().catch(() => "");
        toast("Save failed: " + txt);
        return;
      }
      toast("Rules saved");
      document.getElementById("manageModal").style.display = "none";
      await renderRulesList();
    } catch (e) { toast("Save failed: " + (e.message || String(e))); }
  }

  async function renderRulesList() {
    const el = document.getElementById("rulesList");
    if (!el) return;
    el.innerHTML = "<div class='muted'>Loading rules...</div>";
    try {
      const rules = await fetchJson(`${API}/rules`);
      el.innerHTML = "";
      if (!rules || (Array.isArray(rules) && rules.length === 0)) { el.innerHTML = "<div class='muted'>No rules loaded</div>"; return; }
      (Array.isArray(rules) ? rules : [rules]).forEach(rule => {
        const d = document.createElement("div");
        d.className = "rule-card";
        d.innerHTML = `<div style="font-weight:700">${escapeHtml(rule.alert || rule.id || "Rule")}</div><div class="small" style="margin-top:6px">${escapeHtml(JSON.stringify(rule, null, 0))}</div>`;
        el.appendChild(d);
      });
    } catch (e) {
      el.innerHTML = `<div class='muted'>Error: ${escapeHtml(e.message || String(e))}</div>`;
    }
  }

  function wireManage() {
    document.getElementById("manageBtn")?.addEventListener("click", async () => {
      document.getElementById("manageModal").style.display = "flex";
      await populateRulesEditor();
    });
    document.getElementById("addRuleBtn")?.addEventListener("click", () => {
      const editor = document.getElementById("rulesEditor");
      if (!editor) return;
      const row = createRuleRow({ id: "new", alert: "New rule" });
      editor.insertBefore(row, editor.firstChild);
      row.querySelector("textarea").focus();
    });
    document.getElementById("validateRuleBtn")?.addEventListener("click", async () => {
      const editor = document.getElementById("rulesEditor");
      if (!editor) return toast("Editor not present");
      const ta = editor.querySelector("textarea");
      if (!ta) return toast("No rule to validate");
      try {
        await fetchJson(`${AUTH}/rules/validate`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: ta.value }) });
        toast("Valid");
      } catch (err) {
        if (err.status === 401 || err.status === 403) { if (confirm("Validation requires login. Open login?")) window.location.href = "/login"; return; }
        toast("Invalid: " + (err.body?.msg || err.message || String(err)));
      }
    });
    document.getElementById("manageSave")?.addEventListener("click", saveRules);
    document.getElementById("manageClose")?.addEventListener("click", () => document.getElementById("manageModal").style.display = "none");
    document.getElementById("manageCancel")?.addEventListener("click", () => document.getElementById("manageModal").style.display = "none");
  }

  async function refreshAll() {
    try {
      const [stats, logs, alerts] = await Promise.all([
        fetchJson(`${API}/stats`).catch(() => ({})),
        fetchJson(`${API}/logs`).catch(() => []),
        fetchJson(`${API}/alerts`).catch(() => [])
      ]);
      document.getElementById("totalLogs").textContent = stats.total_logs ?? 0;
      document.getElementById("totalAlerts").textContent = stats.total_alerts ?? 0;
      document.getElementById("failedCount").textContent = stats.failed_count ?? 0;
      const top = document.getElementById("topSources");
      if (top) { top.innerHTML = ""; (stats.top_src || []).forEach(([ip, c]) => { const li = document.createElement("li"); li.textContent = `${ip} — ${c}`; top.appendChild(li); }); }
      drawEventChart(stats.event_types || {});
      renderLogs(logs);
      renderAlerts(alerts);
      drawAlertsTimeline();
      renderRulesList();
    } catch (e) { console.warn("refreshAll error", e); }
  }

  function wireMain() {
    document.getElementById("themeToggle")?.addEventListener("click", toggleTheme);
    document.getElementById("refreshBtn")?.addEventListener("click", refreshAll);
    document.getElementById("pauseBtn")?.addEventListener("click", () => { autoRefresh = !autoRefresh; document.getElementById("pauseBtn").textContent = autoRefresh ? "⏸️ Pause" : "▶️ Resume"; toast(autoRefresh ? "Auto refresh on" : "Auto refresh off"); });
    document.getElementById("exportLogsBtn")?.addEventListener("click", () => {
      const q = document.getElementById("logSearch")?.value || "";
      const visible = (lastLogs.slice().reverse()).filter(l => JSON.stringify(l).toLowerCase().includes(q.toLowerCase()));
      const blob = new Blob([JSON.stringify(visible, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = `logs-${Date.now()}.json`; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      toast("Export started");
    });
    document.getElementById("clearAlertsBtn")?.addEventListener("click", async () => {
      if (!confirm("Clear alerts (requires login)?")) return;
      try {
        await fetchJson(`${AUTH}/alerts/clear`, { method: "POST" });
        toast("Alerts cleared");
        await refreshAll();
      } catch (e) {
        if (e.status === 401 || e.status === 403) { if (confirm("Login required. Open login page?")) window.location.href = "/login"; return; }
        toast("Clear failed: " + (e.message || String(e)));
      }
    });
    const search = document.getElementById("logSearch");
    if (search) { let t = null; search.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => renderLogs(lastLogs), 200); }); }
    const sf = document.getElementById("severityFilter"); if (sf) sf.addEventListener("change", () => renderLogs(lastLogs));
  }

  async function init() {
    applyTheme(getSavedTheme());
    wireMain();
    wireManage();
    await refreshAll();
    setInterval(() => { if (autoRefresh) refreshAll(); }, AUTO_REFRESH_MS);
  }

  document.addEventListener("DOMContentLoaded", init);
})();

document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("authToggle");
  if (!btn) return;

  const updateLabel = () => {
    if (btn.dataset.loggedIn === "true") btn.textContent = "🔓 Logout";
    else btn.textContent = "🔒 Login";
  };

  updateLabel();

  btn.addEventListener("click", async () => {
    if (btn.dataset.loggedIn === "true") {
      // perform logout then reload (fallback to navigation if fetch fails)
      try {
        await fetch("/logout", { method: "GET", credentials: "same-origin" });
        btn.dataset.loggedIn = "false";
        updateLabel();
        window.location.reload();
      } catch (e) {
        window.location.href = "/logout";
      }
    } else {
      // go to login page
      window.location.href = "/login";
    }
  });
});
