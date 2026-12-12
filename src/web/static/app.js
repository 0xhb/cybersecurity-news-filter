/* CyberFilter Web UI — Vanilla JS Controller */

const state = {
  view: "feed",
  statusFilter: "notified",
  search: "",
  watchlistOnly: false,
  items: [],
  selectedHash: null,
  settings: null,
  sources: null,
  counts24h: {},
  runs: [],
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg, isError = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 4000);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

function relTime(iso) {
  if (!iso) return "—";
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function cleanDisplayTitle(raw) {
  let t = String(raw || "");
  // Strip redundant severity/source prefixes already displayed in structured columns
  t = t.replace(/^\[(CRITICAL|HIGH|MEDIUM|LOW|CISA KEV)\]\s*/i, "");
  t = t.replace(/^CVE-\d{4}-\d{4,7}\s*(?:\/\s*GHSA-[a-z0-9-]+)?\s*[:—-]\s*/i, "");
  t = t.replace(/^GHSA-[a-z0-9-]+\s*[:—-]\s*/i, "");
  // Clean raw markdown backticks
  t = t.replace(/`/g, "");
  return t.trim() || String(raw || "");
}

function sevInfo(score) {
  const s = Number(score || 0);
  if (s >= 9) return { label: "CRIT", cls: "sev-crit", full: "CRITICAL" };
  if (s >= 7) return { label: "HIGH", cls: "sev-high", full: "HIGH" };
  if (s >= 5) return { label: "MED", cls: "sev-med", full: "MEDIUM" };
  return { label: "INFO", cls: "sev-low", full: "INFO" };
}

/* --- Theme Switcher --- */
function syncThemeIcon() {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  $("#theme-icon").textContent = current === "dark" ? "☀" : "☾";
}

$("#theme-toggle").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("cyberfilter-theme", next);
  syncThemeIcon();
});

/* --- Navigation --- */
function switchView(viewName) {
  state.view = viewName;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
  if (viewName === "feed") loadFeed();
  if (viewName === "settings") loadSettings();
  if (viewName === "sources") loadSourcesAndRuns();
}

$$(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

/* --- Overview & Sidebar --- */
async function loadOverview() {
  try {
    const data = await api("/api/overview");
    const { stats, engine } = data;
    $("#stat-total").textContent = stats.total;
    $("#stat-notified").textContent = stats.counts.notified;
    $("#stat-watchlist").textContent = stats.last_24h.watchlist;
    $("#stat-kev").textContent = stats.last_24h.cisa_kev;

    $("#tab-all").textContent = stats.counts.all;
    $("#tab-notified").textContent = stats.counts.notified;
    $("#tab-filtered").textContent = stats.counts.filtered;
    $("#tab-suppressed").textContent = stats.counts.suppressed;

    $("#nav-notified-count").textContent = stats.counts.notified;
    $("#nav-sources-count").textContent = engine.enabled_sources;

    $("#sb-model").textContent = engine.model;
    $("#sb-model").title = `${engine.provider} / ${engine.model}`;
    $("#sb-telegram").textContent = engine.telegram_configured ? "Connected" : "Not set";
    $("#sb-telegram").classList.toggle("text-emerald", engine.telegram_configured);
    $("#sb-interval").textContent = `${engine.poll_interval_minutes}m`;
  } catch (err) {
    showToast(`Failed to load overview: ${err.message}`, true);
  }
}

/* --- View 1: Threat Feed --- */
async function loadFeed() {
  await loadOverview();
  const params = new URLSearchParams({
    status: state.statusFilter,
    q: state.search,
    watchlist_only: String(state.watchlistOnly),
    limit: "100",
  });
  try {
    const data = await api(`/api/items?${params}`);
    state.items = data.items;
    if (state.selectedHash && !state.items.some((i) => i.content_hash === state.selectedHash)) {
      state.selectedHash = null;
    }
    renderFeedList();
    renderDetailPane();
  } catch (err) {
    $("#feed-list").innerHTML = `<div class="empty-state">Error loading feed: ${esc(err.message)}</div>`;
  }
}

function renderFeedList() {
  const el = $("#feed-list");
  if (!state.items.length) {
    el.innerHTML = `<div class="empty-state">No items match the current filter. Click <strong>Run Poll Now</strong> to fetch the latest threats.</div>`;
    return;
  }
  el.innerHTML = state.items
    .map((item) => {
      const sev = sevInfo(item.importance_score);
      const selected = item.content_hash === state.selectedHash ? "selected" : "";
      const cve = item.cve_ids && item.cve_ids.length ? `<span class="mono cve-text">${esc(item.cve_ids[0])}</span>` : "";
      const watch =
        item.evaluation && item.evaluation.watchlist_matches && item.evaluation.watchlist_matches.length
          ? `<span class="mono watch-text">#${esc(item.evaluation.watchlist_matches[0])}</span>`
          : "";
      const scoreStr = item.importance_score ? `${item.importance_score}/10` : "—";
      const scoreCls = (item.importance_score || 0) >= 9 ? "crit" : "";
      const displayTitle = cleanDisplayTitle(item.title);
      return `
        <div class="feed-row ${selected}" data-hash="${esc(item.content_hash)}">
          <div class="sev-col mono ${sev.cls}">
            <span class="sev-dot"></span>${sev.label}
          </div>
          <div class="feed-body">
            <div class="feed-title">${esc(displayTitle)}</div>
            <div class="feed-meta">
              ${cve}${watch}
              <span>${esc(item.source_name)} · ${relTime(item.published_at)}</span>
            </div>
          </div>
          <div class="feed-score mono ${scoreCls}">${scoreStr}</div>
        </div>
      `;
    })
    .join("");

  $$(".feed-row").forEach((row) => {
    row.addEventListener("click", () => {
      state.selectedHash = state.selectedHash === row.dataset.hash ? null : row.dataset.hash;
      renderFeedList();
      renderDetailPane();
    });
  });
}

function closeDetailPane() {
  if (!state.selectedHash) return;
  state.selectedHash = null;
  renderFeedList();
  renderDetailPane();
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.view === "feed" && state.selectedHash) {
    closeDetailPane();
  }
});

function renderDetailPane() {
  const pane = $("#detail-pane");
  const item = state.items.find((i) => i.content_hash === state.selectedHash);
  if (!item) {
    pane.classList.add("hidden");
    pane.innerHTML = "";
    return;
  }
  pane.classList.remove("hidden");
  const sev = sevInfo(item.importance_score);
  const ev = item.evaluation || {};
  const cat = (ev.category || item.category || "industry").toUpperCase().replace("_", "-");
  const cves = (item.cve_ids || []).map((c) => `<span class="mono cve-text">${esc(c)}</span>`).join(" ");
  const watches = (ev.watchlist_matches || []).map((w) => `<span class="mono watch-text">#${esc(w)}</span>`).join(" ");

  pane.innerHTML = `
    <div class="detail-header-row">
      <div class="detail-eyebrow mono">
        <span class="sev-col ${sev.cls}" style="width:auto;padding:0"><span class="sev-dot"></span>${sev.full} · ${esc(cat)}</span>
        ${cves ? `<span class="muted">·</span>${cves}` : ""}
        ${watches ? `<span class="muted">·</span>${watches}` : ""}
      </div>
      <button id="btn-close-detail" type="button" class="detail-close-btn" title="Close (Esc)" aria-label="Close details">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M18 6 6 18M6 6l12 12"/>
        </svg>
      </button>
    </div>

    <div class="detail-title">${esc(cleanDisplayTitle(item.title))}</div>

    <div class="detail-scores">
      <div class="score-item">
        <span class="score-label">Importance</span>
        <span class="score-val mono ${(item.importance_score || 0) >= 9 ? "text-rose" : ""}">${item.importance_score ?? "—"} / 10</span>
      </div>
      <div class="score-item">
        <span class="score-label">Credibility</span>
        <span class="score-val mono" style="color:var(--cyan)">${item.credibility_score ?? "—"} / 10</span>
      </div>
      <div class="score-item">
        <span class="score-label">Source</span>
        <span class="score-val mono">${esc(item.source_name)} (T${item.source_credibility_tier})</span>
      </div>
    </div>

    <div class="divider"></div>

    <div>
      <div class="detail-label mono">AI SUMMARY</div>
      <div class="detail-prose">${esc(ev.summary || item.raw_summary || "No summary available.")}</div>
    </div>

    ${
      ev.why_it_matters
        ? `<div class="why-callout">
             <div class="detail-label mono">WHY IT MATTERS</div>
             <div class="detail-prose">${esc(ev.why_it_matters)}</div>
           </div>`
        : ""
    }

    <div class="divider"></div>

    <div class="kv-list">
      <div class="kv-row"><span class="muted">Published</span><span class="mono">${esc(item.published_at.slice(0, 19).replace("T", " "))} UTC</span></div>
      <div class="kv-row"><span class="muted">Status</span><span class="mono">${esc(item.status)}</span></div>
      <div class="kv-row"><span class="muted">Source Type</span><span class="mono">${esc(item.source_type)}</span></div>
    </div>

    <div class="detail-actions">
      <button id="btn-resend-tg" class="btn btn-primary">Re-send to Telegram</button>
      ${item.url ? `<a href="${esc(item.url)}" target="_blank" rel="noopener" class="btn btn-ghost">Open Advisory ↗</a>` : ""}
    </div>
  `;

  $("#btn-close-detail").addEventListener("click", closeDetailPane);

  $("#btn-resend-tg").addEventListener("click", async () => {
    const btn = $("#btn-resend-tg");
    btn.disabled = true;
    btn.textContent = "Sending...";
    try {
      await api(`/api/items/${encodeURIComponent(item.content_hash)}/resend`, { method: "POST" });
      showToast("Alert sent to Telegram.");
    } catch (err) {
      showToast(`Telegram failed: ${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Re-send to Telegram";
    }
  });
}

$$("#status-tabs .tab").forEach((t) => {
  t.addEventListener("click", () => {
    $$("#status-tabs .tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    state.statusFilter = t.dataset.status;
    loadFeed();
  });
});

let searchTimer;
$("#feed-search").addEventListener("input", (e) => {
  state.search = e.target.value;
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadFeed, 250);
});

$("#feed-watchlist-only").addEventListener("change", (e) => {
  state.watchlistOnly = e.target.checked;
  loadFeed();
});

$("#btn-refresh-feed").addEventListener("click", loadFeed);

/* --- Trigger Poll / Dry Run with Live Progress & Details --- */
let pollTimer = null;
let pollDetailsOpen = false;
let wasPolling = false;

function renderPollStatus(st) {
  const banner = $("#poll-banner");
  const dot = $("#poll-dot");
  const stageEl = $("#poll-stage");
  const msgEl = $("#poll-message");
  const pctEl = $("#poll-percent");
  const elapsedEl = $("#poll-elapsed");
  const fill = $("#poll-progress-fill");
  const dismissBtn = $("#btn-poll-dismiss");
  const runBtn = $("#btn-run-poll");
  const dryBtn = $("#btn-dry-run");

  if (!st || st.stage === "idle") {
    banner.classList.add("hidden");
    return;
  }

  banner.classList.remove("hidden");

  const hasErrors = Boolean(st.error || (st.stats && st.stats.errors && st.stats.errors.length > 0));
  let tone = "running";
  if (!st.running) {
    if (st.stage === "failed") tone = "error";
    else if (hasErrors) tone = "warning";
    else tone = "success";
  }

  dot.className = `poll-dot ${tone}`;
  fill.className = `poll-progress-fill ${tone === "running" ? "" : tone}`;
  fill.style.width = `${st.percent || 0}%`;

  const prefix = st.dry_run ? "DRY RUN · " : "";
  stageEl.textContent = `${prefix}${String(st.stage || "running").toUpperCase()}`;
  msgEl.textContent = st.message || "Working...";
  pctEl.textContent = `${st.percent || 0}%`;
  elapsedEl.textContent = `${Number(st.elapsed_seconds || 0).toFixed(1)}s`;

  dismissBtn.classList.toggle("hidden", Boolean(st.running));

  runBtn.disabled = Boolean(st.running);
  dryBtn.disabled = Boolean(st.running);
  if (st.running) {
    runBtn.textContent = st.dry_run ? "Dry Run active..." : `Polling ${st.percent || 0}%...`;
    dryBtn.textContent = st.dry_run ? `Dry Run ${st.percent || 0}%` : "Dry Run";
  } else {
    runBtn.textContent = "▶  Run Poll Now";
    dryBtn.textContent = "Dry Run";
  }

  // Render live details log
  const logList = $("#poll-log-list");
  const logs = st.logs || [];
  logList.innerHTML = logs
    .map((entry) => {
      const timeStr = (entry.ts || "").slice(11, 19);
      const stg = String(entry.stage || "info").toUpperCase();
      return `
        <div class="poll-log-row ${esc(entry.level || "info")}">
          <span class="poll-log-ts">${esc(timeStr)}</span>
          <span class="poll-log-stage">[${esc(stg)}]</span>
          <span class="poll-log-msg">${esc(entry.message)}</span>
        </div>
      `;
    })
    .join("");
  if (pollDetailsOpen) {
    logList.scrollTop = logList.scrollHeight;
  }
}

async function pollStatusTick() {
  try {
    const st = await api("/api/poll/status");
    renderPollStatus(st);
    if (st.running) {
      wasPolling = true;
      pollTimer = setTimeout(pollStatusTick, 700);
    } else {
      clearTimeout(pollTimer);
      pollTimer = null;
      if (wasPolling) {
        wasPolling = false;
        if (st.stage === "failed") {
          showToast(`Poll failed: ${st.error || "Unknown error"}`, true);
        } else {
          showToast(st.message || "Poll completed.");
        }
        await loadFeed();
        if (state.view === "sources") {
          await loadSourcesAndRuns();
        }
      }
    }
  } catch (err) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

async function runPoll(dryRun) {
  try {
    const res = await api(`/api/poll?dry_run=${dryRun}`, { method: "POST" });
    wasPolling = true;
    renderPollStatus(res.status);
    clearTimeout(pollTimer);
    pollTimer = setTimeout(pollStatusTick, 600);
  } catch (err) {
    showToast(`Poll error: ${err.message}`, true);
  }
}

$("#btn-poll-details").addEventListener("click", () => {
  pollDetailsOpen = !pollDetailsOpen;
  $("#poll-details").classList.toggle("hidden", !pollDetailsOpen);
  $("#btn-poll-details").textContent = pollDetailsOpen ? "Details ▴" : "Details ▾";
  if (pollDetailsOpen) {
    const logList = $("#poll-log-list");
    logList.scrollTop = logList.scrollHeight;
  }
});

$("#btn-poll-dismiss").addEventListener("click", () => {
  $("#poll-banner").classList.add("hidden");
  pollDetailsOpen = false;
  $("#poll-details").classList.add("hidden");
  $("#btn-poll-details").textContent = "Details ▾";
});

$("#btn-run-poll").addEventListener("click", () => runPoll(false));
$("#btn-dry-run").addEventListener("click", () => runPoll(true));

/* --- View 2: Settings --- */
async function loadSettings() {
  try {
    state.settings = await api("/api/settings");
    renderSettings();
  } catch (err) {
    showToast(`Failed to load settings: ${err.message}`, true);
  }
}

function renderSettings() {
  const s = state.settings;
  if (!s) return;
  $$("#provider-segmented .seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.provider === s.ai.provider);
  });
  $("#set-ai-model").value = s.ai.model || "";
  $("#set-ai-base-url").value = s.ai.base_url || "";
  $("#field-base-url").classList.toggle("hidden", s.ai.provider !== "openai_compatible");
  $("#set-ai-batch").value = s.ai.batch_size;
  $("#set-ai-temp").value = Number(s.ai.temperature).toFixed(1);

  $("#set-min-imp").value = s.filtering.min_importance;
  $("#set-min-cred").value = s.filtering.min_credibility;
  $("#set-watch-imp").value = s.filtering.watchlist_min_importance;
  $("#set-cve-cooldown").value = s.filtering.cve_cooldown_days;
  $("#set-poll-interval").value = s.app.poll_interval_minutes;
  $("#set-always-kev").checked = Boolean(s.filtering.always_notify_cisa_kev);

  $("#set-tg-mode").value = s.telegram.mode;
  $("#set-tg-preview").checked = Boolean(s.telegram.disable_web_page_preview);
  $("#tg-status-desc").textContent = s.secrets_status.telegram
    ? "Telegram credentials configured in .env."
    : "Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID in .env.";

  renderTags();
}

function renderTags() {
  const f = state.settings.filtering;
  $("#watchlist-tags").innerHTML = f.watchlist
    .map(
      (tag, idx) =>
        `<span class="tag-pill watch">${esc(tag)} <button class="tag-remove" data-kind="watchlist" data-idx="${idx}">×</button></span>`
    )
    .join("");
  $("#exclude-tags").innerHTML = f.exclude_keywords
    .map(
      (tag, idx) =>
        `<span class="tag-pill">${esc(tag)} <button class="tag-remove" data-kind="exclude" data-idx="${idx}">×</button></span>`
    )
    .join("");

  $$(".tag-remove").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx);
      if (btn.dataset.kind === "watchlist") f.watchlist.splice(idx, 1);
      else f.exclude_keywords.splice(idx, 1);
      renderTags();
    });
  });
}

$$("#provider-segmented .seg-btn").forEach((b) => {
  b.addEventListener("click", () => {
    if (!state.settings) return;
    state.settings.ai.provider = b.dataset.provider;
    renderSettings();
  });
});

function addTag(kind) {
  const input = kind === "watchlist" ? $("#input-add-watchlist") : $("#input-add-exclude");
  const val = input.value.trim();
  if (!val || !state.settings) return;
  const arr = kind === "watchlist" ? state.settings.filtering.watchlist : state.settings.filtering.exclude_keywords;
  if (!arr.includes(val)) arr.push(val);
  input.value = "";
  renderTags();
}

$("#btn-add-watchlist").addEventListener("click", () => addTag("watchlist"));
$("#btn-add-exclude").addEventListener("click", () => addTag("exclude"));
$("#input-add-watchlist").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addTag("watchlist"); } });
$("#input-add-exclude").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addTag("exclude"); } });

$("#btn-save-settings").addEventListener("click", async () => {
  if (!state.settings) return;
  const s = state.settings;
  const payload = {
    poll_interval_minutes: Number($("#set-poll-interval").value),
    ai: {
      ...s.ai,
      model: $("#set-ai-model").value.trim(),
      base_url: s.ai.provider === "openai_compatible" ? $("#set-ai-base-url").value.trim() || null : null,
      batch_size: Number($("#set-ai-batch").value),
      temperature: Number($("#set-ai-temp").value),
    },
    filtering: {
      ...s.filtering,
      min_importance: Number($("#set-min-imp").value),
      min_credibility: Number($("#set-min-cred").value),
      watchlist_min_importance: Number($("#set-watch-imp").value),
      cve_cooldown_days: Number($("#set-cve-cooldown").value),
      always_notify_cisa_kev: $("#set-always-kev").checked,
    },
    telegram: {
      ...s.telegram,
      mode: $("#set-tg-mode").value,
      disable_web_page_preview: $("#set-tg-preview").checked,
    },
  };
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
    showToast("Settings saved to config.yaml.");
    await loadOverview();
  } catch (err) {
    showToast(`Save failed: ${err.message}`, true);
  }
});

$("#btn-test-ai").addEventListener("click", async () => {
  const btn = $("#btn-test-ai");
  btn.disabled = true;
  btn.textContent = "Testing...";
  try {
    const r = await api("/api/test-ai", { method: "POST" });
    showToast(`AI OK: ${r.provider}/${r.model}`);
  } catch (err) {
    showToast(`AI test failed: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Test AI Connection";
  }
});

$("#btn-test-telegram").addEventListener("click", async () => {
  const btn = $("#btn-test-telegram");
  btn.disabled = true;
  try {
    await api("/api/test-telegram", { method: "POST" });
    showToast("Test message sent to Telegram.");
  } catch (err) {
    showToast(`Telegram test failed: ${err.message}`, true);
  } finally {
    btn.disabled = false;
  }
});

/* --- View 3: Sources & Runs --- */
async function loadSourcesAndRuns() {
  try {
    const [srcRes, runRes] = await Promise.all([api("/api/sources"), api("/api/runs?limit=25")]);
    state.sources = srcRes.sources;
    state.counts24h = srcRes.counts_24h || {};
    state.runs = runRes.runs || [];
    renderSourcesTable();
    renderRunsTable();
  } catch (err) {
    showToast(`Failed to load sources: ${err.message}`, true);
  }
}

async function saveSources() {
  try {
    await api("/api/sources", { method: "PUT", body: JSON.stringify(state.sources) });
    showToast("Sources saved to config.yaml.");
    await loadOverview();
    renderSourcesTable();
  } catch (err) {
    showToast(`Failed to update sources: ${err.message}`, true);
  }
}

function renderSourcesTable() {
  const s = state.sources;
  if (!s) return;
  const rows = [
    { kind: "cisa_kev", name: "CISA KEV Catalog", desc: `Official JSON · lookback ${s.cisa_kev.lookback_days}d`, tier: 1, count: state.counts24h["CISA KEV"] || 0, enabled: s.cisa_kev.enabled },
    { kind: "nvd", name: "NVD CVE API v2.0", desc: `NIST REST API · min CVSS ${s.nvd.min_cvss}`, tier: 1, count: state.counts24h["NVD"] || 0, enabled: s.nvd.enabled },
    { kind: "ghsa", name: "GitHub Advisories", desc: `GHSA Reviewed · ${(s.ghsa.severities || []).join(", ")}`, tier: 1, count: state.counts24h["GitHub Advisories"] || 0, enabled: s.ghsa.enabled },
    ...s.rss.map((r, idx) => ({
      kind: "rss",
      idx,
      name: r.name,
      desc: r.url,
      tier: r.credibility_tier,
      count: state.counts24h[r.name] || 0,
      enabled: r.enabled,
    })),
  ];

  $("#sources-summary").textContent = `3 Official APIs · ${s.rss.length} RSS Feeds`;
  $("#sources-tbody").innerHTML = rows
    .map(
      (r) => `
      <tr>
        <td class="primary">${esc(r.name)}</td>
        <td class="mono small">${esc(r.desc)}</td>
        <td class="mono" style="color:${r.tier === 1 ? "var(--accent-text)" : "var(--text-muted)"}">Tier ${r.tier}</td>
        <td class="mono num">${r.count}</td>
        <td class="right">
          <div class="actions-cell">
            ${r.kind === "rss" ? `<button class="btn-danger-subtle" data-del-rss="${r.idx}" title="Remove feed">Remove</button>` : ""}
            <label class="toggle-label">
              <input type="checkbox" class="toggle-input src-toggle" data-kind="${r.kind}" data-idx="${r.idx ?? ""}" ${r.enabled ? "checked" : ""} />
              <span class="toggle-track"></span>
            </label>
          </div>
        </td>
      </tr>
    `
    )
    .join("");

  $$(".src-toggle").forEach((cb) => {
    cb.addEventListener("change", () => {
      const k = cb.dataset.kind;
      if (k === "rss") state.sources.rss[Number(cb.dataset.idx)].enabled = cb.checked;
      else state.sources[k].enabled = cb.checked;
      saveSources();
    });
  });

  $$("[data-del-rss]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.sources.rss.splice(Number(btn.dataset.delRss), 1);
      saveSources();
    });
  });
}

function renderRunsTable() {
  const tbody = $("#runs-tbody");
  if (!state.runs.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:24px">No poll runs recorded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.runs
    .map((r) => {
      const ts = (r.started_at || "").slice(0, 19).replace("T", " ") + " UTC";
      const errCount = (r.errors || []).length;
      const statusHtml = errCount
        ? `<span class="mono" style="color:var(--amber)">⚠ ${errCount} error(s)</span>`
        : `<span class="mono text-emerald">✓ Success</span>`;
      return `
        <tr>
          <td class="mono primary">${esc(ts)}</td>
          <td class="mono" style="color:var(--accent-text)">${esc(r.provider)} / ${esc(r.model)}</td>
          <td class="mono">${r.fetched_count} fetched · ${r.new_count} new · ${r.notified_count} notified · ${r.filtered_count} filtered</td>
          <td class="right">${statusHtml}</td>
        </tr>
      `;
    })
    .join("");
}

$("#btn-toggle-add-rss").addEventListener("click", () => $("#add-rss-form").classList.toggle("hidden"));
$("#btn-cancel-rss").addEventListener("click", () => $("#add-rss-form").classList.add("hidden"));
$("#add-rss-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.sources) return;
  state.sources.rss.push({
    name: $("#rss-name").value.trim(),
    url: $("#rss-url").value.trim(),
    credibility_tier: Number($("#rss-tier").value),
    enabled: true,
  });
  $("#rss-name").value = "";
  $("#rss-url").value = "";
  $("#add-rss-form").classList.add("hidden");
  await saveSources();
});

/* --- Init --- */
syncThemeIcon();
loadFeed();
pollStatusTick();
