const state = {
  jobId: null,
  pollTimer: null,
  report: null,
  warnings: [],
  filtered: [],
  visibleLimit: 50,
  lastFocused: null,
};

const el = (id) => document.getElementById(id);

function make(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function safeHref(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "";
  } catch {
    return "";
  }
}

function categoryLabel(cat) {
  return (
    {
      secrets: "Secrets",
      patterns: "Code patterns",
      hygiene: "Repo hygiene",
      dependencies: "Dependencies",
    }[cat] || cat
  );
}

function scoreClass(score) {
  if (score >= 85) return "score-good";
  if (score >= 60) return "score-warn";
  return "score-bad";
}

function showError(title, message) {
  el("error-title").textContent = title;
  el("error-message").textContent = message;
  el("error-banner").hidden = false;
}

function hideError() {
  el("error-banner").hidden = true;
}

function setTokenError(msg) {
  const node = el("token-error");
  if (!msg) {
    node.hidden = true;
    node.textContent = "";
    el("token-input").removeAttribute("aria-invalid");
  } else {
    node.hidden = false;
    node.textContent = msg;
    el("token-input").setAttribute("aria-invalid", "true");
  }
}

function setScanningUI(active) {
  el("btn-start").disabled = active;
  el("btn-demo").disabled = active;
  el("progress-panel").hidden = !active;
  if (active) {
    el("setup-panel").hidden = true;
    el("results-panel").hidden = true;
    el("warnings-panel").hidden = true;
    el("btn-new-scan").hidden = true;
  }
}

function stopPolling() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

function renderWarnings(warnings) {
  const panel = el("warnings-panel");
  const list = el("warnings-list");
  list.replaceChildren();
  if (!warnings || warnings.length === 0) {
    panel.hidden = true;
    return;
  }
  for (const w of warnings) {
    list.append(make("li", { text: w }));
  }
  panel.hidden = false;
}

function renderReposTable(repos) {
  const tbody = el("repos-tbody");
  tbody.replaceChildren();
  el("repos-count").textContent = `${repos.length} ${repos.length === 1 ? "repository" : "repositories"}`;

  if (repos.length === 0) {
    tbody.append(
      make("tr", {}, [
        make("td", { colspan: "9", class: "empty-state", text: "No repositories matched your scan scope." }),
      ])
    );
    return;
  }

  for (const r of repos) {
    const counts = r.counts || {};
    const lowInfo = (counts.low || 0) + (counts.info || 0);
    const repoHref = safeHref(r.url);
    const nameNode = repoHref
      ? make("a", {
          class: "repo-name",
          href: repoHref,
          target: "_blank",
          rel: "noopener noreferrer",
          title: r.full_name,
          text: r.full_name,
        })
      : make("span", { class: "repo-name", title: r.full_name, text: r.full_name });

    const subText = r.note ? `${r.language} · ${r.note}` : `${r.language} · branch ${r.default_branch}`;

    const actionBtn =
      counts.total > 0
        ? make("button", {
            type: "button",
            class: "btn btn-secondary btn-sm",
            text: `View ${counts.total}`,
            onclick: () => {
              el("filter-repo").value = r.full_name;
              applyFilters();
              el("findings-heading").scrollIntoView({ behavior: "smooth", block: "start" });
            },
          })
        : r.status === "scanned"
          ? make("span", { class: "pill pill-pass", text: "Clean" })
          : make("span", { class: "pill pill-neutral", text: r.status });

    tbody.append(
      make("tr", {}, [
        make("td", { class: "repo-cell" }, [nameNode, make("span", { class: "repo-sub", text: subText })]),
        make("td", {}, [make("span", { class: `pill pill-${r.visibility}`, text: r.visibility })]),
        make("td", { class: `num ${scoreClass(r.score)}` }, [make("strong", { text: r.score })]),
        make("td", { class: "num", text: counts.critical || 0 }),
        make("td", { class: "num", text: counts.high || 0 }),
        make("td", { class: "num", text: counts.medium || 0 }),
        make("td", { class: "num", text: lowInfo }),
        make("td", { class: "num", text: r.files_scanned || 0 }),
        make("td", {}, [actionBtn]),
      ])
    );
  }
}

function populateRepoFilter(repos) {
  const sel = el("filter-repo");
  sel.replaceChildren(make("option", { value: "all", text: "All repositories" }));
  for (const r of repos) {
    sel.append(make("option", { value: r.full_name, text: r.full_name }));
  }
}

function openDrawer(finding, triggerEl) {
  state.lastFocused = triggerEl || document.activeElement;
  const badges = el("drawer-badges");
  badges.replaceChildren(
    make("span", { class: `pill pill-${finding.severity}`, text: finding.severity }),
    make("span", { class: "pill pill-neutral", text: categoryLabel(finding.category) })
  );
  el("drawer-title").textContent = finding.title;
  el("d-repo").textContent = finding.repo;
  el("d-visibility").textContent = finding.visibility;
  el("d-rule").textContent = finding.rule_id;
  el("d-category").textContent = categoryLabel(finding.category);
  el("d-location").textContent = finding.line ? `${finding.file}:${finding.line}` : finding.file;
  el("d-snippet").textContent = finding.snippet || "(no snippet available)";
  el("d-rec").textContent = finding.recommendation;

  const link = el("d-link");
  const href = safeHref(finding.url);
  if (href) {
    link.href = href;
    link.hidden = false;
  } else {
    link.hidden = true;
  }

  el("detail-drawer").hidden = false;
  el("btn-drawer-close").focus();
}

function closeDrawer() {
  el("detail-drawer").hidden = true;
  if (state.lastFocused && typeof state.lastFocused.focus === "function") {
    state.lastFocused.focus();
  }
}

function renderFindingsList() {
  const list = el("findings-list");
  const empty = el("findings-empty");
  const moreWrap = el("findings-more-wrap");
  list.replaceChildren();

  const total = state.filtered.length;
  const allTotal = state.report ? state.report.findings.length : 0;
  el("findings-count").textContent =
    total === allTotal ? `${total} ${total === 1 ? "finding" : "findings"}` : `Showing ${total} of ${allTotal} findings`;

  if (total === 0) {
    empty.hidden = false;
    el("findings-empty-text").textContent =
      allTotal === 0 ? "No security findings were reported in this scan." : "No findings match the current filters.";
    el("btn-empty-clear").hidden = allTotal === 0;
    moreWrap.hidden = true;
    return;
  }

  empty.hidden = true;
  const slice = state.filtered.slice(0, state.visibleLimit);
  for (const f of slice) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    const row = make(
      "button",
      {
        type: "button",
        class: `finding-row sev-${f.severity}`,
        onclick: (ev) => openDrawer(f, ev.currentTarget),
      },
      [
        make("div", {}, [make("span", { class: `pill pill-${f.severity}`, text: f.severity })]),
        make("div", { class: "finding-main" }, [
          make("span", { class: "finding-title", text: f.title }),
          make("div", { class: "finding-meta" }, [
            make("span", { text: f.repo }),
            make("span", { class: "pill pill-neutral", text: categoryLabel(f.category) }),
            make("span", { class: "finding-file mono", title: loc, text: loc }),
          ]),
          f.snippet ? make("pre", { class: "finding-snippet mono", text: f.snippet }) : null,
        ]),
        make("span", { class: "btn btn-secondary btn-sm", text: "Details" }),
      ]
    );
    list.append(row);
  }

  const remaining = total - slice.length;
  if (remaining > 0) {
    moreWrap.hidden = false;
    el("btn-load-more").textContent = `Show ${Math.min(50, remaining)} more (${remaining} remaining)`;
  } else {
    moreWrap.hidden = true;
  }
}

function applyFilters() {
  if (!state.report) return;
  const q = el("filter-search").value.trim().toLowerCase();
  const sev = el("filter-severity").value;
  const cat = el("filter-category").value;
  const repo = el("filter-repo").value;

  const hasFilter = Boolean(q) || sev !== "all" || cat !== "all" || repo !== "all";
  el("btn-clear-filters").hidden = !hasFilter;

  state.filtered = state.report.findings.filter((f) => {
    if (sev !== "all" && f.severity !== sev) return false;
    if (cat !== "all" && f.category !== cat) return false;
    if (repo !== "all" && f.repo !== repo) return false;
    if (q) {
      const hay = `${f.title} ${f.repo} ${f.file} ${f.rule_id} ${f.snippet}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  state.visibleLimit = 50;
  renderFindingsList();
}

function clearFilters() {
  el("filter-search").value = "";
  el("filter-severity").value = "all";
  el("filter-category").value = "all";
  el("filter-repo").value = "all";
  applyFilters();
}

function renderReport(report, warnings = []) {
  state.report = report;
  state.warnings = warnings;
  stopPolling();
  setScanningUI(false);

  el("setup-panel").hidden = true;
  el("results-panel").hidden = false;
  el("btn-new-scan").hidden = false;
  el("demo-banner").hidden = !report.is_demo;

  const summary = report.summary || { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  const urgent = (summary.critical || 0) + (summary.high || 0);
  const avg = report.average_score ?? 100;
  const publicCount = report.repos.filter((r) => r.visibility === "public").length;
  const privateCount = report.repos.length - publicCount;
  const totalFiles = report.repos.reduce((acc, r) => acc + (r.files_scanned || 0), 0);

  el("report-meta").textContent = `Account: ${report.account} · Generated ${new Date(report.generated_at).toLocaleString()}`;

  const kpiScore = el("kpi-score");
  kpiScore.textContent = avg;
  kpiScore.className = `kpi-value ${scoreClass(avg)}`;
  el("kpi-score-note").textContent = avg >= 85 ? "Strong baseline" : avg >= 60 ? "Needs attention" : "Urgent remediation needed";

  const kpiUrgent = el("kpi-urgent");
  kpiUrgent.textContent = urgent;
  kpiUrgent.className = `kpi-value ${urgent > 0 ? "score-bad" : "score-good"}`;
  el("kpi-urgent-note").textContent = `${summary.critical || 0} critical · ${summary.high || 0} high`;

  el("kpi-repos").textContent = report.repos.length;
  el("kpi-repos-note").textContent = `${publicCount} public · ${privateCount} private`;

  el("kpi-total").textContent = summary.total || 0;
  el("kpi-total-note").textContent = `${totalFiles} files inspected`;

  el("clean-banner").hidden = (summary.total || 0) > 0 || report.repos.length === 0;

  renderWarnings(warnings);
  renderReposTable(report.repos);
  populateRepoFilter(report.repos);
  clearFilters();
}

function updateProgressView(snap) {
  el("progress-phase").textContent = snap.phase || "Scanning…";
  el("progress-detail").textContent = snap.current_repo
    ? `Inspecting ${snap.current_repo}`
    : snap.account
      ? `Signed in as ${snap.account}`
      : "Preparing repository list";

  const pct = snap.total_repos > 0 ? Math.max(4, Math.round((snap.completed_repos / snap.total_repos) * 100)) : 8;
  el("progress-bar").style.width = `${pct}%`;
  el("progress-bar-wrap").setAttribute("aria-valuenow", String(pct));
  el("prog-repos").textContent = `${snap.completed_repos || 0} / ${snap.total_repos || 0}`;
  el("prog-findings").textContent = snap.findings_count || 0;

  const ls = snap.live_summary || {};
  el("prog-crit").textContent = ls.critical || 0;
  el("prog-high").textContent = ls.high || 0;
  el("prog-med").textContent = ls.medium || 0;

  const rateBadge = el("rate-badge");
  if (typeof snap.rate_remaining === "number") {
    rateBadge.hidden = false;
    rateBadge.textContent = `GitHub quota: ${snap.rate_remaining}`;
  } else {
    rateBadge.hidden = true;
  }
}

async function pollJob(jobId) {
  try {
    const res = await fetch(`/api/scan/status?job_id=${encodeURIComponent(jobId)}`);
    if (!res.ok) throw new Error("Unable to check scan status.");
    const snap = await res.json();
    updateProgressView(snap);

    if (snap.status === "completed" || snap.status === "cancelled") {
      const rres = await fetch(`/api/scan/result?job_id=${encodeURIComponent(jobId)}`);
      if (!rres.ok) {
        if (snap.status === "cancelled") {
          stopPolling();
          setScanningUI(false);
          el("setup-panel").hidden = false;
          showError("Scan cancelled", "The scan was stopped before any repositories finished.");
          return;
        }
        throw new Error("Unable to load scan results.");
      }
      const data = await rres.json();
      renderReport(data.result, data.warnings || []);
      if (snap.status === "cancelled") {
        showError("Scan cancelled", "Showing partial results gathered before cancellation.");
      }
      return;
    }

    if (snap.status === "failed") {
      stopPolling();
      setScanningUI(false);
      el("setup-panel").hidden = false;
      showError("Scan failed", snap.error || "GitHub scan failed. Please check your token and try again.");
      return;
    }

    state.pollTimer = setTimeout(() => pollJob(jobId), 750);
  } catch {
    stopPolling();
    setScanningUI(false);
    el("setup-panel").hidden = false;
    showError("Connection lost", "Could not reach the local scanner server. Confirm server.py is still running and try again.");
  }
}

async function startScan(ev) {
  ev.preventDefault();
  hideError();
  setTokenError("");

  const token = el("token-input").value.trim();
  if (token.length < 12) {
    setTokenError("Enter a valid GitHub Personal Access Token (at least 12 characters).");
    el("token-input").focus();
    return;
  }

  const checks = {
    secrets: el("chk-secrets").checked,
    patterns: el("chk-patterns").checked,
    hygiene: el("chk-hygiene").checked,
    dependencies: el("chk-deps").checked,
  };
  if (!Object.values(checks).some(Boolean)) {
    showError("No checks selected", "Select at least one security check category before starting.");
    return;
  }

  const payload = {
    token,
    checks,
    include_private: el("chk-private").checked,
    include_forks: el("chk-forks").checked,
    include_archived: el("chk-archived").checked,
    repo_filter: el("repo-filter").value.trim(),
    max_repos: Number(el("max-repos").value) || 50,
    max_files_per_repo: Number(el("max-files").value) || 80,
  };

  setScanningUI(true);
  updateProgressView({ phase: "Authenticating with GitHub…", completed_repos: 0, total_repos: 0, findings_count: 0 });

  try {
    const res = await fetch("/api/scan/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.job_id) {
      throw new Error(data.error || "Could not start the scan.");
    }
    // Clear token input right after handoff so it isn't left sitting in the DOM
    el("token-input").value = "";
    state.jobId = data.job_id;
    pollJob(data.job_id);
  } catch (err) {
    setScanningUI(false);
    el("setup-panel").hidden = false;
    showError("Could not start scan", err.message || "Check that the local server is running.");
  }
}

async function loadDemo() {
  hideError();
  setTokenError("");
  try {
    const res = await fetch("/api/demo", { method: "POST" });
    if (!res.ok) throw new Error("Failed to load sample report.");
    const data = await res.json();
    renderReport(data.result, data.warnings || []);
  } catch {
    showError("Could not load sample report", "Make sure server.py is running locally.");
  }
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function csvCell(val) {
  let s = String(val ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replaceAll('"', '""')}"`;
}

function exportJson() {
  if (!state.report) return;
  downloadFile(
    "repo-security-report.json",
    JSON.stringify(state.report, null, 2),
    "application/json"
  );
}

function exportCsv() {
  if (!state.report) return;
  const cols = ["severity", "category", "rule_id", "repo", "visibility", "file", "line", "title", "snippet", "recommendation", "url"];
  const lines = [cols.join(",")];
  for (const f of state.report.findings) {
    lines.push(cols.map((c) => csvCell(f[c])).join(","));
  }
  downloadFile("repo-security-report.csv", lines.join("\n"), "text/csv;charset=utf-8");
}

function showSetup() {
  stopPolling();
  hideError();
  el("results-panel").hidden = true;
  el("warnings-panel").hidden = true;
  el("progress-panel").hidden = true;
  el("btn-new-scan").hidden = true;
  el("setup-panel").hidden = false;
  el("token-input").focus();
}

function bindEvents() {
  el("scan-form").addEventListener("submit", startScan);
  el("btn-demo").addEventListener("click", loadDemo);
  el("btn-demo-connect").addEventListener("click", showSetup);
  el("btn-new-scan").addEventListener("click", showSetup);
  el("btn-error-retry").addEventListener("click", hideError);

  el("btn-toggle-token").addEventListener("click", () => {
    const input = el("token-input");
    const isHidden = input.type === "password";
    input.type = isHidden ? "text" : "password";
    el("btn-toggle-token").textContent = isHidden ? "Hide" : "Show";
    el("btn-toggle-token").setAttribute("aria-label", isHidden ? "Hide token" : "Show token");
  });

  el("btn-cancel").addEventListener("click", async () => {
    if (!state.jobId) return;
    el("btn-cancel").disabled = true;
    await fetch("/api/scan/cancel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ job_id: state.jobId }),
    }).catch(() => {});
  });

  el("filter-search").addEventListener("input", applyFilters);
  el("filter-severity").addEventListener("change", applyFilters);
  el("filter-category").addEventListener("change", applyFilters);
  el("filter-repo").addEventListener("change", applyFilters);
  el("btn-clear-filters").addEventListener("click", clearFilters);
  el("btn-empty-clear").addEventListener("click", clearFilters);
  el("btn-load-more").addEventListener("click", () => {
    state.visibleLimit += 50;
    renderFindingsList();
  });

  el("btn-export-json").addEventListener("click", exportJson);
  el("btn-export-csv").addEventListener("click", exportCsv);

  el("btn-drawer-close").addEventListener("click", closeDrawer);
  el("drawer-backdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !el("detail-drawer").hidden) {
      closeDrawer();
    }
  });
}

bindEvents();
