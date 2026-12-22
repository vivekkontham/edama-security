(() => {
  "use strict";

  const state = {
    user: null,
    authStatus: null,
    projects: [],
    reportsSummary: [],
    jobs: [],
    vulns: { total: 0, items: [], status_counts: {}, severity_counts: {} },
    riskAssessments: [],
    activeDossier: null,
    threatIntel: { meta: {}, stats: {}, app_matches: [], entries: [] },
    activeReport: null,
    activeProjectDetail: null,
    selectedProjectFilter: "ALL",
    selectedScanLogId: null,
    pollTimer: null,
    overviewRefreshTimer: null,
    graphState: {
      zoom: 1,
      panX: 0,
      panY: 0,
      highlightedNodeIds: new Set(),
      selectedNodeId: null,
      domainFilter: "ALL",
      crossOnly: false,
    },
  };

  const SEV_COLORS = {
    CRITICAL: "#ef4444",
    HIGH: "#f97316",
    MEDIUM: "#eab308",
    LOW: "#3b82f6",
    INFO: "#64748b",
    UNKNOWN: "#64748b",
    PASS: "#10b981",
    MINIMAL: "#10b981",
  };

  const NODE_TYPE_COLORS = {
    project: "#38bdf8",
    domain: "#818cf8",
    asset: "#14b8a6",
    weakness: "#f472b6",
    finding: "#f97316",
  };

  const VIEW_META = {
    dashboard: ["Security Command Center", "Real-time multi-domain risk posture across your applications"],
    projects: ["Projects & Assets", "Encrypted asset profiles across Git, Container, and Web targets"],
    vulnerabilities: ["Vulnerabilities Explorer", "Cross-project findings registry, CVEs, secrets & triage workflow"],
    risks: ["Risk Register & Governance Dossier", "NIST SP 800-30, ISO/IEC 27001, STRIDE & MITRE per-page risk dossier ready for Risk Team review"],
    "threat-intel": ["Zero-Day Threat Intel", "Live internet zero-days (CISA KEV, NVD, OSV, EPSS) mapped to your scan results"],
    reports: ["Security Graph & Reports", "Interactive attack chain correlation, threat score & compliance reports"],
    launch: ["Launch Security Scan", "Dispatch concurrent containerized SAST, SCA, IaC, Container & DAST agents"],
    schedules: ["Recurring Schedules", "Persistent background cron pipelines"],
    logs: ["Logs & Audit Trail", "Security scanner terminal logs & encrypted application audit events"],
    access: ["Team, RBAC & Settings", "User onboarding, role permissions, AES-256-GCM vault & local Ollama LLM"],
  };

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(iso) {
    if (!iso) return "N/A";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  }

  function threatColor(score) {
    if (score >= 80) return SEV_COLORS.CRITICAL;
    if (score >= 55) return SEV_COLORS.HIGH;
    if (score >= 30) return SEV_COLORS.MEDIUM;
    if (score >= 10) return SEV_COLORS.LOW;
    return SEV_COLORS.MINIMAL;
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  function renderMarkdownSafe(mdText) {
    const raw = String(mdText || "");
    const lines = raw.split(/\r?\n/);
    let html = "";
    let inUl = false;
    let inOl = false;
    let inCode = false;

    const closeLists = () => {
      if (inUl) {
        html += "</ul>";
        inUl = false;
      }
      if (inOl) {
        html += "</ol>";
        inOl = false;
      }
    };

    const inlineFmt = (s) =>
      esc(s)
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

    lines.forEach((line) => {
      if (line.trim().startsWith("```")) {
        closeLists();
        if (!inCode) {
          html += '<pre class="snippet">';
          inCode = true;
        } else {
          html += "</pre>";
          inCode = false;
        }
        return;
      }
      if (inCode) {
        html += esc(line) + "\n";
        return;
      }
      const trimmed = line.trim();
      if (!trimmed) {
        closeLists();
        return;
      }
      const hMatch = trimmed.match(/^(#{1,4})\s+(.*)$/);
      if (hMatch) {
        closeLists();
        const lvl = Math.min(4, hMatch[1].length);
        html += `<h${lvl}>${inlineFmt(hMatch[2])}</h${lvl}>`;
        return;
      }
      if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        if (inOl) {
          html += "</ol>";
          inOl = false;
        }
        if (!inUl) {
          html += "<ul>";
          inUl = true;
        }
        html += `<li>${inlineFmt(trimmed.slice(2))}</li>`;
        return;
      }
      const olMatch = trimmed.match(/^\d+\.\s+(.*)$/);
      if (olMatch) {
        if (inUl) {
          html += "</ul>";
          inUl = false;
        }
        if (!inOl) {
          html += "<ol>";
          inOl = true;
        }
        html += `<li>${inlineFmt(olMatch[1])}</li>`;
        return;
      }
      closeLists();
      html += `<p style="margin:6px 0;">${inlineFmt(trimmed)}</p>`;
    });
    closeLists();
    if (inCode) html += "</pre>";
    return html || `<p>${esc(raw)}</p>`;
  }

  function hasPerm(perm) {
    if (!state.user) return false;
    const perms = state.user.permissions || [];
    return perms.includes("*") || perms.includes(perm);
  }

  function applyRbacToDom() {
    document.querySelectorAll("[data-perm]").forEach((el) => {
      const p = el.dataset.perm;
      el.classList.toggle("hidden", !hasPerm(p));
    });
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    const res = await fetch(url, { ...options, headers, credentials: "same-origin" });
    if (res.status === 401 && !url.startsWith("/auth/")) {
      clearSession();
      await initAuthGate();
      throw new Error("Session expired. Please sign in again.");
    }
    return res;
  }

  function saveSession(authData) {

    state.user = authData.user;
  }

  function clearSession() {
    resetPriority();
    state.user = null;
    document.dispatchEvent(new Event("edama:logout"));
    localStorage.removeItem("sentinelmesh_token");
  }

  // ---------- Auth & Onboarding Flow ----------
  async function initAuthGate() {
    const gate = document.getElementById("auth-gate");
    const shell = document.getElementById("app-shell");
    const setupPanel = document.getElementById("auth-setup-panel");
    const loginRegPanel = document.getElementById("auth-login-register-panel");

    try {
      const stRes = await fetch("/auth/status");
      state.authStatus = await stRes.json();
    } catch {
      state.authStatus = { initialized: true, allow_self_signup: true };
    }

    localStorage.removeItem("sentinelmesh_token");
    {
      try {
        const meRes = await apiFetch("/auth/me");
        if (meRes.ok) {
          state.user = await meRes.json();
          enterAppShell();
          return;
        }
      } catch {
        // fall through to auth gate
      }
      clearSession();
    }

    shell.classList.add("hidden");
    gate.classList.remove("hidden");

    if (!state.authStatus.initialized) {
      setupPanel.classList.remove("hidden");
      loginRegPanel.classList.add("hidden");
    } else {
      setupPanel.classList.add("hidden");
      loginRegPanel.classList.remove("hidden");
      const sub = document.getElementById("register-subtitle");
      if (!state.authStatus.allow_self_signup) {
        sub.textContent = "Self-signup is restricted. Enter an administrator-issued invite token below.";
      }
    }
  }

  document.querySelectorAll(".auth-mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".auth-mode-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const mode = btn.dataset.authMode;
      document.getElementById("login-form").classList.toggle("hidden", mode !== "login");
      document.getElementById("register-form").classList.toggle("hidden", mode !== "register");
    });
  });

  document.getElementById("setup-admin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("setup-feedback");
    fb.innerHTML = "";
    const consentOk = document.getElementById("setup-consent").checked;
    if (!consentOk) {
      fb.innerHTML = '<div class="alert alert-error">Please accept the Privacy Policy and Terms &amp; Conditions.</div>';
      return;
    }
    const analyticsOk = document.getElementById("setup-analytics-consent").checked;
    try {
      const res = await fetch("/auth/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          full_name: document.getElementById("setup-fullname").value.trim(),
          username: document.getElementById("setup-username").value.trim(),
          email: document.getElementById("setup-email").value.trim(),
          password: document.getElementById("setup-password").value,
          consent_accepted: true,
          analytics_consent: analyticsOk,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Setup failed.");
      localStorage.setItem("sentinelmesh_cookie_choice", analyticsOk ? "all" : "essential");
      saveSession(data);
      showToast("Administrator account initialized!", "success");
      enterAppShell();
    } catch (err) {
      fb.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("login-feedback");
    fb.innerHTML = "";
    try {
      const res = await fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value,
          otp: document.getElementById("login-otp").value.trim(),
        }),
      });
      const data = await res.json();
      document.getElementById("login-otp").value = "";
      if (!res.ok) throw new Error(data.detail || "Invalid credentials.");
      saveSession(data);
      showToast(`Signed in as ${data.user.username}`, "success");
      enterAppShell();
    } catch (err) {
      fb.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  });

  document.getElementById("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("register-feedback");
    fb.innerHTML = "";
    const consentOk = document.getElementById("reg-consent").checked;
    if (!consentOk) {
      fb.innerHTML = '<div class="alert alert-error">Please accept the Privacy Policy and Terms &amp; Conditions.</div>';
      return;
    }
    const analyticsOk = document.getElementById("reg-analytics-consent").checked;
    const invite = document.getElementById("reg-invite-token").value.trim();
    try {
      const res = await fetch("/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          full_name: document.getElementById("reg-fullname").value.trim(),
          username: document.getElementById("reg-username").value.trim(),
          email: document.getElementById("reg-email").value.trim(),
          password: document.getElementById("reg-password").value,
          invite_token: invite || null,
          consent_accepted: true,
          analytics_consent: analyticsOk,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Onboarding failed.");
      localStorage.setItem("sentinelmesh_cookie_choice", analyticsOk ? "all" : "essential");
      saveSession(data);
      showToast(`Onboarded as ${data.user.role}!`, "success");
      enterAppShell();
    } catch (err) {
      fb.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    clearSession();
    showToast("Signed out.", "info");
    initAuthGate();
  });

  function enterAppShell() {
    document.getElementById("auth-gate").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");

    const u = state.user;
    document.getElementById("user-display-name").textContent = u.full_name || u.username;
    document.getElementById("user-role-badge").textContent = u.role;
    document.dispatchEvent(new CustomEvent("edama:user", {detail: {role:u.role}}));
    document.getElementById("user-avatar-initials").textContent = (u.full_name || u.username || "U")
      .slice(0, 2)
      .toUpperCase();

    const banner = document.getElementById("onboarding-banner");
    if (!u.onboarding_completed) {
      banner.classList.remove("hidden");
      document.getElementById("onboard-user-name").textContent = u.full_name || u.username;
      document.getElementById("onboard-role").textContent = u.role;
    } else {
      banner.classList.add("hidden");
    }

    applyRbacToDom();
    checkHealth();
    checkLlmStatus();
    syncTargetToggles();

    const pathMatch = window.location.pathname.match(/^\/reports\/([a-zA-Z0-9._-]+)$/);
    if (pathMatch) {
      loadOverviewData();
      openReportInViewer(pathMatch[1]);
    } else {
      switchTab("dashboard");
    }
  }

  document.getElementById("complete-onboarding-btn").addEventListener("click", async () => {
    const res = await apiFetch("/auth/me/onboarding-complete", { method: "POST" });
    if (res.ok) {
      state.user = await res.json();
      document.getElementById("onboarding-banner").classList.add("hidden");
      showToast("Onboarding completed!", "success");
    }
  });

  // ---------- Navigation ----------
  function switchTab(tabName) {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${tabName}`);
    });
    document.getElementById("sidebar").classList.remove("open");

    const meta = VIEW_META[tabName] || ["Edama Security", ""];
    document.getElementById("topbar-title").textContent = meta[0];
    document.getElementById("topbar-subtitle").textContent = meta[1];

    if (tabName === "dashboard") {
      loadOverviewData();
    } else if (tabName === "projects") {
      closeProjectDetail();
      loadOverviewData();
    } else if (tabName === "vulnerabilities") {
      loadVulnerabilities();
    } else if (tabName === "risks") {
      loadRisksView();
    } else if (tabName === "threat-intel") {
      loadThreatIntelView();
    } else if (tabName === "launch") {
      populateLaunchProjectSelector();
    } else if (tabName === "reports") {
      loadReportsSummary();
    } else if (tabName === "schedules") {
      loadSchedules();
    } else if (tabName === "logs") {
      loadScanLogSummaries();
      loadAppLogs();
    } else if (tabName === "access") {
      loadAccessAndSettings();
    }
    trackAnalyticsEvent("view_opened", tabName);
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("topbar-launch-btn").addEventListener("click", () => switchTab("launch"));
  document.getElementById("llm-pill").addEventListener("click", () => switchTab("access"));
  document.getElementById("enc-pill").addEventListener("click", () => switchTab("access"));

  // ---------- Health & LLM Status ----------
  async function checkHealth() {
    const pill = document.getElementById("health-pill");
    try {
      const res = await fetch("/health");
      if (!res.ok) throw new Error("Unhealthy");
      pill.classList.remove("offline");
      pill.innerHTML = '<span class="dot"></span> API Online';
    } catch {
      pill.classList.add("offline");
      pill.innerHTML = '<span class="dot"></span> API Offline';
    }
  }

  async function checkLlmStatus() {
    const llmPill = document.getElementById("llm-pill");
    if (!llmPill || !state.user) return;
    try {
      const res = await apiFetch("/settings/llm");
      if (!res.ok) return;
      const cfg = await res.json();
      const stepEl = document.getElementById("onboard-step-llm");
      if (cfg.connected) {
        llmPill.className = "status-pill llm-pill connected";
        llmPill.innerHTML = `<span class="dot"></span> AI: ${esc(cfg.provider)} (${esc(cfg.model)})`;
        if (stepEl) {
          stepEl.classList.add("done");
          stepEl.textContent = `✓ Local ${cfg.provider} connected (${cfg.model})`;
        }
      } else if (cfg.enabled) {
        llmPill.className = "status-pill llm-pill disconnected";
        llmPill.innerHTML = `<span class="dot"></span> AI: Disconnected`;
      } else {
        llmPill.className = "status-pill llm-pill";
        llmPill.textContent = "AI: Disabled";
      }
    } catch {
      // ignore transient error
    }
  }

  async function downloadApiFile(url, filename, openInTab = false) {
    try {
      const res = await apiFetch(url);
      if (!res.ok) {
        let msg = "Download failed.";
        try {
          const err = await res.json();
          msg = err.detail || msg;
        } catch {
          // ignore
        }
        showToast(msg, "error");
        return;
      }
      const blob = await res.blob();
      const blobUrl = URL.createObjectURL(blob);
      if (openInTab) {
        window.open(blobUrl, "_blank");
      } else {
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
      }
    } catch (err) {
      showToast(err.message || "Download error.", "error");
    }
  }

  // ---------- DASHBOARD & PROJECTS DATA ----------

  const queue = document.getElementById("priority");
  const bodyRows = queue.querySelector("tbody");
  const notice = queue.querySelector("[role=status]");
  const previous = queue.querySelector("#queue-prev");
  const next = queue.querySelector("#queue-next");
  const query = queue.querySelector("input");
  const level = queue.querySelector("select");
  const ranks = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  let records = [], page = 0, field = "severity", direction = 1, generation = 0;
  let totalOpen = 0;
  function resetPriority() {
    generation++;
    records = [];
    page = totalOpen = 0;
    query.value = "";
    level.value = "ALL";
    bodyRows.replaceChildren();
    notice.textContent = "";
    previous.disabled = next.disabled = true;
  }
  function drawPriority() {
    const term = query.value.trim().toLowerCase();
    const rows = records.filter(row =>
      (level.value === "ALL" || row.severity === level.value.toUpperCase()) &&
      [row.title, row.rule_id, row.app_tag, row.assignee].some(v => String(v || "").toLowerCase().includes(term))
    );
    rows.sort((a,b) => direction * (field === "severity"
      ? ranks.indexOf(a.severity) - ranks.indexOf(b.severity)
      : String(a[field] || "").localeCompare(String(b[field] || ""))));
    page = Math.min(page, Math.max(0, Math.ceil(rows.length / 6) - 1));
    const start = page * 6;
    bodyRows.replaceChildren();
    for (const row of rows.slice(start, start + 6)) {
      const tr = bodyRows.insertRow();
      const severity = tr.insertCell();
      severity.dataset.level = row.severity;
      severity.textContent = row.severity === "INFO" ? "Informational" : String(row.severity).toLowerCase().replace(/^./, c => c.toUpperCase());
      tr.insertCell().textContent = row.title || row.rule_id || "Untitled";
      tr.insertCell().textContent = row.app_tag || "—";
      tr.insertCell().textContent = row.assignee || "Unassigned";
    }
    previous.disabled = !page;
    next.disabled = start + 6 >= rows.length;
    notice.textContent = (rows.length ? (start + 1) + "–" + Math.min(start+6, rows.length) + " of " + rows.length + " open"
      : records.length ? "No matches. Try clearing the filters." : "No open findings.") +
      (totalOpen > records.length ? " · Filters cover the first 500 of " + totalOpen + " by severity" : "");
  }
  async function loadPriority() {
    const id = ++generation;
    notice.textContent = "Loading findings…";
    previous.disabled = next.disabled = true;
    bodyRows.replaceChildren();
    records = [];
    try {
      const response = await apiFetch("/vulnerabilities?status=OPEN&limit=500");
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (id !== generation) return;
      records = data.items;
      totalOpen = data.total;
      drawPriority();
    } catch {
      if (id === generation) notice.textContent = "Findings unavailable. Refresh to retry.";
    }
  }
  queue.querySelector("#queue-refresh").onclick = loadPriority;
  previous.onclick = () => { page--; drawPriority(); };
  next.onclick = () => { page++; drawPriority(); };
  query.oninput = level.onchange = () => { page = 0; if (records.length) drawPriority(); };
  queue.querySelectorAll("th button").forEach(button => {
    button.onclick = () => {
      direction = field === button.dataset.field ? -direction : 1;
      field = button.dataset.field;
      queue.querySelectorAll("th button").forEach(other => {
        other.parentElement.removeAttribute("aria-sort");
        other.textContent = other.textContent.replace(/ [↑↓]$/, "");
      });
      button.parentElement.setAttribute("aria-sort", direction === 1 ? "ascending" : "descending");
      button.textContent += direction === 1 ? " ↑" : " ↓";
      page = 0;
      if (records.length) drawPriority();
    };
  });

  async function loadOverviewData() {
    if (!state.user) return;
    loadPriority();
    try {
      const [projRes, repRes, jobsRes, vulnRes, riskRes, intelRes] = await Promise.all([
        apiFetch("/projects"),
        apiFetch("/scans/reports/summary"),
        apiFetch("/scans/jobs"),
        apiFetch("/vulnerabilities?limit=500"),
        apiFetch("/risks/assessments"),
        apiFetch("/threat-intel"),
      ]);
      state.projects = projRes.ok ? await projRes.json() : [];
      state.reportsSummary = repRes.ok ? await repRes.json() : [];
      state.jobs = jobsRes.ok ? await jobsRes.json() : [];
      state.vulns = vulnRes.ok ? await vulnRes.json() : { total: 0, items: [], status_counts: {}, severity_counts: {} };
      state.riskAssessments = riskRes.ok ? await riskRes.json() : [];
      if (intelRes.ok) {
        state.threatIntel = await intelRes.json();
      }

      renderOverviewKPIs();
      renderDashboardAnalytics();
      populateProjectGlobalFilters();
      renderProjectsGrid();
      populateOverviewProjectFilter();
      populateOverviewBranchFilter();
      populateHomePdfSelectors();
      populateLaunchProjectSelector();
      renderOverviewJobsAndReports();

      const openCount = (state.vulns.status_counts && state.vulns.status_counts.OPEN) ?? state.vulns.total ?? 0;
      document.getElementById("nav-vuln-badge").textContent = openCount;
      const pendingRisks = state.riskAssessments.filter((r) => r.review_status === "PENDING_REVIEW" || r.risk_level === "CRITICAL").length;
      const riskBadge = document.getElementById("nav-risk-badge");
      if (riskBadge) riskBadge.textContent = pendingRisks;
      const intelMatches = (state.threatIntel.stats && state.threatIntel.stats.matched_advisories) || 0;
      const intelBadge = document.getElementById("nav-intel-badge");
      if (intelBadge) intelBadge.textContent = intelMatches;

      if (state.projects.length) {
        const sp = document.getElementById("onboard-step-project");
        if (sp) {
          sp.classList.add("done");
          sp.textContent = `✓ ${state.projects.length} Security Project(s) configured`;
        }
      }
      if (state.reportsSummary.length) {
        const ss = document.getElementById("onboard-step-scan");
        if (ss) {
          ss.classList.add("done");
          ss.textContent = `✓ ${state.reportsSummary.length} Security Report(s) ready`;
        }
      }

      const hasRunning = state.jobs.some((j) => !j.report_ready && j.state !== "FAILURE");
      if (hasRunning && !state.overviewRefreshTimer) {
        state.overviewRefreshTimer = setInterval(loadOverviewData, 4000);
      } else if (!hasRunning && state.overviewRefreshTimer) {
        clearInterval(state.overviewRefreshTimer);
        state.overviewRefreshTimer = null;
      }
    } catch (err) {
      console.error("Failed to load overview data", err);
    }
  }

  function renderOverviewKPIs() {
    document.getElementById("kpi-projects").textContent = state.projects.length;
    const activeCount = state.jobs.filter((j) => !j.report_ready && j.state !== "FAILURE").length;
    document.getElementById("kpi-active-scans").textContent = activeCount;

    const sc = state.vulns.open_severity_counts || {};
    const openCount = (state.vulns.status_counts && state.vulns.status_counts.OPEN) ?? state.vulns.total ?? 0;
    document.getElementById("kpi-open-vulns").textContent = openCount;
    document.getElementById("kpi-crit-high-foot").textContent = `${sc.CRITICAL || 0} Critical • ${sc.HIGH || 0} High`;

    const peakThreat = state.reportsSummary.reduce(
      (max, r) => Math.max(max, (r.summary && r.summary.threat_score) || 0),
      0
    );
    const peakEl = document.getElementById("kpi-peak-threat");
    peakEl.textContent = `${peakThreat} / 100`;
    peakEl.style.color = threatColor(peakThreat);
    document.getElementById("kpi-reports-foot").textContent = `${state.reportsSummary.length} unified report(s)`;
  }

  function renderDashboardAnalytics() {
    // 1. Organization Threat Posture Ring Gauge
    const latestReports = state.reportsSummary.slice(0, 5);
    const avgThreat = latestReports.length
      ? Math.round(latestReports.reduce((acc, r) => acc + ((r.summary && r.summary.threat_score) || 0), 0) / latestReports.length)
      : 0;
    const postureColor = threatColor(avgThreat);
    const grade = !latestReports.length ? "NO DATA" : avgThreat >= 80 ? "CRITICAL" : avgThreat >= 55 ? "HIGH RISK" : avgThreat >= 30 ? "MODERATE" : avgThreat >= 10 ? "LOW RISK" : "HEALTHY";
    const gradePill = document.getElementById("posture-grade-pill");
    gradePill.textContent = grade;
    gradePill.className = `sev-badge sev-${avgThreat >= 80 ? "CRITICAL" : avgThreat >= 55 ? "HIGH" : avgThreat >= 30 ? "MEDIUM" : "PASS"}`;

    const radius = 44;
    const circ = 2 * Math.PI * radius;
    const offset = circ - (avgThreat / 100) * circ;
    document.getElementById("posture-gauge-widget").innerHTML = `
      <svg width="112" height="112" viewBox="0 0 112 112" style="flex-shrink:0;">
        <circle cx="56" cy="56" r="${radius}" fill="none" stroke="#1e293b" stroke-width="10"></circle>
        <circle cx="56" cy="56" r="${radius}" fill="none" stroke="${postureColor}" stroke-width="10"
          stroke-dasharray="${circ}" stroke-dashoffset="${offset}" stroke-linecap="round"
          transform="rotate(-90 56 56)"></circle>
        <text x="56" y="55" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="800">${avgThreat}</text>
        <text x="56" y="72" text-anchor="middle" fill="#94a3b8" font-size="10">/ 100</text>
      </svg>
      <div style="font-size:12.5px;">
        <div><strong>Mean Threat Score:</strong> ${avgThreat}/100</div>
        <div class="hint">Evaluated across ${latestReports.length} recent scan(s).</div>
        <div class="hint">Chains detected: <strong>${latestReports.reduce((a, r) => a + ((r.summary && r.summary.cross_domain_chains) || 0), 0)}</strong></div>
      </div>
    `;

    // 2. Severity Donut SVG
    const sc = state.vulns.severity_counts || {};
    const slices = [
      { key: "CRITICAL", count: sc.CRITICAL || 0, color: SEV_COLORS.CRITICAL },
      { key: "HIGH", count: sc.HIGH || 0, color: SEV_COLORS.HIGH },
      { key: "MEDIUM", count: sc.MEDIUM || 0, color: SEV_COLORS.MEDIUM },
      { key: "LOW", count: sc.LOW || 0, color: SEV_COLORS.LOW },
      { key: "INFO", count: sc.INFO || 0, color: SEV_COLORS.INFO },
    ];
    const totalV = slices.reduce((a, s) => a + s.count, 0);
    let cumPct = 0;
    const r2 = 40;
    const c2 = 2 * Math.PI * r2;
    const segs = totalV
      ? slices
          .filter((s) => s.count > 0)
          .map((s) => {
            const pct = s.count / totalV;
            const dash = `${pct * c2} ${c2}`;
            const rot = cumPct * 360 - 90;
            cumPct += pct;
            return `<circle cx="54" cy="54" r="${r2}" fill="none" stroke="${s.color}" stroke-width="14" stroke-dasharray="${dash}" transform="rotate(${rot} 54 54)"></circle>`;
          })
          .join("")
      : `<circle cx="54" cy="54" r="${r2}" fill="none" stroke="#1e293b" stroke-width="14"></circle>`;

    document.getElementById("severity-donut-widget").innerHTML = `
      <svg width="108" height="108" viewBox="0 0 108 108" style="flex-shrink:0;">
        ${segs}
        <text x="54" y="54" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800">${totalV}</text>
        <text x="54" y="68" text-anchor="middle" fill="#94a3b8" font-size="9.5">FINDINGS</text>
      </svg>
      <div style="flex:1; display:grid; gap:4px; font-size:12px;">
        ${slices
          .map(
            (s) => `
          <div class="flex-between">
            <span class="legend-item"><span class="legend-dot" style="background:${s.color}"></span>${s.key}</span>
            <strong>${s.count}</strong>
          </div>`
          )
          .join("")}
      </div>
    `;

    // 3. Domain Coverage & Findings Bar Matrix
    const domCounts = { SAST: 0, SCA: 0, IAC: 0, CONTAINER: 0, DAST: 0 };
    (state.vulns.items || []).forEach((v) => {
      if (domCounts[v.domain] !== undefined) domCounts[v.domain] += 1;
    });
    const maxDom = Math.max(1, ...Object.values(domCounts));
    document.getElementById("domain-trend-widget").innerHTML = Object.entries(domCounts)
      .map(
        ([dom, cnt]) => `
        <div class="factor-row" style="margin-bottom:7px;">
          <div class="flex-between"><span><strong>${dom}</strong></span><span>${cnt} findings</span></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.round((cnt / maxDom) * 100)}%"></div></div>
        </div>`
      )
      .join("");
  }

  function populateProjectGlobalFilters() {
    const brSel = document.getElementById("proj-global-branch-filter");
    if (!brSel) return;
    const prev = brSel.value || "ALL";
    const branches = new Set();
    state.projects.forEach((p) => {
      (p.branches || []).forEach((b) => branches.add(b));
      if (p.targets && p.targets.git_branch) branches.add(p.targets.git_branch);
    });
    state.reportsSummary.forEach((r) => {
      if (r.branch) branches.add(r.branch);
    });
    brSel.innerHTML =
      '<option value="ALL">All Branches</option>' +
      [...branches].sort().map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    brSel.value = [...branches].includes(prev) ? prev : "ALL";
  }

  function renderProjectsGrid() {
    const grid = document.getElementById("projects-grid");
    if (!grid) return;
    if (!state.projects.length) {
      grid.innerHTML = '<div class="hint">No projects created yet. Click <strong>+ Create Project</strong> above to organize your repositories, container images, and web apps.</div>';
      return;
    }

    const gSearch = (document.getElementById("proj-global-search")?.value || "").toLowerCase().trim();
    const gBranch = document.getElementById("proj-global-branch-filter")?.value || "ALL";
    const gScanner = document.getElementById("proj-global-scanner-filter")?.value || "ALL";

    const filteredProjects = state.projects.filter((p) => {
      if (gSearch) {
        const hay = `${p.name || ""} ${p.app_tag || ""} ${p.owner || ""} ${p.description || ""}`.toLowerCase();
        if (!hay.includes(gSearch)) return false;
      }
      const pBranches = p.branches || [];
      if (gBranch !== "ALL" && !pBranches.includes(gBranch) && (p.targets?.git_branch || "") !== gBranch) {
        return false;
      }
      if (gScanner !== "ALL") {
        const pReports = p.reports || [];
        if (!pReports.some((r) => (r.scanners_executed || []).includes(gScanner))) return false;
      }
      return true;
    });

    if (!filteredProjects.length) {
      grid.innerHTML = '<div class="hint">No projects match the selected branch/scanner filters.</div>';
      return;
    }

    const canEdit = hasPerm("projects:write");
    const canDelete = hasPerm("projects:delete");
    const canScan = hasPerm("scans:run");

    grid.innerHTML = filteredProjects
      .map((p) => {
        const t = p.targets || {};
        const pReports = p.reports || state.reportsSummary.filter((r) => r.project_id === p.project_id || r.app_tag === p.app_tag);
        const branches = p.branches && p.branches.length ? p.branches : (t.git_branch ? [t.git_branch] : []);
        const activeBranch = gBranch !== "ALL" && branches.includes(gBranch) ? gBranch : "ALL";
        const branchFilteredReports = activeBranch === "ALL"
          ? pReports
          : pReports.filter((r) => (r.branch || "N/A") === activeBranch);
        const activeReport = branchFilteredReports[0] || p.latest_report || null;
        const score = activeReport ? activeReport.summary?.threat_score : p.latest_threat_score;
        const level = activeReport ? (activeReport.summary?.threat_level || "MINIMAL") : (p.latest_threat_level || "MINIMAL");
        const s = (activeReport && activeReport.summary) || {};
        const selected = state.selectedProjectFilter === p.app_tag ? "selected" : "";

        const targetPills = [];
        if (t.git_url) targetPills.push(`<span class="pill">Git: ${esc(t.git_url)} (${esc(t.git_branch || "main")})</span>`);
        if (t.docker_image) targetPills.push(`<span class="pill">Docker: ${esc(t.docker_image)}</span>`);
        if (t.web_url) targetPills.push(`<span class="pill">Web: ${esc(t.web_url)}</span>`);

        const branchOpts = ['<option value="ALL">All Branches (' + pReports.length + ' scans)</option>']
          .concat(branches.map((b) => `<option value="${esc(b)}" ${b === activeBranch ? "selected" : ""}>Branch: ${esc(b)}</option>`))
          .join("");
        const scanOpts = branchFilteredReports.length
          ? branchFilteredReports
              .map(
                (r) =>
                  `<option value="${esc(r.scan_id)}">${esc(r.scan_id)} (${esc(r.branch || "no-branch")} • ${(r.scanners_executed || []).join("+")})</option>`
              )
              .join("")
          : '<option value="">No completed scans</option>';

        return `
          <div class="project-card ${selected}" data-app-tag="${esc(p.app_tag)}" data-pid="${esc(p.project_id)}">
            <div>
              <div class="flex-between">
                <div>
                  <strong class="open-proj-detail-link" data-pid="${esc(p.project_id)}" style="font-size:15.5px; cursor:pointer; color:var(--primary);">${esc(p.name)}</strong>
                  <div class="hint mono">${esc(p.app_tag)}${p.owner ? ` • ${esc(p.owner)}` : ""}</div>
                </div>
                ${
                  score !== null && score !== undefined
                    ? `<span class="sev-badge sev-${esc(level)} proj-score-badge">Threat ${score}/100</span>`
                    : `<span class="tag tag-muted proj-score-badge">No Scans</span>`
                }
              </div>
              ${p.description ? `<p class="hint" style="margin:8px 0 4px; color:#cbd5e1;">${esc(p.description)}</p>` : ""}
              <div class="pill-list" style="margin-top:8px;">
                ${targetPills.length ? targetPills.join("") : '<span class="hint">No default targets saved</span>'}
              </div>

              <!-- SEPARATED BRANCH & SCAN FILTERS INSIDE EACH PROJECT -->
              <div class="target-box" style="margin-top:10px; padding:10px;">
                <div class="hint" style="margin-bottom:6px; font-weight:700; color:#cbd5e1;">Branch &amp; Scan Filter</div>
                <div class="row-2" style="gap:8px;">
                  <select class="proj-card-branch-sel" data-pid="${esc(p.project_id)}" style="font-size:12px; padding:6px 8px;">
                    ${branchOpts}
                  </select>
                  <select class="proj-card-scan-sel" data-pid="${esc(p.project_id)}" style="font-size:12px; padding:6px 8px;">
                    ${scanOpts}
                  </select>
                </div>
                <div class="pill-list proj-card-scan-meta" style="margin-top:8px;">
                  <span class="pill">Branches: ${branches.length || 0}</span>
                  <span class="pill">Scans: ${branchFilteredReports.length}</span>
                  ${p.active_scans ? `<span class="tag">Running: ${p.active_scans}</span>` : ""}
                  ${activeReport ? `<span class="pill">C:${s.critical ?? 0} H:${s.high ?? 0} M:${s.medium ?? 0} L:${s.low ?? 0}</span>` : ""}
                </div>
              </div>
            </div>

            <div style="margin-top:10px;">
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <button class="btn btn-primary btn-sm open-proj-detail-btn" data-pid="${esc(p.project_id)}">Open Project</button>
                ${canScan ? `<button class="btn btn-sm scan-project-btn" data-pid="${esc(p.project_id)}">Run Scan</button>` : ""}
                <button class="btn btn-sm open-proj-report-btn ${activeReport ? "" : "hidden"}" data-scan-id="${esc(activeReport ? activeReport.scan_id : "")}">Security Graph</button>
                <button class="btn btn-sm proj-pdf-btn ${activeReport ? "" : "hidden"}" data-kind="vulnerability" data-scan-id="${esc(activeReport ? activeReport.scan_id : "")}">Vuln PDF</button>
                <button class="btn btn-sm proj-pdf-btn ${activeReport ? "" : "hidden"}" data-kind="compliance" data-scan-id="${esc(activeReport ? activeReport.scan_id : "")}">Compliance PDF</button>
                <button class="btn btn-sm proj-pdf-btn ${activeReport ? "" : "hidden"}" data-kind="risk" data-scan-id="${esc(activeReport ? activeReport.scan_id : "")}">Risk PDF</button>
                ${canEdit ? `<button class="btn btn-sm edit-proj-btn" data-pid="${esc(p.project_id)}">Edit</button>` : ""}
                ${canDelete ? `<button class="btn btn-sm btn-danger delete-proj-btn" data-pid="${esc(p.project_id)}" data-name="${esc(p.name)}">Delete</button>` : ""}
              </div>
            </div>
          </div>
        `;
      })
      .join("");

    // Per-card Branch & Scan separator listeners
    grid.querySelectorAll(".proj-card-branch-sel").forEach((sel) => {
      sel.addEventListener("change", () => {
        const card = sel.closest(".project-card");
        const p = state.projects.find((x) => x.project_id === sel.dataset.pid);
        if (!p || !card) return;
        const pReports = p.reports || state.reportsSummary.filter((r) => r.project_id === p.project_id || r.app_tag === p.app_tag);
        const br = sel.value;
        const matching = br === "ALL" ? pReports : pReports.filter((r) => (r.branch || "N/A") === br);
        const scanSel = card.querySelector(".proj-card-scan-sel");
        scanSel.innerHTML = matching.length
          ? matching
              .map((r) => `<option value="${esc(r.scan_id)}">${esc(r.scan_id)} (${esc(r.branch || "no-branch")} • ${(r.scanners_executed || []).join("+")})</option>`)
              .join("")
          : '<option value="">No scans for this branch</option>';
        syncProjectCardSelectedScan(card, p, matching[0] || null, matching.length);
      });
    });

    grid.querySelectorAll(".proj-card-scan-sel").forEach((sel) => {
      sel.addEventListener("change", () => {
        const card = sel.closest(".project-card");
        const p = state.projects.find((x) => x.project_id === sel.dataset.pid);
        if (!p || !card) return;
        const pReports = p.reports || state.reportsSummary.filter((r) => r.project_id === p.project_id || r.app_tag === p.app_tag);
        const chosen = pReports.find((r) => r.scan_id === sel.value) || null;
        const br = card.querySelector(".proj-card-branch-sel").value;
        const cnt = br === "ALL" ? pReports.length : pReports.filter((r) => (r.branch || "N/A") === br).length;
        syncProjectCardSelectedScan(card, p, chosen, cnt);
      });
    });

    grid.querySelectorAll(".open-proj-detail-btn, .open-proj-detail-link").forEach((el) => {
      el.addEventListener("click", () => openProjectDetail(el.dataset.pid));
    });
    grid.querySelectorAll(".scan-project-btn").forEach((btn) => {
      btn.addEventListener("click", () => openLaunchForProject(btn.dataset.pid));
    });
    grid.querySelectorAll(".open-proj-report-btn").forEach((btn) => {
      btn.addEventListener("click", () => openReportInViewer(btn.dataset.scanId));
    });
    grid.querySelectorAll(".proj-pdf-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sid = btn.dataset.scanId;
        const kind = btn.dataset.kind;
        if (sid) downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/${kind}`, `${sid}_${kind}_report.pdf`);
      });
    });
    grid.querySelectorAll(".edit-proj-btn").forEach((btn) => {
      btn.addEventListener("click", () => openEditProjectModal(btn.dataset.pid));
    });
    grid.querySelectorAll(".delete-proj-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!confirm(`Delete project "${btn.dataset.name}"? Existing report files will remain accessible.`)) return;
        const res = await apiFetch(`/projects/${encodeURIComponent(btn.dataset.pid)}`, { method: "DELETE" });
        if (res.ok) {
          showToast(`Deleted project ${btn.dataset.name}`, "info");
          if (state.selectedProjectFilter !== "ALL") state.selectedProjectFilter = "ALL";
          loadOverviewData();
        }
      });
    });
  }

  function syncProjectCardSelectedScan(card, p, rep, filteredCount) {
    const badge = card.querySelector(".proj-score-badge");
    const meta = card.querySelector(".proj-card-scan-meta");
    const branchesCount = (p.branches || []).length;
    if (rep) {
      const s = rep.summary || {};
      const sc = s.threat_score ?? 0;
      const lvl = s.threat_level || "MINIMAL";
      if (badge) {
        badge.className = `sev-badge sev-${esc(lvl)} proj-score-badge`;
        badge.textContent = `Threat ${sc}/100`;
      }
      if (meta) {
        meta.innerHTML = `
          <span class="pill">Branches: ${branchesCount}</span>
          <span class="pill">Scans: ${filteredCount}</span>
          <span class="pill">C:${s.critical ?? 0} H:${s.high ?? 0} M:${s.medium ?? 0} L:${s.low ?? 0}</span>
        `;
      }
      card.querySelectorAll(".open-proj-report-btn, .proj-pdf-btn").forEach((b) => {
        b.dataset.scanId = rep.scan_id;
        b.classList.remove("hidden");
      });
    } else {
      if (badge) {
        badge.className = "tag tag-muted proj-score-badge";
        badge.textContent = "No Scans";
      }
      if (meta) {
        meta.innerHTML = `<span class="pill">Branches: ${branchesCount}</span><span class="pill">Scans: 0</span>`;
      }
      card.querySelectorAll(".open-proj-report-btn, .proj-pdf-btn").forEach((b) => {
        b.dataset.scanId = "";
        b.classList.add("hidden");
      });
    }
  }

  function populateOverviewProjectFilter() {
    const sel = document.getElementById("overview-project-filter");
    const current = state.selectedProjectFilter;
    const opts = ['<option value="ALL">All Projects &amp; Unlinked</option>'];
    state.projects.forEach((p) => {
      opts.push(`<option value="${esc(p.app_tag)}">${esc(p.name)} (${esc(p.app_tag)})</option>`);
    });
    sel.innerHTML = opts.join("");
    sel.value = Array.from(sel.options).some((o) => o.value === current) ? current : "ALL";
  }

  function populateOverviewBranchFilter() {
    const sel = document.getElementById("overview-branch-filter");
    if (!sel) return;
    const cur = sel.value || "ALL";
    const branches = new Set();
    state.reportsSummary.forEach((r) => {
      if (r.branch) branches.add(r.branch);
    });
    state.jobs.forEach((j) => {
      if (j.branch) branches.add(j.branch);
    });
    sel.innerHTML =
      '<option value="ALL">All Branches</option>' +
      [...branches].sort().map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    sel.value = [...branches].includes(cur) ? cur : "ALL";
  }

  function populateHomePdfSelectors() {
    const projSel = document.getElementById("home-pdf-project");
    const brSel = document.getElementById("home-pdf-branch");
    const scanSel = document.getElementById("home-pdf-scan");
    if (!projSel || !brSel || !scanSel) return;

    const prevProj = projSel.value || "ALL";
    const apps = [...new Set(state.reportsSummary.map((r) => r.app_tag).filter(Boolean))];
    projSel.innerHTML =
      '<option value="ALL">All Applications</option>' +
      apps.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
    projSel.value = apps.includes(prevProj) ? prevProj : "ALL";

    const updateBranchesAndScans = () => {
      const selApp = projSel.value;
      const appReports = selApp === "ALL" ? state.reportsSummary : state.reportsSummary.filter((r) => r.app_tag === selApp);
      const prevBr = brSel.value || "ALL";
      const branches = [...new Set(appReports.map((r) => r.branch).filter(Boolean))];
      brSel.innerHTML =
        '<option value="ALL">All Branches</option>' +
        branches.map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
      brSel.value = branches.includes(prevBr) ? prevBr : "ALL";
      updateScans();
    };

    const updateScans = () => {
      const selApp = projSel.value;
      const selBr = brSel.value;
      const prevScan = scanSel.value;
      const filtered = state.reportsSummary.filter((r) => {
        if (selApp !== "ALL" && r.app_tag !== selApp) return false;
        if (selBr !== "ALL" && (r.branch || "N/A") !== selBr) return false;
        return true;
      });
      if (!filtered.length) {
        scanSel.innerHTML = '<option value="">No completed scans available</option>';
        return;
      }
      scanSel.innerHTML = filtered
        .map(
          (r) =>
            `<option value="${esc(r.scan_id)}">${esc(r.app_tag)} • ${esc(r.scan_id)} (${esc(r.branch || "no-branch")} • Threat ${r.summary?.threat_score ?? 0}/100)</option>`
        )
        .join("");
      if (filtered.some((r) => r.scan_id === prevScan)) scanSel.value = prevScan;
    };

    projSel.onchange = updateBranchesAndScans;
    brSel.onchange = updateScans;
    updateBranchesAndScans();
  }

  function renderOverviewJobsAndReports() {
    const projFilter = document.getElementById("overview-project-filter").value;
    const branchFilter = document.getElementById("overview-branch-filter")?.value || "ALL";
    const q = (document.getElementById("overview-search").value || "").toLowerCase().trim();

    const matchesFilter = (item) => {
      if (projFilter !== "ALL" && item.app_tag !== projFilter) return false;
      if (branchFilter !== "ALL" && (item.branch || "N/A") !== branchFilter) return false;
      if (q) {
        const hay = `${item.scan_id || ""} ${item.app_tag || ""} ${item.branch || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    };

    const jobsBody = document.getElementById("overview-jobs-body");
    const filteredJobs = state.jobs.filter(matchesFilter);
    if (!filteredJobs.length) {
      jobsBody.innerHTML = '<tr><td colspan="7" class="hint">No dispatched scan jobs matching the current filter.</td></tr>';
    } else {
      jobsBody.innerHTML = filteredJobs
        .map(
          (j) => `
          <tr>
            <td class="mono">${esc(j.scan_id)}</td>
            <td><strong>${esc(j.app_tag)}</strong></td>
            <td><span class="pill">${esc(j.branch || "N/A")}</span></td>
            <td>${esc((j.scanners_to_run || []).join(", "))}</td>
            <td>${esc(formatDate(j.submitted_at))}</td>
            <td><span class="tag">${esc(j.state)}</span>${j.error ? `<div class="hint">${esc(j.error)}</div>` : ""}</td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                ${
                  j.report_ready
                    ? `<button class="btn btn-sm open-overview-report" data-scan-id="${esc(j.scan_id)}">Graph &amp; Report</button>`
                    : `<span class="hint">Running...</span>`
                }
                <button class="btn btn-sm open-scan-logs-btn" data-scan-id="${esc(j.scan_id)}">Logs</button>
              </div>
            </td>
          </tr>`
        )
        .join("");
      jobsBody.querySelectorAll(".open-overview-report").forEach((btn) => {
        btn.addEventListener("click", () => openReportInViewer(btn.dataset.scanId));
      });
      jobsBody.querySelectorAll(".open-scan-logs-btn").forEach((btn) => {
        btn.addEventListener("click", () => openScanLogsView(btn.dataset.scanId));
      });
    }

    const reportsBody = document.getElementById("overview-reports-body");
    const filteredReports = state.reportsSummary.filter(matchesFilter);
    if (!filteredReports.length) {
      reportsBody.innerHTML = '<tr><td colspan="8" class="hint">No reports found matching the current filter.</td></tr>';
    } else {
      reportsBody.innerHTML = filteredReports
        .map((r) => {
          const s = r.summary || {};
          const tScore = s.threat_score ?? 0;
          const tLevel = s.threat_level || "MINIMAL";
          return `
            <tr>
              <td class="mono">${esc(r.scan_id)}</td>
              <td><strong>${esc(r.app_tag)}</strong></td>
              <td><span class="pill">${esc(r.branch || "N/A")}</span></td>
              <td>${esc(formatDate(r.timestamp))}</td>
              <td>${esc((r.scanners_executed || []).join(", "))}</td>
              <td><span class="sev-badge sev-${esc(tLevel)}">${tScore}/100 (${esc(tLevel)})</span></td>
              <td class="mono">${s.critical ?? 0}/${s.high ?? 0}/${s.medium ?? 0}/${s.low ?? 0}/${s.info ?? 0}</td>
              <td>
                <div style="display:flex; gap:5px; flex-wrap:wrap;">
                  <button class="btn btn-primary btn-sm home-row-pdf-btn" data-kind="vulnerability" data-scan-id="${esc(r.scan_id)}">Vuln PDF</button>
                  <button class="btn btn-primary btn-sm home-row-pdf-btn" data-kind="compliance" data-scan-id="${esc(r.scan_id)}">Compliance PDF</button>
                  <button class="btn btn-primary btn-sm home-row-pdf-btn" data-kind="risk" data-scan-id="${esc(r.scan_id)}">Risk PDF</button>
                  <button class="btn btn-sm open-overview-report" data-scan-id="${esc(r.scan_id)}">Graph</button>
                  <button class="btn btn-sm open-scan-logs-btn" data-scan-id="${esc(r.scan_id)}">Logs</button>
                </div>
              </td>
            </tr>`;
        })
        .join("");
      reportsBody.querySelectorAll(".home-row-pdf-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const sid = btn.dataset.scanId;
          const kind = btn.dataset.kind;
          downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/${kind}`, `${sid}_${kind}_report.pdf`);
        });
      });
      reportsBody.querySelectorAll(".open-overview-report").forEach((btn) => {
        btn.addEventListener("click", () => openReportInViewer(btn.dataset.scanId));
      });
      reportsBody.querySelectorAll(".open-scan-logs-btn").forEach((btn) => {
        btn.addEventListener("click", () => openScanLogsView(btn.dataset.scanId));
      });
    }
  }

  document.getElementById("overview-project-filter").addEventListener("change", (e) => {
    state.selectedProjectFilter = e.target.value;
    renderProjectsGrid();
    renderOverviewJobsAndReports();
  });
  document.getElementById("overview-branch-filter")?.addEventListener("change", renderOverviewJobsAndReports);
  document.getElementById("overview-search").addEventListener("input", renderOverviewJobsAndReports);
  document.getElementById("refresh-overview-btn").addEventListener("click", loadOverviewData);
  document.getElementById("refresh-projects-btn").addEventListener("click", loadOverviewData);

  ["proj-global-search", "proj-global-branch-filter", "proj-global-scanner-filter"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener(id === "proj-global-search" ? "input" : "change", renderProjectsGrid);
  });

  document.getElementById("home-dl-vuln-pdf-btn")?.addEventListener("click", () => {
    const sid = document.getElementById("home-pdf-scan").value;
    if (!sid) return showToast("Select a completed scan first.", "warning");
    downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/vulnerability`, `${sid}_vulnerability_report.pdf`);
  });
  document.getElementById("home-dl-comp-pdf-btn")?.addEventListener("click", () => {
    const sid = document.getElementById("home-pdf-scan").value;
    if (!sid) return showToast("Select a completed scan first.", "warning");
    downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/compliance`, `${sid}_compliance_report.pdf`);
  });
  document.getElementById("home-dl-risk-pdf-btn")?.addEventListener("click", () => {
    const sid = document.getElementById("home-pdf-scan").value;
    if (!sid) return showToast("Select a completed scan first.", "warning");
    downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/risk`, `${sid}_risk_report.pdf`);
  });

  function closeProjectDetail() {
    state.activeProjectDetail = null;
    document.getElementById("projects-list-panel")?.classList.remove("hidden");
    document.getElementById("project-detail-panel")?.classList.add("hidden");
  }

  async function openProjectDetail(projectId) {
    const res = await apiFetch(`/projects/${encodeURIComponent(projectId)}`);
    if (!res.ok) {
      showToast("Failed to load project details.", "error");
      return;
    }
    state.activeProjectDetail = await res.json();
    document.getElementById("projects-list-panel").classList.add("hidden");
    document.getElementById("project-detail-panel").classList.remove("hidden");
    renderProjectDetail();
  }

  function renderProjectDetail() {
    const p = state.activeProjectDetail;
    if (!p) return;

    const canEdit = hasPerm("projects:write");
    const canDelete = hasPerm("projects:delete");
    const canScan = hasPerm("scans:run");

    document.getElementById("pd-title").textContent = p.name;
    document.getElementById("pd-meta").textContent =
      `Project ID: ${p.project_id} • App Tag: ${p.app_tag}` +
      (p.owner ? ` • Owner: ${p.owner}` : "") +
      (p.created_by ? ` • Created By: @${p.created_by}` : "") +
      ` • Updated: ${formatDate(p.updated_at)}`;
    document.getElementById("pd-description").textContent =
      p.description || "No description configured for this security project.";

    const t = p.targets || {};
    const targetPills = [];
    if (t.git_url) targetPills.push(`<span class="pill">Git Repo: ${esc(t.git_url)} (branch: ${esc(t.git_branch || "main")})</span>`);
    if (t.docker_image) targetPills.push(`<span class="pill">Container Image: ${esc(t.docker_image)}</span>`);
    if (t.web_url) targetPills.push(`<span class="pill">Web URL (DAST): ${esc(t.web_url)}</span>`);
    (p.branches || []).forEach((b) => targetPills.push(`<span class="tag">Branch: ${esc(b)}</span>`));
    document.getElementById("pd-targets-pills").innerHTML = targetPills.length
      ? targetPills.join("")
      : '<span class="hint">No targets configured yet.</span>';

    const hdrActions = document.getElementById("pd-header-actions");
    hdrActions.innerHTML = [
      canScan ? `<button type="button" class="btn btn-primary btn-sm" id="pd-run-scan-btn">Run Scan</button>` : "",
      canEdit ? `<button type="button" class="btn btn-sm" id="pd-edit-btn">Edit Project</button>` : "",
      canDelete ? `<button type="button" class="btn btn-sm btn-danger" id="pd-delete-btn">Delete</button>` : "",
    ].join("");
    document.getElementById("pd-run-scan-btn")?.addEventListener("click", () => openLaunchForProject(p.project_id));
    document.getElementById("pd-edit-btn")?.addEventListener("click", () => openEditProjectModal(p.project_id));
    document.getElementById("pd-delete-btn")?.addEventListener("click", async () => {
      if (!confirm(`Delete project "${p.name}"?`)) return;
      const res = await apiFetch(`/projects/${encodeURIComponent(p.project_id)}`, { method: "DELETE" });
      if (res.ok) {
        showToast(`Deleted project ${p.name}`, "info");
        closeProjectDetail();
        loadOverviewData();
      }
    });

    const reports = p.reports || [];
    const vulnsObj = p.vulnerabilities || { total: 0, items: [], status_counts: {}, severity_counts: {} };
    const allVulns = vulnsObj.items || [];
    const risks = p.risk_assessments || [];
    const intelMatches = p.threat_intel_matches || [];
    const branches = p.branches || [];

    // Populate top Project Dashboard branch selector
    const topBrSel = document.getElementById("pd-active-branch-select");
    const prevTopBr = topBrSel.value || "ALL";
    topBrSel.innerHTML =
      '<option value="ALL">All Branches (' + branches.length + ')</option>' +
      branches.map((b) => `<option value="${esc(b)}">Branch: ${esc(b)}</option>`).join("");
    const activeBranch = branches.includes(prevTopBr) ? prevTopBr : "ALL";
    topBrSel.value = activeBranch;

    const brFilterSel = document.getElementById("pd-branch-filter");
    brFilterSel.innerHTML =
      '<option value="ALL">All Branches</option>' +
      branches.map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    brFilterSel.value = activeBranch;

    renderProjectDetailBranchScope(activeBranch);
  }

  function redirectToVulnerabilities({ app_tag = "ALL", severity = "ALL", domain = "ALL", status = "ALL", search = "" } = {}) {
    const appSel = document.getElementById("vuln-app-filter");
    if (appSel) {
      if (app_tag && app_tag !== "ALL" && !Array.from(appSel.options).some((o) => o.value === app_tag)) {
        const opt = document.createElement("option");
        opt.value = app_tag;
        opt.textContent = app_tag;
        appSel.appendChild(opt);
      }
      appSel.value = app_tag || "ALL";
    }
    const sevEl = document.getElementById("vuln-severity-filter");
    const domEl = document.getElementById("vuln-domain-filter");
    const stEl = document.getElementById("vuln-status-filter");
    const qEl = document.getElementById("vuln-search");
    if (sevEl) sevEl.value = severity || "ALL";
    if (domEl) domEl.value = domain || "ALL";
    if (stEl) stEl.value = status || "ALL";
    if (qEl) qEl.value = search || "";
    switchTab("vulnerabilities");
  }

  function renderProjectDetailBranchScope(selectedBranch = "ALL") {
    const p = state.activeProjectDetail;
    if (!p) return;

    const reports = p.reports || [];
    const vulnsObj = p.vulnerabilities || { total: 0, items: [], status_counts: {}, severity_counts: {} };
    const allVulns = vulnsObj.items || [];
    const risks = p.risk_assessments || [];
    const intelMatches = p.threat_intel_matches || [];

    const branchReports = selectedBranch === "ALL"
      ? reports
      : reports.filter((r) => (r.branch || "N/A") === selectedBranch);
    const branchScanIds = new Set(branchReports.map((r) => r.scan_id));
    const branchVulns = selectedBranch === "ALL"
      ? allVulns
      : allVulns.filter((v) => (v.branch || "N/A") === selectedBranch || branchScanIds.has(v.scan_id));

    const latestRep = branchReports[0] || null;
    const latestRisk = (selectedBranch === "ALL"
      ? risks[0]
      : risks.find((r) => branchScanIds.has(r.scan_id)) || risks[0]) || null;

    const vSev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    const vStat = { OPEN: 0, IN_REVIEW: 0, MITIGATED: 0, ACCEPTED_RISK: 0, FALSE_POSITIVE: 0 };
    const domCounts = { SAST: 0, SCA: 0, IAC: 0, CONTAINER: 0, DAST: 0 };
    branchVulns.forEach((v) => {
      if (vSev[v.severity] !== undefined) vSev[v.severity] += 1;
      if (vStat[v.status] !== undefined) vStat[v.status] += 1;
      if (domCounts[v.domain] !== undefined) domCounts[v.domain] += 1;
    });

    const threatScore = latestRep?.summary?.threat_score ?? 0;
    const threatLevel = latestRep?.summary?.threat_level ?? "MINIMAL";
    const resRisk = latestRisk ? latestRisk.residual_risk_score : 0;
    const resRiskLvl = latestRisk ? latestRisk.risk_level : "MINIMAL";

    const branchIntelMatches = selectedBranch === "ALL"
      ? intelMatches
      : intelMatches.filter((m) => (m.matches || []).some((h) => branchScanIds.has(h.scan_id) || !h.scan_id));

    document.getElementById("pd-selected-branch-pill").textContent = selectedBranch === "ALL" ? "ALL BRANCHES" : `BRANCH: ${selectedBranch}`;
    document.getElementById("pd-donut-sub").textContent = selectedBranch === "ALL"
      ? `Across all ${(p.branches || []).length || 1} branch(es) and ${branchReports.length} scan(s)`
      : `Branch '${selectedBranch}' (${branchReports.length} scan(s))`;

    document.getElementById("pd-kpis").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Threat Score (${esc(selectedBranch === "ALL" ? "Latest" : selectedBranch)})</div>
        <div class="kpi-value" style="color:${threatColor(threatScore)};">${threatScore} / 100</div>
        <div class="kpi-foot">${esc(threatLevel)} • ${branchReports.length} completed scan(s)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Residual Risk Score</div>
        <div class="kpi-value" style="color:${threatColor(resRisk)};">${resRisk} / 100</div>
        <div class="kpi-foot">${esc(resRiskLvl)} • ${esc(latestRisk?.review_status || "NO_ASSESSMENT")}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Vulnerabilities (${esc(selectedBranch)})</div>
        <div class="kpi-value">${branchVulns.length} <span style="font-size:14px; font-weight:600; color:var(--text-dim);">(${vStat.OPEN} open)</span></div>
        <div class="kpi-foot">${vSev.CRITICAL} Critical • ${vSev.HIGH} High • ${vStat.MITIGATED} Mitigated</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Correlated Zero-Day Intel</div>
        <div class="kpi-value" style="color:${branchIntelMatches.length ? "var(--critical)" : "var(--success)"};">${branchIntelMatches.length}</div>
        <div class="kpi-foot">${(p.branches || []).length} branch(es) • ${(p.schedules || []).length} schedule(s)</div>
      </div>
    `;

    // 1. Visual Severity SVG Donut inside Project Detail
    const slices = [
      { key: "CRITICAL", count: vSev.CRITICAL, color: "#dc2626" },
      { key: "HIGH", count: vSev.HIGH, color: "#ea580c" },
      { key: "MEDIUM", count: vSev.MEDIUM, color: "#eab308" },
      { key: "LOW", count: vSev.LOW, color: "#2563eb" },
      { key: "INFO", count: vSev.INFO, color: "#64748b" },
    ];
    const totalV = branchVulns.length;
    let cumPct = 0;
    const rad = 40;
    const circ = 2 * Math.PI * rad;
    const segs = totalV
      ? slices
          .filter((s) => s.count > 0)
          .map((s) => {
            const pct = s.count / totalV;
            const dash = `${pct * circ} ${circ}`;
            const rot = cumPct * 360 - 90;
            cumPct += pct;
            return `<circle cx="54" cy="54" r="${rad}" fill="none" stroke="${s.color}" stroke-width="14" stroke-dasharray="${dash}" transform="rotate(${rot} 54 54)"></circle>`;
          })
          .join("")
      : `<circle cx="54" cy="54" r="${rad}" fill="none" stroke="#25334d" stroke-width="14"></circle>`;

    document.getElementById("pd-vuln-donut-widget").innerHTML = `
      <svg width="108" height="108" viewBox="0 0 108 108" role="img" aria-label="Project vulnerability severity breakdown: ${totalV} total findings" style="flex-shrink:0;">
        ${segs}
        <text x="54" y="54" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800">${totalV}</text>
        <text x="54" y="68" text-anchor="middle" fill="#94a3b8" font-size="9.5">VULNS</text>
      </svg>
      <div style="flex:1; display:grid; gap:4px; font-size:12px;">
        ${slices
          .map(
            (s) => `
          <div class="flex-between">
            <span class="legend-item"><span class="legend-dot" style="background:${s.color}"></span>${s.key}</span>
            <strong>${s.count}</strong>
          </div>`
          )
          .join("")}
      </div>
    `;

    // 2. Domain Coverage Bars
    const maxDom = Math.max(1, ...Object.values(domCounts));
    document.getElementById("pd-domain-bars-widget").innerHTML = Object.entries(domCounts)
      .map(
        ([dom, cnt]) => `
        <div class="factor-row" style="margin-bottom:7px;">
          <div class="flex-between"><span><strong>${dom}</strong></span><span>${cnt} finding(s)</span></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.round((cnt / maxDom) * 100)}%"></div></div>
        </div>`
      )
      .join("");

    // 3. Risk Posture & PDFs
    const riskBox = document.getElementById("pd-risk-summary");
    if (!latestRisk) {
      riskBox.innerHTML = '<div class="hint">No risk assessment generated yet. Run a scan to produce the global-standards risk dossier.</div>';
    } else {
      riskBox.innerHTML = `
        <div class="target-box" style="margin-bottom:0;">
          <div class="flex-between">
            <strong>Scan: <span class="mono">${esc(latestRisk.scan_id)}</span></strong>
            <span class="sev-badge sev-${esc(latestRisk.risk_level)}">Residual ${latestRisk.residual_risk_score}/100</span>
          </div>
          <div class="hint" style="margin-top:6px;">
            Inherent: <strong>${latestRisk.inherent_risk_score}/100</strong> • Pages/Surfaces: <strong>${latestRisk.pages_count}</strong> •
            Review: <strong>${esc(latestRisk.review_status)}</strong>${latestRisk.reviewer ? ` (${esc(latestRisk.reviewer)})` : ""}
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:10px;">
            <button type="button" class="btn btn-sm btn-primary" id="pd-dl-vuln-pdf-btn">Vulnerability PDF</button>
            <button type="button" class="btn btn-sm btn-primary" id="pd-dl-comp-pdf-btn">Compliance PDF</button>
            <button type="button" class="btn btn-sm btn-primary" id="pd-dl-risk-pdf-btn">Risk PDF</button>
          </div>
        </div>`;
      document.getElementById("pd-dl-risk-pdf-btn")?.addEventListener("click", () => {
        downloadApiFile(`/scans/reports/${encodeURIComponent(latestRisk.scan_id)}/pdf/risk`, `${latestRisk.scan_id}_risk_report.pdf`);
      });
      document.getElementById("pd-dl-comp-pdf-btn")?.addEventListener("click", () => {
        downloadApiFile(`/scans/reports/${encodeURIComponent(latestRisk.scan_id)}/pdf/compliance`, `${latestRisk.scan_id}_compliance_report.pdf`);
      });
      document.getElementById("pd-dl-vuln-pdf-btn")?.addEventListener("click", () => {
        downloadApiFile(`/scans/reports/${encodeURIComponent(latestRisk.scan_id)}/pdf/vulnerability`, `${latestRisk.scan_id}_vulnerability_report.pdf`);
      });
    }
    document.getElementById("pd-open-risk-btn").onclick = () => {
      switchTab("risks");
      if (latestRisk) loadRisksView(latestRisk.scan_id);
    };

    // 4. Branch Security Comparison Matrix
    const bmBody = document.getElementById("pd-branch-matrix-body");
    const bmRows = p.branch_breakdown || [];
    if (!bmRows.length) {
      bmBody.innerHTML = '<tr><td colspan="10" class="hint">No branch scans recorded yet.</td></tr>';
    } else {
      bmBody.innerHTML = bmRows
        .map((b) => {
          const sc = b.severity_counts || {};
          const isSel = selectedBranch === b.branch;
          return `
            <tr class="clickable-row pd-branch-row ${isSel ? "selected" : ""}" data-branch="${esc(b.branch)}" style="${isSel ? "background:rgba(59,130,246,0.14);" : ""}">
              <td><span class="pd-branch-pill">${esc(b.branch)}</span></td>
              <td class="mono">${b.scans_count}</td>
              <td class="mono">${esc(b.latest_scan_id || "—")}</td>
              <td><span class="sev-badge sev-${esc(b.threat_level)}">${b.threat_score}/100</span></td>
              <td class="mono" style="color:var(--critical); font-weight:700;">${sc.CRITICAL || 0}</td>
              <td class="mono" style="color:var(--high); font-weight:700;">${sc.HIGH || 0}</td>
              <td class="mono" style="color:var(--medium); font-weight:700;">${sc.MEDIUM || 0}</td>
              <td class="mono" style="color:var(--low); font-weight:700;">${sc.LOW || 0}</td>
              <td class="mono"><strong>${b.total_vulns}</strong></td>
              <td class="mono">${b.open_vulns}</td>
            </tr>`;
        })
        .join("");
      bmBody.querySelectorAll(".pd-branch-row").forEach((row) => {
        row.addEventListener("click", () => {
          const brVal = row.dataset.branch;
          const nextBr = selectedBranch === brVal ? "ALL" : brVal;
          document.getElementById("pd-active-branch-select").value = nextBr;
          document.getElementById("pd-branch-filter").value = nextBr;
          renderProjectDetailBranchScope(nextBr);
        });
      });
    }

    // 5. Correlated Vulnerabilities <-> Zero-Day Threat Intel Panel
    const intelPanel = document.getElementById("pd-correlated-intel-panel");
    if (!branchIntelMatches.length) {
      intelPanel.innerHTML = '<div class="hint">No matched internet zero-days or CISA KEV advisories found for this project/branch. Click <strong>Sync &amp; Correlate Intel</strong> to check live NVD/KEV/OSV feeds.</div>';
    } else {
      intelPanel.innerHTML = branchIntelMatches
        .map((m) => {
          const linkedHits = (m.matches || [])
            .map(
              (h) => `
              <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; margin-top:6px; padding-top:6px; border-top:1px solid rgba(148,163,184,0.14); font-size:12px;">
                <div>
                  <span class="pill">${esc(h.match_type)}</span>
                  <strong>${esc(h.domain || "")}</strong> • <code>${esc(h.location || "")}</code>
                  <div class="hint">${esc(h.reason)}</div>
                </div>
                ${h.vuln_id ? `<button type="button" class="btn btn-sm btn-primary pd-intel-redirect-vuln" data-domain="${esc(h.domain || "ALL")}" data-scan="${esc(h.scan_id || "")}">Open in Vulnerabilities →</button>` : ""}
              </div>`
            )
            .join("");
          return `
            <div class="intel-match-card conf-${esc(m.match_confidence)}">
              <div class="flex-between">
                <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                  <span class="sev-badge sev-${esc(m.severity)}">${esc(m.severity)}</span>
                  ${m.is_kev ? '<span class="badge-kev">CISA KEV</span>' : ""}
                  ${m.is_zero_day ? '<span class="badge-zd">ZERO-DAY</span>' : ""}
                  <strong>${esc(m.title)}</strong>
                </div>
                <span class="tag">${esc(m.match_confidence)} MATCH</span>
              </div>
              <div class="hint" style="margin-top:4px;">${m.cvss_score ? `CVSS ${m.cvss_score} • ` : ""}${m.epss_score ? `EPSS ${(m.epss_score * 100).toFixed(1)}% • ` : ""}Action: ${esc(m.required_action || "Review & patch")}</div>
              ${linkedHits}
            </div>`;
        })
        .join("");
      intelPanel.querySelectorAll(".pd-intel-redirect-vuln").forEach((btn) => {
        btn.addEventListener("click", () => {
          redirectToVulnerabilities({
            app_tag: p.app_tag,
            domain: btn.dataset.domain || "ALL",
            search: btn.dataset.scan || "",
          });
        });
      });
    }

    const schedHtml = (p.schedules || []).length
      ? p.schedules.map((s) => `<span class="pill mono">${esc(s.cron_schedule)} (next: ${esc(s.next_run_time)})</span>`).join("")
      : '<span class="hint">No recurring cron schedules configured.</span>';
    document.getElementById("pd-schedules-list").innerHTML = schedHtml;

    document.getElementById("pd-open-intel-btn").onclick = () => switchTab("threat-intel");

    renderProjectDetailScans();
    renderProjectDetailVulnTagsHub(p, selectedBranch, branchVulns, vSev, vStat, domCounts, branchReports);
  }

  function renderProjectDetailScans() {
    const p = state.activeProjectDetail;
    if (!p) return;
    const br = document.getElementById("pd-branch-filter").value;
    const scn = document.getElementById("pd-scanner-filter").value;
    const q = (document.getElementById("pd-scan-search").value || "").toLowerCase().trim();

    const matchItem = (item) => {
      if (br !== "ALL" && (item.branch || "N/A") !== br) return false;
      const scanners = item.scanners_executed || item.scanners_to_run || [];
      if (scn !== "ALL" && !scanners.includes(scn)) return false;
      if (q && !`${item.scan_id || ""} ${item.branch || ""}`.toLowerCase().includes(q)) return false;
      return true;
    };

    const scansBody = document.getElementById("pd-scans-body");
    const reports = (p.reports || []).filter(matchItem);
    if (!reports.length) {
      scansBody.innerHTML = '<tr><td colspan="7" class="hint">No completed scans match the selected branch/scanner filter.</td></tr>';
    } else {
      scansBody.innerHTML = reports
        .map((r) => {
          const s = r.summary || {};
          const sc = s.threat_score ?? 0;
          const lvl = s.threat_level || "MINIMAL";
          return `
            <tr>
              <td class="mono">${esc(r.scan_id)}</td>
              <td><span class="pill">${esc(r.branch || "N/A")}</span></td>
              <td>${esc(formatDate(r.timestamp))}</td>
              <td>${esc((r.scanners_executed || []).join(", "))}</td>
              <td><span class="sev-badge sev-${esc(lvl)}">${sc}/100 (${esc(lvl)})</span></td>
              <td class="mono">${s.critical ?? 0}/${s.high ?? 0}/${s.medium ?? 0}/${s.low ?? 0}/${s.info ?? 0}</td>
              <td>
                <div style="display:flex; gap:5px; flex-wrap:wrap;">
                  <button class="btn btn-primary btn-sm pd-pdf-btn" data-kind="vulnerability" data-scan-id="${esc(r.scan_id)}">Vuln PDF</button>
                  <button class="btn btn-primary btn-sm pd-pdf-btn" data-kind="compliance" data-scan-id="${esc(r.scan_id)}">Compliance PDF</button>
                  <button class="btn btn-primary btn-sm pd-pdf-btn" data-kind="risk" data-scan-id="${esc(r.scan_id)}">Risk PDF</button>
                  <button class="btn btn-sm pd-graph-btn" data-scan-id="${esc(r.scan_id)}">Graph</button>
                  <button class="btn btn-sm pd-logs-btn" data-scan-id="${esc(r.scan_id)}">Logs</button>
                </div>
              </td>
            </tr>`;
        })
        .join("");

      scansBody.querySelectorAll(".pd-pdf-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          downloadApiFile(
            `/scans/reports/${encodeURIComponent(btn.dataset.scanId)}/pdf/${btn.dataset.kind}`,
            `${btn.dataset.scanId}_${btn.dataset.kind}_report.pdf`
          );
        });
      });
      scansBody.querySelectorAll(".pd-graph-btn").forEach((btn) => {
        btn.addEventListener("click", () => openReportInViewer(btn.dataset.scanId));
      });
      scansBody.querySelectorAll(".pd-logs-btn").forEach((btn) => {
        btn.addEventListener("click", () => openScanLogsView(btn.dataset.scanId));
      });
    }

    const jobsBody = document.getElementById("pd-jobs-body");
    const jobs = (p.jobs || []).filter(matchItem);
    if (!jobs.length) {
      jobsBody.innerHTML = '<tr><td colspan="6" class="hint">No scan pipeline jobs matching the current filter.</td></tr>';
    } else {
      jobsBody.innerHTML = jobs
        .map(
          (j) => `
          <tr>
            <td class="mono">${esc(j.scan_id)}</td>
            <td><span class="pill">${esc(j.branch || "N/A")}</span></td>
            <td>${esc((j.scanners_to_run || []).join(", "))}</td>
            <td>${esc(formatDate(j.submitted_at))}</td>
            <td><span class="tag">${esc(j.state)}</span></td>
            <td>
              <div style="display:flex; gap:6px;">
                ${j.report_ready ? `<button class="btn btn-sm pd-graph-btn" data-scan-id="${esc(j.scan_id)}">Report</button>` : '<span class="hint">Running...</span>'}
                <button class="btn btn-sm pd-logs-btn" data-scan-id="${esc(j.scan_id)}">Logs</button>
              </div>
            </td>
          </tr>`
        )
        .join("");
      jobsBody.querySelectorAll(".pd-graph-btn").forEach((btn) => {
        btn.addEventListener("click", () => openReportInViewer(btn.dataset.scanId));
      });
      jobsBody.querySelectorAll(".pd-logs-btn").forEach((btn) => {
        btn.addEventListener("click", () => openScanLogsView(btn.dataset.scanId));
      });
    }
  }

  function renderProjectDetailVulnTagsHub(p, selectedBranch, branchVulns, vSev, vStat, domCounts, branchReports) {
    const hub = document.getElementById("pd-vuln-tags-hub");
    const openAllBtn = document.getElementById("pd-open-all-vulns-btn");
    if (openAllBtn) {
      openAllBtn.textContent = `Open All ${branchVulns.length} Vulnerabilities →`;
      openAllBtn.onclick = () => redirectToVulnerabilities({ app_tag: p.app_tag });
    }
    if (!hub) return;

    const sevTags = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
      .filter((s) => (vSev[s] || 0) > 0)
      .map(
        (s) =>
          `<button type="button" class="btn btn-sm btn-ghost pd-vuln-tag-btn" data-severity="${esc(s)}"><span class="sev-badge sev-${esc(s)}">${esc(s)}</span> <strong>${vSev[s]}</strong> →</button>`
      )
      .join("");

    const domTags = ["SAST", "SCA", "IAC", "CONTAINER", "DAST"]
      .filter((d) => (domCounts[d] || 0) > 0)
      .map(
        (d) =>
          `<button type="button" class="btn btn-sm btn-ghost pd-vuln-tag-btn" data-domain="${esc(d)}"><span class="pill">${esc(d)}</span> <strong>${domCounts[d]}</strong> →</button>`
      )
      .join("");

    const statusTags = ["OPEN", "IN_REVIEW", "MITIGATED", "ACCEPTED_RISK", "FALSE_POSITIVE"]
      .filter((st) => (vStat[st] || 0) > 0)
      .map(
        (st) =>
          `<button type="button" class="btn btn-sm btn-ghost pd-vuln-tag-btn" data-status="${esc(st)}"><span class="triage-badge triage-${esc(st)}">${esc(st)}</span> <strong>${vStat[st]}</strong> →</button>`
      )
      .join("");

    const scanTags = (branchReports || [])
      .slice(0, 8)
      .map((r) => {
        const count = (r.summary && r.summary.total_findings) || 0;
        return `<button type="button" class="btn btn-sm btn-ghost pd-vuln-tag-btn" data-search="${esc(r.scan_id)}"><span class="mono">${esc(r.scan_id)}</span> (${esc(r.branch || "N/A")}: <strong>${count}</strong>) →</button>`;
      })
      .join("");

    if (!branchVulns.length) {
      hub.innerHTML = `<div class="hint">No vulnerabilities recorded for ${esc(selectedBranch === "ALL" ? "this project" : `branch '${selectedBranch}'`)}. Run a scan or click <strong>Open All Vulnerabilities</strong> to inspect the global tracker filtered for <code>${esc(p.app_tag)}</code>.</div>`;
      return;
    }

    hub.innerHTML = `
      <div class="hint">Active scope: <strong>${esc(p.app_tag)}</strong> (${esc(selectedBranch === "ALL" ? "All Branches" : `Branch ${selectedBranch}`)}) — select any tag below to jump straight to pre-filtered Vulnerabilities &amp; Triage.</div>
      ${sevTags ? `<div><div class="hint" style="margin-bottom:6px; font-weight:700;">Severity Tags</div><div style="display:flex; gap:8px; flex-wrap:wrap;">${sevTags}</div></div>` : ""}
      ${domTags ? `<div><div class="hint" style="margin-bottom:6px; font-weight:700;">Security Domain Tags</div><div style="display:flex; gap:8px; flex-wrap:wrap;">${domTags}</div></div>` : ""}
      ${statusTags ? `<div><div class="hint" style="margin-bottom:6px; font-weight:700;">Triage Status Tags</div><div style="display:flex; gap:8px; flex-wrap:wrap;">${statusTags}</div></div>` : ""}
      ${scanTags ? `<div><div class="hint" style="margin-bottom:6px; font-weight:700;">Scan Run Tags</div><div style="display:flex; gap:8px; flex-wrap:wrap;">${scanTags}</div></div>` : ""}
    `;

    hub.querySelectorAll(".pd-vuln-tag-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        redirectToVulnerabilities({
          app_tag: p.app_tag,
          severity: btn.dataset.severity || "ALL",
          domain: btn.dataset.domain || "ALL",
          status: btn.dataset.status || "ALL",
          search: btn.dataset.search || "",
        });
      });
    });
  }

  document.getElementById("back-to-projects-btn")?.addEventListener("click", closeProjectDetail);
  document.getElementById("pd-active-branch-select")?.addEventListener("change", (e) => {
    const br = e.target.value;
    document.getElementById("pd-branch-filter").value = br;
    renderProjectDetailBranchScope(br);
  });
  document.getElementById("pd-sync-intel-btn")?.addEventListener("click", async () => {
    const btn = document.getElementById("pd-sync-intel-btn");
    btn.disabled = true;
    btn.textContent = "Syncing & Correlating...";
    try {
      const res = await apiFetch("/threat-intel/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ days_back: 14, include_kev: true, include_nvd: true, include_osv: true }),
      });
      if (res.ok && state.activeProjectDetail) {
        await openProjectDetail(state.activeProjectDetail.project_id);
        showToast("Threat Intel synced and correlated with this project.", "success");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Sync & Correlate Intel";
    }
  });
  ["pd-branch-filter", "pd-scanner-filter", "pd-scan-search"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener(id === "pd-scan-search" ? "input" : "change", renderProjectDetailScans);
  });

  // ---------- Create & Edit Project ----------
  const createProjForm = document.getElementById("create-project-form");
  document.getElementById("toggle-create-project-btn").addEventListener("click", () => {
    createProjForm.classList.toggle("hidden");
  });
  document.getElementById("cancel-create-project-btn").addEventListener("click", () => {
    createProjForm.classList.add("hidden");
  });

  createProjForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const feedback = document.getElementById("create-project-feedback");
    feedback.innerHTML = "";

    const payload = {
      name: document.getElementById("proj-name").value.trim(),
      git_branch: document.getElementById("proj-git-branch").value.trim() || "main",
    };
    const tag = document.getElementById("proj-app-tag").value.trim();
    const owner = document.getElementById("proj-owner").value.trim();
    const desc = document.getElementById("proj-desc").value.trim();
    const gitUrl = document.getElementById("proj-git-url").value.trim();
    const dockerImage = document.getElementById("proj-docker-image").value.trim();
    const webUrl = document.getElementById("proj-web-url").value.trim();

    if (!payload.name) {
      feedback.innerHTML = '<div class="alert alert-error">Project Name is required.</div>';
      return;
    }
    if (tag) payload.app_tag = tag;
    if (owner) payload.owner = owner;
    if (desc) payload.description = desc;
    if (gitUrl) payload.git_url = gitUrl;
    if (dockerImage) payload.docker_image = dockerImage;
    if (webUrl) payload.web_url = webUrl;

    try {
      const res = await apiFetch("/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
        throw new Error(msg || "Failed to create project.");
      }
      createProjForm.reset();
      document.getElementById("proj-git-branch").value = "main";
      createProjForm.classList.add("hidden");
      showToast(`Project '${data.name}' saved in encrypted DB.`, "success");
      await loadOverviewData();
    } catch (err) {
      feedback.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  });

  function openEditProjectModal(projectId) {
    const p = state.projects.find((x) => x.project_id === projectId);
    if (!p) return;
    const t = p.targets || {};
    document.getElementById("edit-proj-id").value = p.project_id;
    document.getElementById("edit-proj-name").value = p.name || "";
    document.getElementById("edit-proj-owner").value = p.owner || "";
    document.getElementById("edit-proj-desc").value = p.description || "";
    document.getElementById("edit-proj-git-url").value = t.git_url || "";
    document.getElementById("edit-proj-git-branch").value = t.git_branch || "main";
    document.getElementById("edit-proj-docker-image").value = t.docker_image || "";
    document.getElementById("edit-proj-web-url").value = t.web_url || "";
    document.getElementById("edit-project-modal").classList.remove("hidden");
  }

  document.getElementById("close-edit-project-btn").addEventListener("click", () => {
    document.getElementById("edit-project-modal").classList.add("hidden");
  });

  document.getElementById("edit-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pid = document.getElementById("edit-proj-id").value;
    const payload = {
      name: document.getElementById("edit-proj-name").value.trim(),
      owner: document.getElementById("edit-proj-owner").value.trim(),
      description: document.getElementById("edit-proj-desc").value.trim(),
      git_branch: document.getElementById("edit-proj-git-branch").value.trim() || "main",
      docker_image: document.getElementById("edit-proj-docker-image").value.trim(),
    };
    const gitUrl = document.getElementById("edit-proj-git-url").value.trim();
    const webUrl = document.getElementById("edit-proj-web-url").value.trim();
    if (gitUrl) payload.git_url = gitUrl;
    if (webUrl) payload.web_url = webUrl;

    const res = await apiFetch(`/projects/${encodeURIComponent(pid)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      document.getElementById("edit-project-modal").classList.add("hidden");
      showToast("Project updated.", "success");
      loadOverviewData();
      if (state.activeProjectDetail && state.activeProjectDetail.project_id === pid) {
        openProjectDetail(pid);
      }
    } else {
      const d = await res.json();
      showToast(d.detail || "Failed to update project.", "error");
    }
  });

  // ---------- GLOBAL VULNERABILITIES EXPLORER & TRIAGE ----------
  async function loadVulnerabilities() {
    const tbody = document.getElementById("vulns-table-body");
    tbody.innerHTML = '<tr><td colspan="7" class="hint">Decrypting vulnerabilities from vault...</td></tr>';
    const sev = document.getElementById("vuln-severity-filter").value;
    const dom = document.getElementById("vuln-domain-filter").value;
    const status = document.getElementById("vuln-status-filter").value;
    const app = document.getElementById("vuln-app-filter").value;
    const q = document.getElementById("vuln-search").value.trim();

    const params = new URLSearchParams({ severity: sev, domain: dom, status, app_tag: app, limit: "250" });
    if (q) params.set("search", q);

    try {
      const res = await apiFetch(`/vulnerabilities?${params.toString()}`);
      const data = await res.json();
      state.vulns = data;

      // Populate app selector once if needed
      const appSel = document.getElementById("vuln-app-filter");
      const prevApp = appSel.value;
      const tags = [...new Set(
        state.projects.map((p) => p.app_tag)
          .concat((data.items || []).map((v) => v.app_tag))
          .concat(prevApp && prevApp !== "ALL" ? [prevApp] : [])
      )].filter(Boolean);
      appSel.innerHTML = '<option value="ALL">All Apps</option>' + tags.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
      if (tags.includes(prevApp)) appSel.value = prevApp;

      const sc = data.status_counts || {};
      document.getElementById("vuln-summary-strip").innerHTML = [
        `<span class="pill">Total Matching: <strong>${data.total}</strong></span>`,
        `<span class="triage-badge triage-OPEN">OPEN: ${sc.OPEN || 0}</span>`,
        `<span class="triage-badge triage-IN_REVIEW">IN REVIEW: ${sc.IN_REVIEW || 0}</span>`,
        `<span class="triage-badge triage-MITIGATED">MITIGATED: ${sc.MITIGATED || 0}</span>`,
        `<span class="triage-badge triage-ACCEPTED_RISK">ACCEPTED RISK: ${sc.ACCEPTED_RISK || 0}</span>`,
      ].join("");

      if (!data.items || !data.items.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="hint">No vulnerabilities match the current filters.</td></tr>';
        return;
      }

      tbody.innerHTML = data.items
        .map(
          (v) => `
          <tr>
            <td><span class="sev-badge sev-${esc(v.severity)}">${esc(v.severity)}</span></td>
            <td><span class="pill">${esc(v.domain)}</span></td>
            <td>
              <strong>${esc(v.title)}</strong>
              <div class="hint mono">${esc(v.rule_id)} • ${esc(v.scanner)}</div>
            </td>
            <td><strong>${esc(v.app_tag)}</strong><div class="hint mono">${esc(v.scan_id)}</div></td>
            <td class="mono" style="max-width:260px; word-break:break-word;">${esc(v.location)}</td>
            <td><span class="triage-badge triage-${esc(v.status)}">${esc(v.status)}</span></td>
            <td>
              <button type="button" class="btn btn-sm btn-primary inspect-vuln-btn" data-vid="${esc(v.vuln_id)}">Inspect / Triage</button>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".inspect-vuln-btn").forEach((btn) => {
        btn.addEventListener("click", () => openVulnDrawer(btn.dataset.vid));
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="alert-error">${esc(err.message)}</td></tr>`;
    }
  }

  ["vuln-severity-filter", "vuln-domain-filter", "vuln-status-filter", "vuln-app-filter"].forEach((id) => {
    document.getElementById(id).addEventListener("change", loadVulnerabilities);
  });
  document.getElementById("vuln-search").addEventListener("input", loadVulnerabilities);
  document.getElementById("refresh-vulns-btn").addEventListener("click", loadVulnerabilities);

  function openVulnDrawer(vulnId) {
    const v =
      (state.vulns.items || []).find((x) => x.vuln_id === vulnId) ||
      (state.activeProjectDetail?.vulnerabilities?.items || []).find((x) => x.vuln_id === vulnId);
    if (!v) return;
    const badge = document.getElementById("drawer-sev-badge");
    badge.className = `sev-badge sev-${v.severity}`;
    badge.textContent = v.severity;
    document.getElementById("drawer-domain-pill").textContent = `${v.domain} • ${v.scanner}`;

    const canTriage = hasPerm("vulnerabilities:triage");
    const snippet = v.code_location && v.code_location.snippet
      ? `<div style="margin:12px 0;"><strong>Code / Config Evidence</strong><pre class="snippet">${esc(v.code_location.snippet)}</pre></div>`
      : "";
    const pkg = v.package
      ? `<div class="target-box" style="margin:10px 0;"><strong>Package:</strong> <code>${esc(v.package.name)}</code> | Installed: <code>${esc(v.package.installed_version)}</code> | Fixed: <code>${esc(v.package.fixed_version || "None")}</code></div>`
      : "";

    document.getElementById("vuln-drawer-body").innerHTML = `
      <h3 style="margin:0 0 6px;">${esc(v.title)}</h3>
      <div class="hint mono">${esc(v.vuln_id)} • Rule: ${esc(v.rule_id)}</div>
      <div class="hint mono" style="margin-top:4px;">Location: ${esc(v.location)}</div>
      <div class="pill-list" style="margin-top:10px;">
        ${(v.standards || []).map((s) => `<span class="pill">${esc(s)}</span>`).join("")}
        ${v.cvss ? `<span class="pill">CVSS ${esc(v.cvss.score)}</span>` : ""}
      </div>

      <div style="margin-top:14px;">
        <strong>Description</strong>
        <p style="font-size:13px; color:#cbd5e1; margin-top:4px;">${esc(v.description)}</p>
        <strong>Remediation Guidance</strong>
        <p style="font-size:13px; color:#a7f3d0; margin-top:4px;">${esc(v.remediation || "N/A")}</p>
      </div>
      ${pkg}
      ${snippet}

      <div class="target-box enabled" style="margin-top:16px;">
        <h4 style="margin:0 0 10px;">Vulnerability Triage &amp; Ownership</h4>
        <form id="drawer-triage-form">
          <div class="row-2">
            <div class="form-group">
              <label for="triage-status">Status</label>
              <select id="triage-status" ${canTriage ? "" : "disabled"}>
                <option value="OPEN" ${v.status === "OPEN" ? "selected" : ""}>OPEN</option>
                <option value="IN_REVIEW" ${v.status === "IN_REVIEW" ? "selected" : ""}>IN_REVIEW</option>
                <option value="MITIGATED" ${v.status === "MITIGATED" ? "selected" : ""}>MITIGATED</option>
                <option value="ACCEPTED_RISK" ${v.status === "ACCEPTED_RISK" ? "selected" : ""}>ACCEPTED_RISK</option>
                <option value="FALSE_POSITIVE" ${v.status === "FALSE_POSITIVE" ? "selected" : ""}>FALSE_POSITIVE</option>
              </select>
            </div>
            <div class="form-group">
              <label for="triage-assignee">Assignee</label>
              <input type="text" id="triage-assignee" value="${esc(v.assignee || "")}" placeholder="e.g. alice" ${canTriage ? "" : "disabled"} />
            </div>
          </div>
          <div class="form-group">
            <label for="triage-note">Triage / Remediation Note</label>
            <textarea id="triage-note" rows="3" placeholder="Add context, PR link, or compensating control..." ${canTriage ? "" : "disabled"}>${esc(v.triage_note || "")}</textarea>
          </div>
          ${canTriage ? '<button type="submit" class="btn btn-primary btn-sm">Save Triage Decision</button>' : '<div class="hint">Read-only role: triage requires Developer, Security Engineer, or Admin.</div>'}
        </form>
      </div>
      <div style="margin-top:12px;">
        <button type="button" class="btn btn-sm" id="drawer-open-report-btn">Open Full Scan Report &amp; Graph</button>
      </div>
    `;

    document.getElementById("vuln-drawer-backdrop").classList.remove("hidden");
    document.getElementById("vuln-drawer").classList.remove("hidden");

    document.getElementById("drawer-open-report-btn").addEventListener("click", () => {
      closeVulnDrawer();
      openReportInViewer(v.scan_id);
    });

    const form = document.getElementById("drawer-triage-form");
    if (form && canTriage) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const res = await apiFetch(`/vulnerabilities/${encodeURIComponent(v.vuln_id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: document.getElementById("triage-status").value,
            assignee: document.getElementById("triage-assignee").value.trim(),
            triage_note: document.getElementById("triage-note").value.trim(),
          }),
        });
        if (res.ok) {
          showToast("Vulnerability triage updated.", "success");
          closeVulnDrawer();
          loadVulnerabilities();
          loadOverviewData();
          if (state.activeProjectDetail) {
            openProjectDetail(state.activeProjectDetail.project_id);
          }
        } else {
          const d = await res.json();
          showToast(d.detail || "Failed to update triage.", "error");
        }
      });
    }
  }

  function closeVulnDrawer() {
    document.getElementById("vuln-drawer-backdrop").classList.add("hidden");
    document.getElementById("vuln-drawer").classList.add("hidden");
  }
  document.getElementById("close-vuln-drawer-btn").addEventListener("click", closeVulnDrawer);
  document.getElementById("vuln-drawer-backdrop").addEventListener("click", closeVulnDrawer);

  // ---------- Launch Scan View ----------
  function populateLaunchProjectSelector() {
    const sel = document.getElementById("scan-project-select");
    if (!sel) return;
    const prev = sel.value;
    const opts = ['<option value="">-- Custom / Unlinked Scan --</option>'];
    state.projects.forEach((p) => {
      opts.push(`<option value="${esc(p.project_id)}">${esc(p.name)} (${esc(p.app_tag)})</option>`);
    });
    sel.innerHTML = opts.join("");
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
      sel.value = prev;
    }
  }

  function applyProjectToLaunchForm(projectId) {
    const proj = state.projects.find((p) => p.project_id === projectId);
    if (!proj) return;
    document.getElementById("app-tag").value = proj.app_tag;
    const t = proj.targets || {};

    document.getElementById("enable-git").checked = Boolean(t.git_url);
    document.getElementById("git-url").value = t.git_url || "";
    document.getElementById("git-branch").value = t.git_branch || "main";

    document.getElementById("enable-docker").checked = Boolean(t.docker_image);
    document.getElementById("docker-image").value = t.docker_image || "";

    document.getElementById("enable-dast").checked = Boolean(t.web_url);
    document.getElementById("web-url").value = t.web_url || "";

    if (!t.git_url && !t.docker_image && !t.web_url) {
      document.getElementById("enable-git").checked = true;
    }
    syncTargetToggles();
  }

  function openLaunchForProject(projectId) {
    switchTab("launch");
    populateLaunchProjectSelector();
    document.getElementById("scan-project-select").value = projectId;
    applyProjectToLaunchForm(projectId);
  }

  document.getElementById("scan-project-select").addEventListener("change", (e) => {
    if (e.target.value) applyProjectToLaunchForm(e.target.value);
  });

  const targetBoxes = [
    { chk: "enable-git", box: "box-git", body: "body-git" },
    { chk: "enable-docker", box: "box-docker", body: "body-docker" },
    { chk: "enable-dast", box: "box-dast", body: "body-dast" },
    { chk: "enable-cron", box: "box-cron", body: "body-cron" },
  ];

  function syncTargetToggles() {
    targetBoxes.forEach(({ chk, box, body }) => {
      const el = document.getElementById(chk);
      if (!el) return;
      const checked = el.checked;
      document.getElementById(box).classList.toggle("enabled", checked);
      document.getElementById(body).classList.toggle("hidden", !checked);
    });
    document.getElementById("git-auth-fields").classList.toggle("hidden", !document.getElementById("enable-git-auth").checked);
    document.getElementById("docker-auth-fields").classList.toggle("hidden", !document.getElementById("enable-docker-auth").checked);
    updateExecutionPreview();
  }

  document.querySelectorAll(".target-header").forEach((hdr) => {
    hdr.addEventListener("click", (e) => {
      const chkId = hdr.dataset.toggle;
      const chk = document.getElementById(chkId);
      if (e.target !== chk) chk.checked = !chk.checked;
      syncTargetToggles();
    });
  });

  ["enable-git-auth", "enable-docker-auth"].forEach((id) => {
    document.getElementById(id).addEventListener("change", syncTargetToggles);
  });

  document.getElementById("cron-preset").addEventListener("change", (e) => {
    const val = e.target.value;
    const expr = document.getElementById("cron-expression");
    if (val !== "custom") expr.value = val;
  });

  document.getElementById("cron-expression").addEventListener("input", () => {
    const preset = document.getElementById("cron-preset");
    const val = document.getElementById("cron-expression").value.trim();
    const match = Array.from(preset.options).find((o) => o.value === val);
    preset.value = match ? val : "custom";
  });

  function updateExecutionPreview() {
    const preview = document.getElementById("execution-preview");
    if (!preview) return;
    const gitOn = document.getElementById("enable-git").checked;
    const dockerOn = document.getElementById("enable-docker").checked;
    const dastOn = document.getElementById("enable-dast").checked;
    const cronOn = document.getElementById("enable-cron").checked;

    const scanners = [];
    if (gitOn) scanners.push("SAST (Semgrep)", "SCA & Secrets (Trivy FS Offline)", "IaC (Checkov)");
    if (dockerOn) scanners.push("Container Image (Trivy Image)");
    if (dastOn) scanners.push("DAST (OWASP ZAP Baseline)");

    if (!scanners.length) {
      preview.innerHTML = '<div class="alert alert-error">Enable at least one scan target (Git, Container, or Web URL).</div>';
      return;
    }

    const stepsHtml = [
      `<div class="pipeline-step"><div class="pipeline-badge">1</div><div><strong>Input Agent</strong><div class="hint">Validates targets, isolates per-scan workspace, and clones Git repo if enabled.</div></div></div>`,
      `<div class="pipeline-step"><div class="pipeline-badge">2</div><div><strong>Concurrent Scanner Agents (${scanners.length})</strong><div class="pill-list">${scanners.map((s) => `<span class="pill">${esc(s)}</span>`).join("")}</div></div></div>`,
      `<div class="pipeline-step"><div class="pipeline-badge">3</div><div><strong>Reporting, Encryption &amp; Security Graph</strong><div class="hint">Normalizes findings, builds Security Graph, runs Ollama compliance synthesis &amp; encrypts in the database.</div></div></div>`,
    ];

    if (cronOn) {
      const expr = document.getElementById("cron-expression").value.trim() || "0 2 * * *";
      stepsHtml.push(
        `<div class="pipeline-step"><div class="pipeline-badge">↻</div><div><strong>Recurrent Cron Registered</strong><div class="hint">Schedule: <code>${esc(expr)}</code> (UTC)</div></div></div>`
      );
    }
    preview.innerHTML = stepsHtml.join("");
  }

  document.getElementById("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const feedback = document.getElementById("form-feedback");
    const submitBtn = document.getElementById("submit-btn");
    feedback.innerHTML = "";

    const appTag = document.getElementById("app-tag").value.trim();
    if (!appTag || !/^[a-zA-Z0-9._-]+$/.test(appTag)) {
      feedback.innerHTML = '<div class="alert alert-error">Please provide a valid Application Identifier (letters, numbers, ., _, -).</div>';
      return;
    }

    const payload = { app_tag: appTag };
    const selectedProjId = document.getElementById("scan-project-select").value;
    if (selectedProjId) payload.project_id = selectedProjId;

    if (document.getElementById("enable-git").checked) {
      const url = document.getElementById("git-url").value.trim();
      if (!url) {
        feedback.innerHTML = '<div class="alert alert-error">Git Repository URL is required when Git target is enabled.</div>';
        return;
      }
      payload.git = { url, branch: document.getElementById("git-branch").value.trim() || "main" };
      if (document.getElementById("enable-git-auth").checked) {
        const user = document.getElementById("git-username").value.trim();
        const token = document.getElementById("git-token").value.trim();
        if (user) payload.git.username = user;
        if (token) payload.git.token = token;
      }
    }

    if (document.getElementById("enable-docker").checked) {
      const image = document.getElementById("docker-image").value.trim();
      if (!image) {
        feedback.innerHTML = '<div class="alert alert-error">Container Image reference is required when Container target is enabled.</div>';
        return;
      }
      payload.docker = { image };
      if (document.getElementById("enable-docker-auth").checked) {
        const reg = document.getElementById("docker-registry").value.trim();
        const user = document.getElementById("docker-username").value.trim();
        const pass = document.getElementById("docker-password").value;
        if (reg) payload.docker.registry_url = reg;
        if (user) payload.docker.username = user;
        if (pass) payload.docker.password = pass;
      }
    }

    if (document.getElementById("enable-dast").checked) {
      const webUrl = document.getElementById("web-url").value.trim();
      if (!webUrl) {
        feedback.innerHTML = '<div class="alert alert-error">Target Web URL is required when DAST target is enabled.</div>';
        return;
      }
      payload.web_url = webUrl;
    }

    if (!payload.git && !payload.docker && !payload.web_url) {
      feedback.innerHTML = '<div class="alert alert-error">Please enable and configure at least one scan target.</div>';
      return;
    }

    if (document.getElementById("enable-cron").checked) {
      const cron = document.getElementById("cron-expression").value.trim();
      if (!cron) {
        feedback.innerHTML = '<div class="alert alert-error">Please enter a 5-field cron expression or disable Recurrent Schedule.</div>';
        return;
      }
      payload.cron_schedule = cron;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Preparing Workspace & Dispatching Agents...";

    try {
      const res = await apiFetch("/scans/trigger", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
        throw new Error(msg || "Failed to launch scan.");
      }

      feedback.innerHTML = `<div class="alert alert-success">Scan <code>${esc(data.scan_id)}</code> dispatched! Running scanners: ${(data.scanners_to_run || []).join(", ")}.</div>`;
      showToast(`Scan ${data.scan_id} started`, "success");
      startTrackingScan(data);
    } catch (err) {
      feedback.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Launch Security Scan";
    }
  });

  function startTrackingScan(scanInfo) {
    if (state.pollTimer) clearInterval(state.pollTimer);

    const card = document.getElementById("live-tracker-card");
    const badge = document.getElementById("live-state-badge");
    const meta = document.getElementById("live-scan-meta");
    const details = document.getElementById("live-scan-details");

    card.classList.remove("hidden");
    badge.textContent = "RUNNING";
    badge.className = "tag";
    meta.innerHTML = `Scan ID: <code>${esc(scanInfo.scan_id)}</code> • Task: <code>${esc(scanInfo.task_id)}</code>`;
    details.innerHTML = `
      <div class="hint">Waiting for scanner containers and reporting agent to complete...</div>
      <div style="margin-top:10px;"><button type="button" class="btn btn-sm" id="tracker-view-logs-btn">Inspect Live Scan Logs</button></div>
    `;
    document.getElementById("tracker-view-logs-btn").addEventListener("click", () => openScanLogsView(scanInfo.scan_id));

    const poll = async () => {
      try {
        const res = await apiFetch(`/scans/status/${encodeURIComponent(scanInfo.task_id)}`);
        if (!res.ok) return;
        const st = await res.json();
        badge.textContent = st.state;

        if (st.state === "SUCCESS") {
          clearInterval(state.pollTimer);
          badge.className = "sev-badge sev-PASS";
          const sum = (st.result && st.result.summary) || {};
          details.innerHTML = `
            <div class="alert alert-success">
              Scan completed! Threat Score: <strong>${sum.threat_score ?? 0}/100</strong> • Findings: <strong>${sum.total ?? 0}</strong>
            </div>
            <div style="margin-top:12px; display:flex; gap:8px;">
              <button class="btn btn-primary" style="flex:1;" id="open-completed-report">Open Security Graph &amp; Report</button>
              <button class="btn" id="open-completed-logs">Logs</button>
            </div>
          `;
          document.getElementById("open-completed-report").addEventListener("click", () => openReportInViewer(scanInfo.scan_id));
          document.getElementById("open-completed-logs").addEventListener("click", () => openScanLogsView(scanInfo.scan_id));
          loadOverviewData();
        } else if (st.state === "FAILURE") {
          clearInterval(state.pollTimer);
          badge.className = "sev-badge sev-CRITICAL";
          details.innerHTML = `<div class="alert alert-error">Scan pipeline failed: ${esc(st.result || "Unknown error")}</div>`;
        }
      } catch {
        // transient network error
      }
    };

    poll();
    state.pollTimer = setInterval(poll, 2500);
  }

  // ---------- SECURITY GRAPH & DETAILED REPORTS VIEW ----------
  async function loadReportsSummary() {
    const listEl = document.getElementById("reports-list");
    listEl.innerHTML = '<div class="hint">Loading reports...</div>';
    try {
      const res = await apiFetch("/scans/reports/summary");
      state.reportsSummary = await res.json();
      renderReportsList();
      if (!state.activeReport && state.reportsSummary.length > 0) {
        loadReportDetail(state.reportsSummary[0].scan_id);
      }
    } catch (err) {
      listEl.innerHTML = `<div class="alert alert-error">Failed to load reports: ${esc(err.message)}</div>`;
    }
  }

  function renderReportsList() {
    const listEl = document.getElementById("reports-list");
    const q = (document.getElementById("report-search").value || "").toLowerCase().trim();
    const filtered = state.reportsSummary.filter(
      (r) => !q || r.scan_id.toLowerCase().includes(q) || (r.app_tag || "").toLowerCase().includes(q)
    );

    if (!filtered.length) {
      listEl.innerHTML = '<div class="hint">No reports found.</div>';
      return;
    }

    listEl.innerHTML = filtered
      .map((r) => {
        const s = r.summary || {};
        const active = state.activeReport && state.activeReport.scan_id === r.scan_id ? "active" : "";
        const tLevel = s.threat_level || s.risk_rating || "MINIMAL";
        const tScore = s.threat_score ?? s.risk_score ?? 0;
        return `
          <div class="report-list-item ${active}" data-scan-id="${esc(r.scan_id)}">
            <div class="flex-between">
              <strong>${esc(r.app_tag)}</strong>
              <span class="sev-badge sev-${esc(tLevel)}">Threat ${tScore}</span>
            </div>
            <div class="hint mono" style="margin-top:4px;">${esc(r.scan_id)}</div>
            <div class="hint">${esc(formatDate(r.timestamp))}</div>
            <div class="pill-list" style="margin-top:8px;">
              <span class="pill">Findings: ${s.total ?? 0}</span>
              ${s.cross_domain_chains ? `<span class="pill">Chains: ${s.cross_domain_chains}</span>` : ""}
              <span class="pill">${(r.scanners_executed || []).join(", ")}</span>
            </div>
          </div>
        `;
      })
      .join("");

    listEl.querySelectorAll(".report-list-item").forEach((el) => {
      el.addEventListener("click", () => loadReportDetail(el.dataset.scanId));
    });
  }

  document.getElementById("report-search").addEventListener("input", renderReportsList);
  document.getElementById("refresh-reports-btn").addEventListener("click", loadReportsSummary);

  async function openReportInViewer(scanId) {
    switchTab("reports");
    await loadReportsSummary();
    await loadReportDetail(scanId);
  }

  async function loadReportDetail(scanId) {
    const container = document.getElementById("report-detail-container");
    container.innerHTML = '<div class="card"><div class="hint">Decrypting security graph &amp; full report...</div></div>';
    try {
      const res = await apiFetch(`/scans/reports/${encodeURIComponent(scanId)}`);
      if (!res.ok) throw new Error("Report not found");
      const report = await res.json();
      state.activeReport = report;
      state.graphState.highlightedNodeIds = new Set();
      state.graphState.selectedNodeId = null;
      state.graphState.zoom = 1;
      state.graphState.panX = 0;
      state.graphState.panY = 0;
      renderReportsList();
      renderReportDetail(report);
      if (window.location.pathname !== `/reports/${scanId}`) {
        window.history.replaceState({}, "", `/reports/${encodeURIComponent(scanId)}`);
      }
    } catch (err) {
      container.innerHTML = `<div class="card"><div class="alert alert-error">${esc(err.message)}</div></div>`;
    }
  }

  function renderSecurityGraphPanel(report) {
    const sg = report.security_graph || {};
    const graph = sg.graph || { nodes: [], edges: [], stats: {} };
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    const chains = sg.attack_chains || [];
    const score = sg.threat_score ?? 0;
    const level = sg.threat_level || "MINIMAL";
    const bd = sg.score_breakdown || {};
    const domScores = sg.domain_threat_scores || {};

    const svgEl = document.getElementById("sec-graph-svg");
    if (!svgEl) return;

    const width = 880;
    const height = 480;

    const crossNodes = new Set();
    chains.forEach((c) => (c.linked_node_ids || []).forEach((id) => crossNodes.add(id)));
    edges.forEach((e) => {
      if (e.type === "cross_domain_link") {
        crossNodes.add(e.source);
        crossNodes.add(e.target);
      }
    });

    const visibleNodes = nodes.filter((n) => {
      if (state.graphState.crossOnly && n.type !== "project" && !crossNodes.has(n.id)) return false;
      if (state.graphState.domainFilter !== "ALL") {
        const df = state.graphState.domainFilter;
        if (n.type === "domain" && n.label !== df) return false;
        if (n.type === "finding" && n.metadata && n.metadata.domain !== df) return false;
      }
      return true;
    });

    const visibleIds = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));

    const tiers = { project: [], domain: [], asset: [], finding: [], weakness: [] };
    visibleNodes.forEach((n) => {
      (tiers[n.type] || tiers.finding).push(n);
    });

    const tierY = { project: 52, domain: 145, asset: 255, finding: 365, weakness: 440 };
    const pos = {};
    Object.entries(tiers).forEach(([tName, list]) => {
      const y = tierY[tName] || 260;
      const count = list.length;
      list.forEach((n, idx) => {
        const spacing = width / (count + 1);
        const jitter = count > 8 && tName === "finding" ? (idx % 2 === 0 ? -16 : 16) : 0;
        pos[n.id] = { x: spacing * (idx + 1), y: y + jitter };
      });
    });

    const hl = state.graphState.highlightedNodeIds;
    const hasHighlight = hl.size > 0;

    const edgesMarkup = visibleEdges
      .map((e) => {
        const p1 = pos[e.source];
        const p2 = pos[e.target];
        if (!p1 || !p2) return "";
        const isCross = e.type === "cross_domain_link";
        const isHighlighted = hasHighlight && hl.has(e.source) && hl.has(e.target);
        const stroke = isCross ? "#f472b6" : isHighlighted ? "#38bdf8" : "#334155";
        const strokeWidth = isCross ? 2.4 : isHighlighted ? 2 : 1.1;
        const opacity = hasHighlight && !isHighlighted && !isCross ? 0.25 : isCross ? 0.95 : 0.7;
        const dash = isCross ? 'stroke-dasharray="6 4"' : "";
        return `<line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="${stroke}" stroke-width="${strokeWidth}" stroke-opacity="${opacity}" ${dash} />`;
      })
      .join("");

    const nodesMarkup = visibleNodes
      .map((n) => {
        const p = pos[n.id];
        const r = n.type === "project" ? 22 : n.type === "domain" ? 18 : n.type === "asset" ? 13 : n.type === "weakness" ? 12 : 9;
        const fill =
          n.type === "finding"
            ? SEV_COLORS[n.severity] || NODE_TYPE_COLORS.finding
            : NODE_TYPE_COLORS[n.type] || "#64748b";
        const isSelected = state.graphState.selectedNodeId === n.id;
        const isHighlighted = hl.has(n.id);
        const opacity = hasHighlight && !isHighlighted && !isSelected ? 0.35 : 1;
        const strokeColor = isSelected ? "#ffffff" : isHighlighted ? "#f472b6" : "#0f172a";
        const strokeW = isSelected || isHighlighted ? 3 : 1.5;
        const shortLabel = n.label.length > 20 ? n.label.slice(0, 18) + "…" : n.label;
        const showLabel = n.type !== "finding" || visibleNodes.length <= 24 || isSelected || isHighlighted;

        return `
          <g class="graph-node" data-node-id="${esc(n.id)}" transform="translate(${p.x}, ${p.y})" style="cursor:pointer; opacity:${opacity};">
            <circle r="${r}" fill="${fill}" stroke="${strokeColor}" stroke-width="${strokeW}"></circle>
            ${n.type === "project" || n.type === "domain" ? `<text y="4" text-anchor="middle" fill="#fff" font-size="10" font-weight="800">${n.threat_score ?? 0}</text>` : ""}
            ${showLabel ? `<text y="${r + 13}" text-anchor="middle" fill="#cbd5e1" font-size="10">${esc(shortLabel)}</text>` : ""}
            <title>${esc(n.type.toUpperCase())}: ${esc(n.label)} (Threat ${n.threat_score}/100, ${n.severity})</title>
          </g>
        `;
      })
      .join("");

    const z = state.graphState.zoom;
    const px = state.graphState.panX;
    const py = state.graphState.panY;

    svgEl.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svgEl.innerHTML = `<g transform="translate(${px}, ${py}) scale(${z})">${edgesMarkup}${nodesMarkup}</g>`;

    svgEl.querySelectorAll(".graph-node").forEach((g) => {
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const nid = g.dataset.nodeId;
        state.graphState.selectedNodeId = nid;
        const node = nodes.find((x) => x.id === nid);
        const neighbors = new Set([nid]);
        edges.forEach((e) => {
          if (e.source === nid) neighbors.add(e.target);
          if (e.target === nid) neighbors.add(e.source);
        });
        state.graphState.highlightedNodeIds = neighbors;
        renderSecurityGraphPanel(report);
        renderNodeInspector(node, edges, nodes);
      });
    });

    const threatBox = document.getElementById("threat-score-panel");
    if (threatBox) {
      const tCol = threatColor(score);
      threatBox.innerHTML = `
        <div class="threat-gauge-box">
          <div class="threat-score-circle" style="border-color:${tCol}; color:${tCol};">${score}</div>
          <div>
            <div style="font-size:12px; color:var(--text-muted); text-transform:uppercase;">Composite Threat Score</div>
            <div style="font-size:18px; font-weight:800;">${score} / 100 <span class="sev-badge sev-${esc(level)}">${esc(level)}</span></div>
            <div class="hint">${(graph.stats || {}).cross_domain_chains || 0} cross-domain attack chain(s) • ${(graph.stats || {}).correlated_findings || 0} linked finding(s)</div>
          </div>
        </div>
        <div class="factor-row">
          <div class="flex-between"><span>Severity Exposure</span><strong>${bd.severity_exposure ?? 0} / 45</strong></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.min(100, ((bd.severity_exposure || 0) / 45) * 100)}%"></div></div>
        </div>
        <div class="factor-row">
          <div class="flex-between"><span>Exploitability &amp; Secrets</span><strong>${bd.exploitability_and_secrets ?? 0} / 20</strong></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.min(100, ((bd.exploitability_and_secrets || 0) / 20) * 100)}%"></div></div>
        </div>
        <div class="factor-row">
          <div class="flex-between"><span>Cross-Domain Correlation</span><strong>${bd.cross_domain_correlation ?? 0} / 25</strong></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.min(100, ((bd.cross_domain_correlation || 0) / 25) * 100)}%; background:linear-gradient(90deg,#f472b6,#ef4444);"></div></div>
        </div>
        <div class="factor-row">
          <div class="flex-between"><span>Remediation Friction</span><strong>${bd.remediation_friction ?? 0} / 10</strong></div>
          <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${Math.min(100, ((bd.remediation_friction || 0) / 10) * 100)}%"></div></div>
        </div>
        <div class="pill-list" style="margin-top:10px;">
          ${Object.entries(domScores).map(([d, sc]) => `<span class="pill">${esc(d)}: ${sc}/100</span>`).join("")}
        </div>
      `;
    }
  }

  function renderNodeInspector(node, edges, nodes) {
    const el = document.getElementById("graph-node-inspector");
    if (!el || !node) return;
    const connected = edges
      .filter((e) => e.source === node.id || e.target === node.id)
      .map((e) => {
        const otherId = e.source === node.id ? e.target : e.source;
        const other = nodes.find((n) => n.id === otherId);
        return other ? `${other.type}: ${other.label} (${e.type})` : otherId;
      });
    const m = node.metadata || {};
    el.innerHTML = `
      <div class="flex-between">
        <strong>${esc(node.label)}</strong>
        <span class="sev-badge sev-${esc(node.severity)}">${esc(node.severity)} • Threat ${node.threat_score}/100</span>
      </div>
      <div class="hint mono" style="margin-top:4px;">Type: ${esc(node.type)} ${m.rule_id ? `• Rule: ${esc(m.rule_id)}` : ""}</div>
      ${m.location ? `<div class="hint mono">Location: ${esc(m.location)}</div>` : ""}
      ${m.description ? `<p style="font-size:12px; margin:8px 0;">${esc(m.description)}</p>` : ""}
      ${m.remediation ? `<p style="font-size:12px; margin:8px 0;"><strong>Remediation:</strong> ${esc(m.remediation)}</p>` : ""}
      ${connected.length ? `<div style="margin-top:8px;"><strong style="font-size:12px;">Connected Nodes (${connected.length}):</strong><div class="pill-list">${connected.slice(0, 12).map((c) => `<span class="pill">${esc(c)}</span>`).join("")}</div></div>` : ""}
    `;
  }

  function renderReportDetail(r) {
    const container = document.getElementById("report-detail-container");
    const s = r.summary || {};
    const sg = r.security_graph || {};
    const chains = sg.attack_chains || [];
    const tScore = sg.threat_score ?? s.threat_score ?? 0;
    const tLevel = sg.threat_level || s.threat_level || "MINIMAL";
    const rating = s.risk_rating || (s.critical > 0 ? "CRITICAL" : s.high > 0 ? "HIGH" : s.medium > 0 ? "MEDIUM" : s.total > 0 ? "LOW" : "PASS");
    const targets = r.targets || {};

    const canAnalyze = hasPerm("reports:analyze");
    const canDelete = hasPerm("reports:delete");

    const targetChips = [];
    if (targets.git) {
      targetChips.push(`<span class="pill">Git: ${esc(targets.git.url || targets.git.repo_dir || "repo")} (${esc(targets.git.branch || "main")}${targets.git.commit_short ? ` @ ${esc(targets.git.commit_short)}` : ""})</span>`);
    }
    if (targets.docker) targetChips.push(`<span class="pill">Container: ${esc(targets.docker.image)}</span>`);
    if (targets.web_url) targetChips.push(`<span class="pill">DAST URL: ${esc(targets.web_url)}</span>`);

    const byDomain = s.by_domain || {};
    const domainCardsHtml = Object.keys(byDomain).length
      ? `<div class="domain-bars">${Object.entries(byDomain)
          .map(
            ([dom, c]) => `
            <div class="domain-card">
              <div class="flex-between"><strong>${esc(dom)}</strong><strong>${c.total} findings</strong></div>
              <div class="hint" style="margin-top:6px;">Crit: ${c.critical} • High: ${c.high} • Med: ${c.medium} • Low: ${c.low} • Info: ${c.info}</div>
            </div>`
          )
          .join("")}</div>`
      : "";

    const scannerDetails = r.scanner_details || r.scanner_statuses || [];
    const scannerRows = scannerDetails
      .map((sd) => {
        const errs = (sd.errors || []).join("; ");
        const status = sd.status || (sd.exit_code === -1 ? "FAILED" : "COMPLETED");
        return `
          <tr>
            <td><strong>${esc(sd.domain)}</strong></td>
            <td>${esc(sd.tool)}</td>
            <td><strong class="status-${esc(status)}">${esc(status)}</strong></td>
            <td>${esc(sd.exit_code)}</td>
            <td>${esc(sd.findings_count ?? "-")}</td>
            <td>${esc(sd.duration_seconds ?? "-")}</td>
            <td>${esc(sd.tool_version || "-")}</td>
            <td style="max-width:300px; word-break:break-word;">${esc(errs || "OK")}</td>
          </tr>`;
      })
      .join("");

    const execSum = r.executive_summary || {};
    const highlightsHtml = (execSum.highlights || []).map((h) => `<li>${esc(h)}</li>`).join("");
    const remPlanHtml = (r.remediation_plan || execSum.remediation_plan || [])
      .map((item) => `<li><strong>[${esc(item.priority)}] ${esc(item.category)}:</strong> ${esc(item.action)}</li>`)
      .join("");

    const pkgUpgrades = s.package_upgrade_targets || [];
    const pkgHtml = pkgUpgrades.length
      ? `
        <div class="card">
          <h3 class="card-title">Package Upgrade Targets</h3>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Package</th><th>Installed</th><th>Fixed Version(s)</th><th>Severity</th><th>CVEs</th></tr></thead>
              <tbody>
                ${pkgUpgrades
                  .map(
                    (p) => `
                  <tr>
                    <td><code>${esc(p.package)}</code></td>
                    <td><code>${esc((p.installed_versions || []).join(", "))}</code></td>
                    <td><code>${esc((p.fixed_versions || []).join(", ") || "No fix available")}</code></td>
                    <td><span class="sev-badge sev-${esc(p.highest_severity)}">${esc(p.highest_severity)}</span></td>
                    <td>${esc((p.cves || []).join(", "))}</td>
                  </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>`
      : "";

    const findings = r.findings || [];
    const uniqueDomains = [...new Set(findings.map((f) => f.domain).filter(Boolean))];
    const uniqueScanners = [...new Set(findings.map((f) => f.scanner).filter(Boolean))];

    const chainsHtml = chains.length
      ? chains
          .map(
            (c, i) => `
          <div class="chain-item" data-chain-idx="${i}">
            <div class="flex-between">
              <strong style="font-size:13px;">${esc(c.title)}</strong>
              <span class="sev-badge sev-${esc(c.severity)}">${esc(c.severity)} (+${c.threat_contribution} pts)</span>
            </div>
            <div class="hint" style="margin-top:4px; color:#cbd5e1;">${esc(c.description)}</div>
          </div>`
          )
          .join("")
      : '<div class="hint">No cross-domain attack chains detected across executed domains.</div>';

    container.innerHTML = `
      <div class="card">
        <div class="flex-between">
          <div>
            <h2 class="card-title" style="font-size:20px;">
              ${esc(r.app_tag)}
              <span class="sev-badge sev-${esc(tLevel)}">Threat ${tScore}/100 (${esc(tLevel)})</span>
              <span class="sev-badge sev-${esc(rating)}">Risk ${esc(rating)}</span>
            </h2>
            <div class="hint mono">Scan ID: ${esc(r.scan_id)} • Completed: ${esc(formatDate(r.timestamp))}${r.duration_seconds !== null && r.duration_seconds !== undefined ? ` • Duration: ${esc(r.duration_seconds)}s` : ""}</div>
            <div class="pill-list" style="margin-top:8px;">${targetChips.join("")}</div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="btn btn-sm btn-primary report-detail-pdf-btn" data-kind="vulnerability" data-scan-id="${esc(r.scan_id)}">Vuln PDF</button>
            <button type="button" class="btn btn-sm btn-primary report-detail-pdf-btn" data-kind="compliance" data-scan-id="${esc(r.scan_id)}">Compliance PDF</button>
            <button type="button" class="btn btn-sm btn-primary report-detail-pdf-btn" data-kind="risk" data-scan-id="${esc(r.scan_id)}">Risk PDF</button>
            <button type="button" class="btn btn-sm" id="report-view-logs-btn">Scan Logs</button>
            <a class="btn btn-sm" href="/scans/reports/${encodeURIComponent(r.scan_id)}?download=true">JSON</a>
            <a class="btn btn-sm" href="/scans/reports/${encodeURIComponent(r.scan_id)}/markdown?download=true">Markdown</a>
            <a class="btn btn-sm" href="/scans/reports/${encodeURIComponent(r.scan_id)}/html" target="_blank">Printable HTML</a>
            ${canDelete ? `<button class="btn btn-sm btn-danger" id="delete-report-btn">Delete</button>` : ""}
          </div>
        </div>

        <div class="sev-grid">
          <div class="sev-stat"><div class="count" style="color:var(--critical)">${s.critical ?? 0}</div><div class="label">Critical</div></div>
          <div class="sev-stat"><div class="count" style="color:var(--high)">${s.high ?? 0}</div><div class="label">High</div></div>
          <div class="sev-stat"><div class="count" style="color:var(--medium)">${s.medium ?? 0}</div><div class="label">Medium</div></div>
          <div class="sev-stat"><div class="count" style="color:var(--low)">${s.low ?? 0}</div><div class="label">Low</div></div>
          <div class="sev-stat"><div class="count" style="color:var(--info)">${s.info ?? 0}</div><div class="label">Info</div></div>
          <div class="sev-stat"><div class="count">${s.total ?? 0}</div><div class="label">Total</div></div>
        </div>
        ${domainCardsHtml}
      </div>

      <div class="card">
        <div class="flex-between" style="margin-bottom:12px;">
          <div>
            <h3 class="card-title">Correlated Security Graph &amp; Threat Score</h3>
            <p class="card-desc" style="margin-bottom:0;">Links vulnerabilities across SAST, SCA, IaC, Container Security, and DAST.</p>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
            <select id="graph-domain-filter" style="width:auto; padding:5px 10px; font-size:12px;">
              <option value="ALL">All Domains</option>
              ${(r.scanners_executed || []).map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("")}
            </select>
            <label class="sub-toggle" style="margin:0; font-size:12px;">
              <input type="checkbox" id="graph-cross-only" />
              <span>Cross-Domain Links Only</span>
            </label>
            <button class="btn btn-sm" id="graph-zoom-in">+</button>
            <button class="btn btn-sm" id="graph-zoom-out">-</button>
            <button class="btn btn-sm" id="graph-reset">Reset</button>
          </div>
        </div>

        <div class="graph-layout">
          <div>
            <div class="graph-canvas-wrap">
              <svg id="sec-graph-svg"></svg>
              <div class="graph-legend">
                <span class="legend-item"><span class="legend-dot" style="background:#38bdf8"></span> Project</span>
                <span class="legend-item"><span class="legend-dot" style="background:#818cf8"></span> Domain</span>
                <span class="legend-item"><span class="legend-dot" style="background:#14b8a6"></span> Asset</span>
                <span class="legend-item"><span class="legend-dot" style="background:#f97316"></span> Finding</span>
                <span class="legend-item"><span class="legend-dot" style="background:#f472b6"></span> Shared CWE/CVE &amp; Link</span>
              </div>
            </div>
            <div id="graph-node-inspector" class="target-box" style="margin-top:12px; margin-bottom:0;">
              <div class="hint">Click any node in the graph or any attack chain on the right to inspect correlated vulnerabilities.</div>
            </div>
          </div>

          <div>
            <div id="threat-score-panel"></div>
            <h4 style="margin:12px 0 8px; font-size:14px;">Cross-Domain Attack Chains (${chains.length})</h4>
            <div id="attack-chains-list">${chainsHtml}</div>
          </div>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Scanner Execution &amp; Health Telemetry</h3>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Domain</th><th>Tool</th><th>Status</th><th>Exit Code</th><th>Findings</th><th>Duration (s)</th><th>Version</th><th>Notes / Errors</th></tr>
            </thead>
            <tbody>${scannerRows}</tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Executive Risk Summary &amp; AI Compliance Analysis</h3>
        ${highlightsHtml ? `<ul>${highlightsHtml}</ul>` : ""}
        ${remPlanHtml ? `<ol>${remPlanHtml}</ol>` : ""}
        <div class="flex-between" style="margin:14px 0 8px;">
          <div>
            <h4 style="margin:0;">AI Compliance &amp; Remediation Synthesis</h4>
            ${
              r.ai_metadata && r.ai_metadata.model
                ? `<div class="hint">Generated by ${esc(r.ai_metadata.provider || "llm")} • Model: <code>${esc(r.ai_metadata.model)}</code> (${esc(r.ai_metadata.status || "ok")})</div>`
                : ""
            }
          </div>
          ${canAnalyze ? `<button class="btn btn-sm btn-primary" id="regenerate-ai-btn">Run / Refresh AI Analysis</button>` : ""}
        </div>
        <div class="markdown-body" id="ai-analysis-output">${renderMarkdownSafe(r.ai_compliance_analysis || "No AI synthesis available.")}</div>
      </div>

      ${pkgHtml}

      <div class="card">
        <div class="flex-between" style="margin-bottom:12px;">
          <h3 class="card-title" style="margin:0;">Detailed Findings (${findings.length})</h3>
          <span class="hint" id="findings-match-count"></span>
        </div>
        <div class="filter-bar">
          <input type="text" id="finding-search" placeholder="Search CVE, rule ID, file, package, URL, description..." />
          <select id="filter-severity">
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info / Unknown</option>
          </select>
          <select id="filter-domain">
            <option value="ALL">All Domains</option>
            ${uniqueDomains.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("")}
          </select>
          <select id="filter-scanner">
            <option value="ALL">All Scanners</option>
            ${uniqueScanners.map((sc) => `<option value="${esc(sc)}">${esc(sc)}</option>`).join("")}
          </select>
        </div>
        <div id="findings-list"></div>
      </div>
    `;

    renderSecurityGraphPanel(r);

    document.getElementById("report-view-logs-btn").addEventListener("click", () => openScanLogsView(r.scan_id));
    document.getElementById("graph-domain-filter").addEventListener("change", (e) => {
      state.graphState.domainFilter = e.target.value;
      renderSecurityGraphPanel(r);
    });
    document.getElementById("graph-cross-only").addEventListener("change", (e) => {
      state.graphState.crossOnly = e.target.checked;
      renderSecurityGraphPanel(r);
    });
    document.getElementById("graph-zoom-in").addEventListener("click", () => {
      state.graphState.zoom = Math.min(2.4, state.graphState.zoom + 0.2);
      renderSecurityGraphPanel(r);
    });
    document.getElementById("graph-zoom-out").addEventListener("click", () => {
      state.graphState.zoom = Math.max(0.5, state.graphState.zoom - 0.2);
      renderSecurityGraphPanel(r);
    });
    document.getElementById("graph-reset").addEventListener("click", () => {
      state.graphState.zoom = 1;
      state.graphState.panX = 0;
      state.graphState.panY = 0;
      state.graphState.highlightedNodeIds = new Set();
      state.graphState.selectedNodeId = null;
      state.graphState.domainFilter = "ALL";
      state.graphState.crossOnly = false;
      document.getElementById("graph-domain-filter").value = "ALL";
      document.getElementById("graph-cross-only").checked = false;
      renderSecurityGraphPanel(r);
    });

    const svgEl = document.getElementById("sec-graph-svg");
    let dragging = false;
    let lastX = 0;
    let lastY = 0;
    svgEl.addEventListener("mousedown", (e) => {
      if (e.target.closest(".graph-node")) return;
      dragging = true;
      lastX = e.clientX;
      lastY = e.clientY;
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      state.graphState.panX += e.clientX - lastX;
      state.graphState.panY += e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      renderSecurityGraphPanel(r);
    });
    window.addEventListener("mouseup", () => {
      dragging = false;
    });

    container.querySelectorAll(".chain-item").forEach((el) => {
      el.addEventListener("click", () => {
        const ch = chains[Number(el.dataset.chainIdx)];
        if (!ch) return;
        container.querySelectorAll(".chain-item").forEach((x) => x.classList.remove("active"));
        el.classList.add("active");
        const ids = new Set(ch.linked_node_ids || []);
        (ch.linked_finding_ids || []).forEach((fid) => ids.add(`finding:${fid}`));
        state.graphState.highlightedNodeIds = ids;
        state.graphState.selectedNodeId = null;
        renderSecurityGraphPanel(r);
      });
    });

    container.querySelectorAll(".report-detail-pdf-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sid = btn.dataset.scanId;
        const kind = btn.dataset.kind;
        downloadApiFile(`/scans/reports/${encodeURIComponent(sid)}/pdf/${kind}`, `${sid}_${kind}_report.pdf`);
      });
    });

    const aiBtn = document.getElementById("regenerate-ai-btn");
    if (aiBtn) {
      aiBtn.addEventListener("click", async () => {
        const out = document.getElementById("ai-analysis-output");
        aiBtn.disabled = true;
        aiBtn.textContent = "Generating with Local LLM...";
        try {
          const res = await apiFetch(`/scans/reports/${encodeURIComponent(r.scan_id)}/analyze`, { method: "POST" });
          if (!res.ok) throw new Error("Failed to run AI analysis.");
          const updated = await res.json();
          state.activeReport = updated;
          showToast("AI Compliance analysis refreshed.", "success");
          renderReportDetail(updated);
        } catch (err) {
          if (out) out.textContent = `AI analysis error: ${err.message}`;
          aiBtn.disabled = false;
          aiBtn.textContent = "Run / Refresh AI Analysis";
        }
      });
    }

    const delBtn = document.getElementById("delete-report-btn");
    if (delBtn) {
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Delete report ${r.scan_id}?`)) return;
        const res = await apiFetch(`/scans/reports/${encodeURIComponent(r.scan_id)}`, { method: "DELETE" });
        if (res.ok) {
          state.activeReport = null;
          window.history.replaceState({}, "", "/");
          container.innerHTML = '<div class="card"><div class="alert alert-success">Report deleted.</div></div>';
          showToast("Report deleted.", "info");
          loadReportsSummary();
        }
      });
    }

    const rerenderFindings = () => renderFindingsList(findings);
    ["finding-search", "filter-severity", "filter-domain", "filter-scanner"].forEach((id) => {
      document.getElementById(id).addEventListener("input", rerenderFindings);
      document.getElementById(id).addEventListener("change", rerenderFindings);
    });
    rerenderFindings();
  }

  function renderFindingsList(findings) {
    const listEl = document.getElementById("findings-list");
    const countEl = document.getElementById("findings-match-count");
    const q = (document.getElementById("finding-search").value || "").toLowerCase().trim();
    const sev = document.getElementById("filter-severity").value;
    const dom = document.getElementById("filter-domain").value;
    const scn = document.getElementById("filter-scanner").value;

    const filtered = findings.filter((f) => {
      if (sev !== "ALL") {
        if (sev === "INFO") {
          if (f.severity !== "INFO" && f.severity !== "UNKNOWN") return false;
        } else if (f.severity !== sev) {
          return false;
        }
      }
      if (dom !== "ALL" && f.domain !== dom) return false;
      if (scn !== "ALL" && f.scanner !== scn) return false;
      if (q) {
        const hay = [f.id, f.rule_id, f.title, f.location, f.description, f.remediation, (f.standards || []).join(" "), f.package && f.package.name]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    countEl.textContent = `Showing ${filtered.length} of ${findings.length}`;
    if (!filtered.length) {
      listEl.innerHTML = '<div class="hint">No findings match the current filters.</div>';
      return;
    }

    listEl.innerHTML = filtered
      .map((f) => {
        const cvssPill = f.cvss ? `<span class="pill">CVSS ${esc(f.cvss.score)} (${esc(f.cvss.source)})</span>` : "";
        const pkgHtml = f.package
          ? `<p><strong>Package:</strong> <code>${esc(f.package.name)}</code> | Installed: <code>${esc(f.package.installed_version)}</code> | Fixed: <code>${esc(f.package.fixed_version || "None")}</code></p>`
          : "";
        const iacHtml = f.iac_details
          ? `<p><strong>IaC Resource:</strong> <code>${esc(f.iac_details.resource)}</code> (Type: <code>${esc(f.iac_details.check_type || "N/A")}</code>)</p>`
          : "";
        const snippet =
          f.code_location && f.code_location.snippet
            ? `<div><strong>Code / Config Evidence:</strong><pre class="snippet">${esc(f.code_location.snippet)}</pre></div>`
            : "";
        const instances = (f.dast_details && f.dast_details.instances) || [];
        const dastHtml = instances.length
          ? `<div><strong>Affected DAST Instances (${instances.length}):</strong>
              <div class="table-wrap"><table><thead><tr><th>Method</th><th>URI</th><th>Param</th><th>Evidence</th></tr></thead><tbody>
              ${instances.map((inst) => `<tr><td>${esc(inst.method || "GET")}</td><td class="mono">${esc(inst.uri || "")}</td><td><code>${esc(inst.param || "-")}</code></td><td><code>${esc(inst.evidence || "-")}</code></td></tr>`).join("")}
              </tbody></table></div></div>`
          : "";
        const stds = (f.standards || []).length
          ? `<div class="pill-list">${f.standards.map((st) => `<span class="pill">${esc(st)}</span>`).join("")}</div>`
          : "";

        return `
          <div class="finding-card">
            <div class="finding-header">
              <div class="finding-title-group">
                <span class="sev-badge sev-${esc(f.severity)}">${esc(f.severity)}</span>
                <span class="pill">${esc(f.domain)}</span>
                <span class="pill">${esc(f.scanner)}</span>
                ${cvssPill}
                <strong>${f.id ? `${esc(f.id)} — ` : ""}${esc(f.title)}</strong>
              </div>
              <span class="hint mono">${esc(f.rule_id)}</span>
            </div>
            <div class="hint mono" style="margin-top:6px;">Location: ${esc(f.location)}</div>
            <div class="finding-body">
              ${stds}
              <p><strong>Description:</strong> ${esc(f.description)}</p>
              <p><strong>Remediation:</strong> ${esc(f.remediation || "N/A")}</p>
              ${pkgHtml}
              ${iacHtml}
              ${snippet}
              ${dastHtml}
            </div>
          </div>
        `;
      })
      .join("");
  }

  // ---------- Schedules ----------
  async function loadSchedules() {
    const tbody = document.getElementById("schedules-table-body");
    tbody.innerHTML = '<tr><td colspan="5" class="hint">Loading schedules...</td></tr>';
    try {
      const res = await apiFetch("/scans/schedules");
      const items = await res.json();
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="hint">No recurring scan schedules configured.</td></tr>';
        return;
      }
      const canCancel = hasPerm("schedules:write");
      tbody.innerHTML = items
        .map(
          (s) => `
          <tr>
            <td class="mono">${esc(s.job_id)}</td>
            <td>${esc(s.app_tag || "-")}</td>
            <td><code>${esc(s.cron_schedule || "-")}</code></td>
            <td>${esc(s.next_run_time)}</td>
            <td>${canCancel ? `<button class="btn btn-sm btn-danger delete-schedule-btn" data-job-id="${esc(s.job_id)}">Cancel</button>` : '<span class="hint">Read-only</span>'}</td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".delete-schedule-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const res = await apiFetch(`/scans/schedules/${encodeURIComponent(btn.dataset.jobId)}`, { method: "DELETE" });
          if (res.ok) {
            showToast("Schedule cancelled.", "info");
            loadSchedules();
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="alert-error">${esc(err.message)}</td></tr>`;
    }
  }
  document.getElementById("refresh-schedules-btn").addEventListener("click", loadSchedules);

  // ---------- LOGS & AUDIT TRAIL ----------
  document.querySelectorAll("[data-log-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-log-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const t = btn.dataset.logTab;
      document.getElementById("panel-scan-logs").classList.toggle("hidden", t !== "scan-logs");
      document.getElementById("panel-app-logs").classList.toggle("hidden", t !== "app-logs");
      if (t === "app-logs") loadAppLogs();
      else loadScanLogSummaries();
    });
  });

  async function openScanLogsView(scanId) {
    state.selectedScanLogId = scanId;
    switchTab("logs");
    document.querySelector('[data-log-tab="scan-logs"]').click();
    await loadScanLogSummaries();
    await loadScanLogsDetail(scanId);
  }

  async function loadScanLogSummaries() {
    const el = document.getElementById("scan-logs-summary-list");
    try {
      const res = await apiFetch("/logs/scans");
      const items = await res.json();
      if (!items.length) {
        el.innerHTML = '<div class="hint">No scan execution logs recorded yet. Run a scan to capture live scanner logs.</div>';
        return;
      }
      el.innerHTML = items
        .map(
          (item) => `
          <div class="report-list-item ${state.selectedScanLogId === item.scan_id ? "active" : ""}" data-scan-id="${esc(item.scan_id)}">
            <div class="flex-between">
              <strong>${esc(item.app_tag)}</strong>
              <span class="tag">${item.log_entries} events</span>
            </div>
            <div class="hint mono" style="margin-top:4px;">${esc(item.scan_id)}</div>
            <div class="hint">${esc(formatDate(item.last_log_at))}${item.error_entries ? ` • <span style="color:#fca5a5;">${item.error_entries} error(s)</span>` : ""}</div>
          </div>`
        )
        .join("");

      el.querySelectorAll(".report-list-item").forEach((node) => {
        node.addEventListener("click", () => loadScanLogsDetail(node.dataset.scanId));
      });
      if (!state.selectedScanLogId && items.length) {
        loadScanLogsDetail(items[0].scan_id);
      }
    } catch (err) {
      el.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  }

  async function loadScanLogsDetail(scanId) {
    if (!scanId) return;
    state.selectedScanLogId = scanId;
    const box = document.getElementById("scan-log-entries");
    const dom = document.getElementById("scan-log-domain-filter").value;
    document.getElementById("selected-scan-log-title").textContent = `Scan Logs: ${scanId}`;
    const dlBtn = document.getElementById("download-scan-log-btn");
    dlBtn.href = `/logs/scans/${encodeURIComponent(scanId)}/download`;
    dlBtn.classList.remove("hidden");

    try {
      const res = await apiFetch(`/logs/scans/${encodeURIComponent(scanId)}?domain=${encodeURIComponent(dom)}`);
      const data = await res.json();
      const entries = data.entries || [];
      document.getElementById("selected-scan-log-meta").textContent = `${entries.length} encrypted log entry(s)`;
      if (!entries.length) {
        box.innerHTML = '<div class="hint">No log entries recorded for this filter.</div>';
        return;
      }
      box.innerHTML = entries
        .map(
          (e) => `
          <div class="log-entry">
            <div>
              <span style="color:#64748b;">${esc(formatDate(e.created_at))}</span>
              <span class="sev-badge ${e.level === "ERROR" ? "sev-CRITICAL" : e.level === "WARNING" ? "sev-MEDIUM" : "sev-LOW"}" style="margin:0 4px;">${esc(e.level)}</span>
              ${e.domain ? `<span class="pill">${esc(e.domain)}</span>` : ""}
              <span class="pill">${esc(e.stage)}</span>
              <span style="color:#e2e8f0; margin-left:6px;">${esc(e.message)}</span>
            </div>
            ${e.raw_output ? `<pre class="log-raw">${esc(e.raw_output)}</pre>` : ""}
          </div>`
        )
        .join("");
    } catch (err) {
      box.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  }

  document.getElementById("refresh-scan-logs-btn").addEventListener("click", () => {
    loadScanLogSummaries();
    if (state.selectedScanLogId) loadScanLogsDetail(state.selectedScanLogId);
  });
  document.getElementById("scan-log-domain-filter").addEventListener("change", () => {
    if (state.selectedScanLogId) loadScanLogsDetail(state.selectedScanLogId);
  });

  async function loadAppLogs() {
    const tbody = document.getElementById("app-logs-table-body");
    const level = document.getElementById("app-log-level").value;
    const service = document.getElementById("app-log-service").value;
    const search = document.getElementById("app-log-search").value.trim();
    const params = new URLSearchParams({ level, service, limit: "150" });
    if (search) params.set("search", search);

    try {
      const res = await apiFetch(`/logs/app?${params.toString()}`);
      const data = await res.json();
      const items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="hint">No application logs matching filter.</td></tr>';
        return;
      }
      tbody.innerHTML = items
        .map(
          (l) => `
          <tr>
            <td class="mono" style="white-space:nowrap;">${esc(formatDate(l.timestamp))}</td>
            <td><span class="sev-badge ${l.level === "ERROR" ? "sev-CRITICAL" : l.level === "WARNING" ? "sev-MEDIUM" : "sev-LOW"}">${esc(l.level)}</span></td>
            <td><span class="pill">${esc(l.service)}</span></td>
            <td class="mono">${esc(l.event)}</td>
            <td>${esc(l.username || "system")}</td>
            <td>${esc(l.message)}</td>
          </tr>`
        )
        .join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="alert-error">${esc(err.message)}</td></tr>`;
    }
  }

  ["app-log-level", "app-log-service"].forEach((id) => {
    document.getElementById(id).addEventListener("change", loadAppLogs);
  });
  document.getElementById("app-log-search").addEventListener("input", loadAppLogs);
  document.getElementById("refresh-app-logs-btn").addEventListener("click", loadAppLogs);

  // ---------- TEAM, RBAC, ENCRYPTED DB & OLLAMA SETTINGS ----------
  async function loadAccessAndSettings() {
    if (!state.user) return;
    try {
      const [llmRes, secRes, rolesRes] = await Promise.all([
        apiFetch("/settings/llm"),
        apiFetch("/settings/security"),
        apiFetch("/auth/roles"),
      ]);
      if (llmRes.ok) renderLlmSettingsBox(await llmRes.json());
      if (secRes.ok) renderDbSecurityStats(await secRes.json());
      if (rolesRes.ok) renderRolesMatrix(await rolesRes.json());

      const isAdmin = state.user.role === "admin";
      document.getElementById("admin-rbac-panel").classList.toggle("hidden", !isAdmin);
      document.getElementById("llm-config-form").classList.toggle("hidden", !isAdmin);
      if (isAdmin) {
        await Promise.all([loadUsersTable(), loadInvitesTable()]);
      }
    } catch (err) {
      showToast(`Failed to load settings: ${err.message}`, "error");
    }
  }

  function renderLlmSettingsBox(cfg) {
    const box = document.getElementById("llm-status-box");
    const models = cfg.available_models || [];
    box.innerHTML = `
      <div class="flex-between">
        <strong>Provider: ${esc(cfg.provider)}</strong>
        <span class="sev-badge ${cfg.connected ? "sev-PASS" : "sev-MEDIUM"}">${cfg.connected ? "CONNECTED" : "NOT CONNECTED"}</span>
      </div>
      <div class="hint mono" style="margin-top:6px;">Configured Base URL: ${esc(cfg.base_url)}</div>
      ${cfg.resolved_base_url ? `<div class="hint mono">Resolved Reachable URL: ${esc(cfg.resolved_base_url)}</div>` : ""}
      <div class="hint mono">Active Model: ${esc(cfg.model)} (num_ctx=${esc(cfg.num_ctx)}, timeout=${esc(cfg.timeout_seconds)}s)</div>
      ${models.length ? `<div class="pill-list" style="margin-top:8px;">${models.map((m) => `<span class="pill">${esc(m)}</span>`).join("")}</div>` : ""}
      ${cfg.error ? `<div class="alert alert-error">${esc(cfg.error)}</div>` : ""}
    `;

    document.getElementById("llm-cfg-base-url").value = cfg.base_url || "";
    document.getElementById("llm-cfg-model").value = cfg.model || "";
    document.getElementById("llm-cfg-num-ctx").value = cfg.num_ctx || 4096;
    document.getElementById("llm-cfg-timeout").value = cfg.timeout_seconds || 180;
    document.getElementById("ollama-models-datalist").innerHTML = models.map((m) => `<option value="${esc(m)}"></option>`).join("");
  }

  document.getElementById("test-llm-btn").addEventListener("click", async () => {
    const btn = document.getElementById("test-llm-btn");
    btn.disabled = true;
    btn.textContent = "Probing Ollama...";
    try {
      const res = await apiFetch("/settings/llm/test", { method: "POST" });
      const cfg = await res.json();
      renderLlmSettingsBox(cfg);
      checkLlmStatus();
      showToast(cfg.connected ? `Connected to ${cfg.resolved_base_url}` : `Probe failed: ${cfg.error}`, cfg.connected ? "success" : "warning");
    } finally {
      btn.disabled = false;
      btn.textContent = "Test Connection";
    }
  });

  document.getElementById("llm-config-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("llm-cfg-feedback");
    fb.innerHTML = "";
    const payload = {
      base_url: document.getElementById("llm-cfg-base-url").value.trim(),
      model: document.getElementById("llm-cfg-model").value.trim(),
      num_ctx: Number(document.getElementById("llm-cfg-num-ctx").value || 4096),
      timeout_seconds: Number(document.getElementById("llm-cfg-timeout").value || 180),
    };
    const res = await apiFetch("/settings/llm", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (res.ok) {
      renderLlmSettingsBox(data);
      checkLlmStatus();
      showToast("LLM settings encrypted & saved.", "success");
    } else {
      fb.innerHTML = `<div class="alert alert-error">${esc(data.detail || "Failed to save LLM settings.")}</div>`;
    }
  });

  function renderDbSecurityStats(stats) {
    const enc = stats.encryption || {};
    const rec = stats.records || {};
    const kb = Math.round((stats.size_bytes || 0) / 1024);
    document.getElementById("db-security-stats").innerHTML = `
      <div class="target-box enabled" style="margin-bottom:10px;">
        <div class="flex-between">
          <strong>Cipher: ${esc(enc.algorithm || "AES-256-GCM")}</strong>
          <span class="sev-badge sev-PASS">ACTIVE</span>
        </div>
        <div class="hint mono" style="margin-top:6px;">Key Source: ${esc(enc.key_source)}</div>
        <div class="hint mono">Database: ${esc(stats.database_path)} (${kb} KB)</div>
      </div>
      <div class="pill-list">
        <span class="pill">Projects: ${rec.projects ?? 0}</span>
        <span class="pill">Scans/Reports: ${rec.scans ?? 0}</span>
        <span class="pill">Vulnerabilities: ${rec.vulnerabilities ?? 0}</span>
        <span class="pill">Scan Logs: ${rec.scan_logs ?? 0}</span>
        <span class="pill">Audit Logs: ${rec.application_logs ?? 0}</span>
        <span class="pill">Users: ${rec.users ?? 0}</span>
      </div>
    `;
  }

  function renderRolesMatrix(roles) {
    document.getElementById("rbac-roles-grid").innerHTML = roles
      .map(
        (r) => `
        <div class="role-card">
          <div class="flex-between">
            <strong style="text-transform:uppercase; font-size:13px;">${esc(r.role)}</strong>
            <span class="tag">${r.permissions.includes("*") ? "ALL" : r.permissions.length + " perms"}</span>
          </div>
          <p class="hint" style="margin:6px 0 8px; color:#cbd5e1;">${esc(r.description)}</p>
          <div class="pill-list">
            ${r.permissions.map((p) => `<span class="pill mono">${esc(p)}</span>`).join("")}
          </div>
        </div>`
      )
      .join("");
  }

  async function loadUsersTable() {
    const tbody = document.getElementById("users-table-body");
    const res = await apiFetch("/users");
    if (!res.ok) return;
    const users = await res.json();
    tbody.innerHTML = users
      .map(
        (u) => `
        <tr>
          <td><strong>${esc(u.full_name)}</strong><div class="hint mono">@${esc(u.username)}</div></td>
          <td>${esc(u.email)}</td>
          <td>
            <select class="user-role-sel" data-uid="${esc(u.user_id)}" style="padding:4px 8px; font-size:12px;" ${u.user_id === state.user.user_id ? "disabled" : ""}>
              <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
              <option value="security_engineer" ${u.role === "security_engineer" ? "selected" : ""}>security_engineer</option>
              <option value="developer" ${u.role === "developer" ? "selected" : ""}>developer</option>
              <option value="viewer" ${u.role === "viewer" ? "selected" : ""}>viewer</option>
            </select>
          </td>
          <td class="mono">${(u.assigned_projects || []).length ? esc(u.assigned_projects.join(", ")) : "All projects"}</td>
          <td><span class="sev-badge ${u.is_active ? "sev-PASS" : "sev-CRITICAL"}">${u.is_active ? "ACTIVE" : "DISABLED"}</span></td>
          <td class="hint">${esc(formatDate(u.last_login_at))}</td>
          <td>
            ${
              u.user_id !== state.user.user_id
                ? `<div style="display:flex; gap:6px;">
                    <button class="btn btn-sm toggle-user-btn" data-uid="${esc(u.user_id)}" data-active="${u.is_active}">${u.is_active ? "Disable" : "Enable"}</button>
                    <button class="btn btn-sm btn-danger delete-user-btn" data-uid="${esc(u.user_id)}" data-name="${esc(u.username)}">Remove</button>
                   </div>`
                : '<span class="hint">Current User</span>'
            }
          </td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll(".user-role-sel").forEach((sel) => {
      sel.addEventListener("change", async () => {
        const res = await apiFetch(`/users/${encodeURIComponent(sel.dataset.uid)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role: sel.value }),
        });
        if (res.ok) showToast("User role updated.", "success");
        else {
          const d = await res.json();
          showToast(d.detail || "Failed to update role", "error");
          loadUsersTable();
        }
      });
    });

    tbody.querySelectorAll(".toggle-user-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextActive = btn.dataset.active !== "true";
        const res = await apiFetch(`/users/${encodeURIComponent(btn.dataset.uid)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ is_active: nextActive }),
        });
        if (res.ok) {
          showToast(`User ${nextActive ? "enabled" : "disabled"}.`, "info");
          loadUsersTable();
        } else {
          const d = await res.json();
          showToast(d.detail || "Action denied.", "error");
        }
      });
    });

    tbody.querySelectorAll(".delete-user-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!confirm(`Remove user @${btn.dataset.name}?`)) return;
        const res = await apiFetch(`/users/${encodeURIComponent(btn.dataset.uid)}`, { method: "DELETE" });
        if (res.ok) {
          showToast("User removed.", "info");
          loadUsersTable();
        }
      });
    });
  }

  document.getElementById("refresh-users-btn").addEventListener("click", loadUsersTable);

  document.getElementById("admin-create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("admin-create-user-feedback");
    fb.innerHTML = "";
    const projRaw = document.getElementById("new-user-projects").value.trim();
    const assigned = projRaw ? projRaw.split(",").map((x) => x.trim()).filter(Boolean) : [];
    const res = await apiFetch("/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        full_name: document.getElementById("new-user-fullname").value.trim(),
        username: document.getElementById("new-user-username").value.trim(),
        email: document.getElementById("new-user-email").value.trim(),
        role: document.getElementById("new-user-role").value,
        password: document.getElementById("new-user-password").value,
        assigned_projects: assigned,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      e.target.reset();
      showToast(`Onboarded user @${data.username}`, "success");
      loadUsersTable();
    } else {
      fb.innerHTML = `<div class="alert alert-error">${esc(data.detail || "Failed to create user.")}</div>`;
    }
  });

  async function loadInvitesTable() {
    const tbody = document.getElementById("invites-table-body");
    const res = await apiFetch("/auth/invites");
    if (!res.ok) return;
    const invites = await res.json();
    if (!invites.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="hint">No active onboarding invites.</td></tr>';
      return;
    }
    tbody.innerHTML = invites
      .map(
        (inv) => `
        <tr>
          <td>${esc(inv.email)}</td>
          <td><span class="pill">${esc(inv.role)}</span></td>
          <td>${inv.used_at ? '<span class="sev-badge sev-PASS">USED</span>' : '<span class="tag">PENDING</span>'}</td>
          <td><button class="btn btn-sm btn-danger revoke-invite-btn" data-iid="${esc(inv.invite_id)}">Revoke</button></td>
        </tr>`
      )
      .join("");
    tbody.querySelectorAll(".revoke-invite-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res = await apiFetch(`/auth/invites/${encodeURIComponent(btn.dataset.iid)}`, { method: "DELETE" });
        if (res.ok) loadInvitesTable();
      });
    });
  }

  document.getElementById("admin-create-invite-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = document.getElementById("admin-invite-result");
    const projRaw = document.getElementById("inv-projects").value.trim();
    const assigned = projRaw ? projRaw.split(",").map((x) => x.trim()).filter(Boolean) : [];
    const res = await apiFetch("/auth/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: document.getElementById("inv-email").value.trim(),
        role: document.getElementById("inv-role").value,
        assigned_projects: assigned,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      out.innerHTML = `
        <div class="alert alert-success">
          <div><strong>Invite Token Generated</strong> (share securely with ${esc(data.email)}):</div>
          <code style="display:block; margin-top:6px; word-break:break-all;">${esc(data.invite_token)}</code>
        </div>`;
      e.target.reset();
      loadInvitesTable();
    } else {
      out.innerHTML = `<div class="alert alert-error">${esc(data.detail || "Failed to generate invite.")}</div>`;
    }
  });

  // ---------- Password Modal ----------
  document.getElementById("open-password-modal-btn").addEventListener("click", () => {
    document.getElementById("password-feedback").innerHTML = "";
    document.getElementById("password-modal").classList.remove("hidden");
  });
  document.getElementById("close-password-modal-btn").addEventListener("click", () => {
    document.getElementById("password-modal").classList.add("hidden");
  });
  document.getElementById("change-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("password-feedback");
    fb.innerHTML = "";
    const res = await apiFetch("/auth/me/password", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        current_password: document.getElementById("cur-password").value,
        new_password: document.getElementById("new-password").value,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      e.target.reset();
      document.getElementById("password-modal").classList.add("hidden");
      showToast("Password updated successfully.", "success");
    } else {
      fb.innerHTML = `<div class="alert alert-error">${esc(data.detail || "Password update failed.")}</div>`;
    }
  });

  // ---------- Global-Standards Risk Register & Governance Dossier ----------
  async function loadRisksView(preferredScanId = null) {
    const res = await apiFetch("/risks/assessments");
    if (!res.ok) return;
    state.riskAssessments = await res.json();

    const sel = document.getElementById("risk-scan-select");
    const prevVal = preferredScanId || sel.value;
    if (!state.riskAssessments.length) {
      sel.innerHTML = '<option value="">No completed scans yet</option>';
      state.activeDossier = null;
      renderEmptyRiskDossier();
      return;
    }

    sel.innerHTML = state.riskAssessments
      .map(
        (a) =>
          `<option value="${esc(a.scan_id)}">${esc(a.app_tag)} (${esc(a.scan_id)}) — Residual ${a.residual_risk_score}/100 [${esc(a.risk_level)}] (${esc(a.review_status)})</option>`
      )
      .join("");
    const targetId = state.riskAssessments.some((a) => a.scan_id === prevVal)
      ? prevVal
      : state.riskAssessments[0].scan_id;
    sel.value = targetId;
    await loadRiskDossier(targetId);
  }

  function renderEmptyRiskDossier() {
    document.getElementById("risk-kpi-inherent").textContent = "0 / 100";
    document.getElementById("risk-kpi-residual").textContent = "0 / 100";
    document.getElementById("risk-kpi-pages").textContent = "0";
    document.getElementById("risk-kpi-review").textContent = "NO SCANS";
    document.getElementById("risk-matrix-widget").innerHTML = '<div class="hint">Run a scan to generate your global-standards 5×5 risk matrix.</div>';
    document.getElementById("risk-standards-widget").innerHTML = '<div class="hint">No standards mapped yet.</div>';
    document.getElementById("risk-pages-table-body").innerHTML = '<tr><td colspan="9" class="hint">No page/asset risks recorded yet. Launch a security scan first.</td></tr>';
  }

  async function loadRiskDossier(scanId) {
    if (!scanId) return;
    const res = await apiFetch(`/risks/assessments/${encodeURIComponent(scanId)}`);
    if (!res.ok) {
      showToast("Failed to load risk dossier.", "error");
      return;
    }
    state.activeDossier = await res.json();
    renderRiskDossier();
  }

  function renderRiskDossier() {
    const d = state.activeDossier;
    if (!d) return;
    document.dispatchEvent(new CustomEvent("edama:dossier",{detail:d.scan_id}));
    const s = d.summary || {};
    const rev = d.review || {};

    const inhEl = document.getElementById("risk-kpi-inherent");
    inhEl.textContent = `${s.inherent_risk_score ?? 0} / 100`;
    inhEl.style.color = threatColor(s.inherent_risk_score ?? 0);
    document.getElementById("risk-kpi-inherent-lvl").textContent = s.inherent_risk_level || "MINIMAL";

    const resEl = document.getElementById("risk-kpi-residual");
    resEl.textContent = `${s.residual_risk_score ?? 0} / 100`;
    resEl.style.color = threatColor(s.residual_risk_score ?? 0);
    document.getElementById("risk-kpi-residual-lvl").textContent = `${s.residual_risk_level || "MINIMAL"} (${s.mitigated_findings ?? 0} mitigated / ${s.open_findings ?? 0} open)`;

    document.getElementById("risk-kpi-pages").textContent = s.pages_assessed ?? 0;
    document.getElementById("risk-kpi-pages-foot").textContent = `${s.pages_at_critical_high ?? 0} Critical/High • ${s.cross_domain_chains ?? 0} Attack Chains`;

    document.getElementById("risk-kpi-review").textContent = rev.review_status || "PENDING_REVIEW";
    document.getElementById("risk-kpi-review-foot").textContent = rev.reviewer
      ? `Reviewed by ${rev.reviewer}`
      : "Ready for Risk Team review";

    document.getElementById("risk-sla-pill").textContent = `SLA: ${s.recommended_sla || "Monitor"}`;
    document.getElementById("risk-reviewer-meta").textContent = rev.reviewer
      ? `Last reviewed by ${rev.reviewer} on ${formatDate(rev.reviewed_at)}`
      : "Awaiting Risk Team sign-off";

    // Populate Review form
    document.getElementById("risk-rev-status").value = rev.review_status || "PENDING_REVIEW";
    document.getElementById("risk-rev-treatment").value = rev.treatment_decision || s.recommended_treatment || "MITIGATE";
    document.getElementById("risk-rev-sla-date").value = rev.target_sla_date || "";
    document.getElementById("risk-rev-owner").value = rev.business_owner || "";
    document.getElementById("risk-rev-notes").value = rev.reviewer_notes || "";

    renderRiskMatrix(d.matrix_5x5 || {});
    renderRiskStandards(d.standards_compliance || []);
    renderRiskPagesTable();
  }

  function renderRiskMatrix(matrixCells) {
    const cellLvl = (l, i) => {
      const m = l * i;
      if (m >= 20) return "CRITICAL";
      if (m >= 12) return "HIGH";
      if (m >= 6) return "MEDIUM";
      return "LOW";
    };
    let html = '<div class="risk-matrix-grid">';
    for (let l = 5; l >= 1; l--) {
      html += `<div class="matrix-axis-label">L${l}</div>`;
      for (let i = 1; i <= 5; i++) {
        const key = `${l}x${i}`;
        const items = matrixCells[key] || [];
        const lvl = cellLvl(l, i);
        html += `
          <div class="matrix-cell lvl-${lvl}" title="Likelihood ${l} × Impact ${i} = ${l * i}/25 (${items.join(", ") || "No surfaces"})">
            <div class="cell-count">${items.length}</div>
            <div style="font-size:10px; opacity:0.85;">${l * i}</div>
          </div>`;
      }
    }
    html += '<div class="matrix-axis-label"></div>';
    for (let i = 1; i <= 5; i++) {
      html += `<div class="matrix-axis-label">I${i}</div>`;
    }
    html += "</div>";
    document.getElementById("risk-matrix-widget").innerHTML = html;
  }

  function renderRiskStandards(standards) {
    const el = document.getElementById("risk-standards-widget");
    if (!standards.length) {
      el.innerHTML = '<div class="hint">No standards mapped.</div>';
      return;
    }
    el.innerHTML = standards
      .map((st) => {
        const sevCls = st.status === "FAIL" ? "CRITICAL" : st.status === "WARN" ? "MEDIUM" : "PASS";
        return `
          <div class="std-row">
            <div>
              <strong style="font-size:13px;">${esc(st.framework)}</strong>
              <div class="hint">${esc(st.scope)}</div>
              <div class="pill-list" style="margin-top:6px;">
                ${(st.controls_impacted || []).slice(0, 5).map((c) => `<span class="pill">${esc(c)}</span>`).join("")}
              </div>
            </div>
            <span class="sev-badge sev-${sevCls}">${esc(st.status)}</span>
          </div>`;
      })
      .join("");
  }

  function renderRiskPagesTable() {
    const tbody = document.getElementById("risk-pages-table-body");
    const d = state.activeDossier;
    if (!d || !(d.page_risks || []).length) {
      tbody.innerHTML = '<tr><td colspan="9" class="hint">No pages/assets in this scan dossier.</td></tr>';
      return;
    }
    const q = (document.getElementById("risk-page-search").value || "").toLowerCase().trim();
    const domF = document.getElementById("risk-domain-filter").value;
    const lvlF = document.getElementById("risk-level-filter").value;

    const filtered = (d.page_risks || []).filter((pr) => {
      if (domF !== "ALL" && pr.domain !== domF) return false;
      if (lvlF !== "ALL" && pr.residual_risk_level !== lvlF) return false;
      if (q) {
        const gs = pr.global_standards || {};
        const th = pr.threats || {};
        const hay = [
          pr.risk_id,
          pr.page_name,
          pr.display_name,
          pr.surface_type,
          pr.risk_statement,
          ...(th.stride || []),
          ...(th.mitre_attack || []),
          ...(gs.iso_27001_2022 || []),
          ...(gs.nist_sp_800_30_csf || []),
          ...(gs.owasp_top_10 || []),
          ...(gs.cves || []),
          ...(gs.cwes || []),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="hint">No page risks match the current filters.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered
      .map((pr) => {
        const gs = pr.global_standards || {};
        const th = pr.threats || {};
        const stdPills = [
          ...(gs.owasp_top_10 || []).slice(0, 1),
          ...(gs.iso_27001_2022 || []).slice(0, 1),
          ...(gs.nist_sp_800_30_csf || []).slice(0, 1),
        ];
        return `
          <tr class="clickable-row risk-page-row" data-risk-id="${esc(pr.risk_id)}">
            <td class="mono"><strong>${esc(pr.risk_id)}</strong></td>
            <td>
              <strong>${esc(pr.display_name)}</strong>
              <div class="hint">${esc(pr.surface_type)}</div>
            </td>
            <td><span class="pill">${esc(pr.domain)}</span></td>
            <td>
              <div style="font-size:12px;">${esc((th.stride || []).join(", "))}</div>
              <div class="hint">${esc((th.mitre_attack || []).slice(0, 2).join(" • "))}</div>
            </td>
            <td>
              <div class="pill-list" style="margin:0;">
                ${stdPills.map((s) => `<span class="pill">${esc(s)}</span>`).join("")}
                ${(gs.cves || []).slice(0, 2).map((c) => `<span class="pill">${esc(c)}</span>`).join("")}
              </div>
            </td>
            <td class="mono"><strong>${pr.likelihood}×${pr.impact}</strong> <span class="hint">(${pr.matrix_score}/25)</span></td>
            <td>
              <span class="hint">${pr.inherent_risk_score} →</span>
              <span class="sev-badge sev-${esc(pr.residual_risk_level)}">${pr.residual_risk_score}/100 (${esc(pr.residual_risk_level)})</span>
            </td>
            <td class="mono">${pr.open_findings} open / ${pr.mitigated_findings} fixed</td>
            <td>
              <div style="font-size:12px;"><strong>${esc(pr.treatment)}</strong></div>
              <div class="hint">Due ${esc(pr.target_sla_date)}</div>
            </td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".risk-page-row").forEach((row) => {
      row.addEventListener("click", () => openPageRiskDrawer(row.dataset.riskId));
    });
  }

  function openPageRiskDrawer(riskId) {
    const d = state.activeDossier;
    if (!d) return;
    const pr = (d.page_risks || []).find((x) => x.risk_id === riskId);
    if (!pr) return;
    const gs = pr.global_standards || {};
    const th = pr.threats || {};

    const badge = document.getElementById("drawer-sev-badge");
    badge.className = `sev-badge sev-${pr.residual_risk_level}`;
    badge.textContent = `${pr.residual_risk_level} (${pr.residual_risk_score}/100)`;
    document.getElementById("drawer-domain-pill").textContent = `${pr.risk_id} • ${pr.domain}`;

    const findingsHtml = (pr.linked_findings || [])
      .map(
        (f) => `
        <div class="finding-card" style="margin-bottom:8px;">
          <div class="flex-between">
            <span><span class="sev-badge sev-${esc(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.title)}</strong></span>
            <span class="triage-badge triage-${esc(f.triage_status || "OPEN")}">${esc(f.triage_status || "OPEN")}</span>
          </div>
          <div class="hint mono" style="margin-top:4px;">${esc(f.id)} • ${esc(f.rule_id)} • CVSS ${esc(f.cvss_score)} • ${esc(f.location)}</div>
          ${f.remediation ? `<div style="font-size:12px; color:#a7f3d0; margin-top:4px;"><strong>Fix:</strong> ${esc(f.remediation)}</div>` : ""}
        </div>`
      )
      .join("");

    document.getElementById("vuln-drawer-body").innerHTML = `
      <h3 style="margin:0 0 6px;">${esc(pr.display_name)}</h3>
      <div class="hint">${esc(pr.surface_type)} • Inherent Risk: <strong>${pr.inherent_risk_score}/100</strong> → Residual Risk: <strong>${pr.residual_risk_score}/100</strong></div>
      <div class="alert alert-success" style="margin-top:10px; background:rgba(56,189,248,0.08); border-color:rgba(56,189,248,0.3); color:#e2e8f0;">
        ${esc(pr.risk_statement)}
      </div>

      <div class="target-box" style="margin-top:12px;">
        <strong>NIST SP 800-30 Risk Matrix &amp; Treatment</strong>
        <div style="margin-top:6px; font-size:13px;">
          Likelihood: <strong>${pr.likelihood}/5 (${esc(pr.likelihood_label)})</strong> × Impact: <strong>${pr.impact}/5 (${esc(pr.impact_label)})</strong> = <strong>${pr.matrix_score}/25</strong>
        </div>
        <div class="hint" style="margin-top:4px;">Treatment: <strong>${esc(pr.treatment)}</strong> • SLA: <strong>${esc(pr.sla_window)}</strong> (Target: ${esc(pr.target_sla_date)})</div>
      </div>

      <div style="margin-top:12px;">
        <strong>Threat Modeling (STRIDE &amp; MITRE ATT&amp;CK)</strong>
        <div class="pill-list">${(th.stride || []).map((s) => `<span class="pill">${esc(s)}</span>`).join("")}</div>
        <div class="pill-list">${(th.mitre_attack || []).map((m) => `<span class="pill">${esc(m)}</span>`).join("")}</div>
      </div>

      <div style="margin-top:12px;">
        <strong>Global Standards Controls Impacted</strong>
        <div class="hint" style="margin-top:4px;"><strong>ISO/IEC 27001:2022:</strong> ${esc((gs.iso_27001_2022 || []).join("; "))}</div>
        <div class="hint" style="margin-top:4px;"><strong>NIST CSF / SP 800-30:</strong> ${esc((gs.nist_sp_800_30_csf || []).join("; "))}</div>
        <div class="hint" style="margin-top:4px;"><strong>OWASP / CIS / PCI-DSS:</strong> ${esc([...(gs.owasp_top_10 || []), ...(gs.cis_pci || [])].join("; "))}</div>
        ${(gs.cwes || []).length || (gs.cves || []).length ? `<div class="hint" style="margin-top:4px;"><strong>Weaknesses:</strong> ${esc([...(gs.cwes || []), ...(gs.cves || [])].join(", "))}</div>` : ""}
      </div>

      <div style="margin-top:14px;">
        <strong>Linked Vulnerabilities on this Page/Asset (${(pr.linked_findings || []).length})</strong>
        <div style="margin-top:8px;">${findingsHtml || '<div class="hint">No active vulnerabilities on this surface.</div>'}</div>
      </div>
    `;

    document.getElementById("vuln-drawer-backdrop").classList.remove("hidden");
    document.getElementById("vuln-drawer").classList.remove("hidden");
  }

  async function downloadRiskExport(format, openInTab = false) {
    if (!state.activeDossier) {
      showToast("Select a scan assessment first.", "warning");
      return;
    }
    const sid = state.activeDossier.scan_id;
    const url = `/risks/assessments/${encodeURIComponent(sid)}/export/${format}${format === "html" && !openInTab ? "?download=true" : ""}`;
    const res = await apiFetch(url);
    if (!res.ok) {
      showToast("Export failed.", "error");
      return;
    }
    const blob = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    if (openInTab) {
      window.open(blobUrl, "_blank");
    } else {
      const extMap = { pdf: "risk_report.pdf", html: "risk_dossier.html", markdown: "risk_dossier.md", csv: "risk_register.csv", json: "risk_dossier.json" };
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = `${sid}_${extMap[format] || format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    }
  }

  document.getElementById("risk-scan-select").addEventListener("change", (e) => loadRiskDossier(e.target.value));
  document.getElementById("risk-page-search").addEventListener("input", renderRiskPagesTable);
  document.getElementById("risk-domain-filter").addEventListener("change", renderRiskPagesTable);
  document.getElementById("risk-level-filter").addEventListener("change", renderRiskPagesTable);

  document.getElementById("recalc-risk-btn").addEventListener("click", async () => {
    if (!state.activeDossier) return;
    const res = await apiFetch(`/risks/assessments/${encodeURIComponent(state.activeDossier.scan_id)}/recalculate`, { method: "POST" });
    if (res.ok) {
      state.activeDossier = await res.json();
      renderRiskDossier();
      showToast("Risk dossier recalculated from latest scan & triage state.", "success");
    }
  });

  document.getElementById("export-risk-pdf-btn")?.addEventListener("click", () => downloadRiskExport("pdf", false));
  document.getElementById("export-risk-html-btn").addEventListener("click", () => downloadRiskExport("html", true));
  document.getElementById("export-risk-md-btn").addEventListener("click", () => downloadRiskExport("markdown", false));
  document.getElementById("export-risk-csv-btn").addEventListener("click", () => downloadRiskExport("csv", false));
  document.getElementById("export-risk-json-btn").addEventListener("click", () => downloadRiskExport("json", false));

  document.getElementById("risk-review-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeDossier) return;
    const fb = document.getElementById("risk-review-feedback");
    fb.textContent = "";
    const res = await apiFetch(`/risks/assessments/${encodeURIComponent(state.activeDossier.scan_id)}/review`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        review_status: document.getElementById("risk-rev-status").value,
        treatment_decision: document.getElementById("risk-rev-treatment").value,
        target_sla_date: document.getElementById("risk-rev-sla-date").value || null,
        business_owner: document.getElementById("risk-rev-owner").value.trim(),
        reviewer_notes: document.getElementById("risk-rev-notes").value.trim(),
      }),
    });
    const data = await res.json();
    if (res.ok) {
      state.activeDossier = data;
      renderRiskDossier();
      loadRisksView(data.scan_id);
      if (data.review.review_status === "ACCEPTED" && data.review.image_approval && state.user?.role === "admin") {
        document.dispatchEvent(new CustomEvent("edama:accepted",{detail:data.scan_id}));
      }
      showToast(`Risk sign-off saved (${data.review.review_status}).`, "success");
    } else {
      fb.textContent = data.detail || "Failed to save review.";
    }
  });

  // ---------- Zero-Day Threat Intel & Live Internet Correlation ----------
  async function loadThreatIntelView() {
    const params = new URLSearchParams();
    const q = document.getElementById("intel-query-input").value.trim();
    const sev = document.getElementById("intel-severity-filter").value;
    const matchedOnly = document.getElementById("intel-matched-only").checked;
    const kevOnly = document.getElementById("intel-kev-only").checked;
    const zdOnly = document.getElementById("intel-zd-only").checked;

    if (q) params.set("search", q);
    if (sev && sev !== "ALL") params.set("severity", sev);
    if (matchedOnly) params.set("matched_only", "true");
    if (kevOnly) params.set("kev_only", "true");
    if (zdOnly) params.set("zero_day_only", "true");

    const res = await apiFetch(`/threat-intel?${params.toString()}`);
    if (!res.ok) return;
    state.threatIntel = await res.json();
    renderThreatIntelView();
  }

  function renderThreatIntelView() {
    const data = state.threatIntel || {};
    const stats = data.stats || {};
    const meta = data.meta || {};
    const matches = data.app_matches || [];
    const entries = data.entries || [];

    document.getElementById("intel-kpi-total").textContent = stats.total_advisories ?? entries.length;
    document.getElementById("intel-kpi-kev").textContent = stats.kev_count ?? 0;
    document.getElementById("intel-kpi-zd").textContent = stats.zero_day_count ?? 0;
    document.getElementById("intel-kpi-matched").textContent = stats.matched_advisories ?? matches.length;

    const impacted = stats.impacted_apps || [];
    document.getElementById("intel-kpi-apps-foot").textContent = impacted.length
      ? `Impacted: ${impacted.join(", ")}`
      : "No apps matched yet";

    document.getElementById("intel-kpi-sync-foot").textContent = meta.last_synced_at
      ? `Synced ${formatDate(meta.last_synced_at)}`
      : "Click Sync Live Feeds";

    const badge = document.getElementById("nav-intel-badge");
    if (badge) badge.textContent = stats.matched_advisories ?? 0;

    const statusBar = document.getElementById("intel-sync-status-bar");
    if (meta.feed_status) {
      const parts = Object.entries(meta.feed_status).map(
        ([k, v]) => `${k}: ${v.fetched ?? 0}${v.error ? ` (warning)` : ""}`
      );
      statusBar.textContent = `Feed Telemetry — ${parts.join(" • ")}` + (meta.warnings && meta.warnings.length ? ` | Warnings: ${meta.warnings.join("; ")}` : "");
    } else {
      statusBar.textContent = "Feeds not synced yet. Click 'Sync Live Internet Feeds' to pull CISA KEV, NVD recent CVEs, OSV package advisories, and FIRST EPSS.";
    }

    document.getElementById("intel-matches-count-pill").textContent = `${matches.length} matched advisory(ies)`;
    const matchContainer = document.getElementById("intel-app-matches-container");
    if (!matches.length) {
      matchContainer.innerHTML = '<div class="hint">No current internet advisories match your scanned applications/packages (or sync live feeds above to check newly disclosed CVEs).</div>';
    } else {
      matchContainer.innerHTML = matches
        .slice(0, 25)
        .map((m) => {
          const hitRows = (m.matches || [])
            .slice(0, 4)
            .map(
              (h) => `
              <div style="font-size:12px; margin-top:4px; color:#cbd5e1;">
                <span class="pill">${esc(h.match_type)}</span>
                <strong>${esc(h.app_tag)}</strong> • <code>${esc(h.location || "")}</code> — ${esc(h.reason)}
                ${h.scan_id ? `<button type="button" class="btn btn-sm open-intel-scan-btn" data-scan-id="${esc(h.scan_id)}" style="margin-left:6px; padding:2px 7px;">Open Scan</button>` : ""}
              </div>`
            )
            .join("");
          return `
            <div class="intel-match-card conf-${esc(m.match_confidence)}">
              <div class="flex-between">
                <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                  <span class="sev-badge sev-${esc(m.severity)}">${esc(m.severity)}</span>
                  ${m.is_kev ? '<span class="badge-kev">CISA KEV</span>' : ""}
                  ${m.is_zero_day ? '<span class="badge-zd">ZERO-DAY</span>' : ""}
                  <strong>${esc(m.title)}</strong>
                </div>
                <span class="tag">${esc(m.match_confidence)} CONFIDENCE</span>
              </div>
              <div class="hint" style="margin-top:4px;">Impacted Apps: <strong>${esc((m.impacted_apps || []).join(", "))}</strong>${m.cvss_score ? ` • CVSS ${m.cvss_score}` : ""}${m.epss_score ? ` • EPSS ${(m.epss_score * 100).toFixed(1)}%` : ""}</div>
              ${hitRows}
              ${m.required_action ? `<div style="font-size:12px; color:#a7f3d0; margin-top:6px;"><strong>Required Action:</strong> ${esc(m.required_action)}</div>` : ""}
            </div>`;
        })
        .join("");

      matchContainer.querySelectorAll(".open-intel-scan-btn").forEach((btn) => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          openReportInViewer(btn.dataset.scanId);
        });
      });
    }

    document.getElementById("intel-feed-count-label").textContent = `${entries.length} shown`;
    const tbody = document.getElementById("intel-feed-table-body");
    if (!entries.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="hint">No advisories loaded. Click "Sync Live Internet Feeds" or search a CVE/package above.</td></tr>';
      return;
    }

    tbody.innerHTML = entries
      .map((e) => {
        const epssPct = e.epss_score !== null && e.epss_score !== undefined ? `${(e.epss_score * 100).toFixed(1)}%` : "—";
        const corrBadge = e.matched
          ? `<span class="sev-badge sev-CRITICAL">IMPACTED (${esc((e.impacted_apps || []).join(", "))})</span>`
          : '<span class="tag tag-muted">Not in Scans</span>';
        return `
          <tr class="clickable-row intel-entry-row" data-intel-id="${esc(e.intel_id)}">
            <td>
              <strong class="mono">${esc(e.intel_id)}</strong>
              <div style="font-size:12.5px; margin-top:2px;">${esc((e.title || "").slice(0, 110))}</div>
            </td>
            <td>
              <div style="display:flex; gap:4px; flex-wrap:wrap;">
                ${(e.sources || [e.source]).map((s) => `<span class="pill">${esc(s)}</span>`).join("")}
                ${e.is_kev ? '<span class="badge-kev">KEV</span>' : ""}
                ${e.is_zero_day ? '<span class="badge-zd">0-DAY</span>' : ""}
              </div>
            </td>
            <td>
              <span class="sev-badge sev-${esc(e.severity || "HIGH")}">${esc(e.severity || "HIGH")}</span>
              <div class="hint mono" style="margin-top:3px;">CVSS: ${e.cvss_score ?? "—"} • EPSS: ${epssPct}</div>
            </td>
            <td>
              <div>${esc(e.vendor || "—")}</div>
              <div class="hint">${esc(e.product || (e.affected_packages || []).slice(0, 3).join(", "))}</div>
            </td>
            <td class="hint">${esc((e.published_at || "").slice(0, 10) || "—")}</td>
            <td>${corrBadge}</td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".intel-entry-row").forEach((row) => {
      row.addEventListener("click", () => openIntelDrawer(row.dataset.intelId));
    });
  }

  function openIntelDrawer(intelId) {
    const e = (state.threatIntel.entries || []).find((x) => x.intel_id === intelId);
    if (!e) return;
    const badge = document.getElementById("drawer-sev-badge");
    badge.className = `sev-badge sev-${e.severity || "HIGH"}`;
    badge.textContent = e.severity || "HIGH";
    document.getElementById("drawer-domain-pill").textContent = (e.sources || [e.source]).join(" • ");

    const matchesHtml = (e.matches || []).length
      ? e.matches
          .map(
            (m) => `
            <div class="finding-card" style="margin-bottom:8px;">
              <div class="flex-between">
                <strong>${esc(m.app_tag)} — ${esc(m.match_type)}</strong>
                <span class="tag">${esc(m.confidence)}</span>
              </div>
              <div class="hint mono">${esc(m.location || "")} • Scan: ${esc(m.scan_id || "")}</div>
              <div style="font-size:12.5px; margin-top:4px;">${esc(m.reason)}</div>
            </div>`
          )
          .join("")
      : '<div class="hint">No matching findings or packages detected in your current scan results.</div>';

    document.getElementById("vuln-drawer-body").innerHTML = `
      <h3 style="margin:0 0 6px;">${esc(e.title)}</h3>
      <div class="hint mono">${esc(e.intel_id)} • Published: ${esc(e.published_at || "N/A")}</div>
      <div class="pill-list" style="margin-top:8px;">
        ${e.is_kev ? '<span class="badge-kev">CISA KEV EXPLOITED</span>' : ""}
        ${e.is_zero_day ? '<span class="badge-zd">ZERO-DAY / EMERGING</span>' : ""}
        ${e.cvss_score ? `<span class="pill">CVSS ${e.cvss_score}</span>` : ""}
        ${e.epss_score ? `<span class="pill">EPSS ${(e.epss_score * 100).toFixed(2)}%</span>` : ""}
        ${(e.cwes || []).map((c) => `<span class="pill">${esc(c)}</span>`).join("")}
      </div>
      ${e.zero_day_reason ? `<div class="alert alert-error" style="margin-top:10px;">${esc(e.zero_day_reason)}</div>` : ""}
      <div style="margin-top:12px;">
        <strong>Advisory Description</strong>
        <p style="font-size:13px; color:#cbd5e1; margin-top:4px;">${esc(e.description || "No description provided.")}</p>
        <strong>Required Action / Mitigation</strong>
        <p style="font-size:13px; color:#a7f3d0; margin-top:4px;">${esc(e.required_action || "Monitor vendor advisories and patch affected dependencies.")}</p>
      </div>
      <div style="margin-top:12px;">
        <strong>Correlation with Your Scan Results (${(e.matches || []).length})</strong>
        <div style="margin-top:8px;">${matchesHtml}</div>
      </div>
      ${
        (e.references || []).length
          ? `<div style="margin-top:12px;"><strong>References</strong><ul>${e.references.map((r) => `<li><a href="${esc(r)}" target="_blank" rel="noopener">${esc(r)}</a></li>`).join("")}</ul></div>`
          : ""
      }
    `;
    document.getElementById("vuln-drawer-backdrop").classList.remove("hidden");
    document.getElementById("vuln-drawer").classList.remove("hidden");
  }

  document.getElementById("sync-intel-btn").addEventListener("click", async () => {
    const btn = document.getElementById("sync-intel-btn");
    btn.disabled = true;
    btn.textContent = "Syncing Internet Feeds...";
    try {
      const res = await apiFetch("/threat-intel/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ days_back: 14, include_kev: true, include_nvd: true, include_osv: true }),
      });
      const data = await res.json();
      if (res.ok) {
        state.threatIntel = data;
        renderThreatIntelView();
        showToast(`Synced live internet feeds (${(data.stats && data.stats.matched_advisories) || 0} matched to your scans).`, "success");
      } else {
        showToast(data.detail || "Sync failed.", "error");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Sync Live Internet Feeds";
    }
  });

  document.getElementById("recorrelate-intel-btn").addEventListener("click", async () => {
    const res = await apiFetch("/threat-intel/correlate", { method: "POST" });
    if (res.ok) {
      const corr = await res.json();
      state.threatIntel = { ...state.threatIntel, ...corr };
      renderThreatIntelView();
      showToast("Re-correlated internet advisories with latest scan results.", "success");
    }
  });

  document.getElementById("intel-live-query-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = document.getElementById("intel-query-input").value.trim();
    if (!q) {
      loadThreatIntelView();
      return;
    }
    const btn = document.getElementById("intel-live-query-btn");
    btn.disabled = true;
    btn.textContent = "Querying...";
    try {
      const res = await apiFetch(`/threat-intel/query?q=${encodeURIComponent(q)}`);
      const data = await res.json();
      if (res.ok) {
        state.threatIntel = {
          ...state.threatIntel,
          stats: data.stats,
          app_matches: data.app_matches,
          entries: data.entries,
        };
        renderThreatIntelView();
        showToast(
          `Query "${q}": ${data.entries.length} internet advisory(ies), ${data.app_matches.length} scan match(es).`,
          data.app_matches.length ? "warning" : "info"
        );
      } else {
        showToast(data.detail || "Live query failed.", "error");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Query Internet & Scans";
    }
  });

  ["intel-severity-filter", "intel-matched-only", "intel-kev-only", "intel-zd-only"].forEach((id) => {
    document.getElementById(id).addEventListener("change", loadThreatIntelView);
  });

  document.getElementById("dl-app-intel-csv-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/application?format=csv", "application_threat_intel.csv");
  });
  document.getElementById("dl-app-intel-pdf-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/application?format=pdf", "application_threat_intel.pdf");
  });
  document.getElementById("dl-app-intel-json-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/application?format=json", "application_threat_intel.json");
  });
  document.getElementById("dl-all-intel-csv-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/internet?format=csv", "all_internet_threats.csv");
  });
  document.getElementById("dl-all-intel-pdf-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/internet?format=pdf", "all_internet_threats.pdf");
  });
  document.getElementById("dl-all-intel-json-btn")?.addEventListener("click", () => {
    downloadApiFile("/threat-intel/export/internet?format=json", "all_internet_threats.json");
  });

  // ---------- Legal, Privacy, Cookie Consent & Opt-In Analytics ----------
  async function openLegalModal(docId = "privacy") {
    const modal = document.getElementById("legal-modal");
    const body = document.getElementById("legal-doc-body");
    if (!modal || !body) return;
    modal.classList.remove("hidden");
    document.querySelectorAll("#legal-doc-tabs .sub-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.doc === docId);
    });
    body.innerHTML = '<div class="hint">Loading policy document...</div>';
    try {
      const res = await fetch(`/legal/${encodeURIComponent(docId)}`);
      if (!res.ok) throw new Error("Unable to load policy.");
      const doc = await res.json();
      body.innerHTML = `
        <h4 style="margin:0 0 4px;">${esc(doc.title)}</h4>
        <div class="hint" style="margin-bottom:10px;">Policy Version ${esc(doc.version)} • Updated ${esc(doc.updated_at)}</div>
        <div class="target-box" style="margin-bottom:10px;">${esc(doc.summary)}</div>
        ${(doc.sections || [])
          .map(
            (s) => `
            <div style="margin-bottom:10px;">
              <strong style="font-size:13px;">${esc(s.heading)}</strong>
              <p style="margin:4px 0 0; font-size:12.5px; color:var(--text-muted);">${esc(s.body)}</p>
            </div>`
          )
          .join("")}
      `;
    } catch (err) {
      body.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
    const choice = localStorage.getItem("sentinelmesh_cookie_choice") || "unset";
    const statusTxt = document.getElementById("legal-consent-status-text");
    if (statusTxt) {
      statusTxt.textContent =
        choice === "all"
          ? "Status: Essential session cookie + Opt-in anonymized usage analytics enabled."
          : "Status: Strictly necessary session cookie only (analytics disabled).";
    }
  }

  function closeLegalModal() {
    document.getElementById("legal-modal")?.classList.add("hidden");
  }

  async function saveCookiePreference(analyticsEnabled) {
    localStorage.setItem("sentinelmesh_cookie_choice", analyticsEnabled ? "all" : "essential");
    document.getElementById("cookie-banner")?.classList.add("hidden");
    try {
      await apiFetch("/privacy/consent", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          terms_accepted: true,
          privacy_accepted: true,
          necessary_cookies: true,
          analytics_cookies: analyticsEnabled,
          policy_version: "2026.1",
        }),
      });
      showToast(
        analyticsEnabled ? "Saved: Essential cookies + opt-in analytics enabled." : "Saved: Strictly necessary cookies only.",
        "info"
      );
    } catch {
      // ignore if anonymous before login
    }
    const statusTxt = document.getElementById("legal-consent-status-text");
    if (statusTxt) {
      statusTxt.textContent = analyticsEnabled
        ? "Status: Essential session cookie + Opt-in anonymized usage analytics enabled."
        : "Status: Strictly necessary session cookie only (analytics disabled).";
    }
  }

  function trackAnalyticsEvent(eventName, viewName) {
    if (localStorage.getItem("sentinelmesh_cookie_choice") !== "all" || !state.user) return;
    apiFetch("/analytics/event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_name: eventName, view_name: viewName }),
    }).catch(() => {});
  }

  function initCookieBanner() {
    if (!localStorage.getItem("sentinelmesh_cookie_choice")) {
      document.getElementById("cookie-banner")?.classList.remove("hidden");
    }
  }

  document.querySelectorAll(".open-legal-doc-btn").forEach((btn) => {
    btn.addEventListener("click", () => openLegalModal(btn.dataset.doc || "privacy"));
  });
  document.querySelectorAll("#legal-doc-tabs .sub-tab").forEach((btn) => {
    btn.addEventListener("click", () => openLegalModal(btn.dataset.doc));
  });
  document.getElementById("close-legal-modal-btn")?.addEventListener("click", closeLegalModal);
  document.getElementById("open-cookie-prefs-btn")?.addEventListener("click", () => openLegalModal("cookies"));
  document.getElementById("cookie-essential-btn")?.addEventListener("click", () => saveCookiePreference(false));
  document.getElementById("cookie-accept-all-btn")?.addEventListener("click", () => saveCookiePreference(true));
  document.getElementById("modal-essential-only-btn")?.addEventListener("click", () => saveCookiePreference(false));
  document.getElementById("modal-enable-analytics-btn")?.addEventListener("click", () => saveCookiePreference(true));

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeVulnDrawer();
      closeLegalModal();
      document.getElementById("edit-project-modal")?.classList.add("hidden");
      document.getElementById("password-modal")?.classList.add("hidden");
    }
  });

  // ---------- Initialization ----------
  initCookieBanner();
  setInterval(checkHealth, 15000);
  initAuthGate();
})();
