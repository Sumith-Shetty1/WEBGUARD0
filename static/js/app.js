/* ============================================================
   WebGuard – app.js
   Handles: scan form submit, SSE progress, findings table,
            Chart.js charts, PDF export, AI remediation modal,
            scan history.
   ============================================================ */

"use strict";

// ── State ─────────────────────────────────────────────────────
let currentScanId = null;
let sevPieChart   = null;
let typeBarChart  = null;
let evtSource     = null;
let progressStep  = 0;

// ── DOM refs ──────────────────────────────────────────────────
const scanForm       = document.getElementById("scan-form");
const startBtn       = document.getElementById("start-btn");
const progressCard   = document.getElementById("progress-card");
const dashboardCard  = document.getElementById("dashboard-card");
const progScanId     = document.getElementById("prog-scan-id");
const progStatus     = document.getElementById("prog-status");
const progressFill   = document.getElementById("progress-fill");
const progressLog    = document.getElementById("progress-log");
const findingsBody   = document.getElementById("findings-body");
const statHigh       = document.getElementById("stat-high").querySelector(".stat-num");
const statMed        = document.getElementById("stat-med").querySelector(".stat-num");
const statLow        = document.getElementById("stat-low").querySelector(".stat-num");
const statTotal      = document.getElementById("stat-total").querySelector(".stat-num");
const refreshBtn     = document.getElementById("refresh-btn");
const exportBtn      = document.getElementById("export-btn");
const loadHistoryBtn = document.getElementById("load-history-btn");
const historyBody    = document.getElementById("history-body");
const modalOverlay   = document.getElementById("modal-overlay");
const modalClose     = document.getElementById("modal-close");
const modalMeta      = document.getElementById("modal-meta");
const modalAdvice    = document.getElementById("modal-advice");

// ── Utility ───────────────────────────────────────────────────
function esc(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sevClass(s) {
  if (!s) return "";
  const m = { "High": "sev-high", "Medium": "sev-medium", "Low": "sev-low" };
  return m[s] || "";
}
function confClass(c) {
  const m = { "High": "conf-high", "Medium": "conf-medium", "Low": "conf-low" };
  return m[c] || "";
}

function logLine(msg) {
  const line = document.createElement("div");
  line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  progressLog.appendChild(line);
  progressLog.scrollTop = progressLog.scrollHeight;
}

function setBadge(el, status) {
  el.className = "badge " + status.toLowerCase().replace(" ", "-");
  el.textContent = status;
}

function bumpProgress(to) {
  progressFill.style.width = `${Math.min(to, 100)}%`;
}

// ── Chart initialisation ──────────────────────────────────────
function initCharts() {
  const pieCtx = document.getElementById("sev-pie").getContext("2d");
  const barCtx = document.getElementById("type-bar").getContext("2d");

  Chart.defaults.color = "#94a3b8";

  if (sevPieChart) sevPieChart.destroy();
  sevPieChart = new Chart(pieCtx, {
    type: "doughnut",
    data: {
      labels: ["High", "Medium", "Low"],
      datasets: [{
        data: [0, 0, 0],
        backgroundColor: ["#ef4444", "#f59e0b", "#22c55e"],
        borderColor: "#1a1f2e",
        borderWidth: 3,
      }],
    },
    options: {
      cutout: "60%",
      plugins: { legend: { position: "bottom" } },
    },
  });

  if (typeBarChart) typeBarChart.destroy();
  typeBarChart = new Chart(barCtx, {
    type: "bar",
    data: { labels: [], datasets: [{ label: "Findings", data: [], backgroundColor: "#2563eb" }] },
    options: {
      indexAxis: "y",
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { stepSize: 1 }, grid: { color: "#1e293b" } },
        y: { grid: { color: "#1e293b" } },
      },
    },
  });
}

function updateCharts(findings) {
  const list = Array.isArray(findings) ? findings : [];
  const counts = { High: 0, Medium: 0, Low: 0 };
  const typeCounts = {};
  list.forEach(f => {
    const sev = f && f.severity ? f.severity : "Low";
    const vtype = f && f.vulnerability_type ? f.vulnerability_type : "Unknown";
    counts[sev] = (counts[sev] || 0) + 1;
    typeCounts[vtype] = (typeCounts[vtype] || 0) + 1;
  });

  if (sevPieChart && typeBarChart) {
    if (list.length === 0) {
      sevPieChart.data.labels = ["No findings"];
      sevPieChart.data.datasets[0].data = [1];
      sevPieChart.data.datasets[0].backgroundColor = ["#475569"];
      sevPieChart.update();

      typeBarChart.data.labels = ["No findings"];
      typeBarChart.data.datasets[0].data = [0];
      typeBarChart.update();
    } else {
      sevPieChart.data.labels = ["High", "Medium", "Low"];
      sevPieChart.data.datasets[0].data = [counts.High, counts.Medium, counts.Low];
      sevPieChart.data.datasets[0].backgroundColor = ["#ef4444", "#f59e0b", "#22c55e"];
      sevPieChart.update();

      const labels = Object.keys(typeCounts);
      const data   = labels.map(l => typeCounts[l]);
      typeBarChart.data.labels = labels;
      typeBarChart.data.datasets[0].data = data;
      typeBarChart.update();
    }
  }

  statHigh.textContent  = counts.High;
  statMed.textContent   = counts.Medium;
  statLow.textContent   = counts.Low;
  statTotal.textContent = list.length;
}

// ── Findings table ────────────────────────────────────────────
function renderFindings(findings) {
  if (!findings.length) {
    findingsBody.innerHTML = `<tr><td colspan="10" class="empty-row">No confirmed findings for this scan.</td></tr>`;
    return;
  }
  findingsBody.innerHTML = findings.map((f, i) => `
    <tr>
      <td>${f.id}</td>
      <td>${esc(f.vulnerability_type)}</td>
      <td><span class="code-cell">${esc(f.endpoint)}</span></td>
      <td><span class="code-cell">${esc(f.parameter)}</span></td>
      <td><span class="code-cell">${esc(f.payload)}</span></td>
      <td class="evidence-cell">${esc((f.evidence || "").slice(0, 120))}</td>
      <td class="${sevClass(f.severity)}">${esc(f.severity)}</td>
      <td class="${confClass(f.confidence)}">${esc(f.confidence)}</td>
      <td class="remediation-cell">${esc((f.remediation_advice || "").slice(0, 120))}${f.remediation_advice && f.remediation_advice.length > 120 ? "…" : ""}</td>
      <td><button class="btn-fix" data-id="${f.id}" data-type="${esc(f.vulnerability_type)}" data-ep="${esc(f.endpoint)}">🔧 Fix</button></td>
    </tr>
  `).join("");

  // Attach fix button handlers
  findingsBody.querySelectorAll(".btn-fix").forEach(btn => {
    btn.addEventListener("click", () => openFixModal(
      parseInt(btn.dataset.id), btn.dataset.type, btn.dataset.ep
    ));
  });
}

// ── Load & display findings ───────────────────────────────────
async function loadFindings(scanId) {
  try {
    const res = await fetch(`/api/scans/${scanId}/findings`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const findings = Array.isArray(data) ? data : [];
    renderFindings(findings);
    updateCharts(findings);
  } catch (e) {
    console.error("Failed to load findings", e);
    renderFindings([]);
    updateCharts([]);
  } finally {
    dashboardCard.classList.remove("hidden");
  }
}

// ── AI Fix Modal ──────────────────────────────────────────────
async function openFixModal(findingId, vulnType, endpoint) {
  modalMeta.textContent   = `Finding #${findingId} · ${vulnType} @ ${endpoint}`;
  modalAdvice.textContent = "Generating advice…";
  modalOverlay.classList.remove("hidden");

  try {
    const res = await fetch(`/api/findings/${findingId}/fix`, { method: "POST" });
    const data = await res.json();
    modalAdvice.textContent = data.remediation_advice || "No advice returned.";
    // Refresh findings to show updated advice
    if (currentScanId) loadFindings(currentScanId);
  } catch (e) {
    modalAdvice.textContent = "Error fetching remediation advice.";
  }
}

modalClose.addEventListener("click", () => modalOverlay.classList.add("hidden"));
modalOverlay.addEventListener("click", e => {
  if (e.target === modalOverlay) modalOverlay.classList.add("hidden");
});

// ── Scan form ─────────────────────────────────────────────────
scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();

  const targetUrl = document.getElementById("target-url").value.trim();
  const modules   = [...document.querySelectorAll('input[name="module"]:checked')]
                      .map(cb => cb.value);

  if (!modules.length) {
    alert("Please select at least one scanner module.");
    return;
  }

  startBtn.disabled = true;
  startBtn.textContent = "⏳ Starting…";

  try {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: targetUrl, modules }),
    });
    const data = await res.json();

    if (!res.ok) {
      alert("Error: " + (data.error || res.statusText));
      startBtn.disabled = false;
      startBtn.textContent = "▶ Start Scan";
      return;
    }

    currentScanId = data.scan_id;
    progScanId.textContent = currentScanId;
    setBadge(progStatus, "Pending");
    progressFill.style.width = "5%";
    progressLog.innerHTML = "";
    progressCard.classList.remove("hidden");
    dashboardCard.classList.add("hidden");
    initCharts();

    logLine(`Scan #${currentScanId} started → ${targetUrl}`);
    subscribeSSE(currentScanId);

  } catch (err) {
    alert("Network error: " + err.message);
    startBtn.disabled = false;
    startBtn.textContent = "▶ Start Scan";
  }
});

// ── SSE subscription ──────────────────────────────────────────
function subscribeSSE(scanId) {
  if (evtSource) evtSource.close();

  evtSource = new EventSource(`/api/scans/${scanId}/events`);
  progressStep = 5;
  let scanFinished = false;

  function finishProgressUI() {
    scanFinished = true;
    if (evtSource) {
      evtSource.close();
      evtSource = null;
    }
    startBtn.disabled = false;
    startBtn.textContent = "▶ Start Scan";
  }

  evtSource.addEventListener("progress", e => {
    logLine(e.data);
    progressStep = Math.min(progressStep + 10, 90);
    bumpProgress(progressStep);
  });

  evtSource.addEventListener("module_error", e => {
    logLine("⚠ Warning: " + (e.data || "Module error (continuing scan)"));
    progressStep = Math.min(progressStep + 10, 90);
    bumpProgress(progressStep);
  });

  evtSource.addEventListener("status", e => {
    setBadge(progStatus, e.data);
    logLine("Status → " + e.data);
  });

  evtSource.addEventListener("done", e => {
    logLine("✅ " + e.data);
    bumpProgress(100);
    finishProgressUI();
    loadFindings(scanId);
  });

  evtSource.addEventListener("error", e => {
    // Only treat as a fatal scan error if the server explicitly sent an error payload.
    // Native EventSource connection errors have e.data === undefined and are handled by onerror.
    if (typeof e.data !== "string" || !e.data) return;
    logLine("❌ Error: " + e.data);
    setBadge(progStatus, "Failed");
    bumpProgress(100);
    finishProgressUI();
    loadFindings(scanId);
  });

  evtSource.onerror = () => {
    if (scanFinished) return;
    logLine("⚠ Progress stream closed.");
    bumpProgress(100);
    finishProgressUI();
    loadFindings(scanId);
  };
}

// ── Refresh & Export ──────────────────────────────────────────
refreshBtn.addEventListener("click", () => {
  if (currentScanId) loadFindings(currentScanId);
});

exportBtn.addEventListener("click", () => {
  if (!currentScanId) return;
  window.location.href = `/api/scans/${currentScanId}/report`;
});

// ── Scan history ──────────────────────────────────────────────
loadHistoryBtn.addEventListener("click", async () => {
  try {
    const res  = await fetch("/api/scans");
    const rows = await res.json();
    if (!rows.length) {
      historyBody.innerHTML = `<tr><td colspan="6" class="empty-row">No scans in history yet.</td></tr>`;
      return;
    }
    historyBody.innerHTML = rows.map(s => `
      <tr>
        <td>${s.id}</td>
        <td><span class="code-cell">${esc(s.target_url)}</span></td>
        <td><span class="${badgeClass(s.status)}">${esc(s.status)}</span></td>
        <td>${esc(s.start_time || "—")}</td>
        <td>${esc(s.end_time   || "—")}</td>
        <td>
          <button class="btn btn-outline btn-sm" onclick="viewScan(${s.id})">View</button>
          <a href="/api/scans/${s.id}/report" class="btn btn-secondary btn-sm">PDF</a>
        </td>
      </tr>
    `).join("");
  } catch (e) {
    console.error("History error", e);
  }
});

function badgeClass(status) {
  const m = {
    "Pending":     "badge pending",
    "In Progress": "badge in-progress",
    "Completed":   "badge completed",
    "Failed":      "badge failed",
  };
  return m[status] || "badge";
}

window.viewScan = async function(scanId) {
  currentScanId = scanId;
  progScanId.textContent = scanId;
  progressCard.classList.remove("hidden");
  initCharts();
  await loadFindings(scanId);
  const res  = await fetch(`/api/scans/${scanId}`);
  const data = await res.json();
  setBadge(progStatus, data.scan.status);
  bumpProgress(100);
};
