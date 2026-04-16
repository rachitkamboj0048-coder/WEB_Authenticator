const API_BASE = "";

// DOM Elements
const loginPage = document.getElementById("loginPage");
const dashboard = document.getElementById("dashboard");
const loginForm = document.getElementById("loginForm");
const loginError = document.getElementById("loginError");
const userDisplay = document.getElementById("userDisplay");
const logoutBtn = document.getElementById("logoutBtn");

const urlInput = document.getElementById("urlInput");
const checkUrlBtn = document.getElementById("checkUrlBtn");
const urlResult = document.getElementById("urlResult");
const urlLoader = document.getElementById("urlLoader");

const csvFileInput = document.getElementById("csvFileInput");
const uploadCsvBtn = document.getElementById("uploadCsvBtn");
const simulateBtn = document.getElementById("simulateBtn");
const nidsResult = document.getElementById("nidsResult");
const nidsLoader = document.getElementById("nidsLoader");
const ifaceInput = document.getElementById("ifaceInput");
const durationInput = document.getElementById("durationInput");

// Statistics
let stats = {
  urlsScanned: 0,
  threatsDetected: 0,
  networkScans: 0,
  startTime: Date.now()
};

// Initialize app
document.addEventListener("DOMContentLoaded", () => {
  checkAuthStatus();
  updateStats();
  startUptimeTimer();
});

// Authentication
function checkAuthStatus() {
  const user = localStorage.getItem("user");
  if (user) {
    showDashboard(JSON.parse(user));
  } else {
    showLogin();
  }
}

function showLogin() {
  loginPage.classList.remove("hidden");
  dashboard.classList.add("hidden");
}

function showDashboard(user) {
  loginPage.classList.add("hidden");
  dashboard.classList.remove("hidden");
  userDisplay.textContent = `Welcome, ${user.username}`;
}

loginForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  // Mock authentication
  if ((username === "admin" && password === "admin123") ||
      (username === "user" && password === "user123")) {
    const user = { username, role: username === "admin" ? "Administrator" : "User" };
    localStorage.setItem("user", JSON.stringify(user));
    showDashboard(user);
    loginError.classList.add("hidden");
  } else {
    loginError.textContent = "Invalid username or password";
    loginError.classList.remove("hidden");
  }
});

logoutBtn.addEventListener("click", () => {
  localStorage.removeItem("user");
  showLogin();
});

// Statistics functions
function updateStats() {
  document.getElementById("urlsScanned").textContent = stats.urlsScanned;
  document.getElementById("threatsDetected").textContent = stats.threatsDetected;
  document.getElementById("networkScans").textContent = stats.networkScans;
}

function startUptimeTimer() {
  setInterval(() => {
    const uptime = Math.floor((Date.now() - stats.startTime) / 1000);
    const hours = Math.floor(uptime / 3600);
    const minutes = Math.floor((uptime % 3600) / 60);
    const seconds = uptime % 60;
    document.getElementById("uptime").textContent =
      `${hours.toString().padStart(2, '0')}:${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}`;
  }, 1000);
}

// Utility functions
function setLoading(el, on) {
  el.classList.toggle("hidden", !on);
}

function showResult(element, content, type = "info") {
  element.className = `mt-6 bg-surface px-6 py-5 rounded-lg border-l-4 transition-all duration-300 shadow-lg ${
    type === 'success' ? 'border-tertiary-container' : 
    type === 'danger' ? 'border-error' : 
    type === 'warning' ? 'border-outline-variant' : 'border-primary'
  }`;
  element.innerHTML = content;
  element.classList.remove("hidden");
}

function statusBadge(isSafe, threatLabel = "MALICIOUS") {
  const cls = isSafe ? "text-tertiary bg-on-tertiary-container" : "text-error-container bg-error";
  const text = isSafe ? "SAFE" : threatLabel.toUpperCase();
  const icon = isSafe ? "verified" : "warning";
  return `<span class="${cls} flex items-center justify-center gap-1 px-3 py-1 rounded-full text-[10px] font-black uppercase tracking-widest leading-none"><span class="material-symbols-outlined text-sm leading-none">${icon}</span> ${text}</span>`;
}

// Phishing Detection
checkUrlBtn.addEventListener("click", async () => {
  const url = urlInput.value.trim();
  if (!url) {
    showResult(urlResult, '<div class="flex items-center gap-3 text-outline-variant"><span class="material-symbols-outlined text-warning">error</span> Please enter a URL to analyze.</div>', "warning");
    return;
  }

  setLoading(urlLoader, true);
  urlResult.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/predict-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Prediction failed.");

    stats.urlsScanned++;
    const safe = !data.is_malicious;
    if (!safe) stats.threatsDetected++;

    updateStats();

    const resultHTML = `
      <div class="flex items-center gap-4 mb-6">
        ${statusBadge(safe, data.prediction)}
        <h4 class="font-headline font-bold text-on-surface text-lg m-0">Endpoint Analysis Complete</h4>
      </div>
      <div class="grid gap-3">
        <div class="flex justify-between items-center py-2 border-b border-surface-container-highest">
          <strong class="text-xs text-outline uppercase tracking-wider">URL</strong> <span class="font-mono text-sm text-on-surface truncate ml-4">${url}</span>
        </div>
        <div class="flex justify-between items-center py-2 border-b border-surface-container-highest">
          <strong class="text-xs text-outline uppercase tracking-wider">Prediction</strong> <span class="text-sm font-semibold capitalize ${safe ? 'text-tertiary' : 'text-error'}">${data.prediction}</span>
        </div>
        <div class="flex justify-between items-center py-2 border-b border-surface-container-highest">
          <strong class="text-xs text-outline uppercase tracking-wider">Confidence</strong> <span class="font-mono text-sm">${data.probability || data.confidence || 'N/A'}</span>
        </div>
        ${!safe ? `<div class="mt-4 bg-error-container/20 text-error px-4 py-3 border-l-4 border-error rounded-r-md text-sm font-bold flex items-center gap-3"><span class="material-symbols-outlined">gpp_bad</span> ${data.prediction.toUpperCase()} signature confirmed!</div>` : ''}
      </div>
    `;

    showResult(urlResult, resultHTML, safe ? "success" : "danger");

  } catch (err) {
    showResult(urlResult, `<div class="flex items-center gap-3 text-error"><span class="material-symbols-outlined">cancel</span> ${err.message}</div>`, "danger");
  } finally {
    setLoading(urlLoader, false);
  }
});

// NIDS Functions
function parseCsv(text) {
  const [headerLine, ...lines] = text.trim().split("\n");
  const headers = headerLine.split(",").map((h) => h.trim());
  return lines
    .filter((line) => line.trim().length > 0)
    .map((line) => {
      const values = line.split(",").map((v) => v.trim());
      const row = {};
      headers.forEach((h, idx) => {
        row[h] = values[idx];
      });
      return row;
    });
}

async function callNids(records) {
  setLoading(nidsLoader, true);
  nidsResult.classList.add("hidden");

  try {
    const res = await fetch(`${API_BASE}/predict-traffic`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ records }),
    });

    const raw = await res.text();
    let data = {};
    try {
      data = raw ? JSON.parse(raw) : {};
    } catch {
      if (!res.ok) {
        throw new Error(`Server returned ${res.status}.`);
      }
      throw new Error("Server returned non-JSON response.");
    }

    if (!res.ok) throw new Error(data.error || "NIDS prediction failed.");

    stats.networkScans++;
    updateStats();

    const maliciousCount = data.results.filter(item => item.is_malicious).length;
    stats.threatsDetected += maliciousCount;
    updateStats();

    const rows = data.results
      .map(
        (item) => `
        <div class="flex justify-between items-center bg-surface-container hover:bg-surface-container-high transition-colors px-6 py-4 rounded-lg mb-2">
          <div class="flex items-center gap-4">
            <span class="text-xs font-mono font-bold text-outline-variant w-8">#${item.record_index}</span>
            ${statusBadge(!item.is_malicious)}
          </div>
          <div class="flex items-center gap-6">
            <span class="text-xs text-outline font-mono">Conf: <span class="text-on-surface font-bold text-sm">${item.confidence}</span></span>
            ${item.is_malicious ? '<span class="bg-error-container text-on-error-container text-[10px] font-black uppercase tracking-widest px-2 py-1 rounded">Malicious</span>' : ''}
          </div>
        </div>
      `
      )
      .join("");

    const summaryHTML = `
      <div class="mb-6">
        <h4 class="font-headline font-bold text-on-surface flex items-center gap-2 mb-4"><span class="material-symbols-outlined text-outline">query_stats</span> Analysis Summary</h4>
        <div class="grid grid-cols-3 gap-4">
          <div class="bg-surface-container-highest rounded-lg p-4 text-center">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Total Records</span>
            <span class="block text-2xl font-bold text-on-surface font-mono">${data.results.length}</span>
          </div>
          <div class="bg-surface-container-highest rounded-lg p-4 text-center border-b-2 border-tertiary">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Safe Traffic</span>
            <span class="block text-2xl font-bold text-tertiary font-mono">${data.results.length - maliciousCount}</span>
          </div>
          <div class="bg-surface-container-highest rounded-lg p-4 text-center border-b-2 border-error">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Malicious</span>
            <span class="block text-2xl font-bold text-error font-mono">${maliciousCount}</span>
          </div>
        </div>
      </div>
      <div class="max-h-96 overflow-y-auto pr-2 custom-scrollbar">
        ${rows || '<div class="text-center text-outline text-sm italic py-8">No predictions returned.</div>'}
      </div>
    `;

    showResult(nidsResult, summaryHTML, maliciousCount > 0 ? "warning" : "success");

  } catch (err) {
    showResult(nidsResult, `<div class="flex items-center gap-3 text-error"><span class="material-symbols-outlined">cancel</span> ${err.message}</div>`, "danger");
  } finally {
    setLoading(nidsLoader, false);
  }
}

uploadCsvBtn.addEventListener("click", async () => {
  const file = csvFileInput.files?.[0];
  if (!file) {
    showResult(nidsResult, '<div class="flex items-center gap-3 text-outline-variant"><span class="material-symbols-outlined text-warning">error</span> Please select a CSV file first.</div>', "warning");
    return;
  }

  try {
    const text = await file.text();
    const records = parseCsv(text);
    await callNids(records);
  } catch (err) {
    showResult(nidsResult, `<div class="flex items-center gap-3 text-error"><span class="material-symbols-outlined">cancel</span> Error reading file: ${err.message}</div>`, "danger");
  }
});

simulateBtn.addEventListener("click", async () => {
  setLoading(nidsLoader, true);
  const iface = (ifaceInput?.value || "en0").trim();
  const durationSeconds = Math.max(1, Math.min(60, parseInt(durationInput?.value || "10", 10) || 10));

  nidsResult.classList.add("hidden");
  simulateBtn.disabled = true;
  simulateBtn.innerHTML = '<span class="material-symbols-outlined animate-spin">progress_activity</span> Capturing...';

  try {
    const res = await fetch(`${API_BASE}/capture-traffic`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        duration_seconds: durationSeconds,
        interface: iface,
        prefer_tshark: true
      }),
    });

    const raw = await res.text();
    let data = {};
    try {
      data = raw ? JSON.parse(raw) : {};
    } catch {
      if (!res.ok) {
        throw new Error(`Server returned ${res.status}. Try restarting backend.`);
      }
      throw new Error("Server returned non-JSON response.");
    }

    if (!res.ok) throw new Error(data.error || "Traffic capture failed.");

    stats.networkScans++;
    updateStats();

    const maliciousCount = data.results ? data.results.filter(item => item.is_malicious).length : 0;
    stats.threatsDetected += maliciousCount;
    updateStats();

    const rows = data.results
      .map(
        (item) => `
        <div class="flex justify-between items-center bg-surface-container hover:bg-surface-container-high transition-colors px-6 py-4 rounded-lg mb-2">
          <div class="flex items-center gap-4">
            <span class="text-xs font-mono font-bold text-outline-variant w-8">#${item.record_index}</span>
            ${statusBadge(!item.is_malicious)}
          </div>
          <div class="flex items-center gap-6">
            <span class="text-xs text-outline font-mono">Conf: <span class="text-on-surface font-bold text-sm">${item.confidence}</span></span>
            ${item.is_malicious ? '<span class="bg-error-container text-on-error-container text-[10px] font-black uppercase tracking-widest px-2 py-1 rounded">Malicious</span>' : ''}
          </div>
        </div>
      `
      )
      .join("");

    const tsharkError = data?.tshark?.tshark_error || data?.tshark?.error || data?.tshark_error || "";

    const captureHTML = `
      <div class="mb-6 bg-secondary-container/20 border border-secondary-container/30 rounded-lg p-5">
        <h4 class="font-headline font-bold text-secondary flex items-center gap-2 mb-4"><span class="material-symbols-outlined text-secondary">wifi_tethering</span> Live Capture Results</h4>
        <div class="grid gap-2 text-sm">
          <div class="flex justify-between py-1 border-b border-surface-container"><strong class="text-outline uppercase text-[10px] tracking-wider">Source</strong> <span class="font-mono">${data.source || 'Unknown'}</span></div>
          <div class="flex justify-between py-1 border-b border-surface-container"><strong class="text-outline uppercase text-[10px] tracking-wider">Duration</strong> <span class="font-mono">${data.capture_duration_seconds || durationSeconds}s</span></div>
          <div class="flex justify-between py-1 border-b border-surface-container"><strong class="text-outline uppercase text-[10px] tracking-wider">Records Captured</strong> <span class="font-mono">${data.captured_records || data.results?.length || 0}</span></div>
          ${data.warning ? `<div class="mt-2 text-[#ffb4ab] bg-[#93000a]/20 p-2 rounded text-xs font-medium">Note: ${data.warning}</div>` : ""}
          ${tsharkError ? `<div class="mt-2 text-error bg-error-container/20 p-2 rounded text-xs font-medium border-l-2 border-error">tshark Error: ${tsharkError}</div>` : ""}
        </div>
      </div>
      <div class="mb-6">
        <div class="grid grid-cols-3 gap-4">
          <div class="bg-surface-container-highest rounded-lg p-4 text-center">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Total Records</span>
            <span class="block text-2xl font-bold text-on-surface font-mono">${data.results?.length || 0}</span>
          </div>
          <div class="bg-surface-container-highest rounded-lg p-4 text-center border-b-2 border-tertiary">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Safe Traffic</span>
            <span class="block text-2xl font-bold text-tertiary font-mono">${(data.results?.length || 0) - maliciousCount}</span>
          </div>
          <div class="bg-surface-container-highest rounded-lg p-4 text-center border-b-2 border-error">
            <span class="block text-[10px] uppercase tracking-widest text-outline mb-1">Malicious</span>
            <span class="block text-2xl font-bold text-error font-mono">${maliciousCount}</span>
          </div>
        </div>
      </div>
      <div class="max-h-96 overflow-y-auto pr-2 custom-scrollbar">
        ${rows || '<div class="text-center text-outline text-sm italic py-8">No traffic data captured.</div>'}
      </div>
    `;

    showResult(nidsResult, captureHTML, maliciousCount > 0 ? "warning" : "success");

  } catch (err) {
    showResult(nidsResult, `<div class="flex items-center gap-3 text-error"><span class="material-symbols-outlined">cancel</span> ${err.message}</div>`, "danger");
  } finally {
    simulateBtn.disabled = false;
    simulateBtn.innerHTML = '<span class="material-symbols-outlined">cell_tower</span> Initiate Live Packet Capture';
    setLoading(nidsLoader, false);
  }
});
