const API = "http://127.0.0.1:18475";

let selectedMode = localStorage.getItem("helium_cast_mode") || "helium";
let selectedSync = Number(localStorage.getItem("helium_cast_sync") || 280);
let currentStatus = null;
let devices = [];
let volTimer = null;
let syncTimer = null;

const $ = (id) => document.getElementById(id);

const SVG_SPEAKER =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
  '<rect x="5" y="2" width="14" height="20" rx="2"/><circle cx="12" cy="14" r="4"/><line x1="12" y1="6" x2="12.01" y2="6"/></svg>';

const SVG_GROUP =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
  '<rect x="3" y="4" width="10" height="16" rx="2"/><circle cx="8" cy="14" r="2.5"/>' +
  '<path d="M16 6h3a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-3"/></svg>';

const SVG_TV =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
  '<rect x="2" y="4" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="18" x2="12" y2="21"/></svg>';

const SVG_VOL_ON =
  '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/>';

const SVG_VOL_MUTE =
  '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/>';

function setMode(m, persist = true) {
  selectedMode = m === "system" ? "system" : "helium";
  if (persist) localStorage.setItem("helium_cast_mode", selectedMode);
  $("modeHelium").classList.toggle("active", selectedMode === "helium");
  $("modeSystem").classList.toggle("active", selectedMode === "system");
}

function setSyncUI(ms) {
  selectedSync = Math.max(0, Math.min(1500, Number(ms) || 0));
  $("syncSlider").value = selectedSync;
  $("syncMs").textContent = `${selectedSync}ms`;
}

$("modeHelium").addEventListener("click", () => setMode("helium"));
$("modeSystem").addEventListener("click", () => setMode("system"));

$("syncSlider").addEventListener("input", (e) => {
  const ms = Number(e.target.value);
  setSyncUI(ms);
  clearTimeout(syncTimer);
  syncTimer = setTimeout(async () => {
    syncTimer = null;
    if (currentStatus && currentStatus.casting) {
      await fetch(`${API}/api/sync`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ av_sync_ms: ms }),
      });
    }
  }, 80);
});

$("autoSyncBtn").addEventListener("click", async () => {
  if (!currentStatus || !currentStatus.casting) {
    showError("Zuerst mit einem Lautsprecher verbinden.");
    return;
  }
  showError("");
  const btn = $("autoSyncBtn");
  btn.textContent = "…";
  btn.disabled = true;
  try {
    const r = await fetch(`${API}/api/calibrate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "auto" }),
    });
    const data = await r.json();
    if (data.ok) {
      setSyncUI(data.measured_ms);
      if (data.status) renderStatus(data.status);
    } else {
      showError(data.error || "Messung fehlgeschlagen");
    }
  } catch (e) {
    showError("Sync-Fehler: " + e.message);
  } finally {
    btn.textContent = "Auto";
    btn.disabled = false;
  }
});

$("openSyncBtn").addEventListener("click", () => {
  if (typeof chrome !== "undefined" && chrome.tabs) {
    chrome.tabs.create({ url: `${API}/sync` });
  } else {
    window.open(`${API}/sync`, "_blank");
  }
});

$("settingsBtn").addEventListener("click", () => {
  const open = $("settingsDrawer").classList.toggle("open");
  $("settingsBtn").classList.toggle("active", open);
});

$("logToggle").addEventListener("click", () => {
  const open = $("debugLogs").classList.toggle("open");
  $("logToggle").textContent = open ? "Log ausblenden" : "Log";
});

function showError(msg) {
  const el = $("errorBox");
  if (msg) {
    el.textContent = msg;
    el.classList.add("visible");
  } else {
    el.textContent = "";
    el.classList.remove("visible");
  }
}

function updateBadge(st) {
  if (typeof chrome !== "undefined" && chrome.action) {
    if (st && st.casting) {
      chrome.action.setBadgeText({ text: "ON" });
      chrome.action.setBadgeBackgroundColor({ color: "#22c55e" });
    } else {
      chrome.action.setBadgeText({ text: "" });
    }
  }
}

function renderStatus(st) {
  currentStatus = st;
  updateBadge(st);

  const dot = $("statusDot");
  const txt = $("statusText");
  dot.className = "dot";
  txt.className = "status-txt";

  if (st.calibrating) {
    dot.classList.add("busy");
    txt.classList.add("busy");
    txt.textContent = "Sync…";
  } else if (st.state === "PLAYING") {
    dot.classList.add("live");
    txt.classList.add("live");
    txt.textContent = "Aktiv";
  } else if (st.state === "CONNECTING" || st.state === "BUFFERING") {
    dot.classList.add("busy");
    txt.classList.add("busy");
    txt.textContent = "Verbindet…";
  } else if (st.state === "ERROR") {
    dot.classList.add("err");
    txt.classList.add("err");
    txt.textContent = "Fehler";
  } else {
    txt.textContent = "";
  }

  showError(st.error || "");

  const card = $("activeCard");
  if (st.casting && st.device) {
    card.classList.add("visible");
    $("activeName").textContent = st.device.name;
    if (st.av_sync_ms !== null && st.av_sync_ms !== undefined && !syncTimer) {
      setSyncUI(st.av_sync_ms);
    }
    if (st.volume !== null && st.volume !== undefined && !volTimer) {
      const pct = Math.round(st.volume * 100);
      $("volSlider").value = pct;
      $("volPct").textContent = `${pct}%`;
    }
    $("volIcon").innerHTML = st.muted ? SVG_VOL_MUTE : SVG_VOL_ON;
  } else {
    card.classList.remove("visible");
  }

  if (st.logs && st.logs.length) {
    $("debugLogs").textContent = st.logs.slice(-20).join("\n");
  }
  renderDevices();
}

function renderDevices() {
  const container = $("devicesList");
  if (!devices.length) {
    container.innerHTML = '<div class="empty">Keine Geräte gefunden</div>';
    return;
  }
  container.innerHTML = "";
  const activeKey =
    currentStatus && currentStatus.casting && currentStatus.device
      ? `${currentStatus.device.ip}:${currentStatus.device.port}`
      : null;

  for (const d of devices) {
    const key = `${d.ip}:${d.port}`;
    if (key === activeKey) continue;

    const btn = document.createElement("button");
    btn.className = "dev-btn";

    const left = document.createElement("div");
    left.className = "dev-left";

    const ico = document.createElement("div");
    ico.className = "dev-ico";
    ico.innerHTML = d.is_group ? SVG_GROUP : d.has_video ? SVG_TV : SVG_SPEAKER;

    const textWrap = document.createElement("div");
    textWrap.className = "dev-text";
    const nameDiv = document.createElement("div");
    nameDiv.className = "dev-name";
    nameDiv.textContent = d.name;
    const subDiv = document.createElement("div");
    subDiv.className = "dev-sub";
    subDiv.textContent = d.is_group ? "Gruppe" : d.model;
    textWrap.appendChild(nameDiv);
    textWrap.appendChild(subDiv);

    left.appendChild(ico);
    left.appendChild(textWrap);

    const state = document.createElement("div");
    state.className = "dev-state";
    if (d.volume !== null && d.volume !== undefined) {
      state.textContent = `${Math.round(d.volume * 100)}%`;
    }

    btn.appendChild(left);
    btn.appendChild(state);
    btn.addEventListener("click", () => startCast(d));
    container.appendChild(btn);
  }
}

async function fetchStatus() {
  try {
    const r = await fetch(`${API}/api/status`);
    renderStatus(await r.json());
  } catch (_e) {
    $("statusDot").className = "dot err";
    $("statusText").className = "status-txt err";
    $("statusText").textContent = "Offline";
    showError("Daemon nicht erreichbar");
  }
}

async function fetchDevices() {
  $("refreshBtn").classList.add("spinning");
  try {
    const r = await fetch(`${API}/api/devices`);
    const data = await r.json();
    devices = data.devices || [];
    renderDevices();
  } catch (_e) {
    showError("Gerätesuche fehlgeschlagen");
  } finally {
    $("refreshBtn").classList.remove("spinning");
  }
}

async function startCast(d) {
  showError("");
  $("statusDot").className = "dot busy";
  $("statusText").className = "status-txt busy";
  $("statusText").textContent = "Verbindet…";
  try {
    const r = await fetch(`${API}/api/cast`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // Omit latency_ms so daemon picks optimal buffer automatically (40ms speaker, 100ms group)
      body: JSON.stringify({
        ip: d.ip,
        port: d.port,
        name: d.name,
        model: d.model || "",
        is_group: !!d.is_group,
        mode: selectedMode,
      }),
    });
    renderStatus(await r.json());
  } catch (e) {
    showError("Verbindung fehlgeschlagen: " + e.message);
  }
}

async function stopCast() {
  try {
    const r = await fetch(`${API}/api/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    renderStatus(await r.json());
  } catch (e) {
    showError("Stop fehlgeschlagen: " + e.message);
  }
}

$("stopBtn").addEventListener("click", stopCast);
$("refreshBtn").addEventListener("click", () => {
  fetchStatus();
  fetchDevices();
});

$("volSlider").addEventListener("input", (e) => {
  const pct = Number(e.target.value);
  $("volPct").textContent = `${pct}%`;
  clearTimeout(volTimer);
  volTimer = setTimeout(async () => {
    volTimer = null;
    await fetch(`${API}/api/volume`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ level: pct / 100 }),
    });
  }, 100);
});

$("muteBtn").addEventListener("click", async () => {
  if (!currentStatus) return;
  await fetch(`${API}/api/volume`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ muted: !currentStatus.muted }),
  });
  fetchStatus();
});

setMode(selectedMode, false);
setSyncUI(selectedSync);
fetchStatus();
fetchDevices();
setInterval(fetchStatus, 1000);
