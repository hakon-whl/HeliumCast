const API = "http://127.0.0.1:18475";

const youtubeTabs = new Map(); // tabId -> lastSeenMs
let lastCasting = false;
let lastSyncSeq = 0;

function pruneTabs() {
  const cutoff = Date.now() - 30000;
  for (const [tabId, ts] of youtubeTabs.entries()) {
    if (ts < cutoff) youtubeTabs.delete(tabId);
  }
}

function notifyYouTubeResync(syncSeq, avSyncMs, deltaMs) {
  pruneTabs();
  for (const tabId of youtubeTabs.keys()) {
    chrome.tabs
      .sendMessage(tabId, {
        type: "HELIUM_CAST_RESYNC",
        sync_seq: syncSeq,
        av_sync_ms: avSyncMs,
        delta_ms: deltaMs,
      })
      .catch(() => {
        youtubeTabs.delete(tabId);
      });
  }
}

async function syncBadgeAndYouTube() {
  try {
    const r = await fetch(`${API}/api/status`);
    const st = await r.json();
    const isCasting = !!(st && st.casting);

    if (isCasting) {
      chrome.action.setBadgeText({ text: "ON" });
      chrome.action.setBadgeBackgroundColor({ color: "#22c55e" });
    } else {
      chrome.action.setBadgeText({ text: "" });
    }

    if (isCasting) {
      const seq = Number(st.sync_seq || 0);
      const avMs = Number(st.av_sync_ms || 0);
      const deltaMs = !lastCasting ? avMs : Number(st.last_sync_delta_ms || 0);
      if (seq > lastSyncSeq && Math.abs(deltaMs) >= 60) {
        lastSyncSeq = seq;
        notifyYouTubeResync(seq, avMs, deltaMs);
      } else if (seq > lastSyncSeq) {
        lastSyncSeq = seq;
      }
    } else {
      lastSyncSeq = 0;
    }
    lastCasting = isCasting;
  } catch (_e) {
    chrome.action.setBadgeText({ text: "" });
    lastCasting = false;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "HELIUM_CAST_YT_TELEMETRY") {
    const tabId = sender && sender.tab ? sender.tab.id : null;
    if (tabId !== null && tabId !== undefined) {
      youtubeTabs.set(tabId, Date.now());
    }
    const body = Object.assign({}, msg.payload || {}, tabId !== null ? { tab_id: tabId } : {});
    fetch(`${API}/api/youtube`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
      .then((r) => r.json())
      .then((data) => {
        // Also check immediately if a fresh sync_seq needs resyncing
        const st = data && data.status;
        if (st && st.casting) {
          const seq = Number(st.sync_seq || 0);
          const deltaMs = Number(st.last_sync_delta_ms || 0);
          if (seq > lastSyncSeq && Math.abs(deltaMs) >= 60) {
            lastSyncSeq = seq;
            notifyYouTubeResync(seq, Number(st.av_sync_ms || 0), deltaMs);
          }
        }
        sendResponse({ ok: true });
      })
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  youtubeTabs.delete(tabId);
});

chrome.runtime.onStartup.addListener(syncBadgeAndYouTube);
chrome.runtime.onInstalled.addListener(syncBadgeAndYouTube);
setInterval(syncBadgeAndYouTube, 2000);
