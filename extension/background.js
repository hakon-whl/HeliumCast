const API = "http://127.0.0.1:18475";

async function syncBadge() {
  try {
    const r = await fetch(`${API}/api/status`);
    const st = await r.json();
    if (st && st.casting) {
      chrome.action.setBadgeText({ text: "ON" });
      chrome.action.setBadgeBackgroundColor({ color: "#22c55e" });
    } else {
      chrome.action.setBadgeText({ text: "" });
    }
  } catch (_e) {
    chrome.action.setBadgeText({ text: "" });
  }
}

chrome.runtime.onStartup.addListener(syncBadge);
chrome.runtime.onInstalled.addListener(syncBadge);
setInterval(syncBadge, 5000);
