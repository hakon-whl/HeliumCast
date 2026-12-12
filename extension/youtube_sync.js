// Helium Cast · YouTube A/V Sync Bridge (Zero-UI, Zero-Overhead)
// Measures live compositor display lag via requestVideoFrameCallback,
// verifies Chromium AudioContext.outputLatency, and cleanly flushes
// Chromium's AudioClock on large PipeWire ProcessLatency step changes.

(() => {
  if (window.__heliumCastYtSyncLoaded) return;
  window.__heliumCastYtSyncLoaded = true;

  let activeVideo = null;
  let rvfcId = null;
  let lastResyncedSeq = 0;
  let lastResyncAt = 0;
  let chromiumOutputLatencyMs = null;
  const displayLagSamples = [];

  function findMainVideo() {
    return (
      document.querySelector("video.html5-main-video") ||
      document.querySelector("video")
    );
  }

  function isAdPlaying() {
    const player = document.querySelector(".html5-video-player");
    return !!(player && (player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting")));
  }

  function isLiveEdge(video) {
    if (!video) return false;
    if (!Number.isFinite(video.duration) || video.duration === 0) return true;
    const badge = document.querySelector(".ytp-live-badge");
    if (badge && badge.offsetParent !== null && badge.hasAttribute("disabled")) {
      return true;
    }
    return false;
  }

  function median(arr) {
    if (!arr.length) return null;
    const s = arr.slice().sort((a, b) => a - b);
    const mid = s.length >> 1;
    return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  }

  function onVideoFrame(_now, meta) {
    if (activeVideo && !activeVideo.paused && !activeVideo.ended) {
      if (
        typeof meta.expectedDisplayTime === "number" &&
        typeof meta.presentationTime === "number"
      ) {
        const lag = meta.expectedDisplayTime - meta.presentationTime;
        if (lag >= 0 && lag <= 120) {
          displayLagSamples.push(lag);
          if (displayLagSamples.length > 20) displayLagSamples.shift();
        }
      }
    }
    if (activeVideo && typeof activeVideo.requestVideoFrameCallback === "function") {
      rvfcId = activeVideo.requestVideoFrameCallback(onVideoFrame);
    }
  }

  function attachVideo(v) {
    if (v === activeVideo) return;
    if (activeVideo && rvfcId !== null && typeof activeVideo.cancelVideoFrameCallback === "function") {
      try {
        activeVideo.cancelVideoFrameCallback(rvfcId);
      } catch (_e) {}
      rvfcId = null;
    }
    activeVideo = v;
    displayLagSamples.length = 0;
    if (activeVideo && typeof activeVideo.requestVideoFrameCallback === "function") {
      rvfcId = activeVideo.requestVideoFrameCallback(onVideoFrame);
    }
  }

  async function probeOutputLatencyMs() {
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      const ac = new AC({ latencyHint: "playback" });
      await new Promise((r) => setTimeout(r, 140));
      const lat = typeof ac.outputLatency === "number" && ac.outputLatency >= 0
        ? Math.round(ac.outputLatency * 1000)
        : null;
      await ac.close().catch(() => {});
      if (lat !== null && lat <= 5000) {
        chromiumOutputLatencyMs = lat;
      }
      return chromiumOutputLatencyMs;
    } catch (_e) {
      return null;
    }
  }

  function buildTelemetry() {
    const v = findMainVideo();
    attachVideo(v);
    const playing = !!(v && !v.paused && !v.ended && !v.muted && v.volume > 0 && v.readyState >= 2 && !isAdPlaying());
    const medLag = median(displayLagSamples);
    return {
      playing,
      playback_rate: v ? Number(v.playbackRate || 1.0) : 1.0,
      display_lag_ms: medLag !== null ? Math.round(medLag * 10) / 10 : null,
      chromium_output_latency_ms: chromiumOutputLatencyMs,
      is_live: isLiveEdge(v),
      resynced_seq: lastResyncedSeq,
    };
  }

  function pushTelemetry() {
    if (document.visibilityState === "hidden" && (!activeVideo || activeVideo.paused)) return;
    try {
      chrome.runtime.sendMessage({
        type: "HELIUM_CAST_YT_TELEMETRY",
        payload: buildTelemetry(),
      }).catch(() => {});
    } catch (_e) {}
  }

  async function performMicroResync(syncSeq, deltaMs) {
    const now = Date.now();
    if (syncSeq <= lastResyncedSeq) return;
    if (now - lastResyncAt < 1800) return;

    const v = findMainVideo();
    attachVideo(v);
    if (!v || v.paused || v.ended || v.readyState < 3 || isAdPlaying()) return;
    if (Math.abs(deltaMs || 0) < 60) {
      lastResyncedSeq = syncSeq;
      return;
    }

    lastResyncedSeq = syncSeq;
    lastResyncAt = now;

    // Wait briefly so PipeWire ProcessLatency propagates through pipewire-pulse
    await new Promise((r) => setTimeout(r, 380));
    if (!v || v.paused || v.ended || isAdPlaying()) return;

    if (!isLiveEdge(v) && v.seekable && v.seekable.length > 0) {
      const t = v.currentTime;
      const start = v.seekable.start(0);
      const end = v.seekable.end(v.seekable.length - 1);
      // 20ms micro-nudge forces Chromium HTMLMediaElement::Seek -> flushes AudioRendererImpl/AudioClock cleanly
      const target = t - 0.02 >= start ? t - 0.02 : Math.min(end, t + 0.02);
      if (Math.abs(target - t) >= 0.005) {
        try {
          v.currentTime = target;
        } catch (_e) {}
      }
    }

    // Confirm updated Chromium outputLatency shortly after micro-resync
    await probeOutputLatencyMs();
    pushTelemetry();
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "HELIUM_CAST_RESYNC") {
      performMicroResync(Number(msg.sync_seq || 0), Number(msg.delta_ms || 0));
      sendResponse({ ok: true });
    } else if (msg.type === "HELIUM_CAST_PROBE_LATENCY") {
      probeOutputLatencyMs().then((lat) => {
        pushTelemetry();
        sendResponse({ ok: true, outputLatencyMs: lat });
      });
      return true;
    }
  });

  // Track YouTube SPA navigations cleanly
  window.addEventListener("yt-navigate-finish", () => {
    attachVideo(findMainVideo());
    pushTelemetry();
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") pushTelemetry();
  });

  attachVideo(findMainVideo());
  pushTelemetry();
  setInterval(pushTelemetry, 3500);
})();
