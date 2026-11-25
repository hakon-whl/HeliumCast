# Helium Cast Audio

Ultra-low-latency Google Cast audio bridge and minimal Manifest V3 browser extension for the **Helium Browser** on Linux (PipeWire + Avahi + GStreamer).

## Why?

Official Helium builds compile with `enable_mdns=false` and `enable_service_discovery=false`, so Chromium's built-in Cast dialog cannot discover Google Cast devices on the local network.  
**Helium Cast Audio** works completely outside the `helium-bin` package (100% safe across `apt` updates) and streams live audio directly to Google Cast speakers and multiroom groups.

## Features

- **Ultra-low latency (~60–120 ms)** using native Google Cast Streaming (`85CDB22F`) over UDP RTP with AES-128-CTR encryption, RTCP Sender Reports, and RTCP NACK packet retransmission (automatic fallback to HTTP WAV `CC1AD845`).
- **Studio-transparent audio quality:** 256 kbps Fullband Stereo Opus (`48 kHz`, `10 ms` restricted-lowdelay frames, `complexity=10`).
- **Per-app or system audio routing:** Route only Helium's PipeWire audio streams (silencing local laptop speakers automatically) or full system audio, restoring everything cleanly on stop.
- **Full device & group discovery:** Native Avahi D-Bus discovery with real device names, speaker groups, and live volume control.
- **Minimal UI:** Compact Helium toolbar extension, matching local Web UI (`http://127.0.0.1:18475/`), and CLI (`helium-cast`).
- **Zero third-party Python pip dependencies:** Uses system `/usr/bin/python3` (`gi`, `cryptography`), PipeWire, Avahi, and GStreamer.

## Requirements (Ubuntu / Debian Linux)

- PipeWire + WirePlumber (`pw-cli`, `pw-dump`, `pw-metadata`, `wpctl`)
- `avahi-daemon`
- GStreamer 1.0 with `pulsesrc` / `pipewiresrc` and `opusenc`
- Python 3 with `python3-gi`, `gir1.2-gstreamer-1.0`, and `python3-cryptography`

## Installation

```bash
./install.sh
```

Then load the toolbar extension once in Helium:
1. Open `helium://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** and select `~/.local/share/helium-cast/extension`
4. Pin **Helium Cast Audio** to the toolbar

## CLI Usage

```bash
helium-cast list
helium-cast start "Living Room"
helium-cast start "All Speakers" --latency 80
helium-cast volume 45
helium-cast status
helium-cast stop
```

## Security & Privacy

- Control API binds strictly to `127.0.0.1:18475` (localhost only).
- No cloud relay, telemetry, or credentials required — all discovery and Cast traffic stays on the local network.
- Unmodified `helium-bin` system package.

## License

MIT
