#!/usr/bin/python3
"""Helium Cast Audio Daemon (Ultra-Low-Latency Cast Streaming Edition).

Primary transport: Google Cast Streaming v1 (App ID 85CDB22F) over UDP RTP
with 10 ms restricted-lowdelay Opus, AES-128-CTR frame encryption, RTCP Sender
Reports, and RTCP CAST NACK retransmission -> ~60-120 ms end-to-end latency
(down from ~4000 ms with HTTP MP3).

Automatic fallback: Default Media Receiver (CC1AD845) over HTTP WAV/MP3 if a
target device rejects 85CDB22F.
"""

from __future__ import annotations

import array
import atexit
import collections
import concurrent.futures
import http.server
import json
import math
import os
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import gi

gi.require_version("Gst", "1.0")
from gi.repository import Gio, GLib, Gst
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

Gst.init(None)

API_HOST = "127.0.0.1"
API_PORT = 18475
SINK_NAME = "helium_cast_sink"
CAST_STREAMING_AUDIO_APP_ID = "85CDB22F"
DEFAULT_MEDIA_RECEIVER_APP_ID = "CC1AD845"
UI_HTML_PATH = Path(__file__).with_name("ui.html")
SYNC_HTML_PATH = Path(__file__).with_name("sync.html")
PROFILES_PATH = Path.home() / ".config" / "helium-cast-profiles.json"
MAX_AV_SYNC_MS = 1500

OPUS_FRAME_MS = 5
OPUS_SAMPLE_RATE = 48000
OPUS_SAMPLES_PER_FRAME = OPUS_SAMPLE_RATE * OPUS_FRAME_MS // 1000  # 240
OPUS_BITRATE = 256000
RTP_PAYLOAD_TYPE_OPUS = 127
SENDER_SSRC = 1


# ---------------------------------------------------------------------------
# Pure-Python Google Cast v2 Protobuf Framing
# ---------------------------------------------------------------------------

def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _encode_str(field_no: int, value: str) -> bytes:
    raw = value.encode("utf-8")
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(raw)) + raw


def encode_cast_message(src: str, dst: str, namespace: str, payload: Dict[str, Any]) -> bytes:
    payload_str = json.dumps(payload, separators=(",", ":"))
    body = (
        b"\x08\x00"  # protocol_version = CASTV2_1_0 (0)
        + _encode_str(2, src)
        + _encode_str(3, dst)
        + _encode_str(4, namespace)
        + b"\x28\x00"  # payload_type = STRING (0)
        + _encode_str(6, payload_str)
    )
    return struct.pack(">I", len(body)) + body


def decode_cast_message(buf: bytes) -> Dict[str, Any]:
    i = 0
    n = len(buf)
    fields: Dict[int, Any] = {}
    while i < n:
        tag = buf[i]
        i += 1
        field_no = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            val = 0
            shift = 0
            while True:
                b = buf[i]
                i += 1
                val |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            fields[field_no] = val
        elif wire_type == 2:
            length = 0
            shift = 0
            while True:
                b = buf[i]
                i += 1
                length |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            fields[field_no] = buf[i : i + length]
            i += length
        else:
            break

    payload_raw = fields.get(6, b"{}")
    try:
        payload_json = json.loads(payload_raw.decode("utf-8", "replace"))
    except Exception:
        payload_json = {}

    return {
        "src": fields.get(2, b"").decode("utf-8", "replace"),
        "dst": fields.get(3, b"").decode("utf-8", "replace"),
        "ns": fields.get(4, b"").decode("utf-8", "replace"),
        "payload": payload_json,
    }


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("Cast socket closed")
        data.extend(chunk)
    return bytes(data)


def recv_cast_message(sock: socket.socket) -> Dict[str, Any]:
    hdr = _recv_exact(sock, 4)
    msg_len = struct.unpack(">I", hdr)[0]
    if msg_len > 2 * 1024 * 1024:
        raise ValueError(f"Unexpected Cast message length: {msg_len}")
    return decode_cast_message(_recv_exact(sock, msg_len))


def open_cast_tls(host: str, port: int, timeout: float = 4.0) -> ssl.SSLSocket:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    sock = ctx.wrap_socket(raw)
    sock.settimeout(timeout)
    return sock


# ---------------------------------------------------------------------------
# Cast Streaming v1 (OpenScreen) RTP / AES-128-CTR / RTCP Helpers
# ---------------------------------------------------------------------------

def encrypt_cast_frame(aes_key: bytes, iv_mask: bytes, frame_id: int, plaintext: bytes) -> bytes:
    nonce = bytearray(16)
    struct.pack_into(">I", nonce, 8, frame_id & 0xFFFFFFFF)
    for idx in range(16):
        nonce[idx] ^= iv_mask[idx]
    enc = Cipher(algorithms.AES(aes_key), modes.CTR(bytes(nonce))).encryptor()
    return enc.update(plaintext) + enc.finalize()


def build_cast_rtp_packet(
    pt: int, seq: int, rtp_ts: int, ssrc: int, frame_id: int, encrypted_payload: bytes
) -> bytes:
    return (
        struct.pack(
            "!BBHIIBBHHB",
            0x80,  # V=2, P=0, X=0, CC=0
            0x80 | (pt & 0x7F),  # M=1 (last packet of frame), PT
            seq & 0xFFFF,
            rtp_ts & 0xFFFFFFFF,
            ssrc & 0xFFFFFFFF,
            0xC0,  # K=1 (keyframe), R=1 (has ref_frame_id), EXT=0
            frame_id & 0xFF,
            0,  # packet_id = 0
            0,  # max_packet_id = 0
            frame_id & 0xFF,  # ref_frame_id
        )
        + encrypted_payload
    )


def build_rtcp_sr(ssrc: int, rtp_ts: int, pkt_count: int, octet_count: int) -> bytes:
    now_ntp = time.time() + 2208988800.0
    ntp_sec = int(now_ntp) & 0xFFFFFFFF
    ntp_frac = int((now_ntp - int(now_ntp)) * (1 << 32)) & 0xFFFFFFFF
    return struct.pack(
        "!BBHIIIIII",
        0x80,  # V=2, P=0, RC=0
        200,  # PT=SR
        6,  # 28 bytes = (6 + 1) * 4
        ssrc & 0xFFFFFFFF,
        ntp_sec,
        ntp_frac,
        rtp_ts & 0xFFFFFFFF,
        pkt_count & 0xFFFFFFFF,
        octet_count & 0xFFFFFFFF,
    )


def parse_rtcp_cast_feedback(data: bytes) -> Tuple[Optional[int], Optional[int], List[int]]:
    """Parse compound RTCP for CAST feedback.

    Returns (last_ack_frame_id, receiver_playout_delay_ms, lost_frame_ids).
    """
    i = 0
    n = len(data)
    last_ack: Optional[int] = None
    playout_ms: Optional[int] = None
    lost_frames: List[int] = []

    while i + 4 <= n:
        _v_p_rc, pt, length_words = struct.unpack_from("!BBH", data, i)
        pkt_len = (length_words + 1) * 4
        if pkt_len < 4 or i + pkt_len > n:
            break
        if pt == 206 and pkt_len >= 20 and data[i + 12 : i + 16] == b"CAST":
            ack_fid, num_loss, delay_ms = struct.unpack_from("!BBH", data, i + 16)
            last_ack = ack_fid
            if delay_ms > 0:
                playout_ms = delay_ms
            pos = i + 20
            for _ in range(num_loss):
                if pos + 4 > i + pkt_len:
                    break
                lost_fid, _lost_pid, _mask = struct.unpack_from("!BHB", data, pos)
                lost_frames.append(lost_fid)
                pos += 4
        i += pkt_len

    return last_ack, playout_ms, lost_frames


# ---------------------------------------------------------------------------
# Device Probing & Volume Control
# ---------------------------------------------------------------------------

def probe_device_status(host: str, port: int, timeout: float = 1.5) -> Dict[str, Any]:
    sock = None
    try:
        sock = open_cast_tls(host, port, timeout=timeout)
        sock.sendall(
            encode_cast_message(
                "sender-probe",
                "receiver-0",
                "urn:x-cast:com.google.cast.tp.connection",
                {"type": "CONNECT"},
            )
        )
        sock.sendall(
            encode_cast_message(
                "sender-probe",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                {"type": "GET_STATUS", "requestId": 1},
            )
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = recv_cast_message(sock)
            p = msg["payload"]
            if p.get("type") == "RECEIVER_STATUS":
                st = p.get("status", {})
                vol = st.get("volume", {})
                apps = st.get("applications", [])
                return {
                    "online": True,
                    "volume": round(float(vol.get("level", 0.5)), 3)
                    if vol.get("level") is not None
                    else None,
                    "muted": bool(vol.get("muted", False)),
                    "active_app": apps[0].get("displayName") if apps else None,
                    "status_text": apps[0].get("statusText") if apps else None,
                }
    except Exception:
        pass
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return {"online": False, "volume": None, "muted": False, "active_app": None, "status_text": None}


def set_device_volume_oneshot(host: str, port: int, level: Optional[float], muted: Optional[bool]) -> bool:
    sock = None
    try:
        sock = open_cast_tls(host, port, timeout=3.0)
        sock.sendall(
            encode_cast_message(
                "sender-vol",
                "receiver-0",
                "urn:x-cast:com.google.cast.tp.connection",
                {"type": "CONNECT"},
            )
        )
        vol_obj: Dict[str, Any] = {}
        if level is not None:
            vol_obj["level"] = max(0.0, min(1.0, float(level)))
        if muted is not None:
            vol_obj["muted"] = bool(muted)
        sock.sendall(
            encode_cast_message(
                "sender-vol",
                "receiver-0",
                "urn:x-cast:com.google.cast.receiver",
                {"type": "SET_VOLUME", "volume": vol_obj, "requestId": 1},
            )
        )
        time.sleep(0.15)
        return True
    except Exception:
        return False
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Avahi D-Bus Discovery
# ---------------------------------------------------------------------------

def discover_cast_devices(timeout_ms: int = 1200, probe_volume: bool = True) -> List[Dict[str, Any]]:
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    loop = GLib.MainLoop()
    browser_path: Optional[str] = None
    raw_items: List[Tuple[int, int, str, str, str, int]] = []

    def on_signal(_conn, _sender, path, _iface, sig, params):
        if browser_path is not None and path != browser_path:
            return
        if sig == "ItemNew":
            raw_items.append(params.unpack())
        elif sig == "AllForNow":
            loop.quit()

    sub = bus.signal_subscribe(
        "org.freedesktop.Avahi",
        "org.freedesktop.Avahi.ServiceBrowser",
        None,
        None,
        None,
        Gio.DBusSignalFlags.NONE,
        on_signal,
    )

    try:
        try:
            browser_path = bus.call_sync(
                "org.freedesktop.Avahi",
                "/",
                "org.freedesktop.Avahi.Server2",
                "ServiceBrowserPrepare",
                GLib.Variant("(iissu)", (-1, -1, "_googlecast._tcp", "", 0)),
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            ).unpack()[0]
            bus.call_sync(
                "org.freedesktop.Avahi",
                browser_path,
                "org.freedesktop.Avahi.ServiceBrowser",
                "Start",
                None,
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            )
        except Exception:
            browser_path = bus.call_sync(
                "org.freedesktop.Avahi",
                "/",
                "org.freedesktop.Avahi.Server",
                "ServiceBrowserNew",
                GLib.Variant("(iissu)", (-1, -1, "_googlecast._tcp", "", 0)),
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            ).unpack()[0]

        GLib.timeout_add(max(300, timeout_ms), loop.quit)
        loop.run()
    finally:
        bus.signal_unsubscribe(sub)
        if browser_path:
            try:
                bus.call_sync(
                    "org.freedesktop.Avahi",
                    browser_path,
                    "org.freedesktop.Avahi.ServiceBrowser",
                    "Free",
                    None,
                    None,
                    Gio.DBusCallFlags.NONE,
                    500,
                    None,
                )
            except Exception:
                pass

    devices: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int]] = set()
    for iface_idx, proto, name, stype, domain, _flags in raw_items:
        try:
            res = bus.call_sync(
                "org.freedesktop.Avahi",
                "/",
                "org.freedesktop.Avahi.Server",
                "ResolveService",
                GLib.Variant("(iisssiu)", (iface_idx, proto, name, stype, domain, 0, 0)),
                None,
                Gio.DBusCallFlags.NONE,
                1500,
                None,
            ).unpack()
        except Exception:
            continue

        ip = str(res[7])
        port = int(res[8])
        if (ip, port) in seen:
            continue
        seen.add((ip, port))

        txt = [bytes(entry).decode("utf-8", "replace") for entry in res[9]]
        kv = dict(t.split("=", 1) for t in txt if "=" in t)
        ca = int(kv.get("ca", "0") or "0")
        has_video = bool(ca & 1)
        has_audio = bool(ca & 4)
        is_group = bool(ca & 32) or "group" in kv.get("md", "").lower()

        devices.append(
            {
                "id": kv.get("id") or f"{ip}:{port}",
                "name": kv.get("fn") or name,
                "model": kv.get("md") or "Google Cast",
                "ip": ip,
                "port": port,
                "is_group": is_group,
                "has_video": has_video,
                "has_audio": has_audio,
                "running_status": kv.get("rs") or "",
                "volume": None,
                "muted": False,
                "active_app": None,
            }
        )

    if probe_volume and devices:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(devices))) as pool:
            futs = {pool.submit(probe_device_status, d["ip"], d["port"], 1.3): d for d in devices}
            for fut, dev in futs.items():
                try:
                    st = fut.result()
                    dev["volume"] = st["volume"]
                    dev["muted"] = st["muted"]
                    dev["active_app"] = st["active_app"]
                except Exception:
                    pass

    devices.sort(key=lambda d: (0 if d["is_group"] else 1, d["name"].lower()))
    return devices


# ---------------------------------------------------------------------------
# PipeWire Virtual Sink & Audio Routing
# ---------------------------------------------------------------------------

class PipeWireRouter:
    def __init__(self, log_fn):
        self.log = log_fn
        self.sink_id: Optional[int] = None
        self.sink_serial: Optional[int] = None
        self.prev_default_sink_name: Optional[str] = None
        self.prev_default_sink_serial: Optional[int] = None
        self.routed_stream_ids: set[int] = set()
        self.pinned_local_stream_ids: set[int] = set()
        self.mode: str = "helium"
        self.av_sync_ms: int = 150
        self._loopback_proc: Optional[subprocess.Popen] = None

    @staticmethod
    def _pw_dump() -> List[Dict[str, Any]]:
        out = subprocess.check_output(["pw-dump"], text=True, timeout=5)
        return json.loads(out)

    @staticmethod
    def _get_default_sink_name() -> Optional[str]:
        try:
            out = subprocess.check_output(["pw-metadata", "-n", "default"], text=True, timeout=4)
            for line in out.splitlines():
                if "key:'default.audio.sink'" in line and "value:'" in line:
                    start = line.index("value:'") + len("value:'")
                    end = line.index("'", start)
                    obj = json.loads(line[start:end])
                    return obj.get("name")
        except Exception:
            pass
        return None

    def cleanup_stale_sinks(self) -> None:
        if self._loopback_proc is not None:
            try:
                self._loopback_proc.terminate()
                self._loopback_proc.wait(timeout=2)
            except Exception:
                try:
                    self._loopback_proc.kill()
                except Exception:
                    pass
            self._loopback_proc = None
        try:
            for obj in self._pw_dump():
                props = obj.get("info", {}).get("props", {})
                if props.get("node.name") == SINK_NAME:
                    subprocess.run(
                        ["pw-cli", "destroy", str(obj["id"])],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
        except Exception:
            pass

    def set_av_sync(self, av_sync_ms: int) -> bool:
        """Report Cast hardware delay to PipeWire so Chromium/Helium natively syncs video frames."""
        self.av_sync_ms = max(0, min(MAX_AV_SYNC_MS, int(av_sync_ms)))
        if self.sink_id is None:
            return False
        ns = self.av_sync_ms * 1_000_000
        res = subprocess.run(
            ["pw-cli", "set-param", str(self.sink_id), "ProcessLatency", f"{{ ns = {ns} }}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            self.log(f"Video-Sync (PipeWire ProcessLatency) gesetzt: {self.av_sync_ms} ms")
            return True
        return False

    def set_sink_volume(self, level: Optional[float], muted: Optional[bool]) -> None:
        if self.sink_id is None:
            return
        if level is not None:
            clamped = max(0.0, min(1.0, float(level)))
            subprocess.run(
                ["wpctl", "set-volume", str(self.sink_id), f"{clamped:.3f}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if muted is not None:
            subprocess.run(
                ["wpctl", "set-mute", str(self.sink_id), "1" if muted else "0"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    def get_sink_volume(self) -> Tuple[Optional[float], bool]:
        if self.sink_id is None:
            return None, False
        try:
            out = subprocess.check_output(["wpctl", "get-volume", str(self.sink_id)], text=True, timeout=2).strip()
            # Format: "Volume: 0.48" or "Volume: 0.48 [MUTED]"
            parts = out.split()
            vol = float(parts[1]) if len(parts) >= 2 else None
            muted = "[MUTED]" in out
            return vol, muted
        except Exception:
            return None, False

    def create_sink(self, device_name: str, mode: str, av_sync_ms: int = 220) -> Tuple[int, int]:
        self.cleanup_stale_sinks()
        self.mode = mode
        self.av_sync_ms = max(0, min(MAX_AV_SYNC_MS, int(av_sync_ms)))
        self.routed_stream_ids.clear()
        self.pinned_local_stream_ids.clear()
        self.prev_default_sink_name = self._get_default_sink_name()
        self.prev_default_sink_serial = None
        if self.prev_default_sink_name:
            try:
                for obj in self._pw_dump():
                    props = obj.get("info", {}).get("props", {})
                    if props.get("node.name") == self.prev_default_sink_name:
                        self.prev_default_sink_serial = int(props["object.serial"])
                        break
            except Exception:
                pass

        safe_desc = f"Google Cast: {device_name}".replace('"', "'")
        # Use pw-loopback with unlinked playback & monitor.channel-volumes=false:
        # - SPA_PARAM_ProcessLatency enables native Chromium/Helium A/V lip-sync
        # - monitor.channel-volumes=false ensures hardware volume keys adjust Cast speaker volume
        #   without attenuating digital capture PCM (no double attenuation)
        # - node.autoconnect=false keeps laptop speakers completely silent
        self._loopback_proc = subprocess.Popen(
            [
                "pw-loopback",
                "--capture-props",
                f'node.name={SINK_NAME} node.description="{safe_desc}" media.class=Audio/Sink audio.position=[FL,FR] monitor.channel-volumes=false',
                "--playback-props",
                f"node.name={SINK_NAME}_out node.autoconnect=false node.passive=true",
                "--delay",
                "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        for _ in range(25):
            objs = self._pw_dump()
            for obj in objs:
                props = obj.get("info", {}).get("props", {})
                if props.get("node.name") == SINK_NAME:
                    self.sink_id = int(obj["id"])
                    self.sink_serial = int(props["object.serial"])
                    self.set_av_sync(self.av_sync_ms)
                    # Make Cast sink the default sink so hardware Volume Up/Down/Mute keys
                    # control the Cast speaker instead of changing local laptop speaker volume.
                    subprocess.run(
                        ["wpctl", "set-default", str(self.sink_id)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    self.log(f"PipeWire-Sink erstellt (id={self.sink_id}, modus={mode}, sync={self.av_sync_ms}ms)")
                    self.apply_routing()
                    return self.sink_id, self.sink_serial
            time.sleep(0.08)

        raise RuntimeError("PipeWire loopback-sink konnte nicht erstellt werden")

    def apply_routing(self) -> int:
        if self.sink_id is None or self.sink_serial is None:
            return 0

        if self.mode == "system":
            return 1

        routed_now = 0
        try:
            objs = self._pw_dump()
            for obj in objs:
                props = obj.get("info", {}).get("props", {})
                if props.get("media.class") != "Stream/Output/Audio":
                    continue
                node_name = (props.get("node.name") or "").lower()
                if node_name == f"{SINK_NAME}_out":
                    continue
                app_name = (props.get("application.name") or "").lower()
                sid = int(obj["id"])
                if "helium" in app_name or "helium" in node_name:
                    if sid not in self.routed_stream_ids:
                        subprocess.run(
                            ["pw-metadata", "-n", "default", str(sid), "target.object", str(self.sink_serial)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                        self.routed_stream_ids.add(sid)
                        self.log(f"Helium-Audiostream #{sid} -> Google Cast umgeleitet")
                    routed_now += 1
                elif self.prev_default_sink_serial is not None and sid not in self.pinned_local_stream_ids:
                    # Keep non-Helium apps on the untouched local laptop speaker
                    subprocess.run(
                        ["pw-metadata", "-n", "default", str(sid), "target.object", str(self.prev_default_sink_serial)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    self.pinned_local_stream_ids.add(sid)
        except Exception as exc:
            self.log(f"Warnung bei Stream-Routing: {exc}")
        return routed_now

    def restore_and_destroy(self) -> None:
        for sid in list(self.routed_stream_ids | self.pinned_local_stream_ids):
            subprocess.run(
                ["pw-metadata", "-n", "default", "-d", str(sid), "target.object"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        self.routed_stream_ids.clear()
        self.pinned_local_stream_ids.clear()

        if self.prev_default_sink_name:
            try:
                for obj in self._pw_dump():
                    props = obj.get("info", {}).get("props", {})
                    if props.get("node.name") == self.prev_default_sink_name:
                        subprocess.run(
                            ["wpctl", "set-default", str(obj["id"])],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                        break
            except Exception:
                pass

        if self._loopback_proc is not None:
            try:
                self._loopback_proc.terminate()
                self._loopback_proc.wait(timeout=2)
            except Exception:
                try:
                    self._loopback_proc.kill()
                except Exception:
                    pass
            self._loopback_proc = None

        if self.sink_id is not None:
            subprocess.run(
                ["pw-cli", "destroy", str(self.sink_id)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            self.log(f"PipeWire-Sink #{self.sink_id} entfernt, Laptop-Audio wiederhergestellt")
        self.sink_id = None
        self.sink_serial = None
        self.prev_default_sink_name = None
        self.prev_default_sink_serial = None


# ---------------------------------------------------------------------------
# Active Cast Session Manager (UDP Cast Streaming 85CDB22F + HTTP Fallback)
# ---------------------------------------------------------------------------

class CastController:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.logs: Deque[str] = collections.deque(maxlen=60)
        self.pw = PipeWireRouter(self.log)

        self.state: str = "IDLE"
        self.error: Optional[str] = None
        self.device: Optional[Dict[str, Any]] = None
        self.mode: str = "helium"
        self.transport: str = "udp_opus"
        self.target_delay_ms: int = 30
        self.receiver_delay_ms: Optional[int] = None
        self.av_sync_ms: int = 150
        self.volume: Optional[float] = None
        self.muted: bool = False
        self.bytes_sent: int = 0
        self.frames_sent: int = 0
        self.acks_received: int = 0
        self.retransmits: int = 0
        self.routed_streams: int = 0

        self._gen: int = 0
        self._stop_event = threading.Event()
        self._cast_sock: Optional[ssl.SSLSocket] = None
        self._cast_send_lock = threading.Lock()
        self._session_id: Optional[str] = None
        self._transport_id: Optional[str] = None
        self._req_id: int = 1
        self._udp_sock: Optional[socket.socket] = None
        self._gst_pipe: Optional[Gst.Element] = None
        self._httpd: Optional[http.server.ThreadingHTTPServer] = None
        self._gst_procs: set[subprocess.Popen] = set()
        self._last_pw_vol: Optional[float] = None
        self._last_pw_muted: bool = False
        self._last_sync_to_pw: float = 0.0
        self._last_sync_from_pw: float = 0.0
        self._calibrating: bool = False
        self._profiles: Dict[str, Any] = self._load_profiles()
        self.auto_sync_on_start: bool = bool(
            self._profiles.get("_settings", {}).get("auto_sync_on_start", True)
        )

        self.pw.cleanup_stale_sinks()

    @staticmethod
    def _load_profiles() -> Dict[str, Any]:
        try:
            if PROFILES_PATH.is_file():
                data = json.loads(PROFILES_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {}

    def _save_profiles(self) -> None:
        try:
            PROFILES_PATH.parent.mkdir(parents=True, exist_ok=True)
            PROFILES_PATH.write_text(json.dumps(self._profiles, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def set_auto_sync_on_start(self, enabled: bool) -> bool:
        with self.lock:
            self.auto_sync_on_start = bool(enabled)
            settings = self._profiles.setdefault("_settings", {})
            if isinstance(settings, dict):
                settings["auto_sync_on_start"] = self.auto_sync_on_start
            self._save_profiles()
            self.log(f"On-the-Fly Auto-Sync beim Start: {'aktiviert' if self.auto_sync_on_start else 'deaktiviert'}")
            return self.auto_sync_on_start

    @staticmethod
    def _profile_key(device: Dict[str, Any]) -> str:
        return str(device.get("name") or f"{device.get('ip')}:{device.get('port')}")

    def _has_saved_sync(self, name: str) -> bool:
        prof = self._profiles.get(name)
        return isinstance(prof, dict) and "av_sync_ms" in prof

    def _get_saved_sync(self, name: str, is_group: bool) -> int:
        prof = self._profiles.get(name)
        if isinstance(prof, dict) and "av_sync_ms" in prof:
            return max(0, min(MAX_AV_SYNC_MS, int(prof["av_sync_ms"])))
        # Calibrated defaults: single Cast speaker ~220ms, multiroom Cast group ~580ms
        return 580 if is_group else 220

    def log(self, message: str) -> None:
        ts = time.strftime("%H:%M:%S")
        entry = f"[{ts}] {message}"
        self.logs.append(entry)
        print(entry, flush=True)

    def _next_req_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _send_cast(self, dst: str, ns: str, payload: Dict[str, Any]) -> None:
        with self._cast_send_lock:
            if self._cast_sock:
                self._cast_sock.sendall(encode_cast_message("sender-0", dst, ns, payload))

    @staticmethod
    def _local_ip_for(target_host: str, target_port: int) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target_host, target_port))
            return s.getsockname()[0]
        finally:
            s.close()

    def _launch_app(self, sock: ssl.SSLSocket, app_id: str, timeout: float = 9.0) -> Tuple[Optional[str], Optional[str]]:
        self._send_cast("receiver-0", "urn:x-cast:com.google.cast.tp.connection", {"type": "CONNECT"})
        self._send_cast(
            "receiver-0",
            "urn:x-cast:com.google.cast.receiver",
            {"type": "LAUNCH", "appId": app_id, "requestId": self._next_req_id()},
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                msg = recv_cast_message(sock)
            except socket.timeout:
                continue
            p = msg["payload"]
            ptype = p.get("type")
            if ptype == "PING":
                self._send_cast("receiver-0", "urn:x-cast:com.google.cast.tp.heartbeat", {"type": "PONG"})
            elif ptype == "LAUNCH_ERROR":
                self.log(f"LAUNCH_ERROR für {app_id}: {p.get('reason')}")
                return None, None
            elif ptype == "RECEIVER_STATUS":
                st = p.get("status", {})
                vol = st.get("volume", {})
                if vol.get("level") is not None:
                    self.volume = round(float(vol["level"]), 3)
                if "muted" in vol:
                    self.muted = bool(vol["muted"])
                for app in st.get("applications", []):
                    if app.get("appId") == app_id:
                        return app["transportId"], app["sessionId"]
        return None, None

    def _build_low_latency_opus_pipeline(self) -> Tuple[Gst.Element, Gst.Element]:
        """Build 10 ms restricted-lowdelay Opus GStreamer pipeline from PipeWire null-sink."""
        # pulsesrc with 5ms/10ms buffer hits exact 10ms framing cadence on PipeWire-Pulse
        candidates = [
            (
                "pulsesrc (2.5ms)",
                f"pulsesrc device={SINK_NAME}.monitor buffer-time=5000 latency-time=2500 "
                f"! audio/x-raw,format=S16LE,rate={OPUS_SAMPLE_RATE},channels=2 "
                f"! opusenc bitrate={OPUS_BITRATE} bandwidth=fullband complexity=10 frame-size={OPUS_FRAME_MS} audio-type=restricted-lowdelay "
                f"! appsink name=sink emit-signals=false sync=false max-buffers=2 drop=true",
            ),
            (
                "pipewiresrc",
                f'pipewiresrc target-object={SINK_NAME} stream-properties="p,stream.capture.sink=true" '
                f"! audio/x-raw,format=S16LE,rate={OPUS_SAMPLE_RATE},channels=2 "
                f"! queue max-size-time=20000000 leaky=downstream "
                f"! opusenc bitrate={OPUS_BITRATE} bandwidth=fullband complexity=10 frame-size={OPUS_FRAME_MS} audio-type=restricted-lowdelay "
                f"! appsink name=sink emit-signals=false sync=false max-buffers=2 drop=true",
            ),
        ]
        last_err: Optional[Exception] = None
        for label, desc in candidates:
            try:
                pipe = Gst.parse_launch(desc)
                appsink = pipe.get_by_name("sink")
                ret = pipe.set_state(Gst.State.PLAYING)
                if ret == Gst.StateChangeReturn.FAILURE:
                    pipe.set_state(Gst.State.NULL)
                    continue
                # Verify first frame arrives quickly
                sample = appsink.emit("try-pull-sample", 600_000_000)
                if sample is not None:
                    self.log(f"Audio-Capture aktiv via {label} ({OPUS_FRAME_MS}ms Opus Low-Delay)")
                    return pipe, appsink
                pipe.set_state(Gst.State.NULL)
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"GStreamer Audio-Capture konnte nicht gestartet werden: {last_err}")

    def _start_udp_cast_streaming(
        self, gen: int, stop_ev: threading.Event, sock: ssl.SSLSocket, ip: str, name: str, latency_ms: int
    ) -> bool:
        """Negotiate 85CDB22F OFFER/ANSWER and start UDP RTP/Opus sender."""
        tid, sid = self._launch_app(sock, CAST_STREAMING_AUDIO_APP_ID, timeout=8.0)
        if not tid or not sid:
            return False

        self._transport_id = tid
        self._session_id = sid
        aes_key = os.urandom(16)
        iv_mask = os.urandom(16)

        self._send_cast(tid, "urn:x-cast:com.google.cast.tp.connection", {"type": "CONNECT"})
        self._send_cast(
            tid,
            "urn:x-cast:com.google.cast.webrtc",
            {
                "type": "OFFER",
                "seqNum": 1,
                "offer": {
                    "castMode": "mirroring",
                    "receiverGetStatus": True,
                    "supportedStreams": [
                        {
                            "index": 0,
                            "type": "audio_source",
                            "codecName": "opus",
                            "rtpProfile": "cast",
                            "rtpPayloadType": RTP_PAYLOAD_TYPE_OPUS,
                            "ssrc": SENDER_SSRC,
                            "targetDelay": latency_ms,
                            "aesKey": aes_key.hex(),
                            "aesIvMask": iv_mask.hex(),
                            "timeBase": f"1/{OPUS_SAMPLE_RATE}",
                            "sampleRate": OPUS_SAMPLE_RATE,
                            "channels": 2,
                            "bitRate": OPUS_BITRATE,
                        }
                    ],
                },
            },
        )

        udp_port: Optional[int] = None
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline and udp_port is None:
            try:
                msg = recv_cast_message(sock)
            except socket.timeout:
                continue
            p = msg["payload"]
            if p.get("type") == "PING":
                self._send_cast("receiver-0", "urn:x-cast:com.google.cast.tp.heartbeat", {"type": "PONG"})
            elif msg["ns"] == "urn:x-cast:com.google.cast.webrtc" and p.get("type") == "ANSWER":
                if p.get("result") != "ok":
                    self.log(f"85CDB22F ANSWER abgelehnt: {p}")
                    return False
                udp_port = int(p["answer"]["udpPort"])

        if udp_port is None:
            self.log("Keine UDP-Antwort von 85CDB22F erhalten")
            return False

        pipe, appsink = self._build_low_latency_opus_pipeline()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("0.0.0.0", 0))
        udp.setblocking(False)

        self._gst_pipe = pipe
        self._udp_sock = udp
        self.transport = "udp_opus"
        self.target_delay_ms = latency_ms
        self.receiver_delay_ms = latency_ms
        self.state = "PLAYING"
        self.log(f"Ultra-Low-Latency Cast aktiv auf {name} (UDP {ip}:{udp_port}, Ziel={latency_ms}ms)")

        threading.Thread(
            target=self._udp_sender_loop,
            args=(gen, stop_ev, udp, (ip, udp_port), aes_key, iv_mask, pipe, appsink),
            daemon=True,
        ).start()
        threading.Thread(
            target=self._cast_control_loop,
            args=(gen, stop_ev, sock, sid, True),
            daemon=True,
        ).start()
        threading.Thread(
            target=self._routing_watcher_loop,
            args=(gen, stop_ev),
            daemon=True,
        ).start()
        return True

    def _udp_sender_loop(
        self,
        gen: int,
        stop_ev: threading.Event,
        udp: socket.socket,
        target_addr: Tuple[str, int],
        aes_key: bytes,
        iv_mask: bytes,
        pipe: Gst.Element,
        appsink: Gst.Element,
    ) -> None:
        seq = int.from_bytes(os.urandom(2), "big")
        frame_id = 0
        rtp_ts = 0
        pkt_count = 0
        octet_count = 0
        last_sr = 0.0
        recent_packets: Dict[int, bytes] = {}

        try:
            while not stop_ev.is_set() and gen == self._gen:
                sample = appsink.emit("try-pull-sample", 60_000_000)
                if sample is not None:
                    buf = sample.get_buffer()
                    ok, info = buf.map(Gst.MapFlags.READ)
                    if ok:
                        raw_opus = bytes(info.data)
                        buf.unmap(info)
                        encrypted = encrypt_cast_frame(aes_key, iv_mask, frame_id, raw_opus)
                        pkt = build_cast_rtp_packet(
                            RTP_PAYLOAD_TYPE_OPUS, seq, rtp_ts, SENDER_SSRC, frame_id, encrypted
                        )
                        try:
                            udp.sendto(pkt, target_addr)
                        except OSError:
                            pass
                        recent_packets[frame_id & 0xFF] = pkt
                        if len(recent_packets) > 96:
                            oldest = (frame_id - 96) & 0xFF
                            recent_packets.pop(oldest, None)

                        seq = (seq + 1) & 0xFFFF
                        frame_id += 1
                        rtp_ts = (rtp_ts + OPUS_SAMPLES_PER_FRAME) & 0xFFFFFFFF
                        pkt_count += 1
                        octet_count += len(encrypted)
                        self.frames_sent = pkt_count
                        self.bytes_sent = octet_count

                        now = time.monotonic()
                        if now - last_sr >= 0.35:
                            try:
                                udp.sendto(
                                    build_rtcp_sr(SENDER_SSRC, rtp_ts, pkt_count, octet_count),
                                    target_addr,
                                )
                            except OSError:
                                pass
                            last_sr = now

                # Drain RTCP feedback from receiver (update real playout delay & retransmit NACKs)
                while True:
                    try:
                        rx, _addr = udp.recvfrom(2048)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    ack_fid, delay_ms, lost_fids = parse_rtcp_cast_feedback(rx)
                    if ack_fid is not None:
                        self.acks_received += 1
                        if delay_ms is not None:
                            self.receiver_delay_ms = delay_ms
                    for lfid in lost_fids:
                        rpkt = recent_packets.get(lfid)
                        if rpkt:
                            try:
                                udp.sendto(rpkt, target_addr)
                                self.retransmits += 1
                            except OSError:
                                pass
        finally:
            try:
                pipe.set_state(Gst.State.NULL)
            except Exception:
                pass
            try:
                udp.close()
            except Exception:
                pass

    def _start_http_fallback(
        self, gen: int, stop_ev: threading.Event, sock: ssl.SSLSocket, ip: str, port: int, name: str
    ) -> None:
        """Fallback to CC1AD845 HTTP WAV streaming if 85CDB22F is unsupported."""
        tid, sid = self._launch_app(sock, DEFAULT_MEDIA_RECEIVER_APP_ID, timeout=9.0)
        if not tid or not sid:
            raise RuntimeError(f"Weder 85CDB22F noch CC1AD845 auf {name} startbar")

        self._transport_id = tid
        self._session_id = sid
        self.transport = "http_wav"
        local_ip = self._local_ip_for(ip, port)
        controller = self

        wav_hdr = struct.pack(
            "<4sI4s4sIHHIIHH4sI",
            b"RIFF", 0xFFFFFFFF, b"WAVE",
            b"fmt ", 16, 1, 2, 48000, 192000, 4, 16,
            b"data", 0xFFFFFFFF,
        )

        class WAVHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.end_headers()
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(wav_hdr)
                self.wfile.flush()
                gst = subprocess.Popen(
                    [
                        "gst-launch-1.0", "-q",
                        "pulsesrc", f"device={SINK_NAME}.monitor", "buffer-time=10000", "latency-time=5000",
                        "!", "audio/x-raw,format=S16LE,rate=48000,channels=2",
                        "!", "fdsink", "fd=1",
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                controller._gst_procs.add(gst)
                try:
                    assert gst.stdout is not None
                    while not stop_ev.is_set() and gen == controller._gen:
                        c = gst.stdout.read(2048)
                        if not c:
                            break
                        self.wfile.write(c)
                        self.wfile.flush()
                        controller.bytes_sent += len(c)
                except OSError:
                    pass
                finally:
                    controller._gst_procs.discard(gst)
                    try:
                        gst.terminate()
                        gst.wait(timeout=2)
                    except Exception:
                        gst.kill()

        httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), WAVHandler)
        httpd.daemon_threads = True
        self._httpd = httpd
        http_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        stream_url = f"http://{local_ip}:{http_port}/stream.wav?s={uuid.uuid4().hex[:8]}"

        self._send_cast(tid, "urn:x-cast:com.google.cast.tp.connection", {"type": "CONNECT"})
        self._send_cast(
            tid,
            "urn:x-cast:com.google.cast.media",
            {
                "type": "LOAD",
                "requestId": self._next_req_id(),
                "autoplay": True,
                "media": {
                    "contentId": stream_url,
                    "streamType": "LIVE",
                    "contentType": "audio/wav",
                    "metadata": {"metadataType": 0, "title": "Helium Audio"},
                },
            },
        )
        self.state = "BUFFERING"
        self.log(f"HTTP-WAV-Fallback gestartet auf {name}")
        threading.Thread(target=self._cast_control_loop, args=(gen, stop_ev, sock, sid, False), daemon=True).start()
        threading.Thread(target=self._routing_watcher_loop, args=(gen, stop_ev), daemon=True).start()

    def start_cast(
        self,
        ip: str,
        port: int,
        name: str,
        mode: str = "helium",
        model: str = "",
        is_group: bool = False,
        latency_ms: Optional[int] = None,
        av_sync_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self.lock:
            self.stop_cast(quiet=True)

            self._gen += 1
            gen = self._gen
            stop_ev = threading.Event()
            self._stop_event = stop_ev
            self.state = "CONNECTING"
            self.error = None
            self.mode = mode if mode in ("helium", "system") else "helium"

            # Smart ultra-low-latency default: 20ms single speaker, 40ms multizone group
            if latency_ms is None:
                req_latency = 40 if is_group else 20
            else:
                req_latency = max(10, min(600, int(latency_ms)))
            self.target_delay_ms = req_latency
            self.receiver_delay_ms = None

            # Per-device saved A/V lip-sync compensation (falls back to smart speaker/group default)
            if av_sync_ms is None:
                req_sync = self._get_saved_sync(name, bool(is_group))
            else:
                req_sync = max(0, min(MAX_AV_SYNC_MS, int(av_sync_ms)))
            self.av_sync_ms = req_sync

            self.device = {
                "ip": ip,
                "port": int(port),
                "name": name,
                "model": model,
                "is_group": bool(is_group),
            }
            self.bytes_sent = 0
            self.frames_sent = 0
            self.acks_received = 0
            self.retransmits = 0
            self.routed_streams = 0
            self._session_id = None
            self._transport_id = None

            try:
                self.pw.create_sink(name, self.mode, av_sync_ms=req_sync)
                self.routed_streams = self.pw.apply_routing()
                self.log(f"Verbinde mit {name} ({ip}:{port}, Puffer={req_latency}ms, Video-Sync={req_sync}ms)…")

                sock = open_cast_tls(ip, int(port), timeout=6.0)
                sock.settimeout(2.0)
                self._cast_sock = sock

                ok = self._start_udp_cast_streaming(gen, stop_ev, sock, ip, name, req_latency)
                if not ok:
                    self.log("Wechsle auf HTTP-WAV-Fallback (CC1AD845)…")
                    self._start_http_fallback(gen, stop_ev, sock, ip, int(port), name)

                # Sync initial Cast speaker volume to PipeWire Cast sink & watch hardware Volume keys
                self._sync_volume_to_pw(self.volume, self.muted)
                threading.Thread(
                    target=self._volume_watcher_loop, args=(gen, stop_ev), daemon=True
                ).start()
                if self.auto_sync_on_start:
                    threading.Thread(
                        target=self._auto_sync_on_start_loop, args=(gen, stop_ev), daemon=True
                    ).start()

                return self.get_status()
            except Exception as exc:
                err_msg = str(exc)
                self.log(f"FEHLER beim Verbinden mit {name}: {err_msg}")
                self.stop_cast(quiet=True, expected_gen=gen)
                self.state = "ERROR"
                self.error = err_msg
                return self.get_status()

    def _sync_volume_to_pw(self, level: Optional[float], muted: Optional[bool]) -> None:
        if level is not None:
            self._last_pw_vol = max(0.0, min(1.0, float(level)))
        if muted is not None:
            self._last_pw_muted = bool(muted)
        self._last_sync_to_pw = time.monotonic()
        self.pw.set_sink_volume(self._last_pw_vol, self._last_pw_muted)

    def _volume_watcher_loop(self, gen: int, stop_ev: threading.Event) -> None:
        """Mirror hardware Volume Up/Down/Mute key changes from PipeWire Cast sink -> Cast speaker."""
        while not stop_ev.is_set() and gen == self._gen:
            stop_ev.wait(0.12)
            if stop_ev.is_set() or gen != self._gen:
                break
            if time.monotonic() - self._last_sync_to_pw < 0.35:
                continue
            pw_vol, pw_muted = self.pw.get_sink_volume()
            if pw_vol is None:
                continue
            clamped = max(0.0, min(1.0, pw_vol))
            if pw_vol > 1.005:
                # Prevent GNOME over-amplification above 100%
                self._last_sync_to_pw = time.monotonic()
                self.pw.set_sink_volume(1.0, None)
            vol_changed = self._last_pw_vol is None or abs(clamped - self._last_pw_vol) >= 0.005
            mute_changed = pw_muted != self._last_pw_muted
            if vol_changed or mute_changed:
                self._last_pw_vol = clamped
                self._last_pw_muted = pw_muted
                self._last_sync_from_pw = time.monotonic()
                self.set_volume(
                    None,
                    None,
                    level=clamped if vol_changed else None,
                    muted=pw_muted if mute_changed else None,
                    sync_pw=False,
                )

    def _routing_watcher_loop(self, gen: int, stop_ev: threading.Event) -> None:
        while not stop_ev.is_set() and gen == self._gen:
            if self.mode == "helium":
                self.routed_streams = self.pw.apply_routing()
            stop_ev.wait(1.0)

    def _cast_control_loop(
        self, gen: int, stop_ev: threading.Event, sock: ssl.SSLSocket, session_id: Optional[str], is_udp: bool
    ) -> None:
        last_ping = time.monotonic()
        while not stop_ev.is_set() and gen == self._gen:
            now = time.monotonic()
            if now - last_ping >= 5.0:
                try:
                    self._send_cast("receiver-0", "urn:x-cast:com.google.cast.tp.heartbeat", {"type": "PING"})
                    last_ping = now
                except Exception as exc:
                    if not stop_ev.is_set() and gen == self._gen:
                        self.log(f"Heartbeat fehlgeschlagen: {exc}")
                    break

            try:
                msg = recv_cast_message(sock)
            except socket.timeout:
                continue
            except Exception as exc:
                if not stop_ev.is_set() and gen == self._gen:
                    self.log(f"Cast-Verbindung getrennt: {exc}")
                break

            if stop_ev.is_set() or gen != self._gen:
                break

            p = msg["payload"]
            ptype = p.get("type")
            if ptype == "PING":
                try:
                    self._send_cast("receiver-0", "urn:x-cast:com.google.cast.tp.heartbeat", {"type": "PONG"})
                except Exception:
                    break
            elif ptype == "RECEIVER_STATUS":
                st = p.get("status", {})
                vol = st.get("volume", {})
                vol_updated = False
                if vol.get("level") is not None:
                    new_lvl = round(float(vol["level"]), 3)
                    if self.volume is None or abs(new_lvl - self.volume) >= 0.005:
                        vol_updated = True
                    self.volume = new_lvl
                if "muted" in vol:
                    new_muted = bool(vol["muted"])
                    if new_muted != self.muted:
                        vol_updated = True
                    self.muted = new_muted
                if vol_updated and (time.monotonic() - self._last_sync_from_pw > 0.6):
                    self._sync_volume_to_pw(self.volume, self.muted)
                apps = st.get("applications", [])
                still_ours = any(a.get("sessionId") == session_id for a in apps)
                if session_id and not still_ours:
                    self.log("Cast-Session wurde extern auf dem Lautsprecher beendet")
                    break
            elif not is_udp and ptype == "MEDIA_STATUS":
                for st in p.get("status", []):
                    ps = st.get("playerState")
                    if ps in ("PLAYING", "BUFFERING", "PAUSED"):
                        self.state = ps
            elif not is_udp and ptype == "LOAD_FAILED":
                self.error = "Lautsprecher konnte den Audio-Stream nicht laden"
                self.log(self.error)
                break

        if not stop_ev.is_set() and gen == self._gen:
            threading.Thread(
                target=self.stop_cast, kwargs={"quiet": False, "expected_gen": gen}, daemon=True
            ).start()

    def set_volume(
        self,
        ip: Optional[str],
        port: Optional[int],
        level: Optional[float],
        muted: Optional[bool],
        sync_pw: bool = True,
    ) -> bool:
        with self.lock:
            if (
                self._cast_sock
                and self.device
                and (ip is None or (ip == self.device["ip"] and int(port or self.device["port"]) == self.device["port"]))
            ):
                vol_obj: Dict[str, Any] = {}
                if level is not None:
                    level = max(0.0, min(1.0, float(level)))
                    vol_obj["level"] = level
                    self.volume = round(level, 3)
                if muted is not None:
                    vol_obj["muted"] = bool(muted)
                    self.muted = bool(muted)
                try:
                    self._send_cast(
                        "receiver-0",
                        "urn:x-cast:com.google.cast.receiver",
                        {"type": "SET_VOLUME", "volume": vol_obj, "requestId": self._next_req_id()},
                    )
                    if sync_pw:
                        self._sync_volume_to_pw(self.volume, self.muted)
                    return True
                except Exception:
                    return False

        if ip and port:
            return set_device_volume_oneshot(ip, int(port), level, muted)
        return False

    def stop_cast(self, quiet: bool = False, expected_gen: Optional[int] = None) -> Dict[str, Any]:
        with self.lock:
            if expected_gen is not None and expected_gen != self._gen:
                return self.get_status()
            was_active = self.device is not None or self.state != "IDLE"
            self._stop_event.set()

            if self._gst_pipe is not None:
                try:
                    self._gst_pipe.set_state(Gst.State.NULL)
                except Exception:
                    pass
                self._gst_pipe = None

            if self._udp_sock is not None:
                try:
                    self._udp_sock.close()
                except Exception:
                    pass
                self._udp_sock = None

            if self._cast_sock and self._session_id:
                try:
                    self._send_cast(
                        "receiver-0",
                        "urn:x-cast:com.google.cast.receiver",
                        {"type": "STOP", "sessionId": self._session_id, "requestId": self._next_req_id()},
                    )
                    time.sleep(0.12)
                except Exception:
                    pass

            if self._cast_sock:
                try:
                    self._cast_sock.close()
                except Exception:
                    pass
                self._cast_sock = None

            for proc in list(self._gst_procs):
                try:
                    proc.terminate()
                except Exception:
                    pass
            self._gst_procs.clear()

            if self._httpd:
                try:
                    self._httpd.shutdown()
                    self._httpd.server_close()
                except Exception:
                    pass
                self._httpd = None

            self.pw.restore_and_destroy()

            if was_active and not quiet:
                self.log("Casting gestoppt")

            self.state = "IDLE"
            self.device = None
            self._session_id = None
            self._transport_id = None
            self.receiver_delay_ms = None
            self.bytes_sent = 0
            self.frames_sent = 0
            self.acks_received = 0
            self.retransmits = 0
            self.routed_streams = 0
            return self.get_status()

    def set_av_sync(self, av_sync_ms: int) -> bool:
        with self.lock:
            self.av_sync_ms = max(0, min(MAX_AV_SYNC_MS, int(av_sync_ms)))
            if self.device:
                key = self._profile_key(self.device)
                prof = self._profiles.setdefault(key, {})
                prof["av_sync_ms"] = self.av_sync_ms
                self._save_profiles()
            return self.pw.set_av_sync(self.av_sync_ms)

    @staticmethod
    def _compute_onset_flux(samples: array.array, sr: int = 8000, hop_ms: int = 5) -> List[float]:
        """Extract 200 Hz high-passed log-energy onset flux (room-reverb resistant)."""
        hop = sr * hop_ms // 1000
        hp: List[float] = []
        prev_x = 0.0
        prev_y = 0.0
        alpha = 0.78  # ~300 Hz 1st-order high-pass to reject room/fan rumble
        for x in samples:
            y = alpha * (prev_y + x - prev_x)
            prev_x = x
            prev_y = y
            hp.append(y)

        log_e: List[float] = []
        for off in range(0, len(hp) - hop + 1, hop):
            s = 0.0
            for k in range(off, off + hop):
                v = hp[k]
                s += v * v
            log_e.append(math.log1p(s / hop))

        flux = [0.0]
        for i in range(1, len(log_e)):
            d = log_e[i] - log_e[i - 1]
            flux.append(d if d > 0.0 else 0.0)
        return flux

    @staticmethod
    def _correlate_flux(
        ref_flux: List[float],
        mic_flux: List[float],
        hop_ms: int = 5,
        min_ms: int = 60,
        max_ms: int = 1450,
    ) -> Optional[Dict[str, float]]:
        n = min(len(ref_flux), len(mic_flux))
        min_lag = min_ms // hop_ms
        max_lag = min(max_ms // hop_ms, n - 80)
        if max_lag <= min_lag:
            return None

        scores: List[Tuple[int, float]] = []
        for lag in range(min_lag, max_lag + 1):
            m = n - lag
            sr_sum = sum(ref_flux[i] for i in range(m))
            sm_sum = sum(mic_flux[i + lag] for i in range(m))
            mr = sr_sum / m
            mm = sm_sum / m
            num = 0.0
            dr = 0.0
            dm = 0.0
            for i in range(m):
                xr = ref_flux[i] - mr
                xm = mic_flux[i + lag] - mm
                num += xr * xm
                dr += xr * xr
                dm += xm * xm
            denom = math.sqrt(dr * dm)
            r = (num / denom) if denom > 1e-9 else 0.0
            scores.append((lag * hop_ms, r))

        vals = [r for _, r in scores]
        mean_r = statistics.mean(vals)
        std_r = statistics.stdev(vals) + 1e-9
        best_ms, best_r = max(scores, key=lambda x: x[1])
        z = (best_r - mean_r) / std_r
        outside = [r for (ms, r) in scores if abs(ms - best_ms) > 60]
        second_r = max(outside) if outside else 0.0
        ratio = best_r / max(second_r, 0.05)
        return {"best_ms": float(best_ms), "r": best_r, "z": z, "second_r": second_r, "ratio": ratio}

    @staticmethod
    def _is_real_mic_in_use() -> bool:
        """Return True if another app is actively recording from a real Audio/Source mic."""
        try:
            objs = json.loads(subprocess.check_output(["pw-dump"], text=True, timeout=4))
            nodes = {o["id"]: o for o in objs if o.get("type") == "PipeWire:Interface:Node"}
            real_sources = {
                nid
                for nid, o in nodes.items()
                if o.get("info", {}).get("props", {}).get("media.class") == "Audio/Source"
            }
            my_pid = str(os.getpid())
            for o in objs:
                if o.get("type") != "PipeWire:Interface:Link":
                    continue
                info = o.get("info", {})
                if info.get("output-node-id") not in real_sources:
                    continue
                dst = nodes.get(info.get("input-node-id"))
                if not dst:
                    continue
                if dst.get("info", {}).get("state") != "running":
                    continue
                dst_props = dst.get("info", {}).get("props", {})
                if str(dst_props.get("application.process.id", "")) == my_pid:
                    continue
                return True
        except Exception:
            pass
        return False

    def _is_cast_audio_playing(self, probe_sec: float = 0.6) -> bool:
        """Check silently (without opening mic) if audible audio is flowing through helium_cast_sink."""
        pipe = None
        try:
            pipe = Gst.parse_launch(
                f"pulsesrc device={SINK_NAME}.monitor buffer-time=10000 latency-time=5000 "
                f"! audio/x-raw,format=S16LE,rate=8000,channels=1 "
                f"! appsink name=sink emit-signals=false sync=false"
            )
            sink = pipe.get_by_name("sink")
            if pipe.set_state(Gst.State.PLAYING) == Gst.StateChangeReturn.FAILURE:
                return False
            deadline = time.monotonic() + probe_sec
            energy_sum = 0.0
            sample_cnt = 0
            while time.monotonic() < deadline:
                s = sink.emit("try-pull-sample", 80_000_000)
                if s is None:
                    continue
                buf = s.get_buffer()
                ok, info = buf.map(Gst.MapFlags.READ)
                if ok:
                    arr = array.array("h")
                    arr.frombytes(bytes(info.data))
                    buf.unmap(info)
                    for x in arr:
                        energy_sum += x * x
                    sample_cnt += len(arr)
            if sample_cnt == 0:
                return False
            rms = math.sqrt(energy_sum / sample_cnt)
            return rms >= 160.0
        except Exception:
            return False
        finally:
            if pipe is not None:
                try:
                    pipe.set_state(Gst.State.NULL)
                except Exception:
                    pass

    def _auto_sync_on_start_loop(self, gen: int, stop_ev: threading.Event) -> None:
        """Wait for playback stabilization + real audio, then run silent passive Auto-Sync once."""
        # Wait 2.5s for Cast speaker playout clock to stabilize after connecting
        if stop_ev.wait(2.5) or gen != self._gen:
            return

        # Watch silently (no mic opened!) for up to 45s until audio is actually playing
        deadline = time.monotonic() + 45.0
        while not stop_ev.is_set() and gen == self._gen and time.monotonic() < deadline:
            if self._is_cast_audio_playing(probe_sec=0.6):
                if self._is_real_mic_in_use():
                    self.log("Passiver Auto-Sync übersprungen (Mikrofon wird von anderer App genutzt)")
                    return
                self.calibrate_passive_sync(gen=gen, stop_ev=stop_ev, auto_trigger=True)
                return
            stop_ev.wait(1.5)

    def calibrate_passive_sync(
        self,
        gen: Optional[int] = None,
        stop_ev: Optional[threading.Event] = None,
        record_sec: float = 3.8,
        auto_trigger: bool = False,
    ) -> Dict[str, Any]:
        """Silently measure true acoustic delay by cross-correlating live playback audio with mic."""
        with self.lock:
            if not (self.state in ("PLAYING", "BUFFERING") and self.device and self.pw.sink_id is not None):
                return {"ok": False, "error": "Bitte zuerst mit einem Lautsprecher verbinden."}
            if gen is not None and gen != self._gen:
                return {"ok": False, "error": "Session gewechselt."}
            if self._calibrating:
                return {"ok": False, "error": "Kalibrierung läuft bereits."}
            self._calibrating = True
            active_gen = self._gen
            dev_name = self.device["name"]
            had_saved = self._has_saved_sync(dev_name)
            prev_sync = self.av_sync_ms

        ref_pipe = None
        mic_pipe = None
        try:
            if self._is_real_mic_in_use():
                return {"ok": False, "error": "Mikrofon wird gerade von einer anderen App verwendet."}

            self.log(f"Passiver Auto-Sync läuft für {dev_name} (~{record_sec:.1f}s, ohne Piepton)…")
            sr = 8000
            hop_ms = 5
            ref_pipe = Gst.parse_launch(
                f"pulsesrc device={SINK_NAME}.monitor buffer-time=10000 latency-time=5000 "
                f"! audio/x-raw,format=S16LE,rate={sr},channels=1 "
                f"! appsink name=sink emit-signals=false sync=false"
            )
            mic_pipe = Gst.parse_launch(
                f"pulsesrc buffer-time=10000 latency-time=5000 "
                f"! audio/x-raw,format=S16LE,rate={sr},channels=1 "
                f"! appsink name=sink emit-signals=false sync=false"
            )
            ref_sink = ref_pipe.get_by_name("sink")
            mic_sink = mic_pipe.get_by_name("sink")

            if (
                ref_pipe.set_state(Gst.State.PLAYING) == Gst.StateChangeReturn.FAILURE
                or mic_pipe.set_state(Gst.State.PLAYING) == Gst.StateChangeReturn.FAILURE
            ):
                return {"ok": False, "error": "Audio- oder Mikrofon-Capture konnte nicht gestartet werden."}

            ref_chunks: List[Tuple[float, array.array]] = []
            mic_chunks: List[Tuple[float, array.array]] = []
            done_rec = threading.Event()

            def pull_loop(sink_el, dest_list):
                while not done_rec.is_set() and active_gen == self._gen:
                    if stop_ev is not None and stop_ev.is_set():
                        break
                    s = sink_el.emit("try-pull-sample", 50_000_000)
                    if s is None:
                        continue
                    t_arr = time.monotonic()
                    buf = s.get_buffer()
                    ok, info = buf.map(Gst.MapFlags.READ)
                    if ok:
                        arr = array.array("h")
                        arr.frombytes(bytes(info.data))
                        buf.unmap(info)
                        dest_list.append((t_arr, arr))

            t_r = threading.Thread(target=pull_loop, args=(ref_sink, ref_chunks), daemon=True)
            t_m = threading.Thread(target=pull_loop, args=(mic_sink, mic_chunks), daemon=True)
            t_r.start()
            t_m.start()

            t_end = time.monotonic() + record_sec
            while time.monotonic() < t_end and active_gen == self._gen:
                if stop_ev is not None and stop_ev.is_set():
                    break
                time.sleep(0.1)

            done_rec.set()
            t_r.join(timeout=1.0)
            t_m.join(timeout=1.0)
            # Close mic immediately!
            mic_pipe.set_state(Gst.State.NULL)
            ref_pipe.set_state(Gst.State.NULL)
            mic_pipe = None
            ref_pipe = None

            if active_gen != self._gen or (stop_ev is not None and stop_ev.is_set()):
                return {"ok": False, "error": "Abgebrochen."}
            if len(ref_chunks) < 10 or len(mic_chunks) < 10:
                return {"ok": False, "error": "Zu wenige Audio-Samples aufgenommen."}

            # Align both timelines onto a common wall-clock start t0 (skip initial 0.25s warmup)
            t0 = max(ref_chunks[0][0] - len(ref_chunks[0][1]) / sr, mic_chunks[0][0] - len(mic_chunks[0][1]) / sr) + 0.25
            t1 = min(ref_chunks[-1][0], mic_chunks[-1][0])
            if t1 - t0 < 2.2:
                return {"ok": False, "error": "Aufnahmefenster zu kurz."}

            n_samples = int((t1 - t0) * sr)
            ref_buf = array.array("h", [0] * n_samples)
            mic_buf = array.array("h", [0] * n_samples)

            def fill_aligned(chunks_list, target_buf):
                for t_chunk_end, arr in chunks_list:
                    t_chunk_start = t_chunk_end - (len(arr) / sr)
                    start_idx = int(round((t_chunk_start - t0) * sr))
                    for k, val in enumerate(arr):
                        dst = start_idx + k
                        if 0 <= dst < n_samples:
                            target_buf[dst] = val

            fill_aligned(ref_chunks, ref_buf)
            fill_aligned(mic_chunks, mic_buf)

            ref_flux = self._compute_onset_flux(ref_buf, sr=sr, hop_ms=hop_ms)
            mic_flux = self._compute_onset_flux(mic_buf, sr=sr, hop_ms=hop_ms)

            if max(ref_flux) < 0.7:
                msg = "Kein dynamisches Audio im Stream erkannt (pausiert oder zu leise)."
                if auto_trigger:
                    self.log(f"Passiver Auto-Sync: {msg}")
                return {"ok": False, "error": msg}

            corr = self._correlate_flux(ref_flux, mic_flux, hop_ms=hop_ms, min_ms=60, max_ms=1450)
            if not corr:
                return {"ok": False, "error": "Korrelation fehlgeschlagen."}

            r_val = corr["r"]
            z_val = corr["z"]
            ratio = corr["ratio"]
            best_ms = int(round(corr["best_ms"] / 10.0) * 10)
            best_ms = max(0, min(MAX_AV_SYNC_MS, best_ms))

            confident = (r_val >= 0.22) and (z_val >= 4.5) and (ratio >= 1.35)
            if not confident:
                msg = (
                    f"Signal am Mikrofon zu schwach/undeutlich (r={r_val:.2f}, z={z_val:.1f}, ratio={ratio:.2f}) "
                    f"– behalte {prev_sync} ms."
                )
                self.log(f"Passiver Auto-Sync: {msg}")
                return {"ok": False, "error": msg, "candidate_ms": best_ms, "confidence": corr}

            # Hysteresis for automatic background trigger: skip tiny <30ms tweaks if already calibrated
            if auto_trigger and had_saved and abs(best_ms - prev_sync) < 30:
                self.log(
                    f"Passiver Auto-Sync bestätigt {prev_sync} ms "
                    f"(gemessen: {best_ms} ms, r={r_val:.2f}, z={z_val:.1f}σ)"
                )
                return {
                    "ok": True,
                    "method": "passive",
                    "measured_ms": prev_sync,
                    "raw_ms": [best_ms],
                    "detections": 1,
                    "status": self.get_status(),
                }

            self.set_av_sync(best_ms)
            self.log(
                f"Passiver Auto-Sync erfolgreich: {best_ms} ms "
                f"(r={r_val:.2f}, z={z_val:.1f}σ, ratio={ratio:.2f}x, ohne Piepton)"
            )
            return {
                "ok": True,
                "method": "passive",
                "measured_ms": best_ms,
                "raw_ms": [best_ms],
                "detections": 1,
                "status": self.get_status(),
            }
        except Exception as exc:
            self.log(f"Passiver Auto-Sync Fehler: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            for p_el in (mic_pipe, ref_pipe):
                if p_el is not None:
                    try:
                        p_el.set_state(Gst.State.NULL)
                    except Exception:
                        pass
            with self.lock:
                self._calibrating = False

    def calibrate_smart(self, mode: str = "auto") -> Dict[str, Any]:
        """Run passive (silent) sync if audio is playing, or active 3-beep sync."""
        if mode == "passive":
            return self.calibrate_passive_sync(auto_trigger=False)
        if mode == "active":
            return self.calibrate_acoustic_sync()
        # mode == "auto": prefer silent passive correlation when audio is currently playing
        if self._is_cast_audio_playing(probe_sec=0.5):
            res = self.calibrate_passive_sync(auto_trigger=False)
            if res.get("ok"):
                return res
            self.log("Passiver Sync nicht eindeutig – nutze 3-Impuls-Fallback…")
        return self.calibrate_acoustic_sync()

    def calibrate_acoustic_sync(self) -> Dict[str, Any]:
        """Measure true end-to-end acoustic latency via 3 x 2kHz tone bursts + laptop mic.

        Uses 8 kHz mono mic capture where f = Fs/4 = 2000 Hz allows exact quadrature
        narrowband energy detection without trigonometric calls and strong rejection
        of room/fan/voice noise.
        """
        with self.lock:
            if not (self.state in ("PLAYING", "BUFFERING") and self.device and self.pw.sink_id is not None):
                return {"ok": False, "error": "Bitte zuerst mit einem Lautsprecher verbinden."}
            if self._calibrating:
                return {"ok": False, "error": "Kalibrierung läuft bereits."}
            self._calibrating = True
            dev_name = self.device["name"]

        mic_pipe = None
        try:
            self.log(f"Starte Mikrofon-Kalibrierung für {dev_name} (3 kurze Pieptöne)…")
            sr = 8000
            mic_pipe = Gst.parse_launch(
                f"pulsesrc buffer-time=10000 latency-time=5000 "
                f"! audio/x-raw,format=S16LE,rate={sr},channels=1 "
                f"! appsink name=sink emit-signals=false sync=false"
            )
            mic_sink = mic_pipe.get_by_name("sink")
            if mic_pipe.set_state(Gst.State.PLAYING) == Gst.StateChangeReturn.FAILURE:
                return {"ok": False, "error": "Mikrofon konnte nicht geöffnet werden."}

            # Collect (arrival_mono_time, int16_samples) in background thread
            chunks: List[Tuple[float, array.array]] = []
            stop_rec = threading.Event()

            def rec_loop() -> None:
                while not stop_rec.is_set():
                    s = mic_sink.emit("try-pull-sample", 40_000_000)
                    if s is None:
                        continue
                    t_arr = time.monotonic()
                    buf = s.get_buffer()
                    ok, info = buf.map(Gst.MapFlags.READ)
                    if ok:
                        arr = array.array("h")
                        arr.frombytes(bytes(info.data))
                        buf.unmap(info)
                        chunks.append((t_arr, arr))

            rec_thread = threading.Thread(target=rec_loop, daemon=True)
            rec_thread.start()
            time.sleep(0.35)  # warm up mic pipeline

            # Generate 25 ms Hann-windowed 2000 Hz stereo burst at 48 kHz
            burst_sr = 48000
            burst_len = int(burst_sr * 0.025)
            burst_pcm = bytearray()
            for i in range(burst_len):
                win = 0.5 * (1.0 - math.cos(2.0 * math.pi * i / (burst_len - 1)))
                val = int(22000 * win * math.sin(2.0 * math.pi * 2000.0 * i / burst_sr))
                burst_pcm.extend(struct.pack("<hh", val, val))
            burst_bytes = bytes(burst_pcm)

            # Open persistent low-latency pulsesink into helium_cast_sink so burst timing is sharp
            play_pipe = Gst.parse_launch(
                f"appsrc name=src format=time is-live=true caps=audio/x-raw,format=S16LE,rate={burst_sr},channels=2 "
                f"! pulsesink device={SINK_NAME} buffer-time=5000 latency-time=2500 sync=false"
            )
            appsrc = play_pipe.get_by_name("src")
            play_pipe.set_state(Gst.State.PLAYING)
            time.sleep(0.15)

            play_times: List[float] = []
            try:
                for _ in range(3):
                    t_send = time.monotonic()
                    play_times.append(t_send)
                    gbuf = Gst.Buffer.new_allocate(None, len(burst_bytes), None)
                    gbuf.fill(0, burst_bytes)
                    appsrc.emit("push-buffer", gbuf)
                    time.sleep(1.35)
            finally:
                play_pipe.set_state(Gst.State.NULL)

            time.sleep(0.25)
            stop_rec.set()
            rec_thread.join(timeout=1.5)
            mic_pipe.set_state(Gst.State.NULL)
            mic_pipe = None

            if len(chunks) < 5:
                return {"ok": False, "error": "Keine Mikrofon-Daten empfangen."}

            # Build continuous 4ms (32-sample) 2000Hz narrowband energy timeline
            # At Fs=8000, f=2000Hz => cos=[1,0,-1,0], sin=[0,1,0,-1]
            bins: List[Tuple[float, float]] = []
            bin_size = 32  # 4 ms at 8 kHz
            for t_end, arr in chunks:
                n_s = len(arr)
                if n_s < bin_size:
                    continue
                t_start = t_end - (n_s / sr)
                for off in range(0, n_s - bin_size + 1, bin_size):
                    i_acc = 0.0
                    q_acc = 0.0
                    for k in range(0, bin_size, 4):
                        i_acc += arr[off + k] - arr[off + k + 2]
                        q_acc += arr[off + k + 1] - arr[off + k + 3]
                    energy = math.hypot(i_acc, q_acc) / bin_size
                    bins.append((t_start + (off / sr), energy))

            if len(bins) < 20:
                return {"ok": False, "error": "Zu wenige Audio-Samples für Auswertung."}

            delays_ms: List[float] = []
            snrs: List[float] = []
            for t_p in play_times:
                win_bins = [(t - t_p, e) for (t, e) in bins if 0.04 <= (t - t_p) <= 1.25]
                if len(win_bins) < 20:
                    continue
                energies = [e for _, e in win_bins]
                noise = statistics.median(energies) + 1e-6
                peak_idx = max(range(len(win_bins)), key=lambda idx: win_bins[idx][1])
                peak_dt, peak_e = win_bins[peak_idx]
                snr = peak_e / noise
                if snr >= 5.5 and peak_e >= 25.0:
                    # Find leading edge (first bin >= 45% of peak within 30ms before peak)
                    lead_dt = peak_dt
                    for j in range(max(0, peak_idx - 8), peak_idx + 1):
                        if win_bins[j][1] >= peak_e * 0.45:
                            lead_dt = win_bins[j][0]
                            break
                    # Subtract ~15 ms microphone pipeline capture overhead
                    est_ms = max(0.0, min(float(MAX_AV_SYNC_MS), (lead_dt * 1000.0) - 15.0))
                    delays_ms.append(est_ms)
                    snrs.append(snr)

            if not delays_ms:
                msg = "Kein Signal am Mikrofon erkannt – Lautsprecher evtl. zu leise oder in anderem Raum."
                self.log(f"Auto-Sync fehlgeschlagen: {msg}")
                return {"ok": False, "error": msg}

            # Round to nearest 10ms step
            med = statistics.median(delays_ms)
            # Filter outliers > 80ms from median if we have 3 readings
            inliers = [d for d in delays_ms if abs(d - med) <= 80.0] or delays_ms
            measured_ms = int(round(statistics.median(inliers) / 10.0) * 10)
            measured_ms = max(0, min(MAX_AV_SYNC_MS, measured_ms))

            self.set_av_sync(measured_ms)
            self.log(
                f"Auto-Sync erfolgreich: {measured_ms} ms "
                f"({len(inliers)}/3 Impulse, Rohwerte={[round(d) for d in delays_ms]} ms, SNR={min(snrs):.1f}x)"
            )
            return {
                "ok": True,
                "measured_ms": measured_ms,
                "detections": len(inliers),
                "raw_ms": [round(d) for d in delays_ms],
                "status": self.get_status(),
            }
        except Exception as exc:
            self.log(f"Auto-Sync Fehler: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            if mic_pipe is not None:
                try:
                    mic_pipe.set_state(Gst.State.NULL)
                except Exception:
                    pass
            with self.lock:
                self._calibrating = False

    def get_status(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "casting": self.state in ("CONNECTING", "BUFFERING", "PLAYING", "PAUSED"),
            "device": self.device,
            "mode": self.mode,
            "transport": self.transport,
            "target_delay_ms": self.target_delay_ms,
            "receiver_delay_ms": self.receiver_delay_ms,
            "av_sync_ms": self.av_sync_ms,
            "auto_sync_on_start": self.auto_sync_on_start,
            "calibrating": self._calibrating,
            "profiles": self._profiles,
            "volume": self.volume,
            "muted": self.muted,
            "bytes_sent": self.bytes_sent,
            "frames_sent": self.frames_sent,
            "acks_received": self.acks_received,
            "retransmits": self.retransmits,
            "routed_streams": self.routed_streams,
            "error": self.error,
            "logs": list(self.logs),
        }


# ---------------------------------------------------------------------------
# Local Control HTTP Server (127.0.0.1:18475)
# ---------------------------------------------------------------------------

CONTROLLER = CastController()


class ControlAPIHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send_cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._send_cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 65536))
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors()
        self.end_headers()

    def do_HEAD(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html") and UI_HTML_PATH.is_file():
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            return
        if parsed.path == "/sync" and SYNC_HTML_PATH.is_file():
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            if UI_HTML_PATH.is_file():
                body = UI_HTML_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "ui.html not found"})
            return

        if parsed.path == "/sync":
            if SYNC_HTML_PATH.is_file():
                body = SYNC_HTML_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "sync.html not found"})
            return

        if parsed.path == "/api/status":
            self._send_json(200, CONTROLLER.get_status())
            return

        if parsed.path == "/api/devices":
            qs = urllib.parse.parse_qs(parsed.query)
            probe = qs.get("probe", ["1"])[0] != "0"
            try:
                devices = discover_cast_devices(timeout_ms=1100, probe_volume=probe)
                self._send_json(200, {"devices": devices})
            except Exception as exc:
                self._send_json(500, {"error": str(exc), "devices": []})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if parsed.path == "/api/cast":
            ip = body.get("ip")
            port = body.get("port")
            name = body.get("name") or ip
            mode = body.get("mode") or "helium"
            latency_ms = body.get("latency_ms")
            av_sync_ms = body.get("av_sync_ms")
            if not ip or not port:
                self._send_json(400, {"error": "ip and port required"})
                return
            status = CONTROLLER.start_cast(
                ip=str(ip),
                port=int(port),
                name=str(name),
                mode=str(mode),
                model=str(body.get("model") or ""),
                is_group=bool(body.get("is_group", False)),
                latency_ms=int(latency_ms) if latency_ms is not None else None,
                av_sync_ms=int(av_sync_ms) if av_sync_ms is not None else None,
            )
            code = 200 if status["casting"] else 502
            self._send_json(code, status)
            return

        if parsed.path == "/api/sync":
            ms = body.get("av_sync_ms")
            if ms is None:
                self._send_json(400, {"error": "av_sync_ms required"})
                return
            ok = CONTROLLER.set_av_sync(int(ms))
            self._send_json(200, {"ok": ok, "status": CONTROLLER.get_status()})
            return

        if parsed.path == "/api/calibrate":
            cal_mode = str(body.get("mode") or "auto")
            result = CONTROLLER.calibrate_smart(mode=cal_mode)
            self._send_json(200 if result.get("ok") else 422, result)
            return

        if parsed.path == "/api/settings":
            if "auto_sync_on_start" in body:
                CONTROLLER.set_auto_sync_on_start(bool(body["auto_sync_on_start"]))
            self._send_json(200, {"ok": True, "status": CONTROLLER.get_status()})
            return

        if parsed.path == "/api/stop":
            status = CONTROLLER.stop_cast()
            self._send_json(200, status)
            return

        if parsed.path == "/api/volume":
            ok = CONTROLLER.set_volume(
                ip=body.get("ip"),
                port=body.get("port"),
                level=body.get("level"),
                muted=body.get("muted"),
            )
            self._send_json(200 if ok else 502, {"ok": ok, "status": CONTROLLER.get_status()})
            return

        self._send_json(404, {"error": "not found"})


def main() -> int:
    def _shutdown(*_args: Any) -> None:
        CONTROLLER.stop_cast(quiet=True)
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    atexit.register(lambda: CONTROLLER.stop_cast(quiet=True))

    class ReuseThreadingHTTPServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = ReuseThreadingHTTPServer((API_HOST, API_PORT), ControlAPIHandler)
    CONTROLLER.log(f"Helium Cast Daemon (UDP Low-Latency Opus) läuft auf http://{API_HOST}:{API_PORT}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
