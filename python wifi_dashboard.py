import csv
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

# Add known devices here (lowercase MAC, hyphens instead of colons),
# or label them directly from the dashboard UI (saved to device_names.json).
DEFAULT_DEVICES = {}

# Offline OUI vendor hints (first 3 bytes, lowercase, hyphen-separated)
OUI_VENDORS = {
    "00-71-47": "Amazon",
    "d8-0f-99": "Sony",
    "f0-05-1b": "LG / Mobile",
    "ac-c0-48": "Xiaomi / Android",
    "3c-22-fb": "Apple",
    "f0-18-98": "Apple",
    "a4-83-e7": "Apple",
    "dc-a6-32": "Raspberry Pi",
    "b8-27-eb": "Raspberry Pi",
    "24-6f-28": "Espressif (ESP32)",
    "30-ae-a4": "Espressif (ESP32)",
    "70-03-9f": "Samsung",
    "fc-a6-67": "Amazon",
    "44-65-0d": "Amazon",
    "18-74-2e": "Amazon",
}

NAMES_FILE = "device_names.json"
META_FILE = "device_meta.json"
CSV_FILE = "wifi_history.csv"
SCAN_INTERVAL_SEC = 5
HISTORY_SLOTS = 48
PING_HISTORY_MAX = 30
PORT = 8080
IS_WINDOWS = platform.system().lower() == "windows"


def load_json_file(path, fallback):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return dict(fallback)


def save_json_file(path, data):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
    except Exception as e:
        print(f"Failed to save {path}: {e}")


def load_known_devices():
    devices = dict(DEFAULT_DEVICES)
    saved = load_json_file(NAMES_FILE, {})
    for k, v in saved.items():
        if isinstance(k, str) and isinstance(v, str) and v.strip():
            devices[k.lower().replace(":", "-")] = v.strip()
    return devices


def load_device_meta():
    raw = load_json_file(META_FILE, {})
    clean = {}
    for k, v in raw.items():
        if isinstance(v, dict):
            clean[k.lower().replace(":", "-")] = {
                "tag": str(v.get("tag", "")),
                "alert": bool(v.get("alert", False)),
            }
    return clean


def append_csv_event(ev):
    file_exists = os.path.exists(CSV_FILE)
    try:
        with open(CSV_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(["Time", "Date", "Event", "Device", "MAC", "IP", "Session Length"])
            writer.writerow([
                ev.get("time", ""),
                datetime.now().strftime("%Y-%m-%d"),
                ev.get("type", ""),
                ev.get("name", ""),
                ev.get("mac", ""),
                ev.get("ip", ""),
                ev.get("duration") or "",
            ])
    except Exception as e:
        print(f"Failed to write CSV: {e}")


def analyze_mac(mac):
    """Returns (is_randomized, vendor_hint)."""
    parts = mac.lower().split("-")
    if len(parts) < 3:
        return False, "Unknown"
    try:
        first_byte = int(parts[0], 16)
        is_random = bool(first_byte & 0x02)
    except ValueError:
        is_random = False
    prefix = "-".join(parts[:3])
    vendor = OUI_VENDORS.get(prefix, "Private/Random" if is_random else "Hardware MAC")
    return is_random, vendor


KNOWN_DEVICES = load_known_devices()
DEVICE_META = load_device_meta()

# Shared state
lock = threading.Lock()
state = {
    "last_scan": "Starting...",
    "devices": {},
    "events": [],
    "next_event_id": 1,
    "health": {
        "gateway_ip": "192.168.1.1",
        "gateway_ms": None,
        "internet_ms": None,
    },
    "stats": {
        "peak_online": 0,
        "peak_time": "--",
    },
}

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Home Wi-Fi Presence Dashboard</title>
<style>
  :root,
  [data-theme="dark"] {
    --bg: #050811;
    --bg-grid: rgba(148, 163, 184, 0.038);
    --bg-glow-1: rgba(56, 189, 248, 0.14);
    --bg-glow-2: rgba(16, 185, 129, 0.11);
    --bg-glow-3: rgba(167, 139, 250, 0.06);
    --card: rgba(13, 20, 36, 0.76);
    --card-solid: #0d1424;
    --card-hover: rgba(20, 30, 52, 0.85);
    --input-bg: rgba(5, 8, 17, 0.75);
    --thead-bg: rgba(5, 8, 17, 0.42);
    --border: rgba(148, 163, 184, 0.13);
    --border-strong: rgba(148, 163, 184, 0.28);
    --text: #f8fafc;
    --muted: #94a3b8;
    --dim: #64748b;
    --green: #10b981;
    --green-bg: rgba(16, 185, 129, 0.13);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.13);
    --red: #f43f5e;
    --red-bg: rgba(244, 63, 94, 0.13);
    --accent: #38bdf8;
    --accent-bg: rgba(56, 189, 248, 0.12);
    --violet: #a78bfa;
    --violet-bg: rgba(167, 139, 250, 0.12);
    --shadow: 0 22px 48px rgba(0, 0, 0, 0.42);
    --radius: 16px;
  }

  [data-theme="oled"] {
    --bg: #000000;
    --bg-grid: rgba(148, 163, 184, 0.03);
    --bg-glow-1: rgba(56, 189, 248, 0.05);
    --bg-glow-2: rgba(16, 185, 129, 0.04);
    --bg-glow-3: transparent;
    --card: rgba(10, 10, 12, 0.92);
    --card-solid: #09090b;
    --card-hover: rgba(24, 24, 27, 0.9);
    --input-bg: #000000;
    --thead-bg: #050507;
    --border: rgba(255, 255, 255, 0.10);
    --border-strong: rgba(255, 255, 255, 0.22);
    --text: #fafafa;
    --muted: #a1a1aa;
    --dim: #71717a;
    --green: #10b981;
    --green-bg: rgba(16, 185, 129, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --red: #f43f5e;
    --red-bg: rgba(244, 63, 94, 0.14);
    --accent: #38bdf8;
    --accent-bg: rgba(56, 189, 248, 0.14);
    --violet: #a78bfa;
    --violet-bg: rgba(167, 139, 250, 0.14);
    --shadow: 0 18px 42px rgba(0, 0, 0, 0.8);
  }

  [data-theme="light"] {
    --bg: #f1f5f9;
    --bg-grid: rgba(15, 23, 42, 0.04);
    --bg-glow-1: rgba(56, 189, 248, 0.16);
    --bg-glow-2: rgba(16, 185, 129, 0.12);
    --bg-glow-3: rgba(167, 139, 250, 0.08);
    --card: rgba(255, 255, 255, 0.88);
    --card-solid: #ffffff;
    --card-hover: rgba(241, 245, 249, 0.9);
    --input-bg: #f8fafc;
    --thead-bg: #f8fafc;
    --border: rgba(15, 23, 42, 0.10);
    --border-strong: rgba(15, 23, 42, 0.22);
    --text: #0f172a;
    --muted: #475569;
    --dim: #64748b;
    --green: #059669;
    --green-bg: rgba(16, 185, 129, 0.12);
    --amber: #d97706;
    --amber-bg: rgba(245, 158, 11, 0.12);
    --red: #e11d48;
    --red-bg: rgba(244, 63, 94, 0.10);
    --accent: #0284c7;
    --accent-bg: rgba(56, 189, 248, 0.14);
    --violet: #7c3aed;
    --violet-bg: rgba(167, 139, 250, 0.14);
    --shadow: 0 12px 32px rgba(15, 23, 42, 0.08);
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 26px 20px 56px;
    font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    font-variant-numeric: tabular-nums;
    color: var(--text);
    background-color: var(--bg);
    background-image:
      radial-gradient(ellipse 65% 45% at 15% -10%, var(--bg-glow-1), transparent 55%),
      radial-gradient(ellipse 55% 45% at 88% 4%, var(--bg-glow-2), transparent 55%),
      radial-gradient(ellipse 40% 40% at 50% 100%, var(--bg-glow-3), transparent 60%),
      linear-gradient(var(--bg-grid) 1px, transparent 1px),
      linear-gradient(90deg, var(--bg-grid) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 100% 100%, 36px 36px, 36px 36px;
    min-height: 100vh;
    transition: background-color 0.25s, color 0.25s;
  }
  .container { max-width: 1320px; margin: 0 auto; }

  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
    margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .logo {
    width: 44px;
    height: 44px;
    border-radius: 14px;
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.25), rgba(16, 185, 129, 0.25));
    border: 1px solid rgba(56, 189, 248, 0.4);
    display: grid;
    place-items: center;
    color: var(--accent);
    box-shadow: 0 0 28px rgba(56, 189, 248, 0.2);
  }
  h1 { margin: 0; font-size: 1.44rem; font-weight: 700; letter-spacing: -0.025em; }
  .meta { color: var(--muted); font-size: 0.82rem; margin-top: 3px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .header-actions { display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }

  .health-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--card);
    border: 1px solid var(--border);
    font-size: 0.78rem;
    color: var(--muted);
  }
  .health-item { display: inline-flex; align-items: center; gap: 5px; }
  .health-val { font-weight: 700; color: var(--text); }
  .health-div { color: var(--border-strong); }

  .theme-switch {
    display: inline-flex;
    align-items: center;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 2px;
    gap: 2px;
  }
  .theme-btn {
    background: transparent;
    border: none;
    color: var(--muted);
    font-size: 0.74rem;
    font-weight: 600;
    padding: 5px 9px;
    border-radius: 7px;
    cursor: pointer;
    transition: all 0.18s;
  }
  .theme-btn:hover { color: var(--text); }
  .theme-btn.active {
    background: var(--accent-bg);
    color: var(--accent);
  }

  .live-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--green-bg);
    border: 1px solid rgba(16, 185, 129, 0.3);
    color: var(--green);
    font-size: 0.77rem;
    font-weight: 700;
    letter-spacing: 0.03em;
  }
  .pulse {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
    animation: pulse 2s infinite;
  }
  @keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.65); }
    70% { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
    100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
  }

  /* Who's Home strip */
  .home-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    padding: 12px 16px;
    margin-bottom: 18px;
    background: var(--card);
    backdrop-filter: blur(12px);
    border: 1px solid var(--border);
    border-radius: var(--radius);
  }
  .home-label {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    font-weight: 700;
    margin-right: 4px;
  }
  .home-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 11px;
    border-radius: 999px;
    background: var(--green-bg);
    border: 1px solid rgba(16, 185, 129, 0.25);
    color: var(--text);
    font-size: 0.8rem;
    font-weight: 600;
  }
  .home-pill .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--green); box-shadow: 0 0 8px var(--green); }
  .home-summary { margin-left: auto; font-size: 0.78rem; color: var(--muted); }

  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }
  .stat-card {
    background: var(--card);
    backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px 20px;
    position: relative;
    overflow: hidden;
    transition: border-color 0.2s, transform 0.2s;
  }
  .stat-card:hover { border-color: var(--border-strong); transform: translateY(-2px); }
  .stat-card .lbl { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-weight: 700; }
  .stat-card .val { font-size: 1.95rem; font-weight: 800; margin-top: 6px; letter-spacing: -0.03em; }
  .stat-card .sub { font-size: 0.77rem; color: var(--dim); margin-top: 4px; }

  .panel {
    background: var(--card);
    backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    margin-bottom: 20px;
    overflow: hidden;
    box-shadow: var(--shadow);
  }
  .panel-header {
    padding: 15px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
  }
  .panel-title { font-weight: 700; font-size: 0.96rem; letter-spacing: -0.01em; }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .search {
    background: var(--input-bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 7px 12px;
    border-radius: 10px;
    font-size: 0.84rem;
    outline: none;
    min-width: 215px;
    transition: border-color 0.2s;
  }
  .search:focus { border-color: var(--accent); }
  .toggle-btn, .action-link {
    background: var(--input-bg);
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 7px 12px;
    border-radius: 10px;
    font-size: 0.8rem;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: all 0.2s;
  }
  .toggle-btn:hover, .action-link:hover { color: var(--text); border-color: var(--border-strong); }
  .toggle-btn.active { background: var(--accent-bg); border-color: rgba(56, 189, 248, 0.45); color: var(--accent); }
  .toggle-btn.warn-active { background: var(--amber-bg); border-color: rgba(245, 158, 11, 0.45); color: var(--amber); }
  .toggle-btn.priv-active { background: var(--violet-bg); border-color: rgba(167, 139, 250, 0.48); color: var(--violet); }

  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th {
    color: var(--muted);
    font-weight: 700;
    font-size: 0.71rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    background: var(--thead-bg);
  }
  tbody tr { transition: background 0.15s; }
  tbody tr:hover { background: var(--card-hover); }
  tbody tr.unknown-row { background: var(--amber-bg); }
  tr:last-child td { border-bottom: none; }

  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    white-space: nowrap;
  }
  .badge.online { background: var(--green-bg); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.24); }
  .badge.fair { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.24); }
  .badge.offline { background: var(--red-bg); color: var(--red); border: 1px solid rgba(244, 63, 94, 0.24); }
  .badge.unknown { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.45); font-size: 0.64rem; padding: 2px 7px; letter-spacing: 0.04em; }
  .badge.priv { background: var(--violet-bg); color: var(--violet); border: 1px solid rgba(167, 139, 250, 0.3); font-size: 0.63rem; padding: 2px 6px; }
  .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }

  .device-wrap { display: flex; flex-direction: column; gap: 5px; }
  .device-top { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
  .dev-icon { font-size: 1rem; line-height: 1; }
  .device-name { font-weight: 650; color: var(--text); }
  .spark { display: flex; gap: 2px; align-items: center; height: 7px; }
  .spark-bar { width: 4px; height: 7px; border-radius: 2px; background: rgba(148, 163, 184, 0.22); }
  .spark-bar.on { background: var(--green); opacity: 0.88; }
  .spark-bar.off { background: rgba(244, 63, 94, 0.32); }

  .ping-sub { font-size: 0.71rem; color: var(--dim); margin-top: 3px; }
  .ping-click { background: none; border: none; padding: 0; cursor: pointer; text-align: left; }
  .mac-wrap { display: flex; flex-direction: column; gap: 3px; }
  .vendor-sub { font-size: 0.7rem; color: var(--dim); display: flex; align-items: center; gap: 5px; }

  .ip-btn {
    background: transparent;
    border: none;
    color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.82rem;
    padding: 3px 6px;
    border-radius: 6px;
    cursor: pointer;
    transition: all 0.15s;
  }
  .ip-btn:hover { color: var(--accent); background: var(--accent-bg); }

  .actions-cell { display: flex; align-items: center; gap: 5px; flex-wrap: nowrap; }
  .icon-btn {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--muted);
    cursor: pointer;
    border-radius: 8px;
    padding: 4px 7px;
    font-size: 0.73rem;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    transition: all 0.15s;
    white-space: nowrap;
  }
  .icon-btn:hover { color: var(--accent); background: var(--accent-bg); border-color: rgba(56, 189, 248, 0.38); }
  .icon-btn.ping-btn:hover { color: var(--green); background: var(--green-bg); border-color: rgba(16, 185, 129, 0.38); }
  .icon-btn.alert-on { color: var(--amber); background: var(--amber-bg); border-color: rgba(245, 158, 11, 0.42); }
  .icon-btn:disabled { opacity: 0.5; cursor: wait; }

  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.81rem; color: var(--muted); }
  .empty { padding: 28px; text-align: center; color: var(--muted); font-size: 0.9rem; }
  .log-scroll { max-height: 360px; overflow-y: auto; }

  /* Modals */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.65);
    backdrop-filter: blur(8px);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 50;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    width: 100%;
    max-width: 440px;
    background: var(--card-solid);
    border: 1px solid var(--border-strong);
    border-radius: 18px;
    padding: 24px;
    box-shadow: var(--shadow);
  }
  .modal h3 { margin: 0 0 6px; font-size: 1.1rem; }
  .modal p { margin: 0 0 14px; color: var(--muted); font-size: 0.82rem; }
  .modal label { display: block; font-size: 0.74rem; color: var(--muted); margin: 10px 0 5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
  .modal input, .modal select {
    width: 100%;
    background: var(--input-bg);
    border: 1px solid var(--border-strong);
    color: var(--text);
    padding: 10px 12px;
    border-radius: 10px;
    font-size: 0.9rem;
    outline: none;
  }
  .modal input:focus, .modal select:focus { border-color: var(--accent); }
  .modal-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 18px; }
  .btn {
    padding: 8px 14px;
    border-radius: 10px;
    font-size: 0.84rem;
    font-weight: 600;
    cursor: pointer;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--muted);
  }
  .btn:hover { color: var(--text); border-color: var(--border-strong); }
  .btn-primary {
    background: linear-gradient(135deg, #0ea5e9, #10b981);
    color: #051018;
    border: none;
  }
  .btn-primary:hover { filter: brightness(1.08); color: #051018; }

  .chart-box {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px;
    margin-top: 8px;
  }
  .chart-stats {
    display: flex;
    justify-content: space-between;
    font-size: 0.78rem;
    color: var(--muted);
    margin-top: 10px;
  }

  .toast {
    position: fixed;
    bottom: 22px;
    right: 22px;
    background: var(--card-solid);
    border: 1px solid rgba(16, 185, 129, 0.45);
    color: var(--green);
    padding: 11px 16px;
    border-radius: 12px;
    font-size: 0.84rem;
    font-weight: 600;
    box-shadow: var(--shadow);
    opacity: 0;
    transform: translateY(10px);
    pointer-events: none;
    transition: all 0.25s;
    z-index: 60;
    max-width: 380px;
  }
  .toast.warn { border-color: rgba(245, 158, 11, 0.45); color: var(--amber); }
  .toast.show { opacity: 1; transform: translateY(0); }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="logo">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M5 12.55a11 11 0 0 1 14.08 0"/>
          <path d="M1.42 9a16 16 0 0 1 21.16 0"/>
          <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
          <line x1="12" y1="20" x2="12.01" y2="20"/>
        </svg>
      </div>
      <div>
        <h1>Home Wi-Fi Presence</h1>
        <div class="meta">
          <span>Last scan: <strong id="lastScan" style="color:var(--text);">--</strong></span>
          <span>&bull;</span>
          <span>ICMP + TCP proxy &bull; CSV logging active</span>
        </div>
      </div>
    </div>
    <div class="header-actions">
      <div class="health-strip" title="Local router vs external internet latency">
        <span class="health-item">Router: <span class="health-val" id="gwMs">--</span></span>
        <span class="health-div">|</span>
        <span class="health-item">Internet: <span class="health-val" id="netMs">--</span></span>
      </div>
      <div class="theme-switch" role="group" aria-label="Theme">
        <button class="theme-btn" type="button" data-theme-choice="dark">Dark</button>
        <button class="theme-btn" type="button" data-theme-choice="oled">OLED</button>
        <button class="theme-btn" type="button" data-theme-choice="light">Light</button>
      </div>
      <button id="privacyBtn" class="toggle-btn" type="button" title="Mask names, IPs, and MACs for screenshots">&#128065; Privacy</button>
      <a class="action-link" href="/api/export.csv" download="wifi_history.csv">&#11015; Export CSV</a>
      <button id="testSoundBtn" class="toggle-btn" type="button" title="Test alert chime">&#128276; Chime</button>
      <div class="live-pill"><span class="pulse"></span> LIVE</div>
    </div>
  </header>

  <div class="home-strip">
    <span class="home-label">Who's Home</span>
    <div id="homePills" style="display:flex;gap:7px;flex-wrap:wrap;align-items:center;">
      <span class="mono">Scanning...</span>
    </div>
    <div class="home-summary" id="homeSummary">Peak: -- &bull; Longest: --</div>
  </div>

  <div class="stats">
    <div class="stat-card">
      <div class="lbl">Online Now</div>
      <div class="val" id="onlineCount" style="color: var(--green);">0</div>
      <div class="sub">Active on your subnet</div>
    </div>
    <div class="stat-card">
      <div class="lbl">Total Seen</div>
      <div class="val" id="totalCount" style="color: var(--accent);">0</div>
      <div class="sub">Unique MAC addresses</div>
    </div>
    <div class="stat-card">
      <div class="lbl">Unknown Watchlist</div>
      <div class="val" id="unknownCount" style="color: var(--amber);">0</div>
      <div class="sub">Unlabeled devices detected</div>
    </div>
    <div class="stat-card">
      <div class="lbl">Log Events</div>
      <div class="val" id="eventCount" style="color: var(--text);">0</div>
      <div class="sub">Saved to wifi_history.csv</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <div class="panel-title">Connected &amp; Seen Devices</div>
      <div class="controls">
        <input id="searchInput" class="search" type="text" placeholder="Filter by name, IP, MAC, vendor..." />
        <button id="onlineOnlyBtn" class="toggle-btn" type="button">Online Only</button>
        <button id="unknownOnlyBtn" class="toggle-btn" type="button">Unknown Only</button>
      </div>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Device &amp; Timeline</th>
            <th>Ping (Click for Chart)</th>
            <th>IP Address</th>
            <th>MAC &amp; Vendor</th>
            <th>Last Login</th>
            <th>Last Logout</th>
            <th>Total Time</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody id="deviceBody">
          <tr><td colspan="9" class="empty">Scanning network...</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <div class="panel-title">Login / Logout History</div>
    </div>
    <div class="log-scroll">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Event</th>
            <th>Device</th>
            <th>IP</th>
            <th>Session Length</th>
          </tr>
        </thead>
        <tbody id="eventBody">
          <tr><td colspan="5" class="empty">Waiting for join/leave activity...</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</div>

<!-- Rename Modal -->
<div id="renameModal" class="modal-backdrop">
  <div class="modal">
    <h3>Rename &amp; Tag Device</h3>
    <p>MAC: <span id="modalMac" class="mono"></span> &bull; Saved to <code>device_names.json</code></p>
    <label for="modalInput">Display Name</label>
    <input id="modalInput" type="text" placeholder="e.g. Mom's Phone, Living Room TV..." maxlength="40" />
    <label for="modalTag">Device Type Icon</label>
    <select id="modalTag">
      <option value="">Auto-detect from name</option>
      <option value="phone">Phone</option>
      <option value="tablet">Tablet</option>
      <option value="tv">TV / Streaming</option>
      <option value="speaker">Smart Speaker / Alexa</option>
      <option value="laptop">Laptop / PC</option>
      <option value="other">Other Device</option>
    </select>
    <div class="modal-actions">
      <button class="btn" type="button" id="cancelRename">Cancel</button>
      <button class="btn btn-primary" type="button" id="saveRename">Save</button>
    </div>
  </div>
</div>

<!-- Ping History Chart Modal -->
<div id="chartModal" class="modal-backdrop">
  <div class="modal" style="max-width:520px;">
    <h3 id="chartTitle">Ping History</h3>
    <p id="chartSub" class="mono"></p>
    <div class="chart-box">
      <div id="chartSvgWrap"></div>
      <div class="chart-stats" id="chartStats"></div>
    </div>
    <div class="modal-actions">
      <button class="btn btn-primary" type="button" id="closeChart">Close</button>
    </div>
  </div>
</div>

<div id="toast" class="toast">Saved!</div>

<script>
let lastData = null;
let onlineOnly = false;
let unknownOnly = false;
let privacyMode = localStorage.getItem("wifi_dash_privacy") === "1";
let editingMac = null;
let pingingMac = null;
let burstMac = null;
let lastSeenEventId = 0;

function applyTheme(theme) {
  const valid = ["dark", "oled", "light"].includes(theme) ? theme : "dark";
  document.documentElement.setAttribute("data-theme", valid);
  localStorage.setItem("wifi_dash_theme", valid);
  document.querySelectorAll("[data-theme-choice]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.themeChoice === valid);
  });
}
applyTheme(localStorage.getItem("wifi_dash_theme") || "dark");
document.querySelectorAll("[data-theme-choice]").forEach(btn => {
  btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
});

function maskName(name, idx) {
  if (!privacyMode) return name;
  const fakes = [
    "Main Phone", "Guest Phone", "Living Room TV", "Smart Speaker",
    "Work Laptop", "Tablet", "Home Hub", "Device 8", "Device 9"
  ];
  return fakes[idx % fakes.length];
}

function maskIp(ip, idx) {
  if (!privacyMode) return ip;
  return `192.168.1.${101 + (idx % 120)}`;
}

function maskMac(mac, idx) {
  if (!privacyMode) return mac;
  const hex = (n) => n.toString(16).padStart(2, "0");
  return `02-1a-2b-3c-${hex(10 + idx)}-${hex(20 + idx * 3)}`;
}

function updatePrivacyBtn() {
  const btn = document.getElementById("privacyBtn");
  if (!btn) return;
  btn.classList.toggle("priv-active", privacyMode);
  btn.textContent = privacyMode ? "🔒 Masked" : "👁 Privacy";
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getIcon(name, tag) {
  const t = (tag || "").toLowerCase();
  if (t === "phone") return "📱";
  if (t === "tablet") return "📲";
  if (t === "tv") return "📺";
  if (t === "speaker") return "🔊";
  if (t === "laptop") return "💻";
  if (t === "other") return "🔌";
  const n = (name || "").toLowerCase();
  if (n.includes("phone") || n.includes("iphone") || n.includes("pixel")) return "📱";
  if (n.includes("tablet") || n.includes("ipad")) return "📲";
  if (n.includes("tv") || n.includes("sony") || n.includes("bravia")) return "📺";
  if (n.includes("alexa") || n.includes("echo") || n.includes("speaker")) return "🔊";
  if (n.includes("laptop") || n.includes("pc") || n.includes("macbook")) return "💻";
  return "📶";
}

function fmtDuration(sec) {
  if (!sec || sec < 1) return "0s";
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function fmtAgo(ts) {
  if (!ts) return "";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 8) return "just now";
  if (diff < 60) return `${diff}s ago`;
  const m = Math.floor(diff / 60);
  if (m < 60) return `${m}m ago`;
  return `${Math.floor(m / 60)}h ago`;
}

function colorForMs(ms) {
  if (ms === null || ms === undefined) return "var(--red)";
  if (ms <= 25) return "var(--green)";
  if (ms <= 100) return "var(--amber)";
  return "var(--red)";
}

function fmtPing(mac, d, idx) {
  if (!d.online) return '<span class="mono">—</span>';
  const ms = d.ping_ms;
  if (ms === null || ms === undefined) return '<span class="mono">no reply</span>';
  const ago = fmtAgo(d.ping_ts);
  let badge = `<span class="badge offline">${ms} ms &bull; Weak</span>`;
  if (ms <= 25) badge = `<span class="badge online">${ms} ms &bull; Strong</span>`;
  else if (ms <= 100) badge = `<span class="badge fair">${ms} ms &bull; Fair</span>`;
  return `<button class="ping-click" title="View latency chart" onclick='openChart(${JSON.stringify(mac)}, ${idx})'>${badge}<div class="ping-sub">${ago}</div></button>`;
}

function fmtSpark(history) {
  if (!history || !history.length) return "";
  return `<div class="spark" title="Recent presence timeline (green = online)">${
    history.map(v => `<span class="spark-bar ${v ? 'on' : 'off'}"></span>`).join('')
  }</div>`;
}

function showToast(msg, isWarn = false) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.toggle('warn', isWarn);
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 3200);
}

function playChime(isLogin = true) {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(isLogin ? 660 : 440, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(isLogin ? 880 : 330, ctx.currentTime + 0.14);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.25);
  } catch (e) {}
}

function copyIp(ip) {
  navigator.clipboard?.writeText(ip).then(() => showToast(`Copied IP: ${ip}`)).catch(() => {});
}

function openRename(mac, currentName, currentTag) {
  editingMac = mac;
  document.getElementById('modalMac').textContent = privacyMode ? maskMac(mac, 0) : mac;
  document.getElementById('modalInput').value = currentName === 'Unknown Device' ? '' : currentName;
  document.getElementById('modalTag').value = currentTag || '';
  document.getElementById('renameModal').classList.add('open');
  setTimeout(() => document.getElementById('modalInput').focus(), 40);
}

function closeRename() {
  editingMac = null;
  document.getElementById('renameModal').classList.remove('open');
}

function openChart(mac, idx = 0) {
  if (!lastData || !lastData.devices[mac]) return;
  const d = lastData.devices[mac];
  const displayName = maskName(d.name, idx);
  const displayIp = maskIp(d.ip, idx);
  const displayMac = maskMac(mac, idx);
  document.getElementById('chartTitle').textContent = `${getIcon(d.name, d.tag)} ${displayName} — Latency History`;
  document.getElementById('chartSub').textContent = `${displayIp} • ${displayMac}`;
  const pts = d.ping_history || [];
  const wrap = document.getElementById('chartSvgWrap');
  const stats = document.getElementById('chartStats');

  if (pts.length < 2) {
    wrap.innerHTML = '<div class="empty" style="padding:18px;">Collecting more ping samples... check back in a few seconds.</div>';
    stats.innerHTML = '';
  } else {
    const W = 440, H = 140, pad = 12;
    const maxVal = Math.max(20, ...pts);
    const minVal = Math.min(...pts);
    const avgVal = Math.round(pts.reduce((a, b) => a + b, 0) / pts.length);
    const coords = pts.map((v, i) => {
      const x = pad + (i / (pts.length - 1)) * (W - pad * 2);
      const y = H - pad - (v / maxVal) * (H - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const area = `M ${pad},${H - pad} L ${coords.join(' L ')} L ${W - pad},${H - pad} Z`;
    wrap.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}">
        <defs>
          <linearGradient id="pg" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.35"/>
            <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>
          </linearGradient>
        </defs>
        <path d="${area}" fill="url(#pg)" />
        <polyline points="${coords.join(' ')}" fill="none" stroke="#38bdf8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
    `;
    stats.innerHTML = `
      <span>Min: <strong style="color:var(--green)">${minVal} ms</strong></span>
      <span>Avg: <strong style="color:var(--accent)">${avgVal} ms</strong></span>
      <span>Max: <strong style="color:var(--amber)">${maxVal} ms</strong></span>
      <span>Samples: <strong>${pts.length}</strong></span>
    `;
  }
  document.getElementById('chartModal').classList.add('open');
}

function closeChart() {
  document.getElementById('chartModal').classList.remove('open');
}

async function submitRename() {
  const name = document.getElementById('modalInput').value.trim();
  const tag = document.getElementById('modalTag').value;
  if (!editingMac || !name) return;
  try {
    const res = await fetch('/api/rename', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac: editingMac, name, tag }),
    });
    if (res.ok) {
      closeRename();
      showToast(`Saved "${name}"`);
      refresh();
    }
  } catch (e) {}
}

async function toggleAlert(mac, currentAlert, name) {
  try {
    const res = await fetch('/api/alert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac, alert: !currentAlert }),
    });
    if (res.ok) {
      showToast(!currentAlert ? `Alerts ON for ${name}` : `Alerts OFF for ${name}`, currentAlert);
      refresh();
    }
  } catch (e) {}
}

async function pingDevice(mac, ip, name) {
  pingingMac = mac;
  if (lastData) render(lastData);
  try {
    const res = await fetch('/api/ping', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac, ip }),
    });
    const out = await res.json();
    if (out.ping_ms !== null && out.ping_ms !== undefined) showToast(`${name}: ${out.ping_ms} ms`);
    else showToast(`${name}: no reply (sleeping or blocked)`, true);
  } catch (e) {
    showToast(`Ping failed for ${name}`, true);
  } finally {
    pingingMac = null;
    refresh();
  }
}

async function burstPing(mac, ip, name) {
  burstMac = mac;
  if (lastData) render(lastData);
  try {
    const res = await fetch('/api/ping_burst', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac, ip, count: 5 }),
    });
    const out = await res.json();
    if (out.replies > 0) showToast(`${name} (5x): avg ${out.avg_ms} ms (min ${out.min_ms}, max ${out.max_ms}) • loss ${out.loss_pct}%`);
    else showToast(`${name} (5x): 100% loss (no reply)`, true);
  } catch (e) {
    showToast(`Burst ping failed for ${name}`, true);
  } finally {
    burstMac = null;
    refresh();
  }
}

function handleAlerts(data) {
  if (!data.events || !data.events.length) return;
  const maxId = data.events[data.events.length - 1].id || 0;
  if (lastSeenEventId === 0) {
    lastSeenEventId = maxId;
    return;
  }
  const newEvents = data.events.filter(ev => (ev.id || 0) > lastSeenEventId);
  for (const ev of newEvents) {
    const dev = data.devices[ev.mac];
    if (dev && dev.alert) {
      playChime(ev.type === 'LOGIN');
      showToast(`${ev.name} ${ev.type === 'LOGIN' ? 'joined Wi-Fi' : 'left Wi-Fi'}!`, ev.type !== 'LOGIN');
    }
  }
  lastSeenEventId = maxId;
}

function render(data) {
  document.getElementById('lastScan').textContent = data.last_scan;

  const gw = data.health?.gateway_ms;
  const net = data.health?.internet_ms;
  const gwEl = document.getElementById('gwMs');
  const netEl = document.getElementById('netMs');
  gwEl.textContent = gw !== null && gw !== undefined ? `${gw} ms` : 'down';
  gwEl.style.color = colorForMs(gw);
  netEl.textContent = net !== null && net !== undefined ? `${net} ms` : 'down';
  netEl.style.color = colorForMs(net);

  let devs = Object.entries(data.devices);
  const onlineDevs = devs.filter(([, d]) => d.online);
  const unknownCount = devs.filter(([, d]) => d.is_unknown).length;
  document.getElementById('onlineCount').textContent = onlineDevs.length;
  document.getElementById('totalCount').textContent = devs.length;
  document.getElementById('unknownCount').textContent = unknownCount;
  document.getElementById('eventCount').textContent = data.events.length;

  const pillsEl = document.getElementById('homePills');
  if (onlineDevs.length === 0) {
    pillsEl.innerHTML = '<span class="mono">No devices online</span>';
  } else {
    pillsEl.innerHTML = onlineDevs
      .map(([, d], i) => `<span class="home-pill"><span class="dot"></span>${esc(maskName(d.name, i))}</span>`)
      .join('');
  }
  let longest = null;
  let longestIdx = 0;
  devs.forEach(([, d], i) => {
    if (!longest || d.display_sec > longest.display_sec) {
      longest = d;
      longestIdx = i;
    }
  });
  const peak = data.stats?.peak_online || 0;
  const peakT = data.stats?.peak_time || '--';
  document.getElementById('homeSummary').textContent =
    `Peak: ${peak} (${peakT})` + (longest ? ` • Longest: ${maskName(longest.name, longestIdx)} (${fmtDuration(longest.display_sec)})` : '');

  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  devs = devs.filter(([mac, d]) => {
    if (onlineOnly && !d.online) return false;
    if (unknownOnly && !d.is_unknown) return false;
    if (!q) return true;
    return d.name.toLowerCase().includes(q) || d.ip.includes(q) || mac.includes(q) || (d.vendor || '').toLowerCase().includes(q);
  });

  devs.sort((a, b) => {
    if (a[1].online !== b[1].online) return b[1].online - a[1].online;
    if (a[1].is_unknown !== b[1].is_unknown) return b[1].is_unknown - a[1].is_unknown;
    return a[1].name.localeCompare(b[1].name);
  });

  const dBody = document.getElementById('deviceBody');
  if (devs.length === 0) {
    dBody.innerHTML = '<tr><td colspan="9" class="empty">No matching devices.</td></tr>';
  } else {
    dBody.innerHTML = devs.map(([mac, d], i) => {
      const isPinging = pingingMac === mac;
      const isBursting = burstMac === mac;
      const icon = getIcon(d.name, d.tag);
      const displayName = maskName(d.name, i);
      const displayIp = maskIp(d.ip, i);
      const displayMac = maskMac(mac, i);
      return `
      <tr class="${d.is_unknown ? 'unknown-row' : ''}">
        <td>
          <span class="badge ${d.online ? 'online' : 'offline'}">
            <span class="dot"></span>${d.online ? 'Online' : 'Offline'}
          </span>
        </td>
        <td>
          <div class="device-wrap">
            <div class="device-top">
              <span class="dev-icon">${icon}</span>
              <span class="device-name">${esc(displayName)}</span>
              ${d.is_unknown ? '<span class="badge unknown">UNKNOWN</span>' : ''}
            </div>
            ${fmtSpark(d.history)}
          </div>
        </td>
        <td>${fmtPing(mac, d, i)}</td>
        <td>
          <button class="ip-btn" title="Click to copy IP" onclick='copyIp(${JSON.stringify(displayIp)})'>${esc(displayIp)}</button>
        </td>
        <td>
          <div class="mac-wrap">
            <span class="mono">${esc(displayMac)}</span>
            <span class="vendor-sub">${esc(d.vendor)}${d.is_random_mac ? ' <span class="badge priv">PRIVATE</span>' : ''}</span>
          </div>
        </td>
        <td>${esc(d.last_login || '—')}</td>
        <td>${esc(d.last_logout || '—')}</td>
        <td>${fmtDuration(d.display_sec)}</td>
        <td>
          <div class="actions-cell">
            <button class="icon-btn ping-btn" ${isPinging ? 'disabled' : ''} title="Manual ping" onclick='pingDevice(${JSON.stringify(mac)}, ${JSON.stringify(d.ip)}, ${JSON.stringify(displayName)})'>
              ${isPinging ? '...' : '&#9889;'}
            </button>
            <button class="icon-btn ping-btn" ${isBursting ? 'disabled' : ''} title="5x burst ping" onclick='burstPing(${JSON.stringify(mac)}, ${JSON.stringify(d.ip)}, ${JSON.stringify(displayName)})'>
              ${isBursting ? '...' : '5x'}
            </button>
            <button class="icon-btn" title="Latency chart" onclick='openChart(${JSON.stringify(mac)}, ${i})'>&#128200;</button>
            <button class="icon-btn ${d.alert ? 'alert-on' : ''}" title="Toggle arrival/departure chime" onclick='toggleAlert(${JSON.stringify(mac)}, ${Boolean(d.alert)}, ${JSON.stringify(displayName)})'>
              ${d.alert ? '&#128276;' : '&#128277;'}
            </button>
            <button class="icon-btn" title="Rename & tag device" onclick='openRename(${JSON.stringify(mac)}, ${JSON.stringify(d.name)}, ${JSON.stringify(d.tag || "")})'>&#9998;</button>
          </div>
        </td>
      </tr>
    `;
    }).join('');
  }

  const eBody = document.getElementById('eventBody');
  if (data.events.length === 0) {
    eBody.innerHTML = '<tr><td colspan="5" class="empty">No login/logout events yet.</td></tr>';
  } else {
    eBody.innerHTML = [...data.events].reverse().map((ev, i) => `
      <tr>
        <td class="mono">${esc(ev.time)}</td>
        <td>
          <span class="badge ${ev.type === 'LOGIN' ? 'online' : 'offline'}">
            ${esc(ev.type)}
          </span>
        </td>
        <td><strong>${esc(maskName(ev.name, i))}</strong> <span class="mono">(${esc(maskMac(ev.mac, i))})</span></td>
        <td class="mono">${esc(maskIp(ev.ip, i))}</td>
        <td>${esc(ev.duration || '—')}</td>
      </tr>
    `).join('');
  }
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    lastData = await res.json();
    handleAlerts(lastData);
    render(lastData);
  } catch (e) {}
}

updatePrivacyBtn();
document.getElementById('privacyBtn').addEventListener('click', () => {
  privacyMode = !privacyMode;
  localStorage.setItem("wifi_dash_privacy", privacyMode ? "1" : "0");
  updatePrivacyBtn();
  if (lastData) render(lastData);
});
document.getElementById('searchInput').addEventListener('input', () => { if (lastData) render(lastData); });
document.getElementById('onlineOnlyBtn').addEventListener('click', (e) => {
  onlineOnly = !onlineOnly;
  e.currentTarget.classList.toggle('active', onlineOnly);
  if (lastData) render(lastData);
});
document.getElementById('unknownOnlyBtn').addEventListener('click', (e) => {
  unknownOnly = !unknownOnly;
  e.currentTarget.classList.toggle('warn-active', unknownOnly);
  if (lastData) render(lastData);
});
document.getElementById('testSoundBtn').addEventListener('click', () => playChime(true));
document.getElementById('cancelRename').addEventListener('click', closeRename);
document.getElementById('saveRename').addEventListener('click', submitRename);
document.getElementById('closeChart').addEventListener('click', closeChart);
document.getElementById('modalInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') submitRename();
  if (e.key === 'Escape') closeRename();
});
document.getElementById('renameModal').addEventListener('click', (e) => { if (e.target.id === 'renameModal') closeRename(); });
document.getElementById('chartModal').addEventListener('click', (e) => { if (e.target.id === 'chartModal') closeChart(); });

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def format_dur(sec):
    sec = int(sec)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h}h {m}m"
    if m > 0:
        return f"{m}m {s}s"
    return f"{s}s"


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "192.168.1.10"
    finally:
        s.close()


def get_gateway_ip(local_ip):
    parts = local_ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.1"
    return "192.168.1.1"


def tcp_ping_ms(ip_str, ports=(80, 443, 62078, 8008, 5353), timeout=0.35):
    for port in ports:
        t0 = time.perf_counter()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            err = s.connect_ex((ip_str, port))
            ms = int(round((time.perf_counter() - t0) * 1000))
            if err in (0, 10061, 111):
                return ms
        except Exception:
            pass
        finally:
            s.close()
    return None


def ping_ip(ip, allow_tcp_fallback=True):
    ip_str = str(ip)
    cmd = (
        ["ping", "-n", "1", "-w", "1000", ip_str]
        if IS_WINDOWS
        else ["ping", "-c", "1", "-W", "1", ip_str]
    )
    try:
        out = subprocess.check_output(
            cmd,
            text=True,
            encoding="utf-8",
            errors="ignore",
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0,
        )
        m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.IGNORECASE)
        ms = int(round(float(m.group(1)))) if m else None
        if ms is not None:
            return ip_str, ms
    except Exception:
        pass

    if allow_tcp_fallback:
        return ip_str, tcp_ping_ms(ip_str)
    return ip_str, None


def sweep_subnet(local_ip):
    net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    ping_map = {}
    with ThreadPoolExecutor(max_workers=64) as ex:
        for ip_str, ms in ex.map(ping_ip, net.hosts()):
            if ms is not None:
                ping_map[ip_str] = ms
    return ping_map


def read_arp_table():
    out = subprocess.check_output(
        ["arp", "-a"],
        text=True,
        encoding="utf-8",
        errors="ignore",
        creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0,
    )
    devices = {}
    if IS_WINDOWS:
        for line in out.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+dynamic", line)
            if m:
                ip, mac = m.group(1), m.group(2).lower()
                if mac != "ff-ff-ff-ff-ff-ff":
                    devices[mac] = ip
    else:
        for line in out.splitlines():
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})", line)
            if m:
                ip, mac = m.group(1), m.group(2).lower().replace(":", "-")
                devices[mac] = ip
    return devices


def record_event(ev_type, name, mac, ip, duration=None):
    ev = {
        "id": state["next_event_id"],
        "time": datetime.now().strftime("%H:%M:%S"),
        "type": ev_type,
        "name": name,
        "mac": mac,
        "ip": ip,
        "duration": duration,
    }
    state["next_event_id"] += 1
    state["events"].append(ev)
    if len(state["events"]) > 200:
        state["events"] = state["events"][-200:]
    append_csv_event(ev)


def record_ping_sample(d, ms, now_ts):
    if ms is None:
        return
    d["ping_ms"] = ms
    d["ping_ts"] = now_ts
    ph = d.setdefault("ping_history", [])
    ph.append(ms)
    if len(ph) > PING_HISTORY_MAX:
        del ph[:-PING_HISTORY_MAX]


def scanner_loop():
    local_ip = get_local_ip()
    gw_ip = get_gateway_ip(local_ip)
    first_scan = True
    while True:
        _, gw_ms = ping_ip(gw_ip, allow_tcp_fallback=False)
        _, net_ms = ping_ip("8.8.8.8", allow_tcp_fallback=False)
        ping_map = sweep_subnet(local_ip)
        current = read_arp_table()
        now_ts = time.time()
        now_str = datetime.now().strftime("%H:%M:%S")

        with lock:
            state["last_scan"] = now_str
            state["health"]["gateway_ip"] = gw_ip
            state["health"]["gateway_ms"] = gw_ms
            state["health"]["internet_ms"] = net_ms

            for mac, ip in current.items():
                name = KNOWN_DEVICES.get(mac, "Unknown Device")
                ms = ping_map.get(ip)
                if mac not in state["devices"]:
                    state["devices"][mac] = {
                        "name": name,
                        "ip": ip,
                        "online": True,
                        "last_login": now_str,
                        "last_logout": None,
                        "session_start_ts": now_ts,
                        "total_sec": 0,
                        "ping_ms": None,
                        "ping_ts": None,
                        "ping_history": [],
                        "history": [1],
                    }
                    record_ping_sample(state["devices"][mac], ms, now_ts)
                    if not first_scan:
                        record_event("LOGIN", name, mac, ip)
                else:
                    d = state["devices"][mac]
                    d["name"] = name
                    d["ip"] = ip
                    record_ping_sample(d, ms, now_ts)
                    if not d["online"]:
                        d["online"] = True
                        d["last_login"] = now_str
                        d["session_start_ts"] = now_ts
                        record_event("LOGIN", name, mac, ip)

            online_count = 0
            for mac, d in state["devices"].items():
                if mac not in current and d["online"]:
                    session_len = now_ts - (d["session_start_ts"] or now_ts)
                    d["total_sec"] += session_len
                    d["online"] = False
                    d["last_logout"] = now_str
                    d["session_start_ts"] = None
                    record_event("LOGOUT", d["name"], mac, d["ip"], format_dur(session_len))

                if d["online"]:
                    online_count += 1

                hist = d.setdefault("history", [])
                hist.append(1 if d["online"] else 0)
                if len(hist) > HISTORY_SLOTS:
                    del hist[:-HISTORY_SLOTS]

            if online_count > state["stats"]["peak_online"]:
                state["stats"]["peak_online"] = online_count
                state["stats"]["peak_time"] = now_str

        first_scan = False
        time.sleep(SCAN_INTERVAL_SEC)


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/state":
            now_ts = time.time()
            with lock:
                payload = {
                    "last_scan": state["last_scan"],
                    "health": dict(state["health"]),
                    "stats": dict(state["stats"]),
                    "devices": {},
                    "events": list(state["events"]),
                }
                for mac, d in state["devices"].items():
                    meta = DEVICE_META.get(mac, {})
                    is_rand, vendor = analyze_mac(mac)
                    extra = (now_ts - d["session_start_ts"]) if (d["online"] and d["session_start_ts"]) else 0
                    payload["devices"][mac] = {
                        "name": d["name"],
                        "ip": d["ip"],
                        "online": d["online"],
                        "last_login": d["last_login"],
                        "last_logout": d["last_logout"],
                        "display_sec": d["total_sec"] + extra,
                        "ping_ms": d["ping_ms"],
                        "ping_ts": d["ping_ts"],
                        "ping_history": list(d.get("ping_history", [])),
                        "history": list(d.get("history", [])),
                        "is_unknown": mac not in KNOWN_DEVICES,
                        "is_random_mac": is_rand,
                        "vendor": vendor,
                        "tag": meta.get("tag", ""),
                        "alert": bool(meta.get("alert", False)),
                    }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/export.csv":
            if os.path.exists(CSV_FILE):
                with open(CSV_FILE, "rb") as f:
                    body = f.read()
            else:
                body = b"Time,Date,Event,Device,MAC,IP,Session Length\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="wifi_history.csv"')
            self.end_headers()
            self.wfile.write(body)
        else:
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self.send_response(400)
            self.end_headers()
            return

        if self.path == "/api/rename":
            mac = str(data.get("mac", "")).lower().replace(":", "-").strip()
            name = str(data.get("name", "")).strip()[:40]
            tag = str(data.get("tag", "")).strip()[:20]
            if not mac or not name:
                self.send_response(400)
                self.end_headers()
                return

            with lock:
                KNOWN_DEVICES[mac] = name
                save_json_file(NAMES_FILE, KNOWN_DEVICES)
                meta = DEVICE_META.setdefault(mac, {"tag": "", "alert": False})
                meta["tag"] = tag
                save_json_file(META_FILE, DEVICE_META)
                if mac in state["devices"]:
                    state["devices"][mac]["name"] = name
                for ev in state["events"]:
                    if ev.get("mac") == mac:
                        ev["name"] = name

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "mac": mac, "name": name, "tag": tag}).encode("utf-8"))

        elif self.path == "/api/alert":
            mac = str(data.get("mac", "")).lower().replace(":", "-").strip()
            alert = bool(data.get("alert", False))
            if not mac:
                self.send_response(400)
                self.end_headers()
                return

            with lock:
                meta = DEVICE_META.setdefault(mac, {"tag": "", "alert": False})
                meta["alert"] = alert
                save_json_file(META_FILE, DEVICE_META)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "mac": mac, "alert": alert}).encode("utf-8"))

        elif self.path == "/api/ping":
            mac = str(data.get("mac", "")).lower().replace(":", "-").strip()
            ip = str(data.get("ip", "")).strip()
            if not ip:
                self.send_response(400)
                self.end_headers()
                return

            _, ms = ping_ip(ip)
            now_ts = time.time()
            with lock:
                if mac in state["devices"]:
                    record_ping_sample(state["devices"][mac], ms, now_ts)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "mac": mac, "ip": ip, "ping_ms": ms}).encode("utf-8"))

        elif self.path == "/api/ping_burst":
            mac = str(data.get("mac", "")).lower().replace(":", "-").strip()
            ip = str(data.get("ip", "")).strip()
            count = max(1, min(10, int(data.get("count", 5))))
            if not ip:
                self.send_response(400)
                self.end_headers()
                return

            results = []
            for i in range(count):
                _, ms = ping_ip(ip)
                if ms is not None:
                    results.append(ms)
                if i < count - 1:
                    time.sleep(0.15)

            replies = len(results)
            loss_pct = int(round(((count - replies) / count) * 100))
            if replies > 0:
                avg_ms = int(round(sum(results) / replies))
                min_ms = min(results)
                max_ms = max(results)
                now_ts = time.time()
                with lock:
                    if mac in state["devices"]:
                        record_ping_sample(state["devices"][mac], avg_ms, now_ts)
            else:
                avg_ms = min_ms = max_ms = None

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "ok": True,
                "replies": replies,
                "count": count,
                "loss_pct": loss_pct,
                "avg_ms": avg_ms,
                "min_ms": min_ms,
                "max_ms": max_ms,
            }).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    t = threading.Thread(target=scanner_loop, daemon=True)
    t.start()
    print(f"Wi-Fi Presence Dashboard running at http://localhost:{PORT}")
    print(f"CSV history logging to {CSV_FILE}")
    print("Press Ctrl+C to stop.")
    try:
        HTTPServer(("0.0.0.0", PORT), DashboardHandler).serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
