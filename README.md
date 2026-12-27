# Home Wi-Fi Presence Dashboard

A lightweight, **zero-dependency** local network monitor built with the Python standard library. It sweeps your LAN subnet, parses the local ARP table, and serves a real-time web dashboard at `http://localhost:8080`.

## Features
- **Zero External Dependencies:** Pure Python stdlib (`http.server`, `subprocess`, `socket`, `threading`, `concurrent.futures`, `csv`, `json`).
- **Dual-Layer Probing:** Combines ICMP ping with a TCP fallback probe to detect sleeping phones without flashing false disconnects.
- **Live Presence & Timeline:** Tracks online/offline status, session durations, login/logout event history, and presence sparklines.
- **Network Health Monitoring:** Displays real-time latency for both your local router and external internet (`8.8.8.8`).
- **Interactive Controls:** Manual ping, 5x burst ping (min/avg/max & packet loss), and interactive SVG latency history charts.
- **Custom Labeling & Alerts:** Persistent device renaming, icon tagging, unknown device watchlist filters, and Web Audio arrival/departure chimes.
- **Themes & Privacy Mode:** Built-in **Dark / OLED / Light** themes and a one-click **Privacy / Demo Mask** toggle to safely hide real names, IPs, and MAC addresses for screenshots and recordings.
- **CSV Logging:** Automatically logs join/leave events to `wifi_history.csv` with one-click export.

## Getting Started

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/ArhanJain03/wifi-presence-dashboard.git](https://github.com/ArhanJain03/wifi-presence-dashboard.git)
   cd wifi-presence-dashboard
