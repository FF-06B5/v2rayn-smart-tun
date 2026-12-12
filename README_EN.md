# v2rayn-smart-tun (SmartTun)

[![CI](https://github.com/FF-06B5/v2rayn-smart-tun/actions/workflows/ci.yml/badge.svg)](https://github.com/FF-06B5/v2rayn-smart-tun/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/FF-06B5/v2rayn-smart-tun?label=Download%20EXE&color=2563EB)](https://github.com/FF-06B5/v2rayn-smart-tun/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](pyproject.toml)

[简体中文](README.md) | **English**

> **Zero-Global-TUN companion for v2rayN**: automatically detects applications that bypass your Windows system proxy using zero-cost local rules + offline GeoIP, and transparently intercepts **only** your selected processes (including child process trees) via **WinDivert 2.2** — leaving every other local/domestic app 100% off any virtual network adapter.

---

## Why SmartTun?

Running proxy clients like v2rayN on Windows usually forces an awkward trade-off:
* **System Proxy only (TUN off)**: local and domestic apps stay fast and untouched, but many desktop clients (Electron helper processes, game launchers, native C++/Go/Rust apps, CLI tools) ignore Windows System Proxy or send UDP/QUIC directly, leaking your region and failing to load.
* **Global TUN mode**: captures everything by routing `0.0.0.0/0` into a virtual NIC, which forces even direct domestic traffic through extra kernel↔userspace copies and frequently conflicts with WSL, Docker, LAN devices, campus portals, or game anti-cheat.

**SmartTun stays strictly surgical — no global virtual NIC, no `0.0.0.0/0` routing table takeover:**
1. **Zero-Cost Auto-Discovery (no AI API fees)**: reuses v2rayN's offline `Country.mmdb` and deterministic scoring to silently spot apps bypassing `127.0.0.1:10808` to overseas IPs, UDP 443 (QUIC), or external DNS — while never raising false alarms on domestic apps connecting to local IPs.
2. **True Per-Process Transparent Interception**: uses WinDivert 2.2 to capture outbound packets **only** from managed processes (and their child process trees), reflects TCP via IP/Port NAT to a local async relay that passes real domains (from DNS cache / TLS SNI sniffing) into v2rayN's SOCKS5 port, proxies UDP 53 over SOCKS5 TCP to prevent DNS leaks, and optionally drops UDP 443 to force clean TCP fallback.
3. **Three Per-App Routing Policies**:
   * `smart_proxy` (**Smart Proxy**): LAN always direct; public traffic sent to v2rayN with real SNI/DNS domain so v2rayN's own routing rules apply (with an optional *Overseas IP only* toggle).
   * `force_proxy` (**Force Proxy**): LAN direct; all public TCP + DNS strictly tunneled through proxy for strict geo-restricted apps.
   * `direct_bypass` (**Direct**): zero interception, zero overhead, alerts muted.

---

## Comparison

| Dimension | System Proxy Only | Global TUN Mode | **SmartTun + v2rayN System Proxy** |
| :--- | :---: | :---: | :---: |
| Domestic apps routed through virtual NIC | No | Yes (local loopback copy) | **No (zero virtual NIC)** |
| Non-proxy-aware overseas desktop apps | ❌ Bypassed / blocked | ✅ Captured | **✅ Auto-detected + per-process proxy** |
| Conflict risk with WSL / Docker / LAN | Very low | Higher | **Very low (routing table untouched)** |
| Per-app "Force Proxy / Smart / Direct" UI | Not supported | Complex manual rules | **✅ One-click native desktop app** |

---

## Architecture

```mermaid
flowchart LR
    Other["Domestic / Regular Apps"] -.->|"Untouched / Native NIC or System Proxy"| Net["Physical NIC / v2rayN 10808"]
    Target["Managed Apps (+ Child Processes)"] -->|"Outbound TCP / UDP53 / UDP443"| WD["WinDivert 2.2 Filter Thread"]
    WD -->|"SOCKET Events + Country.mmdb"| Ana["Zero-Cost Scoring & Evidence Engine"]
    WD -->|"TCP Reflection NAT"| Tcp["AsyncTcpRelay (TLS SNI / DNS Domain)"]
    WD -->|"UDP 53 Intercept"| Dns["AsyncDnsProxy (SOCKS5 TCP -> 1.1.1.1)"]
    Tcp -->|"SOCKS5 CONNECT"| V2["v2rayN 127.0.0.1:10808"]
    Dns -->|"SOCKS5 TCP DNS"| V2
    Ana <--> UI["System Tray + Native WebView2 Desktop App (127.0.0.1:17890)"]
```

---

## Quick Start (Windows 10 / 11 x64)

### Option 1: Download `SmartTun.exe` (Recommended — Zero Setup)

No Python, no Git, and no PowerShell required:

1. Download the standalone **`SmartTun.exe`** (and optional `SmartTun.exe.sha256`) from **[GitHub Releases](https://github.com/FF-06B5/v2rayn-smart-tun/releases/latest)**.
2. Turn **OFF** v2rayN's built-in TUN mode while keeping **System Proxy ON**.
3. **Double-click `SmartTun.exe`** to open the native desktop app (click **中 / EN** in the top bar to switch UI language):
   * On first launch, click **"Install Driver"** in the top banner — SmartTun automatically downloads the official signed WinDivert 2.2.2 x64 driver (falling back to your local v2rayN proxy if needed) and verifies pinned SHA-256 hashes before saving to `%APPDATA%\v2rayn-smart-tun\runtime\windivert\`.
   * Click **"Restart as Admin"** to elevate via UAC — once the top banner turns green (**Per-Process Interception Active**), you're ready!
4. **(Recommended) Enable Seamless Companion Mode**: toggle **Seamless v2rayN Companion Autostart** in *Companion & Settings* so simply launching original `v2rayN.exe` wakes SmartTun automatically within 1–2 seconds and sleeps when v2rayN exits.

---

### Option 2: Run from Source (Developers / CLI)

Requires **Python 3.11+** ([uv](https://docs.astral.sh/uv/) recommended):

```powershell
git clone https://github.com/FF-06B5/v2rayn-smart-tun.git
cd v2rayn-smart-tun
uv sync

# 1. Verify v2rayN port, TUN flag, and offline Country.mmdb (no Admin needed)
uv run smarttun detect-v2rayn

# 2. Download & SHA-256 verify official signed WinDivert 2.2.2 driver
uv run smarttun setup-driver

# 3. Start in Administrator PowerShell (auto-detaches so you can close the terminal)
uv run smarttun start
```

### Desktop Experience Highlights
* **Native Windows 11 Fluent Light Desktop Window** (Edge WebView2, custom taskbar icon, 8-direction edge/corner resizing, bilingual **中 / EN** switch, hides to tray on close, strictly single-window).
* **Icon-Rich App Picker**: extracts real `.exe` icons from running desktop apps, filters out noisy `System32` processes by default, and includes a native `📂` `.exe` file browser.
* **Verified Live Interception Indicator**: probes `127.0.0.1:10808` SOCKS5 handshake every 2 seconds with zero external traffic — starting SmartTun before v2rayN passes traffic safely until v2rayN comes online, then flips green (**Per-Process Interception Active**) within 2 seconds with per-app active status dots.

---

## CLI Reference

```powershell
# Run a 12-second evidence-backed network check on any app (works without Admin)
uv run smarttun doctor discord.exe --duration 12

# Stream proxy-bypass alerts in terminal
uv run smarttun watch

# Manage per-app rules from CLI
uv run smarttun rule list
uv run smarttun rule set discord.exe force_proxy
uv run smarttun rule set wechat.exe direct_bypass
uv run smarttun rule remove discord.exe

# Enable / disable seamless v2rayN companion task
uv run smarttun enable-companion
uv run smarttun disable-companion

# Foreground debug mode
uv run smarttun start --foreground
```

---

## Development, Tests & Packaging

```powershell
uv sync --extra dev
uv run ruff check src tests
uv run pytest -v

# Build standalone single-file Windows EXE (dist/SmartTun.exe + .sha256)
.\scripts\build_exe.ps1

# Or portable directory build (dist/SmartTun/SmartTun.exe)
.\scripts\build_exe.ps1 -Mode onedir
```

---

## FAQ

* **Why does interception require Administrator privileges?**
  Loading the official signed WinDivert 2.2 kernel driver (`WinDivert64.sys`) requires elevation (same as v2rayN's TUN mode). Running without elevation gracefully degrades to read-only diagnosis mode.
* **Does SmartTun modify my v2rayN configuration or Windows routing table?**
  **Never.** SmartTun only performs read-only inspection of `guiNConfig.json` and `Country.mmdb`, and never creates virtual NICs or alters `0.0.0.0/0` routes.
* **Can I use it with Clash / sing-box / any other local SOCKS5 proxy?**
  Yes! Just set your local SOCKS5 host and port (e.g., `127.0.0.1:7890`) in *Companion & Settings*.

---

## Security Model

* **Defense-in-Depth Local API**: listens strictly on `127.0.0.1`; enforces strict `Host` allowlist (anti-DNS-Rebinding), `Origin` verification, and a per-launch random 256-bit `X-SmartTun-Token` header / WebSocket query token (anti-CSRF & cross-origin WS hijacking); zero inline JS event handlers with strict `Content-Security-Policy: script-src 'self'` to prevent DOM XSS.
* **Driver Integrity Verification**: verifies pinned official SHA-256 hashes of `WinDivert.dll` and `WinDivert64.sys` both on download and before every elevated DLL load, blocking local DLL hijacking / privilege escalation.
* **Zero Credential Access & Loop Protection**: inspects `guiNConfig.json` read-only and queries `guiNDB.db` in strict read-only (`mode=ro`) column-allowlisted mode solely for node display remarks, tested delay, and traffic stats — never accessing server addresses, ports, UUIDs, passwords, keys, or subscription URLs; hardcoded non-removable exclusions protect system and proxy core processes (`xray.exe`, `sing-box.exe`, `v2rayN.exe`, etc.).
* **Deployment Scope**: the high-privilege companion scheduled task (`/RL HIGHEST`) is intended for single-user personal Windows PCs; do not enable it on shared multi-user machines where untrusted users can write to the source directory.

## License

[MIT License](LICENSE)
