# AegisTriage "4 User Hurdles" Plug-and-Play Upgrade Report

Welcome to the plain-English summary of the **AegisTriage Plug-and-Play Upgrade**. This document explains how we removed the four biggest roadblocks that used to stop a brand-new user from running AegisTriage on their own Windows, Linux, or macOS computer in under two minutes.

---

## 1. Plain-English Summary

Before this upgrade, AegisTriage worked great once it was already wired up to a Wazuh SIEM server—but a new user downloading it on a fresh laptop hit four frustrating walls:
1. **No sample attacks or Windows binary log support** (Windows hides login failures inside binary `.evtx` files instead of plain text).
2. **Confusing silent failures** when running without Administrator rights or without Wazuh installed.
3. **Security risk if exposing the webhook** over a local network or the internet without HTTPS encryption.
4. **Having to open two separate terminals** and type long Python commands just to start the app.

With this upgrade, anyone can now **double-click one launcher**, **see immediately whether they have Admin and Wazuh capabilities**, **click one button to simulate a realistic attack burst**, or **stream real Windows Security & Sysmon logs**—all while keeping every security guardrail intact.

---

## 2. Breakdown of All 4 Hurdles Solved

### Hurdle 1: Instant Demo Attack Feed & Standalone Windows `.evtx` Shipper
- **The Problem Before:** On a fresh Windows laptop, Windows Firewall logging (`pfirewall.log`) is turned off by default, and Windows Security logs (`Security.evtx`) are stored in a binary database that a plain text reader cannot open. A new user saw an empty dashboard and had no easy way to test detection.
- **What We Built:**
  - [`sample_data/demo_attack_burst.jsonl`](../sample_data/demo_attack_burst.jsonl) — 5 realistic test events (malicious IP `185.220.101.45`, C2 domain `malicious-c2-beacon.xyz`, malware SHA-256 hash, protected VIP `8.8.8.8`, and private LAN IP `192.168.1.50`).
  - **Simulate Attack Burst** button in [`dashboard.py`](../dashboard.py) (**Log Sources & Integrations** tab) that appends the demo burst into `logs/sample_live.jsonl` and activates it automatically.
  - [`scripts/windows_event_shipper.ps1`](../scripts/windows_event_shipper.ps1) — a standalone PowerShell script that reads Windows Security Event ID `4625` (failed logins) and Sysmon Events `1` & `22` (file hashes & DNS queries) using `Get-WinEvent`.
- **How It Works Behind the Scenes:** Think of `windows_event_shipper.ps1` as a **translator at the border**. It reads Windows' binary event vault, remembers the timestamp of the last event it read in `logs/.win_shipper_state.json`, translates each new event into clean JSON, and hands it to AegisTriage's local webhook (`127.0.0.1:8080/webhook`) using your secret `X-Aegis-Token`.

---

### Hurdle 2: Startup OS Privilege & Wazuh Auto-Detection
- **The Problem Before:** If a user ran AegisTriage without Administrator/root rights, live firewall blocking (`netsh`/`ufw`) would fail silently or show confusing errors. And if they didn't have Wazuh installed, `Wazuh Live Bridge` still showed up as enabled by default.
- **What We Built:**
  - [`system_checks.py`](../system_checks.py) — checks OS privileges (`IsUserAnAdmin` on Windows, `geteuid == 0` on Linux/macOS) and checks whether Wazuh is installed or actively streaming.
  - Smart defaults in [`source_manager.py`](../source_manager.py) so `Wazuh Live Bridge` starts **Disabled** with a helpful note if Wazuh isn't detected on the host.
  - Clear sidebar badges in [`dashboard.py`](../dashboard.py): **`Admin / Root: Active`** vs. **`Standard User`**, and **`Wazuh: Detected`** vs. **`Wazuh: Standalone Mode (Not Installed)`**.
- **How It Works Behind the Scenes:** Just like a car checking its dashboard warning lights **once when you turn the key**, `system_checks.py` runs once at startup and caches the answer in memory (`@lru_cache`). That way, the 1-second log-watching loop never slows down.

---

### Hurdle 3: Encrypted Remote Webhook Guard & `Caddyfile` Reverse Proxy
- **The Problem Before:** By default, AegisTriage's webhook listens on `127.0.0.1` (your own computer only). If a user changed it to `0.0.0.0` so a remote Splunk server could reach it, their secret `X-Aegis-Token` would travel over unencrypted HTTP where anyone on the network could sniff it.
- **What We Built:**
  - Startup warning in [`main.py`](../main.py) and amber warning banner in [`dashboard.py`](../dashboard.py) whenever `WEBHOOK_HOST` is set to a non-localhost address.
  - [`deploy/Caddyfile`](../deploy/Caddyfile) — a ready-to-use HTTPS reverse-proxy configuration with automatic Let's Encrypt TLS certificates, security headers, and a 256 KB body limit.
  - [`docs/REMOTE_WEBHOOK_HTTPS.md`](REMOTE_WEBHOOK_HTTPS.md) — step-by-step instructions for **Caddy** and **Cloudflare Tunnel (`cloudflared`)**.
- **How It Works Behind the Scenes:** Caddy acts like an **armored front door** in front of AegisTriage: remote tools talk to Caddy over encrypted `https://`, and Caddy hands the decrypted message to AegisTriage safely inside `127.0.0.1:8080`.

---

### Hurdle 4: One-Click Desktop Launchers
- **The Problem Before:** Users had to open two terminals, remember virtual environment paths (`.\venv\Scripts\python.exe`), start `main.py --watch --dry-run`, start `streamlit run dashboard.py`, and open their browser manually.
- **What We Built:**
  - [`run_aegistriage.bat`](../run_aegistriage.bat) for Windows (double-click to start in safe `--dry-run` mode, or run `run_aegistriage.bat --live` as Administrator for active firewall blocking).
  - [`run_aegistriage.sh`](../run_aegistriage.sh) for Linux and macOS (with automatic cleanup when you press `Ctrl+C`).
- **How It Works Behind the Scenes:** The launcher starts the AegisTriage triage engine in a labeled background window, waits 2 seconds for the database and webhook server to initialize, opens `http://localhost:8501` in your browser, and launches the Streamlit web console.

---

## 3. Step-by-Step Beginner Testing Checklist

1. **Test the One-Click Launcher:**
   - Double-click `run_aegistriage.bat` (Windows) or run `./run_aegistriage.sh` (Linux/macOS).
   - Confirm the **AegisTriage Engine** window opens and your browser opens `http://localhost:8501`.
2. **Verify Startup Capability Badges:**
   - Sign in as Admin and check the left sidebar: you should see either **Standard User** (amber) or **Admin / Root: Active** (green), plus your **Wazuh** status badge.
3. **Test "Simulate Attack Burst":**
   - Open the **Log Sources & Integrations** tab and click **Simulate Attack Burst**.
   - Switch to **Live Incident Feed** after 2–3 seconds and confirm `185.220.101.45` and `malicious-c2-beacon.xyz` are triaged, while `8.8.8.8` is safely marked `IGNORED (ALLOWLIST)` and `192.168.1.50` is filtered out.
4. **Test the Windows Event Log Shipper (Dry-Run):**
   - Run in PowerShell:
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\scripts\windows_event_shipper.ps1 -DryRun
     ```
   - Confirm it runs cleanly without errors and prints `[SHIPPER] Cycle complete.`.
5. **Review Remote HTTPS Proxy Setup:**
   - Open [`deploy/Caddyfile`](../deploy/Caddyfile) and [`docs/REMOTE_WEBHOOK_HTTPS.md`](REMOTE_WEBHOOK_HTTPS.md) to verify your TLS reverse-proxy template is ready if you ever connect a remote Splunk or cloud sender.
