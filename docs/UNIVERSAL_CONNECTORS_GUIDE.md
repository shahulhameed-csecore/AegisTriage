# AegisTriage Universal Log Sources & Webhook Connectors Guide

Welcome to the plain-English guide for **AegisTriage v1.1 Universal Connectors**. This guide explains how anyone—even without a Wazuh SIEM server—can connect local Windows or Linux log files, Splunk alerts, Elastic watchers, or custom scripts directly to AegisTriage's automated security engine.

---

## 1. What Is the Universal Connector & Why Does It Matter?

Think of AegisTriage as an **automated security guard post**. Previously, the guard only watched one specific mailbox (the Wazuh SIEM log file). If you did not run Wazuh, you had to manually copy logs or run one-off commands.

With **Universal Log Sources & Webhooks**:
- **Any local log file** (like Windows Firewall logs, Linux SSH login logs, Nginx web server logs, or Suricata alerts) can be connected with two clicks inside the **Log Sources & Integrations** tab in `dashboard.py`.
- **Any external tool or SIEM** (like Splunk, Elastic, or a 5-line Python script) can send security events over HTTP directly to AegisTriage's built-in **Webhook Receiver** (`http://127.0.0.1:8080/webhook`).

---

## 2. How Data Flows Step-by-Step

Every log file and webhook event travels through the exact same safety-checked pipeline before any firewall or quarantine action can happen:

```mermaid
flowchart LR
    A["Local Log Files & OS Presets<br/>(Windows Firewall, auth.log, Nginx)"] -->|"Multi-Source Tailer<br/>(log_sources.json)"| C["main.py --watch"]
    B["Splunk / Elastic / Custom App"] -->|"Authenticated HTTP POST<br/>(webhook_receiver.py)"| D["logs/webhook_ingest.json"]
    D --> C
    C --> E["5-Gate Triage Engine<br/>(Dedup, Allowlist, Feeds, Velocity, Enricher)"]
    E --> F["Layer-2 Hard Allowlist Brake<br/>(responder.py)"]
    F --> G["Containment & Streamlit Console"]
```

1. **Collection:** `main.py --watch` reads `log_sources.json` every 5 seconds and watches every enabled log file at once—while running `webhook_receiver.py` quietly in the background.
2. **Normalization:** When Splunk or another app sends a webhook, `webhook_receiver.py` stamps it with `_ingest_source` and `_received_at` and writes one clean JSON line into `logs/webhook_ingest.json`.
3. **5-Gate Investigation:** Every new line passes through `parser.py` (dropping private LAN noise), SQLite deduplication, Gate 2 Allowlist protection, local offline threat feeds, the Behavioral Velocity Engine, and AbuseIPDB/VirusTotal enrichment.
4. **Safe Containment & Visibility:** Confirmed threats hit the Layer-2 Hard Allowlist brake in `responder.py` and appear immediately in the Streamlit **Live Incident Feed**.

---

## 3. How to Connect Each Source Type

### A. Connecting Local Log Files & OS Presets
1. Sign in to the Streamlit dashboard (`http://localhost:8501`) as an **Admin**.
2. Open the **Log Sources & Integrations** tab.
3. Click a one-click preset (such as **Windows Firewall**, **Linux auth.log**, **Nginx Access**, or **Suricata EVE**) or type a custom **Source Name** and **File Path** (`.log`, `.json`, `.jsonl`, `.txt`, or `.csv`).
4. Click **Test & Preview Path** to confirm the path is safe and preview the last 3 lines.
5. Click **Add Log Source**. `main.py --watch` will pick it up automatically within 5 seconds—no restart needed.

### B. Connecting Splunk Webhook Alerts
Splunk's built-in **Webhook Alert Action** only lets you enter a URL (it cannot attach custom HTTP headers). AegisTriage supports this natively:
1. In **Log Sources & Integrations**, scroll to **Universal Webhook Connector**.
2. Toggle **Reveal Secret Token** and copy the **Token-in-Path URL**:
   ```text
   http://127.0.0.1:8080/webhook/<your-32-char-token>
   ```
3. Paste that URL into Splunk's *Alert Actions -> Webhook -> URL* field.
4. Use **Send Test Webhook Event** in the dashboard to verify an `HTTP 200` response and watch `185.220.101.88` appear in the **Live Incident Feed**.

### C. Connecting Custom Scripts or Other SIEMs (Header Auth)
For tools that support custom headers (cURL, Python, Elastic, Graylog), send a `POST` request to `http://127.0.0.1:8080/webhook` with `X-Aegis-Token: <your-token>`:

```bash
curl -X POST "http://127.0.0.1:8080/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Aegis-Token: <your-token>" \
  -d '{"ip": "185.220.101.88", "description": "Suspicious login attempt"}'
```

---

## 4. How the 4 Built-In Security Guardrails Protect You

Allowing external files and HTTP requests into a security tool can be risky if left wide open. AegisTriage enforces four automatic guardrails:

| Guardrail | Everyday Analogy | What It Protects Against |
| :--- | :--- | :--- |
| **1. Safe File Path Guard (`source_manager.py`)** | **Locked Filing Cabinet** | Blocks anyone from pointing the log reader at `.env`, `soar.db`, `whitelist.json`, `.ssh` keys, or OS password files (`etc/passwd`, `System32\config`). Only `.log`, `.json`, `.jsonl`, `.txt`, and `.csv` files are allowed. |
| **2. Secret Token, Size Cap & Rate Limit (`webhook_receiver.py`)** | **Keycard Door + Baggage Limit** | Rejects missing/wrong tokens (`401`), blocks oversized payloads over **256 KB** (`413`), and throttles any IP sending more than **120 requests/minute** (`429`) so floods cannot fill your disk or drain API quota. |
| **3. Two-Layer VIP Safe-List (`allowlist.py` + `responder.py`)** | **Unbreakable VIP Pass** | Even if a malicious or spoofed webhook tries to frame `8.8.8.8`, `1.1.1.1`, or `192.168.170.135`, both Gate 2 and Layer 2 refuse containment (`[ALLOWLIST-GUARD]`). |
| **4. Localhost-Only Default & HTTPS Warning (`dashboard.py`)** | **Internal Intercom Warning** | Binds to `127.0.0.1` by default so strangers on the network cannot reach it. If an admin changes `WEBHOOK_HOST` to `0.0.0.0` or a LAN IP, the UI displays a prominent warning to put it behind an HTTPS reverse proxy (Nginx/Caddy). |

---

## 5. Troubleshooting & Verification Checklist

- **Webhook test says "Could not reach local webhook listener":** Make sure `.\venv\Scripts\python.exe main.py --watch --dry-run` is running in a terminal and `WEBHOOK_ENABLED=true` is set in `.env`.
- **Received `401 Unauthorized`:** Check that your `X-Aegis-Token` header or `/webhook/<token>` path matches the active token in **Log Sources & Integrations** (or `.env`).
- **Custom log file added but no events appear:** Click **Test & Preview Path** in the UI to verify the file extension is allowed and that new lines are actually being appended (the tailer watches *new* lines added after startup).
- **Want to verify the webhook server is alive?** Visit or `curl http://127.0.0.1:8080/health`—it returns `200 OK` `{"status": "ok"}`.
