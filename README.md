# AegisTriage (Hardened v1.0)

**Automated Threat Triage, Behavioral Velocity & Multi-Vector Containment Engine**

AegisTriage is a lightweight, Python-native SOAR (Security Orchestration, Automation, and Response) platform that bridges **Wazuh SIEM**, local log files, and HTTP webhooks with automated, policy-guarded containment. It streams live security alerts, filters RFC 1918 noise and allowlisted infrastructure, evaluates offline threat feeds and sliding-window behavioral bursts before spending external API quota, and orchestrates containment across host firewalls, Wazuh Active Response, DNS `hosts` sinkholes, file quarantine, and the **Enterprise Light Mode Web Console** (`dashboard.py`) for analyst approvals.

---

## Problem Statement

Security teams running Wazuh SIEM often face **alert fatigue**, **API rate-limit exhaustion** (AbuseIPDB / VirusTotal), and **manual response lag** during brute-force or ransomware bursts—while naive auto-blocking risks **self-lockout** on critical DNS, cloud, or management IPs. AegisTriage solves this with a deterministic, zero-ML 5-gate triage pipeline, a two-layer hard allowlist, and tamper-evident Zstd cold archival.

---

## Architecture Overview

```mermaid
flowchart TD
    A["Windows 11 Wazuh Agent<br/>(Port 1514)"] -->|"Telemetry"| B["Ubuntu Wazuh Manager<br/>(wazuh-analysisd, Level >= 3 -> alerts.json)"]
    B -->|"Encrypted SSH Stream<br/>(Port 22, tail -n 0 -F)"| C["logs/live_wazuh.json"]
    L["Local Log Files & OS Presets<br/>(Windows Firewall, auth.log, Nginx)"] -->|"Multi-Source Tailer<br/>(source_manager.py)"| D["AegisTriage 5-Gate Triage Engine"]
    W["Splunk / Elastic / Custom Apps"] -->|"Authenticated HTTP POST<br/>(webhook_receiver.py)"| WI["logs/webhook_ingest.json"]
    WI --> D
    C --> D

    subgraph Triage ["5-Gate Triage Pipeline"]
        D1["1. SQLite Deduplication<br/>(database.py)"]
        D2["2. Layer-1 Hard Allowlist & RFC 1918<br/>(allowlist.py + parser.py)"]
        D3["3. Offline Threat Feeds<br/>(threat_feeds.py - 0 API calls)"]
        D4["4. Behavioral Velocity Engine<br/>(behavior.py - collections.deque)"]
        D5["5. Threat Intel Enrichment<br/>(enricher.py - AbuseIPDB / VirusTotal)"]
        D1 --> D2 --> D3 --> D4 --> D5
    end

    D --> D1
    D5 -->|"Score >= 75 or VT >= 3"| E["Layer-2 Hard Allowlist Brake<br/>(responder.py)"]
    D5 -->|"Medium Risk (45-74)"| T["Web Console Pending Review Queue<br/>(dashboard.py)"]
    T -->|"Admin Approved"| E

    E --> F1["netsh / ufw / pfctl<br/>Local Firewall"]
    E --> F2["Wazuh Active Response<br/>& Gateway Webhook"]
    E --> F3["hosts DNS Sinkhole<br/>(# AEGISTRIAGE-BLOCK)"]
    E --> F4["File Quarantine<br/>(quarantine/ + .meta.json)"]

    D5 --> G["SQLite (soar.db) + Hot JSONL"]
    G --> H["Zstd Cold Archive<br/>(.jsonl.zst + SHA-256 Manifest)"]
    G --> I["Streamlit RBAC Console<br/>(admin/viewer + Audit Trail)"]
    H --> I
```

---

## Universal Log Sources & Webhooks (v1.1)

No Wazuh SIEM? AegisTriage v1.1 supports **multi-source file tailing** and a **zero-dependency authenticated HTTP webhook receiver** managed directly from the **Log Sources & Integrations** tab in `dashboard.py`:
- **OS-Aware File Presets & Custom Logs (`source_manager.py`):** Connect Windows Firewall (`pfirewall.log`), Linux `auth.log`, Nginx, Suricata EVE JSON, or custom `.log`/`.json`/`.jsonl`/`.txt`/`.csv` files with strict canonical path validation.
- **Splunk & SIEM Webhook Receiver (`webhook_receiver.py`):** Accepts `POST /webhook/<token>` (Splunk Webhook Alert Action compatible) and `POST /webhook` with `X-Aegis-Token` header, enforcing `hmac.compare_digest()`, a 256 KB payload cap, and 120 req/min per-IP rate limiting.
- **Step-by-Step Setup:** See [`docs/UNIVERSAL_CONNECTORS_GUIDE.md`](docs/UNIVERSAL_CONNECTORS_GUIDE.md) for a complete plain-English walkthrough.

---

## Key Engineering Highlights

- **Two-Layer Hard Allowlist (`allowlist.py` + `whitelist.json`):** Layer 1 (`main.py`) skips protected IPs, CIDRs, domains/subdomains, and hashes before external API calls; Layer 2 (`responder.py`) enforces an emergency containment brake (`[ALLOWLIST-GUARD]`) across `block_ip()`, `block_domain()`, `quarantine_file()`, and `contain_ioc()`. Supports `mtime` hot-reloading with zero downtime.
- **Behavioral Velocity Engine (`behavior.py`):** Pure-Python `collections.deque` sliding-window detectors for `BRUTE_FORCE_VELOCITY` (≥10 auth failures in 60s), `PORT_SCAN_VELOCITY` (≥15 distinct ports in 30s), and `RANSOMWARE_FILE_BURST` (≥20 syscheck events in 10s).
- **Offline Threat Feeds (`threat_feeds.py`):** In-memory IP/CIDR/domain/SHA-256 matching against Spamhaus DROP, Abuse.ch Feodo Tracker, and `feeds/local_custom_blocklist.txt` before touching AbuseIPDB or VirusTotal.
- **Zstd + SHA-256 Cold Archive Inspector (`archiver.py` + `dashboard.py`):** Compresses hot `.jsonl` streams older than 7 days into weekly `.jsonl.zst` bundles with SHA-256 manifests, and provides a read-only streaming inspector in Streamlit with integrity verification and role-gated downloads.
- **RBAC Console & Audit Trail (`dashboard.py` + `database.py`):** Constant-time (`hmac.compare_digest`) login gate separating `admin` and `viewer` roles, with every override, maintenance run, and archive inspection/download logged to `analyst_audit_log`.

---

## Quickstart & Operational Runbook

### 1. Setup Virtual Environment & Configuration
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\pip.exe install -r requirements.txt
Copy-Item .env.example .env
```
Populate `.env` with your API keys, webhook settings, and containment configuration. First-run admin credentials are set directly in the Streamlit UI.

### 2. Start the Live Wazuh SSH Bridge & Triage Engine
```powershell
# Terminal 1: Stream alerts from Ubuntu Wazuh Manager to logs\live_wazuh.json
cmd /c "ssh shahulhameed@192.168.170.135 tail -n 0 -F /var/ossec/logs/alerts/alerts.json >> logs\live_wazuh.json"

# Terminal 2: Run AegisTriage in real-time watch mode (safe --dry-run)
.\venv\Scripts\python.exe main.py --watch -f logs\live_wazuh.json --dry-run

# Terminal 3: Launch the Streamlit RBAC Console (http://localhost:8501)
.\venv\Scripts\python.exe -m streamlit run dashboard.py
```

### 3. 3-Tab Operational Runbook
1. **Live Incident Feed:** Monitor real-time triaged IPs, hashes, and domains, approve/ignore `PENDING_APPROVAL` items, export CSV reports, or reverse false positives via **Analyst Containment Override**.
2. **Threat Analytics:** Inspect containment outcome breakdowns and top attacker countries.
3. **Archive & System Health:** Trigger log retention maintenance, verify `.jsonl.zst` bundles with the **Cold Archive Inspector** (`Inspect Compressed Archive`), and audit admin actions in the **Analyst Audit Trail**.

---

## Empirical Benchmark Summary (`benchmarks/`)

Measured on a 1,000-line mixed security workload (Python 3.12.10, Windows 11, 16 CPUs) from [`benchmarks/BENCHMARK_SUMMARY.md`](benchmarks/BENCHMARK_SUMMARY.md):

| Metric | Checkpoint 1: Baseline | Checkpoint 2: Optimized | Checkpoint 3: Hardened v1.0 |
| :--- | ---: | ---: | ---: |
| **Total Runtime (ms)** | 1015.93 | 1003.75 | 2621.55 |
| **P95 Line Latency (ms)** | 5.9157 | 5.651 | 8.4488 |
| **Peak Heap RAM (MB)** | 0.9146 | 1.0752 | 0.9664 |
| **Throughput (events/sec)** | 984.32 | 996.26 | 381.45 |
| **Zstd Archive Size (KB)** | N/A | 1.64 (92.1% saved) | 1.61 (91.63% saved) |

**Hardened v1.0 Security Controls (200-Event Workload):**
- **RFC 1918 Filter:** `40 / 40` private LAN IPs dropped
- **Hard Allowlist:** `25 / 25` VIP IPs/CIDRs/domains protected (`0` false blocks)
- **Offline Threat Feeds:** `35 / 35` local feed hits (`100.0%` external API calls saved)
- **Telegram Burst Limiter:** `45 / 50` flood alerts throttled (`5` sent)
- **Domain Sinkholing & File Quarantine:** `10 / 10` sinkholed & cleaned; `10 / 10` quarantined & restored
