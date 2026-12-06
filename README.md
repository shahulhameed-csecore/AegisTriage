# AegisTriage

**Automated Threat Triage & Multi-Vector Containment Engine (Hardened v1.0)**

AegisTriage is a lightweight, Python-native SOAR (Security Orchestration, Automation, and Response) pipeline that tails security logs in real time, filters noise and protected assets, matches offline threat feeds and behavioral velocity bursts before touching external APIs, and executes automated or analyst-approved containment across host firewalls, Wazuh endpoints, DNS `hosts` sinkholes, and file quarantine.

---

## Architecture & Pipeline Flow

```text
Log Source ──▶ Tailer (tailer.py)
                 │
                 ▼
            Parser & RFC 1918 Filter (parser.py)
                 │  Drops private/loopback/link-local IPs & benign domains
                 ▼
            Hard Allowlist (allowlist.py + whitelist.json)
                 │  Layer 1 early skip for VIP IPs, CIDRs, domains, hashes
                 ▼
            Offline Threat Feeds (threat_feeds.py)
                 │  In-memory IP/CIDR/domain/hash match (0 API calls)
                 ▼
            Behavioral Velocity Engine (behavior.py)
                 │  Sliding-window brute-force, port-scan & ransomware bursts
                 ▼
            Threat Intel Enricher (enricher.py)
                 │  AbuseIPDB + VirusTotal v3 fallback
                 ▼
            SQLite Persistence (database.py)
                 │  Deduplication, 24h TTL tracking, RBAC audit log
                 ▼
            Multi-Vector Responder (responder.py)
                 ├──▶ IP Block: Local Firewall / Wazuh AR / Gateway Webhook
                 ├──▶ Domain Sinkhole: hosts (# AEGISTRIAGE-BLOCK) + DNS flush
                 ├──▶ File Quarantine: Process kill + quarantine/ + .meta.json
                 └──▶ Telegram HITL: Rate-limited alerts & Approve/Ignore buttons
                 │
                 ▼
            Hot JSONL & Zstd Archiver (archiver.py)
                 │  Daily normal/malicious streams -> weekly .jsonl.zst + SHA-256 manifest
                 ▼
            Streamlit RBAC Console (dashboard.py)
                 └──▶ Login gate (admin/viewer), live feed, overrides, audit trail
```

---

## Quickstart Setup

### 1. Create Virtual Environment & Install Dependencies
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and populate your API keys, Telegram credentials, containment targets, and dashboard passwords:
```powershell
Copy-Item .env.example .env
```

### 3. Run the Triage Engine
- **Batch analysis (safe dry-run):**
  ```powershell
  .\venv\Scripts\python.exe main.py -f sample_alerts.json --dry-run
  ```
- **24/7 real-time log tailing + Telegram HITL polling:**
  ```powershell
  .\venv\Scripts\python.exe main.py --watch -f logs/alerts.json --dry-run
  ```
- **Sync offline threat feeds (Spamhaus DROP & Feodo Tracker):**
  ```powershell
  .\venv\Scripts\python.exe main.py --sync-feeds
  ```
- **Run log compression & SQLite retention maintenance:**
  ```powershell
  .\venv\Scripts\python.exe main.py --run-maintenance
  ```

### 4. Launch the Streamlit SOC Dashboard
```powershell
.\venv\Scripts\python.exe -m streamlit run dashboard.py
```

---

## Empirical Benchmark Summary (`benchmarks/`)

Measured on a 1,000-line mixed security workload (Python 3.12.10, Windows 11, 16 CPUs) from [`benchmarks/BENCHMARK_SUMMARY.md`](benchmarks/BENCHMARK_SUMMARY.md):

| Metric | Checkpoint 1: Baseline | Checkpoint 2: Optimized Storage & Rate-Limit | Checkpoint 3: Hardened v1.0 |
| :--- | ---: | ---: | ---: |
| **Total Lines Processed** | 1000 | 1000 | 1000 |
| **IOCs Passed to Enrichment** | 100 | 100 | 100 |
| **Duplicate Cache Hits** | 450 | 450 | 450 |
| **Total Runtime (ms)** | 1015.93 | 1003.75 | 2621.55 |
| **P95 Line Latency (ms)** | 5.9157 | 5.651 | 8.4488 |
| **Peak Heap RAM (MB)** | 0.9146 | 1.0752 | 0.9664 |
| **Throughput (events/sec)** | 984.32 | 996.26 | 381.45 |
| **SQLite DB Size (KB)** | 44.0 | 36.0 | 44.0 |
| **Zstd Archive Size (KB)** | N/A | 1.64 (92.1% saved) | 1.61 (91.63% saved) |

**Hardened v1.0 Security Controls (200-Event Evaluation):**
- **RFC 1918 Filter:** `40 / 40` private LAN IPs dropped
- **Hard Allowlist:** `25 / 25` VIP IPs/CIDRs/domains protected (`0` false blocks)
- **Offline Threat Feeds:** `35 / 35` local feed hits (`100.0%` external API calls saved)
- **Telegram Burst Limiter:** `45 / 50` flood alerts throttled (`5` sent)
- **Domain Sinkholing & File Quarantine:** `10 / 10` sinkholed & cleaned; `10 / 10` quarantined & restored
