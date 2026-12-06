# How AegisTriage Works

A plain-English architecture and data-flow guide to the **AegisTriage — Automated Threat Triage & Containment Engine**—written so anyone (recruiters, teammates, or security engineers) can understand what every file does and how data moves from raw server logs to automated defense.

---

## 1. What Is AegisTriage? (The 30-Second Plain-English Summary)

Imagine you run a busy office building at night. Every minute, hundreds of people walk past the security cameras—some are your own employees, some are delivery drivers, and a few are known burglars.

**AegisTriage** is an automated **night security desk** for your computer or server:
1. It **watches** your server log files in real time (like a security guard watching a live ticker tape).
2. It **ignores** harmless internal office chatter (`192.168.x.x`, `10.x.x.x`) at the front door so it never wastes time or locks out your own Wi-Fi.
3. For any unfamiliar **visitor ID**—an **IP address**, a **file fingerprint (SHA-256 hash)**, or a **website domain**—it checks global threat watchlists (**AbuseIPDB** and **VirusTotal**).
4. Depending on the risk score:
   - **High Risk:** Immediately locks the door (adds an **OS firewall rule**) and texts you an alert on **Telegram**.
   - **Medium Risk (Gray Area):** Doesn't guess—texts you on Telegram with **`[🛡️ Block]`** and **`[⏭️ Ignore]`** buttons so a human makes the final call.
   - **Low Risk:** Quietly writes it down as `MONITOR` without buzzing your phone.
5. Every incident is displayed on a **live web dashboard**, temporary firewall bans **auto-expire** after 24 hours, and old logs are **vacuum-sealed** with Zstandard (`zstd`) and stamped with tamper-evident SHA-256 manifests.

---

## 2. The Cast of Characters (Every File & Its Job)

| File | Plain-English Role | Data In | Data Out |
| :--- | :--- | :--- | :--- |
| `config.py` | Loads API keys, folder paths, retention days, and rate-limit settings from `.env`. | `.env` environment variables | Python constants (`ABUSEIPDB_KEY`, `HOT_LOG_DIR`, `TELEGRAM_RATE_LIMIT_MAX`, etc.) |
| `tailer.py` | Watches a log file 24/7 for newly appended lines without locking the file on Windows. | Log file path on disk | Newly appended raw text lines (and idle ticks for periodic sweeps) |
| `parser.py` | Extracts public IPs, SHA-256 hashes, and domains while dropping internal/local noise. | Raw log text line or file | `{"ips": [...], "hashes": [...], "domains": [...]}` |
| `database.py` | Manages `soar.db` for deduplication, TTL block expiration, Telegram offset state, and pruning. | Indicator metadata & decisions | Deduplication booleans, expired IP lists, and pruned row counts |
| `enricher.py` | Looks up indicator reputation and country metadata from AbuseIPDB and VirusTotal. | Public IP, SHA-256 hash, or domain | Structured threat report (`abuse_score`, `vt_malicious`, `country`) |
| `responder.py` | Runs OS firewall block/unblock commands and sends rate-limited / interactive Telegram alerts. | Threat report & analyst button taps | `netsh` / `ufw` / `pfctl` commands and Telegram messages |
| `archiver.py` | Compresses >7-day hot `.jsonl` logs into weekly `.zst` bundles, writes SHA-256 manifests, and purges old archives. | `logs/hot/*.jsonl` & `logs/archive/*.zst` | Weekly `.jsonl.zst` archives, `manifest_YYYY-WXX.json`, maintenance summary |
| `main.py` | The central coordinator tying CLI flags, 3-tier risk logic, stream splitting, and timers together. | CLI flags + extracted IOCs | Orchestrated calls to DB, enricher, responder, hot `.jsonl` streams, and archiver |
| `dashboard.py` | A live, read-only Streamlit web dashboard showing KPIs, charts, and searchable incidents. | `soar.db` (`?mode=ro` read-only URI) | Interactive browser UI on `http://localhost:8501` |

---

## 3. End-to-End Data Flow Map

```text
  Raw Log File (sample_alerts.json / server log)
        |
        v  (new lines only; non-locking polling)
  +-------------+
  |  tailer.py  |
  +------+------+
         |
         v  (raw text line)
  +-------------+
  |  parser.py  |---> Drops 10.x / 172.16-31.x / 192.168.x / 127.0.0.1 / localhost
  +------+------+
         |
         v  (public IPs, SHA-256 hashes, suspicious domains)
  +---------------+
  |  database.py  |---> Already in soar.db? ---> [SKIP]
  +------+--------+
         | (new indicator)
         v
  +---------------+
  |  enricher.py  |---> AbuseIPDB (score + country) + VirusTotal (malicious vendors)
  +------+--------+
         |
         v
  +---------------------------------------------------------------+
  |                  main.py: 3-Tier Risk Brain                   |
  |  High (abuse >= 75 or vt >= 3) | Med (45-74 or 1-2) | Low     |
  +---+-------------------+--------------------+--------------+---+
      |                   |                    |              |
      v                   v                    v              v
[1] responder.py     [2] responder.py     [3] database.py  [4] main.py -> archiver.py
  OS Firewall          Telegram Alert       soar.db          logs/hot/*.jsonl
  (netsh/ufw/pfctl)    - HITL Buttons       (read-only by      |-- normal_YYYY-MM-DD.jsonl
  + 24h TTL Auto-        [Block]/[Ignore]    dashboard.py)     |-- malicious_YYYY-MM-DD.jsonl
    Unblock            - 5/300s Burst Cap                          |
                         + Summary                             (> 7 days)
                                                                   v
                                                             logs/archive/*.jsonl.zst
                                                             + manifest_YYYY-WXX.json (SHA-256)
                                                             + Purge: 90d normal / 180d malicious
```

---

## 4. Step-by-Step: How Data Moves and Gets Processed

1. **Stage 1 — Log Watching (`tailer.py`):**
   Records the file's byte size on startup (`last_pos = os.path.getsize(...)`) so yesterday's logs aren't re-processed. Every poll cycle, it checks the file size, briefly opens the file only if new bytes arrived, and closes the handle immediately so Windows log writers are never locked.
2. **Stage 2 — Extraction & Noise Filtering (`parser.py`):**
   Scans each line with regex for IPv4 addresses, 64-character SHA-256 hashes, and URLs/domains. `is_public_routable_ip()` rejects private (RFC 1918), loopback, link-local, and multicast IPs before they ever touch external APIs.
3. **Stage 3 — Deduplication Check (`database.py`):**
   Checks `(ioc_type, indicator)` in `soar.db`. If that exact IP, hash, or domain was already analyzed, it is skipped immediately—saving API quota even if an attacker tries 5,000 times.
4. **Stage 4 — Threat Enrichment (`enricher.py`):**
   Queries AbuseIPDB (for IP confidence score and country code) and VirusTotal (for IP, file hash, or domain malicious vendor counts). Missing API keys, `404`s, `429` rate limits, and network timeouts fall back safely to `0` / `"Unknown"` without crashing.
5. **Stage 5 — 3-Tier Risk Classification (`main.py`):**
   - **High Risk (`abuse_score >= 75` or `vt_malicious >= 3`):** Immediately blocks IPs on the OS firewall (or flags hashes/domains as `CRITICAL` for EDR quarantine / DNS sinkhole) and sends a Telegram alert.
   - **Medium Risk (`45 <= abuse_score < 75` or `1 <= vt_malicious < 3`):** Saves as `PENDING_APPROVAL` and sends Telegram **`[🛡️ Block]`** / **`[⏭️ Ignore]`** buttons.
   - **Low Risk (below medium):** Saves as `MONITOR` silently.
6. **Stage 6 — Human-in-the-Loop & TTL Expiration (`responder.py` & `database.py`):**
   Every 4 seconds in `--watch` mode (or on `--check-approvals`), `poll_telegram_approvals()` checks authorized button taps (`chat_id` verified) and applies the analyst's decision. Every 60 seconds, `cleanup_expired_blocks()` removes firewall rules whose UTC `expires_at` timestamp (default `--ttl 24` hours) has passed.
7. **Stage 7 — Burst Rate-Limiting & Hot Stream Splitting (`responder.py` & `main.py`):**
   During a botnet flood, `responder.py` caps outgoing Telegram pings at **5 messages per 300 seconds** (`collections.deque`) while still executing every firewall block and database write, then sends one consolidated cooldown summary. Simultaneously, `main.py` writes each triaged event to `logs/hot/normal_YYYY-MM-DD.jsonl` or `logs/hot/malicious_YYYY-MM-DD.jsonl`.
8. **Stage 8 — Weekly Compression, Manifests & Pruning (`archiver.py` & `database.py`):**
   Every 24 hours (or via `--run-maintenance`), daily `.jsonl` files older than 7 days are compressed with Zstandard (`zstd`) into weekly `.jsonl.zst` bundles with a SHA-256 `manifest_YYYY-WXX.json`, old `MONITOR`/`IGNORED` SQLite rows are pruned with `PRAGMA incremental_vacuum(500)`, and cold archives are purged after 90 days (`normal`) or 180 days (`malicious`).

---

## 5. "Follow One Attack": Three Real Examples From Start to Finish

### Example A: Internal Noise (`192.168.1.15`)
1. `tailer.py` reads `{"srcip": "192.168.1.15"}`.
2. `parser.py` calls `is_public_routable_ip("192.168.1.15")` -> `False` (`.is_private`).
3. **Result:** Dropped immediately. Zero API calls, zero database rows, zero alerts.

### Example B: Confirmed Hacker (`185.220.101.45`)
1. `tailer.py` reads `{"srcip": "185.220.101.45"}`.
2. `parser.py` extracts `"185.220.101.45"` -> `database.is_ioc_checked("ip", "185.220.101.45")` is `False`.
3. `enricher.py` returns `abuse_score = 95`, `country = "DE"`, `vt_malicious = 12`.
4. `main.py` sees `95 >= 75` (High Risk) -> `responder.block_ip()` adds the OS firewall rule (`netsh` / `ufw` / `pfctl`), sets `expires_at = now + 24h`, and sends a Telegram alert.
5. `database.py` saves the row to `soar.db`, `main.py` appends it to `logs/hot/malicious_YYYY-MM-DD.jsonl`, and `dashboard.py` displays it under **Blocked & Contained** with country `DE`.

### Example C: Gray-Area Suspicious Domain (`devret.xyz`)
1. `tailer.py` reads `{"url": "https://devret.xyz/beacon"}`.
2. `parser.py` strips `https://` and `/beacon`, extracting `"devret.xyz"`.
3. `enricher.py` queries VirusTotal `/domains/devret.xyz` -> `vt_malicious = 2` (Medium Risk).
4. `main.py` saves `action_taken = "PENDING_APPROVAL"` in `soar.db` and `logs/hot/malicious_YYYY-MM-DD.jsonl`.
5. `responder.send_approval_request()` sends a Telegram message with **`[🚨 Confirm Threat]`** and **`[⏭️ Ignore]`** buttons.
6. When you tap **`[🚨 Confirm Threat]`**, `poll_telegram_approvals()` verifies your `chat_id`, updates `soar.db` to `CRITICAL (ANALYST APPROVED)`, removes the buttons from the Telegram message, and `dashboard.py` updates live within 5 seconds.

---

## 6. How Storage & Alert Floods Are Controlled

| Safeguard | What It Prevents | How It Works |
| :--- | :--- | :--- |
| **RFC 1918 IP Filter** (`parser.py`) | Wasting API quotas on LAN/localhost chatter | Drops private, loopback, link-local, and multicast IPs before enrichment. |
| **SQLite Deduplication & Pruning** (`database.py`) | Re-checking repeat attackers & unbounded DB growth | Skips seen `(ioc_type, indicator)` pairs; deletes `MONITOR`/`IGNORED` rows >7d and runs `PRAGMA incremental_vacuum(500)`. |
| **Telegram Burst Rate-Limiter** (`responder.py`) | Phone spam & Telegram `429` bans during botnet waves | Caps notifications at `5` per `300s` (`collections.deque`) while still blocking IPs, then sends 1 summary. |
| **Hot/Cold Log Lifecycle** (`main.py` + `archiver.py`) | Disk exhaustion from raw JSON logs | Splits `normal` vs. `malicious` daily `.jsonl`, compresses >7d to weekly `.zst` + SHA-256 manifest, purges at `90d` / `180d`. |

---

## 7. Quick-Start & Operational Modes

*(On Linux/macOS, replace `.\venv\Scripts\python.exe` with `./venv/bin/python` and `.\venv\Scripts\streamlit.exe` with `./venv/bin/streamlit`.)*

- **Safe One-Shot Batch Triage (Dry-Run):**
  ```powershell
  .\venv\Scripts\python.exe main.py -f sample_alerts.json --dry-run
  ```
- **24/7 Real-Time Monitoring (with 12h TTL auto-unblock):**
  ```powershell
  .\venv\Scripts\python.exe main.py -f sample_alerts.json --watch --dry-run --interval 0.5 --ttl 12
  ```
- **Check Pending Telegram Button Approvals Once:**
  ```powershell
  .\venv\Scripts\python.exe main.py --check-approvals --dry-run
  ```
- **Run Log Compression, Archive Purge & DB Pruning Now:**
  ```powershell
  .\venv\Scripts\python.exe main.py --run-maintenance
  ```
- **Launch the Live SOC Dashboard:**
  ```powershell
  .\venv\Scripts\streamlit.exe run dashboard.py
  ```
