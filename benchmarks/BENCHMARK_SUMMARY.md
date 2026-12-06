# AegisTriage Empirical Benchmark Summary (Checkpoints 1 -> 3)

- **Generated (UTC):** `2026-12-06T08:45:09Z`
- **Environment:** Python `3.12.10` on `Windows 11` (`16` CPUs)

## 1. Side-by-Side 3-Checkpoint Performance Comparison (1,000-Line Workload)

| Metric | Checkpoint 1: Baseline | Checkpoint 2: Optimized Storage & Rate-Limit | Checkpoint 3: Hardened v1.0 |
| :--- | ---: | ---: | ---: |
| Total Lines Processed | 1000 | 1000 | 1000 |
| IOCs Passed to Enrichment | 100 | 100 | 100 |
| Duplicate Cache Hits | 450 | 450 | 450 |
| Total Runtime (ms) | 1015.93 | 1003.75 | 2621.55 |
| P95 Line Latency (ms) | 5.9157 | 5.651 | 8.4488 |
| Peak Heap RAM (MB) | 0.9146 | 1.0752 | 0.9664 |
| Throughput (events/sec) | 984.32 | 996.26 | 381.45 |
| SQLite DB Size (KB) | 44.0 | 36.0 | 44.0 |
| Zstd Archive Size (KB) | N/A | 1.64 | 1.61 |
| Compression Savings (%) | N/A | 92.1% | 91.63% |
| Manifest Verified | N/A | True | True |

## 2. Hardened v1.0 Latency, Memory & Storage Details

- **Latency Distribution (ms):** `mean=2.6151`, `median=1.878`, `p95=8.4488`, `p99=15.0652`, `max=86.1919`
- **Process RSS (psutil):** `rss_delta=2.0352 MB`, `rss_peak=46.03 MB`
- **SQLite Incremental Vacuum (500 expired rows):** `96.0 KB -> 92.0 KB` (`reclaimed=4.0 KB`)
- **Archive Compression:** `19.19 KB` JSONL -> `1.61 KB` Zstd (`11.95x`, `91.63%` saved) vs. `1.54 KB` Gzip (`manifest_verified=True`)

## 3. Security & API-Quota-Savings Evaluation (200-Event Workload)

| Security Control | Evaluation Metric | Verified Result |
| :--- | :--- | :--- |
| RFC 1918 Filter (`parser.py`) | Private LAN IPs dropped | **40 / 40** |
| Hard Allowlist (`responder.py`) | VIP IPs/CIDRs/domains protected (0 false blocks) | **25 / 25** |
| Offline Threat Feeds (`threat_feeds.py`) | Feed hits & external API calls saved | **35 / 35** (**100.0%** API calls saved) |
| Behavioral Velocity (`behavior.py`) | Brute-force & port-scan bursts caught | `BRUTE_FORCE_VELOCITY`: **3**, `PORT_SCAN_VELOCITY`: **4**, `RANSOMWARE_FILE_BURST`: **0** |
| Telegram Burst Limiter (`responder.py`) | Rapid 50-alert flood throttled | **45 / 50** throttled (**5** sent) |
| Domain Sinkholing (`responder.py`) | Malicious domains sinkholed & cleaned | **10 / 10** |
| File Quarantine (`responder.py`) | Malicious files quarantined & restored | **10 / 10** |
