# AegisTriage Empirical Benchmark Summary (Checkpoints 1 -> 3)

- **Generated (UTC):** `2026-12-12T06:12:23Z`
- **Environment:** Python `3.12.10` on `Windows 11` (`16` CPUs)

## 1. Side-by-Side 3-Checkpoint Performance Comparison (1,000-Line Workload)

| Metric | Checkpoint 1: Baseline | Checkpoint 2: Optimized Storage & Rate-Limit | Checkpoint 3: Hardened v1.0 |
| :--- | ---: | ---: | ---: |
| Total Lines Processed | 1000 | 1000 | 1000 |
| IOCs Passed to Enrichment | 100 | 100 | 100 |
| Duplicate Cache Hits | 450 | 450 | 450 |
| Total Runtime (ms) | 1015.93 | 1003.75 | 2352.95 |
| P95 Line Latency (ms) | 5.9157 | 5.651 | 14.3749 |
| Peak Heap RAM (MB) | 0.9146 | 1.0752 | 0.7201 |
| Throughput (events/sec) | 984.32 | 996.26 | 425.0 |
| SQLite DB Size (KB) | 44.0 | 36.0 | 52.0 |
| Zstd Archive Size (KB) | N/A | 1.64 | 1.67 |
| Compression Savings (%) | N/A | 92.1% | 91.84% |
| Manifest Verified | N/A | True | True |

## 2. Hardened v1.0 Latency, Memory & Storage Details

- **Latency Distribution (ms):** `mean=2.3493`, `median=0.9207`, `p95=14.3749`, `p99=18.2537`, `max=23.8295`
- **Process RSS (psutil):** `rss_delta=3.3672 MB`, `rss_peak=49.7 MB`
- **SQLite Incremental Vacuum (500 expired rows):** `52.0 KB -> 52.0 KB` (`reclaimed=0.0 KB`)
- **Archive Compression:** `20.5 KB` JSONL -> `1.67 KB` Zstd (`12.25x`, `91.84%` saved) vs. `1.59 KB` Gzip (`manifest_verified=True`)

## 3. Security & API-Quota-Savings Evaluation (200-Event Workload)

| Security Control | Evaluation Metric | Verified Result |
| :--- | :--- | :--- |
| RFC 1918 Filter (`parser.py`) | Private LAN IPs dropped | **40 / 40** |
| Hard Allowlist (`responder.py`) | VIP IPs/CIDRs/domains protected (0 false blocks) | **25 / 25** |
| Offline Threat Feeds (`threat_feeds.py`) | Feed hits & external API calls saved | **35 / 35** (**100.0%** API calls saved) |
| Behavioral Velocity (`behavior.py`) | Brute-force & port-scan bursts caught | `BRUTE_FORCE_VELOCITY`: **0**, `PORT_SCAN_VELOCITY`: **0**, `RANSOMWARE_FILE_BURST`: **0** |
| Telegram Burst Limiter (`responder.py`) | Rapid 50-alert flood throttled | **N/A (Web Console HITL)** throttled (**0** sent) |
| Domain Sinkholing (`responder.py`) | Malicious domains sinkholed & cleaned | **10 / 10** |
| File Quarantine (`responder.py`) | Malicious files quarantined & restored | **10 / 10** |
