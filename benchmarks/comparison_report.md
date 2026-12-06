# AegisTriage Checkpoint 1 vs. Checkpoint 2 Benchmark Report

## Table 1: Core Pipeline Comparison (`baseline_step1` vs. `optimized_step6`)

| Metric | Checkpoint 1 (`baseline_step1`) | Checkpoint 2 (`optimized_step6`) | Delta (%) |
| :--- | ---: | ---: | ---: |
| Total Lines Processed | 1000 | 1000 | 0.0% |
| IOCs Passed to Enrichment | 100 | 100 | 0.0% |
| Duplicate Cache Hits | 450 | 450 | 0.0% |
| Total Runtime (ms) | 1448.32 | 1003.75 | -30.7% |
| P95 Line Latency (ms) | 7.7911 | 5.651 | -27.5% |
| Peak RAM (MB) | 0.8906 | 1.0752 | +20.7% |
| SQLite DB Size (KB) | 32.0 | 36.0 | +12.5% |
| Input Log Size (KB) | 103.73 | 103.73 | 0.0% |

## Table 2: Step 2–6 Subsystem Efficiency Results

| Subsystem (Step) | Measurement | Result |
| :--- | :--- | :--- |
| Step 2: `parser.py` (RFC 1918 Filter) | Non-routable IPs dropped | **250** / 1000 lines (25.0% noise filtered) |
| Step 3: `database.py` (Incremental Vacuum) | DB size before -> after pruning 500 rows | **80.0 KB -> 76.0 KB** (reclaimed **4.0 KB**, 5.0%) |
| Step 4: `responder.py` (Burst Rate Limiter) | 50 rapid alerts in 1s | **5 allowed**, **45 throttled** (90.0% noise suppressed) |
| Steps 5–6: `main.py` + `archiver.py` (Stream Split & Zstd) | Uncompressed JSONL -> Zstd vs. Gzip | **20.87 KB -> 1.64 KB** Zstd (**12.73x**, 92.1% saved) vs. 1.55 KB Gzip |
| Step 6: `archiver.py` (Tamper-Evident Manifest) | SHA-256 checksum & count verification | **`manifest_verified = True`** |
