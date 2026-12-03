import csv
from datetime import datetime, timezone
import io
import os
import sys
import time
import tracemalloc
from contextlib import redirect_stdout
from unittest.mock import patch

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database
import main
import parser as log_parser
import responder

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BENCHMARK_DIR, "test_events.log")
BENCHMARK_DB = os.path.join(BENCHMARK_DIR, "benchmark_soar.db")
CSV_PATH = os.path.join(BENCHMARK_DIR, "baseline_results.csv")


def run_benchmark() -> dict:
    """Run the current pipeline in dry-run + mocked-API mode on `test_events.log`."""
    if not os.path.exists(LOG_PATH):
        raise FileNotFoundError(f"Missing {LOG_PATH}. Run benchmarks/generate_logs.py first.")

    if os.path.exists(BENCHMARK_DB):
        os.remove(BENCHMARK_DB)

    orig_db = database.DB_NAME
    database.DB_NAME = BENCHMARK_DB

    enrichment_calls = 0
    duplicate_hits = 0
    line_latencies_ms: list[float] = []

    def mock_enrich_ip(ip: str) -> dict:
        nonlocal enrichment_calls
        enrichment_calls += 1
        last_octet = int(ip.rsplit(".", 1)[-1])
        # Deterministic mix of high, medium, and low risk
        if last_octet % 3 == 0:
            score, vt = 90, 5
        elif last_octet % 3 == 1:
            score, vt = 55, 1
        else:
            score, vt = 0, 0
        return {
            "ioc_type": "ip",
            "indicator": ip,
            "ip": ip,
            "abuse_score": score,
            "country": "US",
            "vt_malicious": vt,
        }

    def mock_enrich_hash(sha256: str) -> dict:
        nonlocal enrichment_calls
        enrichment_calls += 1
        return {
            "ioc_type": "hash",
            "indicator": sha256,
            "country": "N/A",
            "abuse_score": 0,
            "vt_malicious": 12,
            "vt_suspicious": 0,
            "file_type": "Win32 EXE",
        }

    def mock_enrich_domain(domain: str) -> dict:
        nonlocal enrichment_calls
        enrichment_calls += 1
        return {
            "ioc_type": "domain",
            "indicator": domain,
            "country": "N/A",
            "abuse_score": 0,
            "vt_malicious": 2,
            "vt_suspicious": 1,
            "registrar": "TestRegistrar",
            "categories": {},
        }

    orig_is_ioc_checked = database.is_ioc_checked

    def tracked_is_ioc_checked(ioc_type: str, indicator: str) -> bool:
        nonlocal duplicate_hits
        hit = orig_is_ioc_checked(ioc_type, indicator)
        if hit:
            duplicate_hits += 1
        return hit

    try:
        database.init_db()
        with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        tracemalloc.start()
        t_start = time.perf_counter()

        with patch.dict(
            main.ENRICHERS,
            {"ip": mock_enrich_ip, "hash": mock_enrich_hash, "domain": mock_enrich_domain},
        ), patch.object(database, "is_ioc_checked", side_effect=tracked_is_ioc_checked), patch.object(
            responder, "_post_telegram_message", return_value=None
        ), patch.object(
            responder, "send_approval_request", return_value=True
        ), redirect_stdout(
            io.StringIO()
        ):
            for line in lines:
                line_t0 = time.perf_counter()
                iocs = log_parser.extract_iocs_from_text(line)
                main._triage_extracted_iocs(iocs, dry_run=True, ttl_hours=24)
                line_latencies_ms.append((time.perf_counter() - line_t0) * 1000.0)

        total_runtime_ms = (time.perf_counter() - t_start) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    finally:
        database.DB_NAME = orig_db

    sorted_latencies = sorted(line_latencies_ms)
    p95_index = max(0, int(0.95 * (len(sorted_latencies) - 1)))
    p95_latency_ms = sorted_latencies[p95_index]

    row = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stage": "baseline_step1",
        "total_lines": len(lines),
        "iocs_passed_to_enrichment": enrichment_calls,
        "duplicate_cache_hits": duplicate_hits,
        "total_runtime_ms": round(total_runtime_ms, 2),
        "p95_line_latency_ms": round(p95_latency_ms, 4),
        "peak_ram_mb": round(peak_bytes / (1024 * 1024), 4),
        "db_size_kb": round(os.path.getsize(BENCHMARK_DB) / 1024.0, 2),
        "log_file_size_kb": round(os.path.getsize(LOG_PATH) / 1024.0, 2),
    }

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(row.keys()))
        writer.writeheader()
        writer.writerow(row)

    return row


if __name__ == "__main__":
    metrics = run_benchmark()
    print("\n=== Baseline Benchmark (Checkpoint 1) ===")
    for k, v in metrics.items():
        print(f"{k:<28}: {v}")
    print(f"\nSaved to: {CSV_PATH}")
