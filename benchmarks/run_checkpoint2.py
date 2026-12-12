import csv
from contextlib import redirect_stdout
from datetime import date, datetime, timedelta, timezone
import gzip
import io
import json
import os
import shutil
import sqlite3
import sys
import time
import tracemalloc
from unittest.mock import MagicMock, patch

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import archiver
import database
import main
import parser as log_parser
import responder

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BENCHMARK_DIR, "test_events.log")
BASELINE_CSV = os.path.join(BENCHMARK_DIR, "baseline_results.csv")
TMP_DIR = os.path.join(BENCHMARK_DIR, "tmp_checkpoint2")
OPTIMIZED_CSV = os.path.join(BENCHMARK_DIR, "optimized_results.csv")
REPORT_MD = os.path.join(BENCHMARK_DIR, "comparison_report.md")


def _reset_rate_limiter() -> None:
    if hasattr(responder, "_sent_timestamps"):
        responder._sent_timestamps.clear()
    if hasattr(responder, "_suppressed_count"):
        responder._suppressed_count = 0
    if hasattr(responder, "_suppressed_by_verdict"):
        responder._suppressed_by_verdict.clear()
    if hasattr(responder, "_suppressed_samples"):
        responder._suppressed_samples.clear()


def _pct_delta(base_val: float, new_val: float) -> str:
    if base_val == 0:
        return "0.0%" if new_val == 0 else "+inf%"
    delta = ((new_val - base_val) / base_val) * 100.0
    sign = "+" if delta > 0 else ""
    return f"{sign}{delta:.1f}%"


def run_checkpoint2() -> dict:
    """Execute Checkpoint 2 benchmark in isolated `benchmarks/tmp_checkpoint2/`."""
    if not os.path.exists(LOG_PATH):
        raise FileNotFoundError(f"Missing {LOG_PATH}")
    if not os.path.exists(BASELINE_CSV):
        raise FileNotFoundError(f"Missing {BASELINE_CSV}")

    shutil.rmtree(TMP_DIR, ignore_errors=True)
    hot_dir = os.path.join(TMP_DIR, "logs", "hot")
    archive_dir = os.path.join(TMP_DIR, "logs", "archive")
    tmp_db = os.path.join(TMP_DIR, "checkpoint2_soar.db")
    os.makedirs(hot_dir, exist_ok=True)
    os.makedirs(archive_dir, exist_ok=True)

    orig_db = database.DB_NAME
    orig_hot_main = main.HOT_LOG_DIR
    orig_hot_arch = archiver.HOT_LOG_DIR
    orig_arch_dir = archiver.ARCHIVE_LOG_DIR

    database.DB_NAME = tmp_db
    main.HOT_LOG_DIR = hot_dir
    archiver.HOT_LOG_DIR = hot_dir
    archiver.ARCHIVE_LOG_DIR = archive_dir
    _reset_rate_limiter()

    enrichment_calls = 0
    duplicate_hits = 0
    line_latencies_ms: list[float] = []

    def mock_enrich_ip(ip: str) -> dict:
        nonlocal enrichment_calls
        enrichment_calls += 1
        last_octet = int(ip.rsplit(".", 1)[-1])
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
        # --- Part 1: Apples-to-Apples Pipeline Replay ---
        database.init_db()
        with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        tracemalloc.start()
        t_start = time.perf_counter()

        with patch.dict(
            main.ENRICHERS,
            {"ip": mock_enrich_ip, "hash": mock_enrich_hash, "domain": mock_enrich_domain},
        ), patch.object(database, "is_ioc_checked", side_effect=tracked_is_ioc_checked), redirect_stdout(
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

        sorted_latencies = sorted(line_latencies_ms)
        p95_idx = max(0, int(0.95 * (len(sorted_latencies) - 1)))
        p95_latency_ms = sorted_latencies[p95_idx]
        db_size_kb = os.path.getsize(tmp_db) / 1024.0
        log_file_size_kb = os.path.getsize(LOG_PATH) / 1024.0

        # --- Part 2.1: Step 2 (RFC 1918 & Non-Routable IP Filtering) ---
        rfc1918_filtered = 0
        for line in lines:
            for ip in log_parser.IP_PATTERN.findall(line):
                if not log_parser.is_public_routable_ip(ip):
                    rfc1918_filtered += 1

        # --- Part 2.2: Step 3 (Incremental Auto-Vacuum Savings) ---
        old_ts = (datetime.now(timezone.utc) - timedelta(days=15)).strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect(tmp_db) as conn:
            expired_rows = [
                ("ip", f"198.18.{i // 250}.{i % 250}", "US", 0, 0, "MONITOR", old_ts, None, 0)
                for i in range(500)
            ]
            conn.executemany(
                "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                expired_rows,
            )
            conn.commit()

        db_size_before_vacuum_kb = os.path.getsize(tmp_db) / 1024.0
        with redirect_stdout(io.StringIO()):
            pruned_rows = database.prune_expired_records(days=7)
        db_size_after_vacuum_kb = os.path.getsize(tmp_db) / 1024.0
        reclaimed_kb = max(0.0, db_size_before_vacuum_kb - db_size_after_vacuum_kb)

        # --- Part 2.3: Step 4 (Burst Alert Logging / Legacy Rate Limiter) ---
        _reset_rate_limiter()
        allowed_calls = 0
        if hasattr(responder, "TELEGRAM_BOT_TOKEN") and hasattr(responder, "TELEGRAM_CHAT_ID"):
            def mock_post(url, json=None, timeout=10):
                nonlocal allowed_calls
                allowed_calls += 1
                return MagicMock(status_code=200)

            with patch.object(responder, "TELEGRAM_BOT_TOKEN", "mock-token"), patch.object(
                responder, "TELEGRAM_CHAT_ID", "12345"
            ), patch.object(responder.time, "monotonic", return_value=2000.0), patch.object(
                responder.requests, "post", side_effect=mock_post
            ), redirect_stdout(
                io.StringIO()
            ):
                for i in range(50):
                    responder.send_alert(
                        {
                            "ioc_type": "ip",
                            "indicator": f"185.220.99.{i + 1}",
                            "country": "DE",
                            "abuse_score": 95,
                            "vt_malicious": 10,
                        },
                        "BLOCKED (DRY-RUN)",
                    )
            burst_attempted = 50
            burst_allowed = allowed_calls
            burst_throttled = getattr(responder, "_suppressed_count", 0)
        else:
            burst_attempted = 50
            burst_allowed = 0
            burst_throttled = 0

        # --- Part 2.4: Steps 5 & 6 (Stream Splitting + Zstd Compression + Manifest) ---
        hot_files = [os.path.join(hot_dir, fn) for fn in os.listdir(hot_dir) if fn.endswith(".jsonl")]
        uncompressed_bytes = sum(os.path.getsize(p) for p in hot_files)
        raw_concat_bytes = b""
        for p in sorted(hot_files):
            with open(p, "rb") as f:
                raw_concat_bytes += f.read()

        # Rename hot files to >7 days ago (2026-11-20 -> 2026-W47) so archiver compresses them
        for p in hot_files:
            base = os.path.basename(p)
            stream_prefix = base.split("_", 1)[0]
            os.replace(p, os.path.join(hot_dir, f"{stream_prefix}_2026-11-20.jsonl"))

        with redirect_stdout(io.StringIO()):
            archiver.compress_expired_hot_logs(
                hot_dir=hot_dir,
                archive_dir=archive_dir,
                hot_retention_days=7,
                today_utc=date(2026, 12, 4),
            )

        zst_files = [os.path.join(archive_dir, fn) for fn in os.listdir(archive_dir) if fn.endswith(".zst")]
        zstd_bytes = sum(os.path.getsize(p) for p in zst_files)
        gzip_bytes = len(gzip.compress(raw_concat_bytes, compresslevel=6))

        manifest_path = os.path.join(archive_dir, "manifest_2026-W47.json")
        manifest_verified = False
        if os.path.exists(manifest_path):
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            checks = []
            for stream_name, meta in manifest.get("archives", {}).items():
                z_path = os.path.join(archive_dir, meta["filename"])
                checks.append(os.path.exists(z_path) and archiver._sha256_file(z_path) == meta["sha256"])
            manifest_verified = bool(checks) and all(checks) and manifest["counts"]["total_events"] == enrichment_calls

        uncompressed_kb = uncompressed_bytes / 1024.0
        zstd_kb = zstd_bytes / 1024.0
        gzip_kb = gzip_bytes / 1024.0
        compression_ratio = (uncompressed_bytes / zstd_bytes) if zstd_bytes > 0 else 0.0

    finally:
        database.DB_NAME = orig_db
        main.HOT_LOG_DIR = orig_hot_main
        archiver.HOT_LOG_DIR = orig_hot_arch
        archiver.ARCHIVE_LOG_DIR = orig_arch_dir
        _reset_rate_limiter()

    row = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stage": "optimized_step6",
        "total_lines": len(lines),
        "iocs_passed_to_enrichment": enrichment_calls,
        "duplicate_cache_hits": duplicate_hits,
        "total_runtime_ms": round(total_runtime_ms, 2),
        "p95_line_latency_ms": round(p95_latency_ms, 4),
        "peak_ram_mb": round(peak_bytes / (1024 * 1024), 4),
        "db_size_kb": round(db_size_kb, 2),
        "log_file_size_kb": round(log_file_size_kb, 2),
        "rfc1918_ips_filtered": rfc1918_filtered,
        "db_size_before_vacuum_kb": round(db_size_before_vacuum_kb, 2),
        "db_size_after_vacuum_kb": round(db_size_after_vacuum_kb, 2),
        "reclaimed_kb": round(reclaimed_kb, 2),
        "pruned_expired_rows": pruned_rows,
        "burst_alerts_attempted": burst_attempted,
        "burst_alerts_allowed": burst_allowed,
        "burst_alerts_throttled": burst_throttled,
        "uncompressed_split_logs_kb": round(uncompressed_kb, 2),
        "zstd_archive_kb": round(zstd_kb, 2),
        "gzip_archive_kb": round(gzip_kb, 2),
        "compression_ratio": round(compression_ratio, 2),
        "manifest_verified": manifest_verified,
    }

    with open(OPTIMIZED_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(row.keys()))
        writer.writeheader()
        writer.writerow(row)

    with open(BASELINE_CSV, "r", encoding="utf-8") as f:
        baseline = next(csv.DictReader(f))

    report_md = _build_comparison_markdown(baseline, row)
    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(report_md)

    print(report_md)
    return row


def _build_comparison_markdown(base: dict, opt: dict) -> str:
    """Render Table 1 (Core Pipeline Comparison) and Table 2 (Step 2-6 Subsystem Metrics)."""
    core_rows = [
        ("Total Lines Processed", int(base["total_lines"]), opt["total_lines"], _pct_delta(float(base["total_lines"]), opt["total_lines"])),
        ("IOCs Passed to Enrichment", int(base["iocs_passed_to_enrichment"]), opt["iocs_passed_to_enrichment"], _pct_delta(float(base["iocs_passed_to_enrichment"]), opt["iocs_passed_to_enrichment"])),
        ("Duplicate Cache Hits", int(base["duplicate_cache_hits"]), opt["duplicate_cache_hits"], _pct_delta(float(base["duplicate_cache_hits"]), opt["duplicate_cache_hits"])),
        ("Total Runtime (ms)", float(base["total_runtime_ms"]), opt["total_runtime_ms"], _pct_delta(float(base["total_runtime_ms"]), opt["total_runtime_ms"])),
        ("P95 Line Latency (ms)", float(base["p95_line_latency_ms"]), opt["p95_line_latency_ms"], _pct_delta(float(base["p95_line_latency_ms"]), opt["p95_line_latency_ms"])),
        ("Peak RAM (MB)", float(base["peak_ram_mb"]), opt["peak_ram_mb"], _pct_delta(float(base["peak_ram_mb"]), opt["peak_ram_mb"])),
        ("SQLite DB Size (KB)", float(base["db_size_kb"]), opt["db_size_kb"], _pct_delta(float(base["db_size_kb"]), opt["db_size_kb"])),
        ("Input Log Size (KB)", float(base["log_file_size_kb"]), opt["log_file_size_kb"], _pct_delta(float(base["log_file_size_kb"]), opt["log_file_size_kb"])),
    ]

    t1 = [
        "# AegisTriage Checkpoint 1 vs. Checkpoint 2 Benchmark Report",
        "",
        "## Table 1: Core Pipeline Comparison (`baseline_step1` vs. `optimized_step6`)",
        "",
        "| Metric | Checkpoint 1 (`baseline_step1`) | Checkpoint 2 (`optimized_step6`) | Delta (%) |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for label, b_val, o_val, delta in core_rows:
        t1.append(f"| {label} | {b_val} | {o_val} | {delta} |")

    drop_pct = (opt["rfc1918_ips_filtered"] / opt["total_lines"]) * 100.0
    vacuum_pct = (opt["reclaimed_kb"] / opt["db_size_before_vacuum_kb"] * 100.0) if opt["db_size_before_vacuum_kb"] > 0 else 0.0
    throttle_pct = (opt["burst_alerts_throttled"] / opt["burst_alerts_attempted"] * 100.0) if opt["burst_alerts_attempted"] > 0 else 0.0
    zstd_savings_pct = ((opt["uncompressed_split_logs_kb"] - opt["zstd_archive_kb"]) / opt["uncompressed_split_logs_kb"] * 100.0) if opt["uncompressed_split_logs_kb"] > 0 else 0.0

    t2 = [
        "",
        "## Table 2: Step 2–6 Subsystem Efficiency Results",
        "",
        "| Subsystem (Step) | Measurement | Result |",
        "| :--- | :--- | :--- |",
        f"| Step 2: `parser.py` (RFC 1918 Filter) | Non-routable IPs dropped | **{opt['rfc1918_ips_filtered']}** / {opt['total_lines']} lines ({drop_pct:.1f}% noise filtered) |",
        f"| Step 3: `database.py` (Incremental Vacuum) | DB size before -> after pruning 500 rows | **{opt['db_size_before_vacuum_kb']} KB -> {opt['db_size_after_vacuum_kb']} KB** (reclaimed **{opt['reclaimed_kb']} KB**, {vacuum_pct:.1f}%) |",
        f"| Step 4: `responder.py` (Burst Rate Limiter) | 50 rapid alerts in 1s | **{opt['burst_alerts_allowed']} allowed**, **{opt['burst_alerts_throttled']} throttled** ({throttle_pct:.1f}% noise suppressed) |",
        f"| Steps 5–6: `main.py` + `archiver.py` (Stream Split & Zstd) | Uncompressed JSONL -> Zstd vs. Gzip | **{opt['uncompressed_split_logs_kb']} KB -> {opt['zstd_archive_kb']} KB** Zstd (**{opt['compression_ratio']}x**, {zstd_savings_pct:.1f}% saved) vs. {opt['gzip_archive_kb']} KB Gzip |",
        f"| Step 6: `archiver.py` (Tamper-Evident Manifest) | SHA-256 checksum & count verification | **`manifest_verified = {opt['manifest_verified']}`** |",
        "",
    ]

    return "\n".join(t1 + t2)


if __name__ == "__main__":
    run_checkpoint2()
