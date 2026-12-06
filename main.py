import argparse
from datetime import datetime, timezone
import json
import os
import time
import parser as log_parser  # Renamed to avoid clashing with argparse's 'parser' variable
from config import ARCHIVE_LOG_DIR, HOT_LOG_DIR, QUARANTINE_DIR
import archiver
import database
import enricher
import responder
import tailer

ENRICHERS = {
    "ip": enricher.enrich_ip,
    "hash": enricher.enrich_hash,
    "domain": enricher.enrich_domain,
}

CLEANUP_INTERVAL_SECONDS = 60
APPROVAL_POLL_INTERVAL_SECONDS = 4
MAINTENANCE_INTERVAL_SECONDS = 86400


def parse_arguments():
    """Parse command-line arguments for batch or real-time watch mode."""
    cli = argparse.ArgumentParser(description="Mini-SOAR & IOC Threat Triage Pipeline")
    cli.add_argument("-f", "--file", default="sample_alerts.json", help="Path to log file to analyze")
    cli.add_argument("--dry-run", action="store_true", help="Simulate firewall blocks without modifying OS rules")
    cli.add_argument(
        "-w",
        "--watch",
        action="store_true",
        help="Continuously watch and tail the log file in real time (24/7 mode)",
    )
    cli.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds when watching a log file",
    )
    cli.add_argument(
        "--ttl",
        type=int,
        default=24,
        help="Hours before an auto-blocked IP automatically expires and unblocks (default: 24)",
    )
    cli.add_argument(
        "--check-approvals",
        action="store_true",
        help="Poll Telegram for pending analyst button decisions once and exit",
    )
    cli.add_argument(
        "--run-maintenance",
        action="store_true",
        help="Compress expired hot logs, purge expired archives, prune SQLite, and exit",
    )
    return cli.parse_args()


def _extract_rule_description(raw_line: str) -> str:
    """Extract a human-readable rule/event description from a raw JSON or text log line."""
    try:
        obj = json.loads(raw_line)
    except (ValueError, TypeError):
        return "Manual / Generic Log"

    if not isinstance(obj, dict):
        return "Manual / Generic Log"

    rule_val = obj.get("rule")
    if isinstance(rule_val, dict):
        desc = rule_val.get("description") or rule_val.get("id")
        if desc:
            return str(desc).strip()
    elif isinstance(rule_val, str) and rule_val.strip():
        return rule_val.strip()

    for key in ("description", "event", "message"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    return "Manual / Generic Log"


def write_hot_stream_log(record: dict) -> str:
    """Append a structured JSONL triage event to the daily normal or malicious hot stream."""
    now_utc = datetime.now(timezone.utc)
    date_str = now_utc.strftime("%Y-%m-%d")
    verdict = str(record.get("verdict", "")).upper()

    if verdict.startswith("MONITOR") or verdict.startswith("IGNORED"):
        filename = f"normal_{date_str}.jsonl"
    else:
        filename = f"malicious_{date_str}.jsonl"

    os.makedirs(HOT_LOG_DIR, exist_ok=True)
    filepath = os.path.join(HOT_LOG_DIR, filename)
    entry = {
        "timestamp": record.get("timestamp") or now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "indicator": record.get("indicator", ""),
        "type": record.get("type", ""),
        "verdict": record.get("verdict", ""),
        "country": record.get("country", "N/A"),
        "abuse_score": record.get("abuse_score", 0),
        "vt_malicious": record.get("vt_malicious", 0),
        "rule": record.get("rule", "mini-soar-triage"),
    }
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return filepath


def cleanup_expired_blocks(dry_run: bool) -> None:
    """Release any expired IP or domain blocks and update SQLite."""
    expired_items = database.get_expired_containments()
    for ioc_type, indicator in expired_items:
        print(f"[TTL] Block expired for {ioc_type.upper()} {indicator}. Releasing containment...")
        if responder.release_ioc(ioc_type, indicator, dry_run=dry_run):
            database.mark_ioc_unblocked(ioc_type, indicator)
            responder.send_unblock_alert(indicator, dry_run=dry_run)


def process_ioc(
    ioc_type: str,
    indicator: str,
    dry_run: bool,
    ttl_hours: int = 24,
    rule: str = "Manual / Generic Log",
    metadata: dict | None = None,
) -> None:
    """Deduplicate, enrich, evaluate risk, respond, and persist a single IOC."""
    if database.is_ioc_checked(ioc_type, indicator):
        print(f"[SKIP] {ioc_type.upper()} {indicator} already analyzed in database.")
        return

    print(f"[INFO] Investigating new {ioc_type.upper()}: {indicator}...")
    report = ENRICHERS[ioc_type](indicator)
    abuse_score = report["abuse_score"]
    vt_malicious = report["vt_malicious"]
    country = report.get("country", "N/A")
    rule_text = report.get("rule") or rule
    meta = metadata or {}

    if abuse_score >= 75 or vt_malicious >= 3:
        success = responder.contain_ioc(
            ioc_type,
            indicator,
            ttl_seconds=ttl_hours * 3600,
            dry_run=dry_run,
            file_path=meta.get("file_path"),
            source_ip=meta.get("source_ip"),
            source_domain=meta.get("source_domain"),
        )
        if ioc_type in ("ip", "domain"):
            if dry_run and success:
                action = "BLOCKED (DRY-RUN)"
            elif success:
                action = "BLOCKED"
            else:
                action = "BLOCK_FAILED"
        else:
            action = "BLOCKED (QUARANTINED)" if success else "CRITICAL / MALICIOUS (EDR_QUARANTINE)"
        database.save_incident(
            ioc_type,
            indicator,
            abuse_score,
            vt_malicious,
            action,
            ttl_hours=ttl_hours,
            country=country,
            rule=rule_text,
        )
        responder.send_alert(report, action)
    elif (45 <= abuse_score < 75) or (1 <= vt_malicious < 3):
        action = "PENDING_APPROVAL"
        print(
            f"[HITL] Medium-risk {ioc_type.upper()} {indicator} "
            f"(AbuseIPDB: {abuse_score}%, VT: {vt_malicious}) -> {action}"
        )
        database.save_incident(
            ioc_type,
            indicator,
            abuse_score,
            vt_malicious,
            action,
            ttl_hours=ttl_hours,
            country=country,
            rule=rule_text,
        )
        responder.send_approval_request(ioc_type, indicator, abuse_score, vt_malicious)
    else:
        action = "MONITOR"
        print(
            f"[CLEAN/LOW] {ioc_type.upper()} {indicator} scored "
            f"{abuse_score}% AbuseIPDB, {vt_malicious} VT -> {action}"
        )
        database.save_incident(
            ioc_type,
            indicator,
            abuse_score,
            vt_malicious,
            action,
            ttl_hours=ttl_hours,
            country=country,
            rule=rule_text,
        )

    write_hot_stream_log({
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "indicator": indicator,
        "type": ioc_type,
        "verdict": action,
        "country": country,
        "abuse_score": abuse_score,
        "vt_malicious": vt_malicious,
        "rule": rule_text,
    })


def _triage_extracted_iocs(
    iocs: dict[str, list[str]],
    dry_run: bool,
    ttl_hours: int = 24,
    rule: str = "Manual / Generic Log",
    metadata: dict | None = None,
) -> None:
    """Dispatch all extracted IPs, SHA-256 hashes, and domains to `process_ioc`."""
    for ioc_type, key in (("ip", "ips"), ("hash", "hashes"), ("domain", "domains")):
        for indicator in iocs.get(key, []):
            process_ioc(ioc_type, indicator, dry_run=dry_run, ttl_hours=ttl_hours, rule=rule, metadata=metadata)


def watch_pipeline(filepath: str, dry_run: bool, interval: float, ttl_hours: int = 24) -> None:
    """Continuously tail a log file, triage new IOCs, poll HITL approvals, and run maintenance."""
    print(f"[WATCH] Monitoring '{filepath}' every {interval}s (Press Ctrl+C to stop)...")
    last_cleanup = time.time()
    last_approval_poll = time.time()
    last_maintenance_ts = time.monotonic()
    database.set_engine_heartbeat()

    try:
        archiver.run_maintenance_cycle()
    except Exception as e:
        print(f"[WARNING] Startup maintenance cycle failed: {e}")

    try:
        for line in tailer.tail_log_file(filepath, interval=interval, yield_idle=True):
            if line is not None:
                iocs = log_parser.extract_iocs_from_text(line)
                rule_desc = _extract_rule_description(line)
                metadata = log_parser.extract_event_metadata(line)
                _triage_extracted_iocs(
                    iocs, dry_run=dry_run, ttl_hours=ttl_hours, rule=rule_desc, metadata=metadata
                )

            now = time.time()
            if now - last_approval_poll >= APPROVAL_POLL_INTERVAL_SECONDS:
                database.set_engine_heartbeat()
                responder.poll_telegram_approvals(dry_run=dry_run, ttl_hours=ttl_hours)
                responder.flush_rate_limit_summary()
                last_approval_poll = now

            if now - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
                cleanup_expired_blocks(dry_run=dry_run)
                last_cleanup = now

            if time.monotonic() - last_maintenance_ts >= MAINTENANCE_INTERVAL_SECONDS:
                try:
                    archiver.run_maintenance_cycle()
                except Exception as e:
                    print(f"[WARNING] Scheduled maintenance cycle failed: {e}")
                last_maintenance_ts = time.monotonic()
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Real-time log monitoring stopped cleanly. Goodbye!")
    finally:
        database.clear_engine_heartbeat()
        responder.flush_rate_limit_summary(force=True)


def run_pipeline():
    """Run the Mini-SOAR pipeline in maintenance, approval-check, watch, or batch mode."""
    args = parse_arguments()
    os.makedirs(HOT_LOG_DIR, exist_ok=True)
    os.makedirs(ARCHIVE_LOG_DIR, exist_ok=True)
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    database.init_db()

    if args.run_maintenance:
        summary = archiver.run_maintenance_cycle()
        print("Maintenance summary:", summary)
        return

    cleanup_expired_blocks(dry_run=args.dry_run)

    if args.check_approvals:
        responder.poll_telegram_approvals(dry_run=args.dry_run, ttl_hours=args.ttl)
        return

    if args.watch:
        watch_pipeline(args.file, dry_run=args.dry_run, interval=args.interval, ttl_hours=args.ttl)
        return

    responder.poll_telegram_approvals(dry_run=args.dry_run, ttl_hours=args.ttl)
    try:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"[ERROR] Log file '{args.file}' not found.")
        return

    for line in lines:
        iocs = log_parser.extract_iocs_from_text(line)
        rule_desc = _extract_rule_description(line)
        metadata = log_parser.extract_event_metadata(line)
        _triage_extracted_iocs(
            iocs, dry_run=args.dry_run, ttl_hours=args.ttl, rule=rule_desc, metadata=metadata
        )

    responder.poll_telegram_approvals(dry_run=args.dry_run, ttl_hours=args.ttl)
    responder.flush_rate_limit_summary(force=True)


if __name__ == "__main__":
    run_pipeline()
