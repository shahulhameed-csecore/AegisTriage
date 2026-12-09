import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import parser as log_parser  # Renamed to avoid clashing with argparse's 'parser' variable
import config
from config import ARCHIVE_LOG_DIR, HOT_LOG_DIR, QUARANTINE_DIR
import allowlist
import archiver
import behavior
import database
import enricher
import responder
import source_manager
import tailer
import threat_feeds
import webhook_receiver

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
    cli = argparse.ArgumentParser(description="AegisTriage — Automated Threat Triage & Containment Engine")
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
    cli.add_argument(
        "--sync-feeds",
        action="store_true",
        help="Download/refresh local offline threat feeds and exit",
    )
    return cli.parse_args()


def _extract_rule_description(raw_line: str) -> str:
    """Extract a human-readable rule/event description from a raw JSON or text log line."""
    try:
        obj = json.loads(raw_line.lstrip("\ufeff"))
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

    for key in ("search_name", "description", "event", "message", "_ingest_source"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    return "Manual / Generic Log"


def _build_behavior_event(raw_line: str, metadata: dict) -> dict:
    """Build a normalized event dictionary for `behavior.behavior_engine.evaluate()`."""
    event: dict = {
        "source_ip": metadata.get("source_ip"),
        "file_path": metadata.get("file_path"),
    }
    try:
        obj = json.loads(raw_line.lstrip("\ufeff"))
    except (ValueError, TypeError):
        obj = None

    if isinstance(obj, dict):
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        result = obj.get("result") if isinstance(obj.get("result"), dict) else {}
        agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
        event["rule"] = obj.get("rule")
        event["syscheck"] = obj.get("syscheck")
        event["dst_port"] = (
            data.get("dstport")
            or data.get("dst_port")
            or result.get("dest_port")
            or obj.get("dst_port")
            or obj.get("dest_port")
        )
        event["host"] = agent.get("name") or result.get("host") or obj.get("host") or "local-host"
        if obj.get("event_type"):
            event["event_type"] = obj["event_type"]
    return event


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
        "rule": record.get("rule", "aegistriage-triage"),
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
    behavior_hit: dict | None = None,
) -> None:
    """Deduplicate, allowlist-check, enrich, evaluate risk, respond, and persist a single IOC."""
    is_protected, allow_reason = allowlist.is_allowlisted(indicator, ioc_type=ioc_type)
    if is_protected:
        print(f"[ALLOWLIST] Skipping {ioc_type.upper()} {indicator}: {allow_reason}")
        if not database.is_ioc_checked(ioc_type, indicator):
            action = "IGNORED (ALLOWLIST)"
            database.save_incident(
                ioc_type,
                indicator,
                0,
                0,
                action,
                ttl_hours=ttl_hours,
                country="LOCAL",
                rule=f"{allow_reason} | {rule}",
            )
            write_hot_stream_log({
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "indicator": indicator,
                "type": ioc_type,
                "verdict": action,
                "country": "LOCAL",
                "abuse_score": 0,
                "vt_malicious": 0,
                "rule": f"{allow_reason} | {rule}",
            })
        return

    if database.is_ioc_checked(ioc_type, indicator):
        if not (behavior_hit and behavior_hit.get("indicator") == indicator):
            print(f"[SKIP] {ioc_type.upper()} {indicator} already analyzed in database.")
            return

    print(f"[INFO] Investigating new {ioc_type.upper()}: {indicator}...")
    report = ENRICHERS[ioc_type](indicator)
    abuse_score = report["abuse_score"]
    vt_malicious = report["vt_malicious"]
    country = report.get("country", "N/A")
    rule_text = report.get("rule") or rule
    meta = metadata or {}

    if behavior_hit and behavior_hit.get("triggered"):
        boost = int(behavior_hit.get("score_boost", 0))
        if boost > abuse_score:
            abuse_score = boost
            report["abuse_score"] = boost
        rule_text = f"{behavior_hit['rule_triggered']} | {rule_text}"
        report["rule"] = rule_text
        print(f"[BEHAVIOR] {behavior_hit['rule_triggered']} triggered for {indicator} (score boosted to {abuse_score}%).")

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
    behavior_hit: dict | None = None,
) -> None:
    """Dispatch all extracted IPs, SHA-256 hashes, and domains to `process_ioc`."""
    for ioc_type, key in (("ip", "ips"), ("hash", "hashes"), ("domain", "domains")):
        for indicator in iocs.get(key, []):
            process_ioc(
                ioc_type,
                indicator,
                dry_run=dry_run,
                ttl_hours=ttl_hours,
                rule=rule,
                metadata=metadata,
                behavior_hit=behavior_hit,
            )


def _process_log_line(raw_line: str, dry_run: bool, ttl_hours: int) -> None:
    """Parse IOCs, evaluate behavioral velocity, and triage a single log line."""
    if not raw_line or not raw_line.strip():
        return
    clean_line = raw_line.lstrip("\ufeff")
    iocs = log_parser.extract_iocs_from_text(clean_line)
    rule_desc = _extract_rule_description(clean_line)
    metadata = log_parser.extract_event_metadata(clean_line)
    behavior_hit = behavior.behavior_engine.evaluate(_build_behavior_event(clean_line, metadata))
    _triage_extracted_iocs(
        iocs,
        dry_run=dry_run,
        ttl_hours=ttl_hours,
        rule=rule_desc,
        metadata=metadata,
        behavior_hit=behavior_hit,
    )
    if behavior_hit and behavior_hit.get("ioc_type") == "host":
        host_ind = behavior_hit["indicator"]
        database.save_incident(
            "host",
            host_ind,
            behavior_hit["score_boost"],
            0,
            "CRITICAL / BEHAVIORAL",
            ttl_hours=ttl_hours,
            country="LOCAL",
            rule=f"{behavior_hit['rule_triggered']} | {rule_desc}",
        )
        responder.send_alert(
            {
                "ioc_type": "domain",
                "indicator": host_ind,
                "vt_malicious": behavior_hit["count"],
                "registrar": behavior_hit["rule_triggered"],
            },
            "CRITICAL / BEHAVIORAL",
        )


def _collect_watch_paths(cli_filepath: str | None) -> list[str]:
    """Combine enabled `log_sources.json` paths with optional CLI `--file`, deduplicated."""
    paths: list[str] = []
    seen: set[str] = set()

    for p in source_manager.get_enabled_file_paths():
        key = p.lower()
        if key not in seen:
            seen.add(key)
            paths.append(p)

    if cli_filepath:
        ok, resolved = source_manager.validate_log_path(cli_filepath)
        target = resolved if ok else str(Path(cli_filepath).resolve())
        if target.lower() not in seen:
            seen.add(target.lower())
            paths.append(target)

    return paths


def watch_pipeline(filepath: str, dry_run: bool, interval: float, ttl_hours: int = 24) -> None:
    """Continuously tail all enabled log sources, run webhook server, poll HITL, and maintain archives."""
    source_manager.ensure_sources_file()
    watch_paths = _collect_watch_paths(filepath)
    print(f"[WATCH] Monitoring {len(watch_paths)} source(s) every {interval}s (Press Ctrl+C to stop)...")
    for wp in watch_paths:
        print(f"  -> {wp}")

    webhook_server = None
    if getattr(config, "WEBHOOK_ENABLED", True):
        webhook_server = webhook_receiver.start_webhook_server()

    last_cleanup = time.time()
    last_approval_poll = time.time()
    last_source_reload = time.time()
    last_maintenance_ts = time.monotonic()
    offsets: dict[str, int] = {}
    for wp in watch_paths:
        offsets[wp] = os.path.getsize(wp) if os.path.exists(wp) else 0

    database.set_engine_heartbeat()

    try:
        archiver.run_maintenance_cycle()
    except Exception as e:
        print(f"[WARNING] Startup maintenance cycle failed: {e}")

    try:
        while True:
            now = time.time()
            if now - last_source_reload >= 5.0:
                watch_paths = _collect_watch_paths(filepath)
                for wp in watch_paths:
                    if wp not in offsets:
                        offsets[wp] = os.path.getsize(wp) if os.path.exists(wp) else 0
                last_source_reload = now

            for wp in watch_paths:
                if not os.path.exists(wp):
                    offsets[wp] = 0
                    continue
                try:
                    current_size = os.path.getsize(wp)
                except OSError:
                    continue

                last_pos = offsets.get(wp, 0)
                if current_size < last_pos:
                    print(f"[WATCH] Log rotation/truncation detected on '{wp}'. Resetting offset to 0...")
                    last_pos = 0

                if current_size > last_pos:
                    try:
                        with open(wp, "r", encoding="utf-8", errors="ignore") as fh:
                            fh.seek(last_pos)
                            new_lines = fh.readlines()
                            offsets[wp] = fh.tell()
                    except (FileNotFoundError, PermissionError, OSError):
                        continue

                    if new_lines:
                        for line in new_lines:
                            _process_log_line(line, dry_run=dry_run, ttl_hours=ttl_hours)
                        source_manager.update_last_seen(wp)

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

            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Real-time log monitoring stopped cleanly. Goodbye!")
    finally:
        if webhook_server is not None:
            webhook_server.shutdown()
            webhook_server.server_close()
        database.clear_engine_heartbeat()
        responder.flush_rate_limit_summary(force=True)


def run_pipeline():
    """Run AegisTriage in feed-sync, maintenance, approval-check, watch, or batch mode."""
    args = parse_arguments()
    os.makedirs(HOT_LOG_DIR, exist_ok=True)
    os.makedirs(ARCHIVE_LOG_DIR, exist_ok=True)
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    threat_feeds.ensure_starter_feed()
    database.init_db()

    if args.sync_feeds:
        sync_res = threat_feeds.sync_threat_feeds(dry_run=args.dry_run)
        print("Threat feed sync summary:", sync_res)
        return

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
        _process_log_line(line, dry_run=args.dry_run, ttl_hours=args.ttl)

    responder.poll_telegram_approvals(dry_run=args.dry_run, ttl_hours=args.ttl)
    responder.flush_rate_limit_summary(force=True)


if __name__ == "__main__":
    run_pipeline()
