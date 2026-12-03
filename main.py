import argparse
import time
import parser as log_parser  # Renamed to avoid clashing with argparse's 'parser' variable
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
    return cli.parse_args()


def cleanup_expired_blocks(dry_run: bool) -> None:
    """Unblock any IPs whose firewall block TTL has expired and update SQLite."""
    expired_ips = database.get_expired_blocks()
    for ip in expired_ips:
        print(f"[TTL] Block expired for {ip}. Removing firewall rule...")
        if responder.unblock_ip(ip, dry_run=dry_run):
            database.mark_ip_unblocked(ip)
            responder.send_unblock_alert(ip, dry_run=dry_run)


def process_ioc(ioc_type: str, indicator: str, dry_run: bool, ttl_hours: int = 24) -> None:
    """Deduplicate, enrich, evaluate risk, respond, and persist a single IOC."""
    if database.is_ioc_checked(ioc_type, indicator):
        print(f"[SKIP] {ioc_type.upper()} {indicator} already analyzed in database.")
        return

    print(f"[INFO] Investigating new {ioc_type.upper()}: {indicator}...")
    report = ENRICHERS[ioc_type](indicator)
    abuse_score = report["abuse_score"]
    vt_malicious = report["vt_malicious"]

    if abuse_score >= 75 or vt_malicious >= 3:
        if ioc_type == "ip":
            success = responder.block_ip(indicator, dry_run=dry_run)
            if dry_run:
                action = "BLOCKED (DRY-RUN)"
            elif success:
                action = "BLOCKED"
            else:
                action = "BLOCK_FAILED"
        else:
            action = responder.flag_non_ip_containment(ioc_type, indicator, dry_run=dry_run)
        responder.send_alert(report, action)
    elif (45 <= abuse_score < 75) or (1 <= vt_malicious < 3):
        action = "PENDING_APPROVAL"
        print(
            f"[HITL] Medium-risk {ioc_type.upper()} {indicator} "
            f"(AbuseIPDB: {abuse_score}%, VT: {vt_malicious}) -> {action}"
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
        country=report.get("country", "N/A"),
    )


def _triage_extracted_iocs(iocs: dict[str, list[str]], dry_run: bool, ttl_hours: int = 24) -> None:
    """Dispatch all extracted IPs, SHA-256 hashes, and domains to `process_ioc`."""
    for ioc_type, key in (("ip", "ips"), ("hash", "hashes"), ("domain", "domains")):
        for indicator in iocs.get(key, []):
            process_ioc(ioc_type, indicator, dry_run=dry_run, ttl_hours=ttl_hours)


def watch_pipeline(filepath: str, dry_run: bool, interval: float, ttl_hours: int = 24) -> None:
    """Continuously tail a log file, triage new IOCs, poll HITL approvals, and expire old IP blocks."""
    print(f"[WATCH] Monitoring '{filepath}' every {interval}s (Press Ctrl+C to stop)...")
    last_cleanup = time.time()
    last_approval_poll = time.time()
    try:
        for line in tailer.tail_log_file(filepath, interval=interval, yield_idle=True):
            if line is not None:
                iocs = log_parser.extract_iocs_from_text(line)
                _triage_extracted_iocs(iocs, dry_run=dry_run, ttl_hours=ttl_hours)

            now = time.time()
            if now - last_approval_poll >= APPROVAL_POLL_INTERVAL_SECONDS:
                responder.poll_telegram_approvals(dry_run=dry_run, ttl_hours=ttl_hours)
                last_approval_poll = now

            if now - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
                cleanup_expired_blocks(dry_run=dry_run)
                last_cleanup = now
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Real-time log monitoring stopped cleanly. Goodbye!")


def run_pipeline():
    """Run the Mini-SOAR pipeline in approval-check, watch, or one-shot batch mode."""
    args = parse_arguments()
    database.init_db()
    cleanup_expired_blocks(dry_run=args.dry_run)

    if args.check_approvals:
        responder.poll_telegram_approvals(dry_run=args.dry_run, ttl_hours=args.ttl)
        return

    if args.watch:
        watch_pipeline(args.file, dry_run=args.dry_run, interval=args.interval, ttl_hours=args.ttl)
        return

    iocs = log_parser.parse_log_file_iocs(args.file)
    _triage_extracted_iocs(iocs, dry_run=args.dry_run, ttl_hours=args.ttl)


if __name__ == "__main__":
    run_pipeline()
