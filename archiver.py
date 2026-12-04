from collections import Counter
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import os
import re
import zstandard as zstd

from config import (
    ARCHIVE_LOG_DIR,
    HOT_LOG_DIR,
    HOT_RETENTION_DAYS,
    MALICIOUS_ARCHIVE_DAYS,
    NORMAL_ARCHIVE_DAYS,
)
import database

HOT_FILE_PATTERN = re.compile(r"^(normal|malicious)_(\d{4}-\d{2}-\d{2})\.jsonl$")
ARCHIVE_FILE_PATTERN = re.compile(r"^(normal|malicious)_(\d{4})-W(\d{2})\.jsonl\.zst$")
MANIFEST_FILE_PATTERN = re.compile(r"^manifest_(\d{4}-W\d{2})\.json$")

IOC_TYPE_LABELS = {
    "ip": "IP",
    "hash": "Hash",
    "domain": "Domain",
}


def _sha256_file(filepath: str) -> str:
    """Compute the hex SHA-256 checksum of a file in 64 KB chunks."""
    digest = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_zst_lines(zst_path: str):
    """Yield UTF-8 lines from an existing `.jsonl.zst` archive."""
    dctx = zstd.ZstdDecompressor()
    with open(zst_path, "rb") as compressed:
        with dctx.stream_reader(compressed) as reader:
            buffer = b""
            while chunk := reader.read(65536):
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    decoded = line.decode("utf-8", errors="ignore").strip()
                    if decoded:
                        yield decoded
            if buffer.strip():
                yield buffer.decode("utf-8", errors="ignore").strip()


def _tally_line(
    raw_line: str,
    ioc_counts: Counter,
    rule_counts: Counter,
    dates_seen: list[str],
) -> int:
    """Parse one JSONL line to update IOC type, rule, and date-range counters."""
    try:
        record = json.loads(raw_line)
    except json.JSONDecodeError:
        return 1

    raw_type = str(record.get("type", "")).lower()
    if raw_type in IOC_TYPE_LABELS:
        ioc_counts[IOC_TYPE_LABELS[raw_type]] += 1

    rule = str(record.get("rule") or "unknown")
    rule_counts[rule] += 1

    ts = str(record.get("timestamp", ""))
    if len(ts) >= 10 and ts[4] == "-" and ts[7] == "-":
        dates_seen.append(ts[:10])

    return 1


def _compress_stream_group(
    archive_dir: str,
    iso_week: str,
    stream: str,
    source_files: list[tuple[date, str]],
) -> dict:
    """Compress (or atomically merge) daily `.jsonl` files into a weekly `.jsonl.zst`."""
    filename = f"{stream}_{iso_week}.jsonl.zst"
    final_path = os.path.join(archive_dir, filename)
    temp_path = os.path.join(archive_dir, f".{filename}.tmp")

    ioc_counts: Counter = Counter()
    rule_counts: Counter = Counter()
    dates_seen: list[str] = [d.isoformat() for d, _ in source_files]
    event_count = 0

    cctx = zstd.ZstdCompressor(level=3)
    with open(temp_path, "wb") as out_f:
        with cctx.stream_writer(out_f, closefd=False) as writer:
            if os.path.exists(final_path):
                for existing_line in _iter_zst_lines(final_path):
                    event_count += _tally_line(existing_line, ioc_counts, rule_counts, dates_seen)
                    writer.write((existing_line + "\n").encode("utf-8"))

            for _, src_path in source_files:
                with open(src_path, "r", encoding="utf-8", errors="ignore") as src_f:
                    for raw_line in src_f:
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        event_count += _tally_line(stripped, ioc_counts, rule_counts, dates_seen)
                        writer.write((stripped + "\n").encode("utf-8"))

    os.replace(temp_path, final_path)

    return {
        "filename": filename,
        "path": final_path,
        "size_bytes": os.path.getsize(final_path),
        "sha256": _sha256_file(final_path),
        "event_count": event_count,
        "ioc_counts": ioc_counts,
        "rule_counts": rule_counts,
        "min_date": min(dates_seen) if dates_seen else None,
        "max_date": max(dates_seen) if dates_seen else None,
    }


def _write_week_manifest(
    archive_dir: str,
    iso_week: str,
    stream_results: dict[str, dict],
) -> str:
    """Create or update `manifest_YYYY-WXX.json` with counts, breakdowns, and SHA-256 hashes."""
    manifest_path = os.path.join(archive_dir, f"manifest_{iso_week}.json")
    existing: dict = {}
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                existing = json.load(f)
        except (OSError, json.JSONDecodeError):
            existing = {}

    archives = existing.get("archives", {})
    counts = existing.get("counts", {"normal_events": 0, "malicious_events": 0, "total_events": 0})
    ioc_totals = Counter(existing.get("breakdown_by_ioc_type", {"IP": 0, "Hash": 0, "Domain": 0}))
    rule_totals = Counter(existing.get("breakdown_by_rule", {}))

    date_candidates: list[str] = []
    old_range = existing.get("date_range", {})
    if old_range.get("start"):
        date_candidates.append(old_range["start"])
    if old_range.get("end"):
        date_candidates.append(old_range["end"])

    for stream, info in stream_results.items():
        archives[stream] = {
            "filename": info["filename"],
            "size_bytes": info["size_bytes"],
            "sha256": info["sha256"],
        }
        counts[f"{stream}_events"] = info["event_count"]
        ioc_totals.update(info["ioc_counts"])
        rule_totals.update(info["rule_counts"])
        if info["min_date"]:
            date_candidates.append(info["min_date"])
        if info["max_date"]:
            date_candidates.append(info["max_date"])

    counts["total_events"] = counts.get("normal_events", 0) + counts.get("malicious_events", 0)
    manifest = {
        "iso_week": iso_week,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "date_range": {
            "start": min(date_candidates) if date_candidates else None,
            "end": max(date_candidates) if date_candidates else None,
        },
        "counts": counts,
        "breakdown_by_ioc_type": {
            "IP": ioc_totals.get("IP", 0),
            "Hash": ioc_totals.get("Hash", 0),
            "Domain": ioc_totals.get("Domain", 0),
        },
        "breakdown_by_rule": dict(rule_totals.most_common(10)),
        "archives": archives,
    }

    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest_path


def compress_expired_hot_logs(
    hot_dir: str | None = None,
    archive_dir: str | None = None,
    hot_retention_days: int | None = None,
    today_utc: date | None = None,
) -> dict:
    """Compress daily `.jsonl` files older than `HOT_RETENTION_DAYS` into weekly `.zst` bundles."""
    src_dir = HOT_LOG_DIR if hot_dir is None else hot_dir
    dst_dir = ARCHIVE_LOG_DIR if archive_dir is None else archive_dir
    retention = HOT_RETENTION_DAYS if hot_retention_days is None else hot_retention_days
    today = datetime.now(timezone.utc).date() if today_utc is None else today_utc
    cutoff_date = today - timedelta(days=retention)

    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(dst_dir, exist_ok=True)

    grouped: dict[str, dict[str, list[tuple[date, str]]]] = {}
    for entry in os.listdir(src_dir):
        match = HOT_FILE_PATTERN.match(entry)
        if not match:
            continue
        stream, date_str = match.groups()
        try:
            file_date = date.fromisoformat(date_str)
        except ValueError:
            continue

        if file_date >= cutoff_date:
            continue

        iso_year, iso_week, _ = file_date.isocalendar()
        week_key = f"{iso_year}-W{iso_week:02d}"
        grouped.setdefault(week_key, {}).setdefault(stream, []).append(
            (file_date, os.path.join(src_dir, entry))
        )

    archives_written: list[str] = []
    manifests_updated: list[str] = []
    source_files_deleted = 0

    for week_key in sorted(grouped):
        stream_results: dict[str, dict] = {}
        for stream, files in grouped[week_key].items():
            files.sort(key=lambda item: item[0])
            result = _compress_stream_group(dst_dir, week_key, stream, files)
            stream_results[stream] = result
            archives_written.append(result["filename"])

            if os.path.exists(result["path"]) and os.path.getsize(result["path"]) > 0:
                for _, src_path in files:
                    os.remove(src_path)
                    source_files_deleted += 1

        manifest_path = _write_week_manifest(dst_dir, week_key, stream_results)
        manifests_updated.append(os.path.basename(manifest_path))

    return {
        "archives_written": archives_written,
        "manifests_updated": manifests_updated,
        "source_files_deleted": source_files_deleted,
    }


def purge_expired_archives(
    archive_dir: str | None = None,
    normal_days: int | None = None,
    malicious_days: int | None = None,
    today_utc: date | None = None,
) -> dict:
    """Purge expired `.zst` archives (90d normal / 180d malicious) and orphaned manifests."""
    dst_dir = ARCHIVE_LOG_DIR if archive_dir is None else archive_dir
    normal_limit = NORMAL_ARCHIVE_DAYS if normal_days is None else normal_days
    malicious_limit = MALICIOUS_ARCHIVE_DAYS if malicious_days is None else malicious_days
    today = datetime.now(timezone.utc).date() if today_utc is None else today_utc

    os.makedirs(dst_dir, exist_ok=True)
    purged_archives: list[str] = []
    purged_manifests: list[str] = []

    for entry in os.listdir(dst_dir):
        match = ARCHIVE_FILE_PATTERN.match(entry)
        if not match:
            continue
        stream, year_str, week_str = match.groups()
        week_end = date.fromisocalendar(int(year_str), int(week_str), 7)
        age_days = (today - week_end).days
        max_age = normal_limit if stream == "normal" else malicious_limit

        if age_days > max_age:
            os.remove(os.path.join(dst_dir, entry))
            purged_archives.append(entry)

    for entry in os.listdir(dst_dir):
        match = MANIFEST_FILE_PATTERN.match(entry)
        if not match:
            continue
        week_key = match.group(1)
        normal_exists = os.path.exists(os.path.join(dst_dir, f"normal_{week_key}.jsonl.zst"))
        malicious_exists = os.path.exists(os.path.join(dst_dir, f"malicious_{week_key}.jsonl.zst"))
        if not normal_exists and not malicious_exists:
            os.remove(os.path.join(dst_dir, entry))
            purged_manifests.append(entry)

    return {
        "purged_archives": purged_archives,
        "purged_manifests": purged_manifests,
    }


def run_maintenance_cycle(db_path: str | None = None) -> dict:
    """Run hot log compression, cold archive purging, and SQLite retention pruning."""
    orig_db = database.DB_NAME
    if db_path is not None:
        database.DB_NAME = db_path

    try:
        database.init_db()
        compress_result = compress_expired_hot_logs()
        purge_result = purge_expired_archives()
        pruned_rows = database.prune_expired_records(days=HOT_RETENTION_DAYS)
    finally:
        database.DB_NAME = orig_db

    summary = {
        "archived_files": compress_result["source_files_deleted"],
        "archives_written": compress_result["archives_written"],
        "manifests_updated": compress_result["manifests_updated"],
        "purged_archives": purge_result["purged_archives"],
        "purged_manifests": purge_result["purged_manifests"],
        "pruned_db_rows": pruned_rows,
    }
    print(
        f"[MAINTENANCE] Archived {summary['archived_files']} hot log(s) into "
        f"{len(summary['archives_written'])} .zst bundle(s), "
        f"purged {len(summary['purged_archives'])} expired archive(s), "
        f"pruned {summary['pruned_db_rows']} SQLite row(s)."
    )
    return summary
