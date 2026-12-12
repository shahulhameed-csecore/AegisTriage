from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import os
import sqlite3
import pandas as pd
import requests
import streamlit as st
import zstandard as zstd

import archiver
import config
from config import (
    ARCHIVE_LOG_DIR,
    DASHBOARD_ADMIN_PASS,
    DASHBOARD_ADMIN_USER,
    DASHBOARD_VIEWER_PASS,
    DASHBOARD_VIEWER_USER,
    HOT_LOG_DIR,
)
import database
import responder
import source_manager
import system_checks
import webhook_receiver

DB_PATH = "soar.db"

st.set_page_config(
    page_title="AegisTriage Threat Triage",
    layout="wide",
)


def _normalize_decision(action_taken: str) -> str:
    """Map raw database action strings to plain-English decision groups."""
    action = str(action_taken or "").strip().upper()
    if action.startswith("BLOCKED") or action.startswith("CRITICAL"):
        return "Blocked & Critical"
    if action == "PENDING_APPROVAL":
        return "Pending Approval"
    if action == "MONITOR":
        return "Monitored"
    if action.startswith("IGNORED") or action.startswith("UNBLOCKED"):
        return "Ignored"
    return "Other"


def _format_timestamp(ts: str | None) -> str:
    """Format an ISO or SQLite timestamp string as `YYYY-MM-DD HH:MM`, or `N/A`."""
    if ts is None or pd.isna(ts) or not str(ts).strip():
        return "N/A"
    parsed = pd.to_datetime(ts, errors="coerce", utc=True)
    if pd.isna(parsed):
        return str(ts).strip()[:16] or "N/A"
    return parsed.strftime("%Y-%m-%d %H:%M")


def _shorten_indicator(indicator: str) -> str:
    """Shorten long 64-char SHA-256 hashes or URLs for table display without losing uniqueness."""
    text = str(indicator or "").strip()
    if len(text) > 32:
        return f"{text[:12]}...{text[-6:]}"
    return text


def load_engine_status() -> tuple[bool, str]:
    """Return `(is_active, detail_text)` based on `bot_state.engine_heartbeat`."""
    if not os.path.exists(DB_PATH):
        return False, "No database found yet"

    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5.0) as conn:
            row = conn.execute(
                "SELECT value FROM bot_state WHERE key = 'engine_heartbeat'"
            ).fetchone()
    except sqlite3.Error:
        return False, "Heartbeat unavailable"

    if not row or not row[0]:
        return False, "Watcher not running"

    parsed = pd.to_datetime(row[0], errors="coerce", utc=True)
    if pd.isna(parsed):
        return False, "Watcher not running"

    age_seconds = (datetime.now(timezone.utc) - parsed.to_pydatetime()).total_seconds()
    if age_seconds <= 30:
        return True, f"Last heartbeat {int(max(0, age_seconds))}s ago"
    return False, f"Last seen {int(age_seconds)}s ago"


def load_incidents() -> pd.DataFrame:
    """Load all incidents from `soar.db` in read-only mode without locking writers."""
    if not os.path.exists(DB_PATH):
        return pd.DataFrame()

    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5.0) as conn:
            cols_df = pd.read_sql_query("PRAGMA table_info(incidents)", conn)
            if cols_df.empty:
                return pd.DataFrame()
            existing_cols = set(cols_df["name"].tolist())
            country_expr = "COALESCE(country, 'N/A') AS country" if "country" in existing_cols else "'N/A' AS country"
            rule_expr = (
                "COALESCE(NULLIF(TRIM(rule), ''), 'Manual / Generic Log') AS rule"
                if "rule" in existing_cols
                else "'Manual / Generic Log' AS rule"
            )
            actor_expr = (
                "COALESCE(NULLIF(TRIM(actor), ''), 'AUTO_ENGINE') AS actor"
                if "actor" in existing_cols
                else "'AUTO_ENGINE' AS actor"
            )
            expires_expr = "expires_at" if "expires_at" in existing_cols else "NULL AS expires_at"
            blocked_expr = "COALESCE(is_blocked, 0) AS is_blocked" if "is_blocked" in existing_cols else "0 AS is_blocked"
            query = f"""
                SELECT
                    ioc_type,
                    indicator,
                    {country_expr},
                    COALESCE(abuse_score, 0) AS abuse_score,
                    COALESCE(vt_malicious, 0) AS vt_malicious,
                    action_taken,
                    {rule_expr},
                    {actor_expr},
                    timestamp,
                    {expires_expr},
                    {blocked_expr}
                FROM incidents
                ORDER BY timestamp DESC
            """
            df = pd.read_sql_query(query, conn)
    except sqlite3.Error:
        return pd.DataFrame()

    if df.empty:
        return df

    df["type_label"] = df["ioc_type"].astype(str).str.strip().str.upper()
    df["country"] = df["country"].fillna("N/A").astype(str).str.strip()
    df["action_taken"] = df["action_taken"].fillna("UNKNOWN").astype(str).str.strip()
    df["rule"] = df["rule"].fillna("Manual / Generic Log").astype(str).str.strip()
    df["decision_group"] = df["action_taken"].apply(_normalize_decision)
    df["display_indicator"] = df["indicator"].apply(_shorten_indicator)
    df["formatted_time"] = df["timestamp"].apply(_format_timestamp)
    df["formatted_expires"] = df["expires_at"].apply(_format_timestamp)
    return df


def apply_filters(df: pd.DataFrame, ioc_filter: str, status_filter: str, search_query: str) -> pd.DataFrame:
    """Filter incidents by normalized indicator type, decision group, and free-text search."""
    filtered = df.copy()
    if ioc_filter and ioc_filter != "All":
        target_type = str(ioc_filter).strip().upper()
        filtered = filtered[filtered["type_label"] == target_type]
    if status_filter and status_filter != "All":
        filtered = filtered[filtered["decision_group"] == status_filter]
    if search_query and search_query.strip():
        q = search_query.strip().lower()
        mask = (
            filtered["indicator"].astype(str).str.lower().str.contains(q, na=False, regex=False)
            | filtered["country"].astype(str).str.lower().str.contains(q, na=False, regex=False)
            | filtered["action_taken"].astype(str).str.lower().str.contains(q, na=False, regex=False)
            | filtered["rule"].astype(str).str.lower().str.contains(q, na=False, regex=False)
        )
        filtered = filtered[mask]
    return filtered


def _handle_ui_approval(
    ioc_type: str,
    indicator: str,
    approve: bool,
    dry_run: bool,
    username: str = "admin",
    role: str = "admin",
) -> None:
    """Apply an analyst's Approve or Ignore click directly from the web dashboard."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    actor_tag = f"DASHBOARD:{username}"
    try:
        norm_type = ioc_type.strip().lower()
        if approve:
            if norm_type == "ip":
                success = responder.block_ip(indicator, dry_run=dry_run)
                if dry_run or success:
                    expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
                    database.update_incident_decision(
                        norm_type, indicator, "BLOCKED (ANALYST APPROVED)", is_blocked=1, expires_at=expires_at, actor=actor_tag
                    )
                    database.log_analyst_action(username, role, "APPROVE_BLOCK", indicator, f"dry_run={dry_run}")
                else:
                    database.update_incident_decision(
                        norm_type, indicator, "BLOCK_FAILED (ANALYST APPROVED)", is_blocked=0, expires_at=None, actor=actor_tag
                    )
                    database.log_analyst_action(username, role, "APPROVE_BLOCK_FAILED", indicator, f"dry_run={dry_run}")
            else:
                responder.contain_ioc(norm_type, indicator, dry_run=dry_run)
                if norm_type == "domain":
                    expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
                    database.update_incident_decision(
                        norm_type, indicator, "BLOCKED (ANALYST APPROVED)", is_blocked=1, expires_at=expires_at, actor=actor_tag
                    )
                else:
                    database.update_incident_decision(
                        norm_type, indicator, "CRITICAL (ANALYST APPROVED)", is_blocked=0, expires_at=None, actor=actor_tag
                    )
                database.log_analyst_action(username, role, "APPROVE_CONTAIN", indicator, f"type={norm_type}, dry_run={dry_run}")
        else:
            database.update_incident_decision(
                norm_type, indicator, "IGNORED (ANALYST)", is_blocked=0, expires_at=None, actor=actor_tag
            )
            database.log_analyst_action(username, role, "IGNORE", indicator, f"type={norm_type}")
    finally:
        database.DB_NAME = orig_db


def unblock_ip_from_ui(
    ip: str,
    dry_run: bool,
    username: str = "admin",
    role: str = "admin",
) -> bool:
    """Unblock an active blocked IP from the dashboard and mark it `UNBLOCKED (ANALYST)`."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    actor_tag = f"DASHBOARD:{username}"
    try:
        success = responder.unblock_ip(ip, dry_run=dry_run)
        if dry_run or success:
            database.update_incident_decision(
                "ip", ip, "UNBLOCKED (ANALYST)", is_blocked=0, expires_at=None, actor=actor_tag
            )
            database.log_analyst_action(username, role, "UNBLOCK_IP", ip, f"dry_run={dry_run}")
            return True
        return False
    finally:
        database.DB_NAME = orig_db


def _render_pending_queue(df: pd.DataFrame, dry_run: bool, is_admin: bool, username: str, role: str) -> None:
    """Show interactive one-click Approve/Ignore controls for PENDING_APPROVAL rows."""
    pending = df[df["action_taken"].str.upper() == "PENDING_APPROVAL"]
    if pending.empty:
        return

    tip = None if is_admin else "Admin role required"
    with st.expander(f"Pending Review Queue ({len(pending)} awaiting analyst decision)", expanded=True):
        for idx, row in pending.iterrows():
            c_info, c_approve, c_ignore = st.columns([5, 1.5, 1.2])
            with c_info:
                st.markdown(
                    f"**{row['type_label']}** `{row['indicator']}` — "
                    f"Rule: *{row['rule']}* | AbuseIPDB: **{int(row['abuse_score'])}%**, "
                    f"VT: **{int(row['vt_malicious'])}** ({row['formatted_time']} UTC)"
                )
            approve_label = "Approve & Block" if row["type_label"] == "IP" else "Confirm Threat"
            if c_approve.button(
                approve_label,
                key=f"approve_{idx}_{row['indicator']}",
                type="primary",
                disabled=not is_admin,
                help=tip,
            ):
                _handle_ui_approval(row["ioc_type"], row["indicator"], approve=True, dry_run=dry_run, username=username, role=role)
                st.rerun()
            if c_ignore.button(
                "Ignore",
                key=f"ignore_{idx}_{row['indicator']}",
                disabled=not is_admin,
                help=tip,
            ):
                _handle_ui_approval(row["ioc_type"], row["indicator"], approve=False, dry_run=dry_run, username=username, role=role)
                st.rerun()


def _render_override_expander(df: pd.DataFrame, dry_run: bool, is_admin: bool, username: str, role: str) -> None:
    """Render the Analyst Containment Override expander to reverse active IP blocks."""
    tip = None if is_admin else "Admin role required"
    blocked_ips = df[
        (df["type_label"] == "IP")
        & (
            (df["is_blocked"] == 1)
            | (
                df["action_taken"].str.upper().str.startswith("BLOCKED")
                & (~df["action_taken"].str.upper().str.contains("UNBLOCKED", na=False))
            )
        )
    ]
    with st.expander("Analyst Containment Override"):
        if blocked_ips.empty:
            st.info("No active blocked IP indicators available to unblock.")
            return

        options = blocked_ips["indicator"].tolist()
        c_sel, c_btn = st.columns([4, 1.5])
        selected_ip = c_sel.selectbox("Select blocked indicator to unblock", options=options, key="override_ip_select")
        if c_btn.button(
            "Unblock & Mark Safe",
            key="override_unblock_btn",
            type="secondary",
            disabled=not is_admin,
            help=tip,
        ):
            if unblock_ip_from_ui(selected_ip, dry_run=dry_run, username=username, role=role):
                st.success(f"Unblocked {selected_ip} and marked as UNBLOCKED (ANALYST).")
                st.rerun()
            else:
                st.error(f"Failed to remove OS firewall rule for {selected_ip}.")


def _compute_file_sha256(filepath: str) -> str:
    """Compute hex SHA-256 digest of a file in 64 KB chunks."""
    digest = hashlib.sha256()
    with open(filepath, "rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _find_manifest_sha256(archive_dir: str, archive_filename: str) -> str | None:
    """Look up expected SHA-256 for `archive_filename` in `manifest*.json` files."""
    if not os.path.exists(archive_dir):
        return None
    candidates = sorted(
        f for f in os.listdir(archive_dir)
        if (f == "manifest.json" or (f.startswith("manifest_") and f.endswith(".json")))
    )
    for mf in candidates:
        mf_path = os.path.join(archive_dir, mf)
        try:
            with open(mf_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        archives = data.get("archives", {})
        if isinstance(archives, dict):
            for entry in archives.values():
                if isinstance(entry, dict) and entry.get("filename") == archive_filename:
                    sha = entry.get("sha256")
                    return str(sha).strip().lower() if sha else None
    return None


def _stream_zst_preview(zst_path: str, max_rows: int) -> tuple[list[dict], int, int]:
    """Stream-decompress up to `max_rows` JSONL records read-only in memory."""
    records: list[dict] = []
    total_lines = 0
    uncompressed_bytes = 0
    dctx = zstd.ZstdDecompressor()

    with open(zst_path, "rb") as fh:
        with dctx.stream_reader(fh) as reader:
            text_stream = io.TextIOWrapper(reader, encoding="utf-8", errors="ignore")
            for raw_line in text_stream:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                total_lines += 1
                uncompressed_bytes += len(raw_line.encode("utf-8", errors="ignore"))
                if len(records) < max_rows:
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, dict):
                            records.append(parsed)
                        else:
                            records.append({"raw_line": stripped})
                    except json.JSONDecodeError:
                        records.append({"raw_line": stripped})

    return records, total_lines, uncompressed_bytes


def _decompress_zst_bytes(zst_path: str) -> bytes:
    """Stream-decompress a `.jsonl.zst` file to UTF-8 bytes in memory."""
    dctx = zstd.ZstdDecompressor()
    buf = io.BytesIO()
    with open(zst_path, "rb") as fh:
        with dctx.stream_reader(fh) as reader:
            while chunk := reader.read(65536):
                buf.write(chunk)
    return buf.getvalue()


def _log_audit_safe(username: str, role: str, action: str, indicator: str, details: str) -> None:
    """Record an analyst audit action against `DB_PATH` without mutating global `DB_NAME`."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        database.init_db()
        database.log_analyst_action(username, role, action, indicator, details)
    finally:
        database.DB_NAME = orig_db


def _render_cold_archive_inspector(is_admin: bool, username: str, role: str) -> None:
    """Render the icon-driven Cold Archive Inspector for `.jsonl.zst` bundles."""
    st.subheader("Cold Archive Inspector")

    zst_entries: list[tuple[str, float, int]] = []
    if os.path.exists(ARCHIVE_LOG_DIR):
        for fname in os.listdir(ARCHIVE_LOG_DIR):
            if fname.endswith(".jsonl.zst"):
                fpath = os.path.join(ARCHIVE_LOG_DIR, fname)
                if os.path.isfile(fpath):
                    zst_entries.append((fname, os.path.getmtime(fpath), os.path.getsize(fpath)))

    zst_entries.sort(key=lambda item: (item[1], item[0]), reverse=True)

    if not zst_entries:
        st.info(
            "No compressed `.jsonl.zst` archives exist yet in `logs/archive/`. "
            "Daily log rotation (after `HOT_RETENTION_DAYS`, default 7 days) or `main.py --run-maintenance` will create them."
        )
        return

    label_to_file = {
        f"{fname} ({round(size_b / 1024.0, 2)} KB)": fname
        for fname, _, size_b in zst_entries
    }
    c_sel, c_rows = st.columns([3, 1])
    selected_label = c_sel.selectbox(
        "Select compressed archive",
        options=list(label_to_file.keys()),
        key="archive_inspector_select",
    )
    max_rows = int(
        c_rows.number_input(
            "Max preview rows",
            min_value=10,
            max_value=500,
            value=100,
            step=50,
            key="archive_inspector_max_rows",
        )
    )
    selected_file = label_to_file[selected_label]

    inspect_clicked = st.button(
        "Inspect Compressed Archive",
        icon=":material/folder_zip:",
        type="primary",
        use_container_width=False,
        key="inspect_archive_btn",
    )
    if inspect_clicked:
        st.session_state["inspected_archive_file"] = selected_file
        if is_admin:
            _log_audit_safe(username, role, "INSPECT_ARCHIVE", selected_file, f"max_rows={max_rows}")

    active_file = st.session_state.get("inspected_archive_file")
    if not active_file or active_file != selected_file:
        return

    zst_path = os.path.join(ARCHIVE_LOG_DIR, active_file)
    if not os.path.exists(zst_path):
        st.warning(f"Archive `{active_file}` is no longer present on disk.")
        return

    live_sha256 = _compute_file_sha256(zst_path)
    expected_sha256 = _find_manifest_sha256(ARCHIVE_LOG_DIR, active_file)
    if expected_sha256 is not None:
        if hmac.compare_digest(live_sha256, expected_sha256):
            st.success("SHA-256 Integrity Verified — Archive Untampered", icon=":material/verified_user:")
        else:
            st.error("Integrity Warning — Hash Mismatch", icon=":material/gpp_bad:")
    else:
        st.info(f"No manifest checksum found for `{active_file}` (SHA-256: `{live_sha256[:16]}...`).")

    try:
        records, total_lines, uncompressed_bytes = _stream_zst_preview(zst_path, max_rows=max_rows)
    except (OSError, zstd.ZstdError) as e:
        st.error(f"Failed to stream-decompress `{active_file}`: {e}")
        return

    compressed_bytes = os.path.getsize(zst_path)
    compressed_kb = round(compressed_bytes / 1024.0, 2)
    uncompressed_kb = round(uncompressed_bytes / 1024.0, 2)
    savings_pct = (
        round((1.0 - (compressed_bytes / uncompressed_bytes)) * 100.0, 1)
        if uncompressed_bytes > 0
        else 0.0
    )

    s1, s2, s3 = st.columns(3)
    s1.metric("Compressed Size", f"{compressed_kb} KB")
    s2.metric("Uncompressed Stream Size", f"{uncompressed_kb} KB")
    s3.metric("Compression Savings", f"{savings_pct}%", delta=f"{len(records)}/{total_lines} rows shown")

    preview_query = st.text_input(
        "Filter decompressed logs",
        placeholder="Filter decompressed logs by IP, domain, or rule...",
        icon=":material/search:",
        key="archive_preview_search",
    )

    if not records:
        st.info("Archive is empty.")
    else:
        preview_df = pd.DataFrame(records)
        if preview_query and preview_query.strip():
            q = preview_query.strip().lower()
            row_text = preview_df.astype(str).agg(" ".join, axis=1).str.lower()
            preview_df = preview_df[row_text.str.contains(q, na=False, regex=False)]
        st.dataframe(preview_df, hide_index=True, use_container_width=True)

    admin_tip = None if is_admin else "Admin role required"
    decompressed_name = active_file[:-4] if active_file.endswith(".zst") else f"{active_file}.jsonl"
    decompressed_bytes = _decompress_zst_bytes(zst_path) if is_admin else b""
    with open(zst_path, "rb") as raw_fh:
        raw_zst_bytes = raw_fh.read() if is_admin else b""

    d1, d2 = st.columns(2)
    if d1.download_button(
        "Download Decompressed .jsonl",
        data=decompressed_bytes,
        file_name=decompressed_name,
        mime="application/x-ndjson",
        icon=":material/description:",
        disabled=not is_admin,
        help=admin_tip,
        key="download_decompressed_jsonl_btn",
    ):
        _log_audit_safe(username, role, "DOWNLOAD_ARCHIVE", active_file, f"format=jsonl, size={len(decompressed_bytes)}")

    if d2.download_button(
        "Download Raw .zst Archive",
        data=raw_zst_bytes,
        file_name=active_file,
        mime="application/zstd",
        icon=":material/download:",
        disabled=not is_admin,
        help=admin_tip,
        key="download_raw_zst_btn",
    ):
        _log_audit_safe(username, role, "DOWNLOAD_ARCHIVE", active_file, f"format=zst, size={len(raw_zst_bytes)}")


def _render_system_health_tab(is_admin: bool, username: str, role: str) -> None:
    """Display SQLite size, hot/archive counts, maintenance button, and Analyst Audit Trail."""
    st.subheader("Storage & retention status")
    db_kb = round(os.path.getsize(DB_PATH) / 1024.0, 2) if os.path.exists(DB_PATH) else 0.0

    hot_files = (
        [f for f in os.listdir(HOT_LOG_DIR) if f.endswith(".jsonl")]
        if os.path.exists(HOT_LOG_DIR)
        else []
    )
    archive_files = (
        [f for f in os.listdir(ARCHIVE_LOG_DIR) if f.endswith(".jsonl.zst")]
        if os.path.exists(ARCHIVE_LOG_DIR)
        else []
    )
    manifest_files = (
        sorted(f for f in os.listdir(ARCHIVE_LOG_DIR) if f.startswith("manifest_") and f.endswith(".json"))
        if os.path.exists(ARCHIVE_LOG_DIR)
        else []
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("SQLite DB Size", f"{db_kb} KB")
    m2.metric("Hot JSONL Files", len(hot_files))
    m3.metric("Compressed .zst Bundles", len(archive_files))
    m4.metric("Weekly Manifests", len(manifest_files))

    if st.button(
        "Run Maintenance Now",
        key="run_maint_btn",
        disabled=not is_admin,
        help=None if is_admin else "Admin role required",
    ):
        summary = archiver.run_maintenance_cycle(db_path=DB_PATH)
        orig_db = database.DB_NAME
        database.DB_NAME = DB_PATH
        try:
            database.log_analyst_action(username, role, "RUN_MAINTENANCE", "system", json.dumps(summary))
        finally:
            database.DB_NAME = orig_db
        st.success(f"Maintenance complete: {summary}")

    if manifest_files:
        st.markdown("**Latest Weekly Manifests (SHA-256 Verified)**")
        manifest_rows = []
        for mf in manifest_files[-5:]:
            try:
                with open(os.path.join(ARCHIVE_LOG_DIR, mf), "r", encoding="utf-8") as f:
                    data = json.load(f)
                manifest_rows.append({
                    "Manifest": mf,
                    "ISO Week": data.get("iso_week", "N/A"),
                    "Total Events": data.get("counts", {}).get("total_events", 0),
                    "Generated (UTC)": _format_timestamp(data.get("generated_at_utc")),
                })
            except (OSError, json.JSONDecodeError):
                continue
        if manifest_rows:
            st.dataframe(pd.DataFrame(manifest_rows), hide_index=True, width="stretch")
    else:
        st.info("No weekly .zst archives generated yet. Run `python main.py --run-maintenance` to archive logs older than 7 days.")

    st.divider()
    _render_cold_archive_inspector(is_admin=is_admin, username=username, role=role)

    st.divider()
    st.subheader("Analyst Audit Trail")
    audit_search = st.text_input("Filter audit log by user, action, or indicator", key="audit_search")
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        database.init_db()
        audit_rows = database.get_analyst_audit_logs(limit=100)
    except sqlite3.Error:
        audit_rows = []
    finally:
        database.DB_NAME = orig_db

    if not audit_rows:
        st.info("No analyst override actions recorded yet.")
    else:
        audit_df = pd.DataFrame(audit_rows)
        if audit_search.strip():
            q = audit_search.strip().lower()
            mask = (
                audit_df["analyst_user"].astype(str).str.lower().str.contains(q, na=False, regex=False)
                | audit_df["action"].astype(str).str.lower().str.contains(q, na=False, regex=False)
                | audit_df["indicator"].astype(str).str.lower().str.contains(q, na=False, regex=False)
            )
            audit_df = audit_df[mask]
        st.dataframe(audit_df, hide_index=True, width="stretch")


def _render_log_sources_tab(is_admin: bool, username: str, role: str) -> None:
    """Render the Light Mode Universal Log Sources & Webhook Integrations tab."""
    admin_tip = None if is_admin else "Admin role required"

    if webhook_receiver.is_non_localhost_host():
        st.warning(
            "Network Exposure Notice: Webhook listener is bound to a non-localhost interface over unencrypted HTTP "
            "(`X-Aegis-Token` is sent in cleartext). Place it behind an HTTPS reverse proxy (`deploy/Caddyfile` or "
            "`cloudflared`, see `docs/REMOTE_WEBHOOK_HTTPS.md`) before accepting traffic over a LAN or WAN.",
            icon=":material/warning:",
        )

    st.subheader("Instant Demo & Quick Test")
    demo_col1, demo_col2 = st.columns([3, 1.4])
    demo_col1.markdown(
        "Append a 5-event sample attack burst (malicious IP, C2 domain, SHA-256 hash, `8.8.8.8` VIP allowlist check, "
        "and `192.168.1.50` RFC1918 filter check) into `logs/sample_live.jsonl` to test live triage immediately."
    )
    if demo_col2.button(
        "Simulate Attack Burst",
        type="primary",
        icon=":material/bolt:",
        disabled=not is_admin,
        help=admin_tip,
        use_container_width=True,
        key="simulate_attack_burst_btn",
    ):
        demo_src = os.path.join(config.BASE_DIR, "sample_data", "demo_attack_burst.jsonl")
        demo_target = os.path.join(config.BASE_DIR, "logs", "sample_live.jsonl")
        if not os.path.exists(demo_src):
            st.error("Demo template `sample_data/demo_attack_burst.jsonl` not found.")
        else:
            os.makedirs(os.path.dirname(demo_target), exist_ok=True)
            with open(demo_src, "r", encoding="utf-8") as src_fh:
                burst_text = src_fh.read()
            with open(demo_target, "a", encoding="utf-8") as dst_fh:
                dst_fh.write(burst_text if burst_text.endswith("\n") else burst_text + "\n")
            source_manager.add_source("Demo Attack Feed", os.path.join("logs", "sample_live.jsonl"), source_type="file", enabled=True)
            _log_audit_safe(username, role, "SIMULATE_ATTACK_BURST", "logs/sample_live.jsonl", "appended 5 demo events")
            st.success("Appended 5 demo attack events to `logs/sample_live.jsonl`! Watch `Live Incident Feed` update.")

    with st.expander("Windows Event Log Shipper (PowerShell — No Wazuh/Splunk Needed)", icon=":material/terminal:"):
        st.markdown(
            "Windows stores `Security.evtx` and `Sysmon` logs in binary format. Run this built-in PowerShell shipper "
            "to stream failed logons (Event 4625) and Sysmon process/DNS events (Events 1 & 22) to AegisTriage:"
        )
        st.code(
            r"powershell -ExecutionPolicy Bypass -File .\scripts\windows_event_shipper.ps1 -LoopSeconds 10",
            language="powershell",
        )
        st.caption("Add `-DryRun` to preview extracted events without sending HTTP requests.")

    st.divider()
    st.subheader("Active Log Sources")
    sources = source_manager.load_sources()
    if not sources:
        st.info("No log sources registered yet.")
    else:
        for src in sources:
            src_id = src.get("id", "")
            c_info, c_status, c_toggle, c_del = st.columns([4.2, 1.3, 1.3, 1.0])
            status_badge = "🟢 Enabled" if src.get("enabled") else "⚪ Disabled"
            last_seen = src.get("last_seen") or "Never"
            note_suffix = f"  \n*{src['note']}*" if src.get("note") else ""
            c_info.markdown(
                f"**{src.get('name', 'Unnamed')}** (`{src.get('type', 'file')}`)  \n"
                f"`{src.get('path', '')}` • Last seen: *{last_seen}*{note_suffix}"
            )
            c_status.markdown(status_badge)
            toggle_label = "Disable" if src.get("enabled") else "Enable"
            if c_toggle.button(
                toggle_label,
                key=f"toggle_src_{src_id}",
                disabled=not is_admin,
                help=admin_tip,
                use_container_width=True,
            ):
                ok, msg = source_manager.toggle_source(src_id)
                if ok:
                    _log_audit_safe(username, role, "TOGGLE_LOG_SOURCE", src.get("path", src_id), msg)
                    st.rerun()
                else:
                    st.error(msg)

            is_protected = bool(src.get("protected", False))
            if c_del.button(
                "Remove",
                key=f"del_src_{src_id}",
                disabled=(not is_admin) or is_protected,
                help="Core built-in source cannot be deleted" if is_protected else admin_tip,
                use_container_width=True,
            ):
                ok, msg = source_manager.remove_source(src_id)
                if ok:
                    _log_audit_safe(username, role, "REMOVE_LOG_SOURCE", src.get("path", src_id), msg)
                    st.rerun()
                else:
                    st.error(msg)

    st.divider()
    st.subheader("Connect File Path or OS Preset")
    if not is_admin:
        st.info("Sign in as an **admin** user to add, preview, or modify log sources.")
    else:
        p1, p2, p3, p4 = st.columns(4)
        if p1.button("Windows Firewall", use_container_width=True, key="preset_btn_winfw"):
            st.session_state["new_src_name"] = "Windows Firewall Log"
            st.session_state["new_src_path"] = r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
        if p2.button("Linux auth.log", use_container_width=True, key="preset_btn_auth"):
            st.session_state["new_src_name"] = "Linux SSH Auth Log"
            st.session_state["new_src_path"] = "/var/log/auth.log"
        if p3.button("Nginx Access", use_container_width=True, key="preset_btn_nginx"):
            st.session_state["new_src_name"] = "Nginx Access Log"
            st.session_state["new_src_path"] = "/var/log/nginx/access.log"
        if p4.button("Suricata EVE", use_container_width=True, key="preset_btn_suricata"):
            st.session_state["new_src_name"] = "Suricata EVE JSON"
            st.session_state["new_src_path"] = "/var/log/suricata/eve.json"

        src_name = st.text_input("Source Name", key="new_src_name", placeholder="e.g. App Security Log")
        src_path = st.text_input("File Path (.log, .json, .jsonl, .txt, .csv)", key="new_src_path", placeholder=r"e.g. logs\custom_app.jsonl")

        b_test, b_add = st.columns(2)
        if b_test.button("Test & Preview Path", icon=":material/preview:", use_container_width=True, key="test_path_btn"):
            ok, msg, preview_lines = source_manager.test_file_path(src_path)
            if ok:
                st.success(msg)
                if preview_lines:
                    st.code("\n".join(preview_lines), language="text")
                else:
                    st.caption("No existing lines to preview yet.")
            else:
                st.error(msg)

        if b_add.button("Add Log Source", type="primary", icon=":material/add_circle:", use_container_width=True, key="add_src_btn"):
            ok, msg = source_manager.add_source(src_name, src_path, source_type="file")
            if ok:
                _log_audit_safe(username, role, "ADD_LOG_SOURCE", src_path, f"name={src_name}")
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)

    st.divider()
    st.subheader("Universal Webhook Connector (Splunk / Elastic / Custom Apps)")
    host_display = config.WEBHOOK_HOST
    port_display = config.WEBHOOK_PORT

    if not is_admin:
        st.info("Admin role required to view or rotate webhook authentication tokens.")
        return

    token = webhook_receiver.ensure_webhook_token()
    c_rev, c_rot = st.columns([2, 1])
    reveal_token = c_rev.toggle("Reveal Secret Token", value=False, key="reveal_webhook_token")
    if c_rot.button("Rotate Secret Token", icon=":material/autorenew:", use_container_width=True, key="rotate_webhook_btn"):
        token = webhook_receiver.rotate_webhook_token()
        _log_audit_safe(username, role, "ROTATE_WEBHOOK_TOKEN", "webhook_receiver", "rotated 32-char hex token")
        st.success("Webhook secret token rotated and saved to `.env`.")

    shown_token = token if reveal_token else f"{token[:4]}{'*' * 24}{token[-4:]}"
    splunk_url = f"http://{host_display}:{port_display}/webhook/{shown_token}"
    header_url = f"http://{host_display}:{port_display}/webhook"

    st.markdown("**1. Splunk / Headerless Webhook URL (Token in Path):**")
    st.code(splunk_url, language="text")
    st.markdown("**2. Standard Header-Authenticated Endpoint (`X-Aegis-Token`):**")
    st.code(f"POST {header_url}\nX-Aegis-Token: {shown_token}", language="text")

    with st.expander("Integration Examples (Splunk, cURL, Python)"):
        st.markdown("**Splunk Webhook Alert Action:** Paste the Token-in-Path URL above into Splunk's *Webhook URL* field.")
        st.code(
            f'curl -X POST "{header_url}" -H "Content-Type: application/json" '
            f'-H "X-Aegis-Token: {shown_token}" '
            f'-d \'{{"ip": "185.220.101.88", "description": "cURL Webhook Test"}}\'',
            language="bash",
        )
        st.code(
            "import requests\n"
            f'requests.post("{header_url}", headers={{"X-Aegis-Token": "{shown_token}"}}, '
            'json={"ip": "185.220.101.88", "rule": "Custom Python Alert"})',
            language="python",
        )

    if st.button("Send Test Webhook Event", type="primary", icon=":material/send:", key="send_test_webhook_btn"):
        target_host = "127.0.0.1" if host_display in ("0.0.0.0", "::") else host_display
        test_url = f"http://{target_host}:{port_display}/webhook/{token}"
        payload = {
            "search_name": "AegisTriage Splunk Test Alert",
            "result": {"src_ip": "185.220.101.88", "dest_port": "22"},
        }
        try:
            resp = requests.post(test_url, json=payload, timeout=5)
            st.success(f"Webhook responded HTTP {resp.status_code}: {resp.text}")
            _log_audit_safe(username, role, "TEST_WEBHOOK", "185.220.101.88", f"status={resp.status_code}")
        except requests.exceptions.RequestException as e:
            st.warning(
                f"Could not reach local webhook listener at `{test_url}` ({e}). "
                "Start `main.py --watch --dry-run` to activate the background webhook server."
            )


def _render_dashboard_body(
    ioc_filter: str,
    status_filter: str,
    search_query: str,
    dry_run_ui: bool,
    is_admin: bool,
    username: str,
    role: str,
) -> None:
    """Render KPI cards, pending review queue, and 4-tab interactive console."""
    df = load_incidents()
    filtered = apply_filters(df, ioc_filter, status_filter, search_query) if not df.empty else pd.DataFrame()

    # Top KPI Metric Cards
    total_iocs = len(filtered)
    blocked_critical = int((filtered["decision_group"] == "Blocked & Critical").sum()) if not filtered.empty else 0
    pending_review = int((filtered["decision_group"] == "Pending Approval").sum()) if not filtered.empty else 0
    monitored_ignored = int(filtered["decision_group"].isin(["Monitored", "Ignored"]).sum()) if not filtered.empty else 0

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Triaged", total_iocs, delta="Unique IOCs")
    k2.metric("Blocked & Critical", blocked_critical, delta="Contained threats")
    k3.metric("Pending Analyst Review", pending_review, delta="Awaiting decision")
    k4.metric("Monitored / Ignored", monitored_ignored, delta="Low-risk / cleared")

    if not filtered.empty:
        _render_pending_queue(filtered, dry_run=dry_run_ui, is_admin=is_admin, username=username, role=role)

    tab_feed, tab_analytics, tab_health, tab_sources = st.tabs([
        "Live Incident Feed",
        "Threat Analytics",
        "Archive & System Health",
        "Log Sources & Integrations",
    ])

    with tab_feed:
        if df.empty:
            st.info("No incidents recorded yet. Run `main.py --watch --dry-run` or connect a source in **Log Sources & Integrations**.")
        elif filtered.empty:
            st.info("No incidents match the current sidebar filters.")
        else:
            table_df = filtered[[
                "formatted_time",
                "type_label",
                "display_indicator",
                "rule",
                "country",
                "abuse_score",
                "vt_malicious",
                "action_taken",
                "formatted_expires",
            ]].rename(columns={
                "formatted_time": "Time (UTC)",
                "type_label": "Type",
                "display_indicator": "Indicator",
                "rule": "Rule",
                "country": "Country",
                "abuse_score": "Abuse",
                "vt_malicious": "VT",
                "action_taken": "Decision",
                "formatted_expires": "Expires (UTC)",
            })

            st.dataframe(
                table_df,
                hide_index=True,
                width="stretch",
                column_config={
                    "Time (UTC)": st.column_config.TextColumn("Time (UTC)", width="small"),
                    "Type": st.column_config.TextColumn("Type", width="small"),
                    "Indicator": st.column_config.TextColumn("Indicator", width="medium"),
                    "Rule": st.column_config.TextColumn("Rule", width="medium"),
                    "Country": st.column_config.TextColumn("Country", width="small"),
                    "Abuse": st.column_config.ProgressColumn(
                        "Abuse",
                        min_value=0,
                        max_value=100,
                        format="%d%%",
                        width="small",
                    ),
                    "VT": st.column_config.NumberColumn("VT", format="%d", width="small"),
                    "Decision": st.column_config.TextColumn("Decision", width="medium"),
                    "Expires (UTC)": st.column_config.TextColumn("Expires (UTC)", width="small"),
                },
            )

            export_df = filtered[[
                "formatted_time",
                "type_label",
                "indicator",
                "rule",
                "country",
                "abuse_score",
                "vt_malicious",
                "action_taken",
                "formatted_expires",
            ]].rename(columns={
                "formatted_time": "Time (UTC)",
                "type_label": "Type",
                "indicator": "Indicator",
                "rule": "Rule",
                "country": "Country",
                "abuse_score": "Abuse Score",
                "vt_malicious": "AV Detections",
                "action_taken": "Decision",
                "formatted_expires": "Expires (UTC)",
            })
            csv_bytes = export_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Export Filtered Incidents (CSV)",
                data=csv_bytes,
                file_name="aegistriage_incidents.csv",
                mime="text/csv",
            )

        _render_override_expander(df, dry_run=dry_run_ui, is_admin=is_admin, username=username, role=role)

    with tab_analytics:
        if filtered.empty:
            st.info("No incident data available for analytics charts yet.")
        else:
            col_left, col_right = st.columns(2)
            with col_left:
                st.subheader("Containment breakdown")
                outcomes = ["Blocked & Critical", "Pending Approval", "Monitored", "Ignored"]
                outcome_counts = (
                    filtered["decision_group"]
                    .value_counts()
                    .reindex(outcomes, fill_value=0)
                    .rename_axis("Decision")
                    .to_frame("Incidents")
                )
                st.bar_chart(
                    outcome_counts,
                    horizontal=True,
                    x_label="Incidents",
                    y_label="Decision",
                    width="stretch",
                )

            with col_right:
                st.subheader("Top attacker countries (flagged threats)")
                threat_countries = filtered[
                    (filtered["type_label"] == "IP")
                    & (filtered["decision_group"].isin(["Blocked & Critical", "Pending Approval"]))
                    & (~filtered["country"].isin(["N/A", "Unknown", "", "None"]))
                ]
                if threat_countries.empty:
                    st.info("No country metadata recorded for flagged IP threats yet.")
                else:
                    country_counts = (
                        threat_countries["country"]
                        .value_counts()
                        .head(10)
                        .rename_axis("Country")
                        .to_frame("Flagged Threats")
                    )
                    st.bar_chart(
                        country_counts,
                        horizontal=True,
                        x_label="Flagged Threats",
                        y_label="Country",
                        width="stretch",
                    )

    with tab_health:
        _render_system_health_tab(is_admin=is_admin, username=username, role=role)

    with tab_sources:
        _render_log_sources_tab(is_admin=is_admin, username=username, role=role)


def _ensure_users_db() -> None:
    """Ensure `soar.db` and its `users` table are initialized."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        database.init_db()
    finally:
        database.DB_NAME = orig_db


def _inject_login_css() -> None:
    """Inject scoped Light Mode SaaS CSS for the two-column login and setup screen."""
    st.markdown(
        """
        <style>
        #MainMenu, [data-testid="stAppDeployButton"], footer {
            display: none !important;
        }
        [data-testid="stAppViewContainer"], [data-testid="stHeader"] {
            background-color: #F8FAFC;
            color: #0F172A;
        }
        .aegis-brand-card {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 16px;
            padding: 2rem;
            box-shadow: 0 4px 20px rgba(15, 23, 42, 0.05);
            height: 100%;
        }
        .aegis-pill-blue {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            background: #EFF6FF;
            color: #1D4ED8;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            margin-bottom: 0.9rem;
        }
        .aegis-brand-title {
            font-size: 1.55rem;
            font-weight: 800;
            color: #0F172A;
            line-height: 1.25;
            margin: 0 0 1.25rem 0;
        }
        .aegis-value-item {
            display: flex;
            align-items: flex-start;
            gap: 0.65rem;
            margin-bottom: 0.9rem;
            color: #334155;
            font-size: 0.92rem;
            line-height: 1.45;
        }
        .aegis-value-icon {
            color: #2563EB;
            font-weight: 700;
            font-size: 1rem;
            line-height: 1.3;
        }
        .aegis-status-pill {
            display: inline-block;
            margin-top: 0.75rem;
            padding: 6px 12px;
            border-radius: 999px;
            background: #ECFDF5;
            color: #047857;
            font-size: 0.8rem;
            font-weight: 600;
        }
        [data-testid="stForm"] {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 16px;
            padding: 1.9rem 1.9rem 1.6rem 1.9rem;
            box-shadow: 0 4px 20px rgba(15, 23, 42, 0.05);
        }
        [data-testid="stWidgetLabel"] p, [data-testid="stForm"] label {
            color: #0F172A !important;
            font-weight: 600 !important;
        }
        .aegis-auth-title {
            font-size: 1.35rem;
            font-weight: 700;
            color: #0F172A;
            margin: 0 0 0.2rem 0;
        }
        .aegis-auth-sub {
            font-size: 0.88rem;
            color: #475569;
            margin: 0 0 1.1rem 0;
        }
        .aegis-pw-checklist {
            background: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            padding: 0.7rem 0.9rem;
            margin: 0.35rem 0 0.9rem 0;
            font-size: 0.82rem;
            color: #334155;
            line-height: 1.5;
        }
        [data-testid="stFormSubmitButton"] button {
            background-color: #2563EB !important;
            border: 1px solid #2563EB !important;
            color: #FFFFFF !important;
            font-weight: 600 !important;
            border-radius: 8px !important;
            transition: background-color 0.2s ease !important;
        }
        [data-testid="stFormSubmitButton"] button:hover {
            background-color: #1D4ED8 !important;
            border-color: #1D4ED8 !important;
        }
        .aegis-login-footer {
            text-align: center;
            font-size: 0.78rem;
            color: #64748B;
            margin-top: 0.85rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _inject_console_css() -> None:
    """Inject scoped Light Mode SaaS polish for the authenticated analyst console."""
    st.markdown(
        """
        <style>
        #MainMenu, [data-testid="stAppDeployButton"], footer {
            display: none !important;
        }
        [data-testid="stAppViewContainer"] {
            background-color: #F8FAFC;
            color: #0F172A;
        }
        .aegis-top-header {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 14px;
            padding: 1.15rem 1.5rem;
            margin-bottom: 1.1rem;
            box-shadow: 0 2px 12px rgba(15, 23, 42, 0.04);
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
        }
        .aegis-top-title {
            font-size: 1.5rem;
            font-weight: 800;
            color: #0F172A;
            margin: 0;
        }
        .aegis-top-sub {
            font-size: 0.88rem;
            color: #475569;
            margin: 0.15rem 0 0 0;
        }
        .aegis-role-admin {
            display: inline-block;
            padding: 5px 12px;
            border-radius: 999px;
            background: #DBEAFE;
            color: #1E40AF;
            font-size: 0.76rem;
            font-weight: 700;
            letter-spacing: 0.05em;
        }
        .aegis-role-viewer {
            display: inline-block;
            padding: 5px 12px;
            border-radius: 999px;
            background: #F1F5F9;
            color: #334155;
            font-size: 0.76rem;
            font-weight: 700;
            letter-spacing: 0.05em;
        }
        [data-testid="stMetric"] {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 12px;
            padding: 0.95rem 1.1rem;
            box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
        }
        [data-testid="stDataFrame"] {
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            overflow: hidden;
        }
        [data-baseweb="tab-list"] {
            gap: 0.5rem;
            border-bottom: 1px solid #E2E8F0;
        }
        [data-baseweb="tab"] {
            font-weight: 600;
            color: #64748B;
        }
        [data-baseweb="tab"][aria-selected="true"] {
            color: #2563EB;
            border-bottom-color: #2563EB;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_login_gate() -> None:
    """Render the Light Mode two-column enterprise First-Run Setup or Sign In screen."""
    _ensure_users_db()
    _inject_login_css()

    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        users_exist = database.has_any_users()
    finally:
        database.DB_NAME = orig_db

    st.markdown('<div style="height: 2.25rem;"></div>', unsafe_allow_html=True)
    _, left_col, right_col, _ = st.columns([0.5, 1.15, 1.15, 0.5], gap="large")

    with left_col:
        st.markdown(
            """
            <div class="aegis-brand-card">
                <div class="aegis-pill-blue">AEGISTRIAGE • ENTERPRISE SOAR</div>
                <div class="aegis-brand-title">Autonomous Threat Triage &amp; Containment</div>
                <div class="aegis-value-item">
                    <span class="aegis-value-icon">✓</span>
                    <span><strong>Real-Time Telemetry:</strong> Continuous SIEM &amp; endpoint log inspection</span>
                </div>
                <div class="aegis-value-item">
                    <span class="aegis-value-icon">✓</span>
                    <span><strong>Two-Layer Guardrails:</strong> Hard allowlist brake preventing false-positive lockouts</span>
                </div>
                <div class="aegis-value-item">
                    <span class="aegis-value-icon">✓</span>
                    <span><strong>Tamper-Evident Audit:</strong> PBKDF2-SHA256 authentication &amp; Zstd cold archives</span>
                </div>
                <div class="aegis-status-pill">● Local Security Engine Ready</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with right_col:
        if not users_exist:
            with st.form("first_run_setup_form"):
                st.markdown('<div class="aegis-auth-title">Create Administrator Account</div>', unsafe_allow_html=True)
                st.markdown(
                    '<div class="aegis-auth-sub">Set up your primary credentials to unlock the AegisTriage console.</div>',
                    unsafe_allow_html=True,
                )
                new_user = st.text_input("Admin Username", value="admin")
                new_pw = st.text_input("Create Password", type="password", placeholder="Minimum 10 characters")
                confirm_pw = st.text_input("Confirm Password", type="password", placeholder="Re-enter password")
                st.markdown(
                    """
                    <div class="aegis-pw-checklist">
                        <strong>Password Requirements:</strong><br/>
                        • At least 10 characters long<br/>
                        • Not a common default password (e.g., <code>admin123</code>, <code>password123</code>)<br/>
                        • Both password fields must match
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                submitted = st.form_submit_button("Create Admin & Open Console", type="primary", use_container_width=True)
                if submitted:
                    if new_pw != confirm_pw:
                        st.error("Both password fields must match.")
                    else:
                        orig_db = database.DB_NAME
                        database.DB_NAME = DB_PATH
                        try:
                            ok, msg = database.create_user(new_user.strip(), new_pw, role="admin", actor="FIRST_RUN_SETUP")
                        finally:
                            database.DB_NAME = orig_db
                        if ok:
                            st.success("Administrator account created. Launching console...")
                            st.session_state["authenticated"] = True
                            st.session_state["username"] = new_user.strip()
                            st.session_state["role"] = "admin"
                            st.rerun()
                        else:
                            st.error(msg)
        else:
            with st.form("login_form"):
                st.markdown('<div class="aegis-auth-title">Welcome Back</div>', unsafe_allow_html=True)
                st.markdown(
                    '<div class="aegis-auth-sub">Sign in to monitor live incidents and containment controls.</div>',
                    unsafe_allow_html=True,
                )
                username = st.text_input("Username", placeholder="Enter your username")
                password = st.text_input("Password", type="password", placeholder="Enter your password")
                submitted = st.form_submit_button("Sign In to Console", type="primary", use_container_width=True)
                if submitted:
                    orig_db = database.DB_NAME
                    database.DB_NAME = DB_PATH
                    try:
                        valid, role = database.verify_user_credentials(username.strip(), password)
                    finally:
                        database.DB_NAME = orig_db
                    if valid and role:
                        st.session_state["authenticated"] = True
                        st.session_state["username"] = username.strip()
                        st.session_state["role"] = role
                        st.rerun()
                    else:
                        st.error("Invalid username or password.")

        st.markdown(
            '<div class="aegis-login-footer">Protected by salted PBKDF2-HMAC-SHA256 local authentication.</div>',
            unsafe_allow_html=True,
        )


def _render_account_security_sidebar(username: str, is_admin: bool) -> None:
    """Render self-service password change and admin user management in the sidebar."""
    with st.expander("Account & Security", icon=":material/manage_accounts:"):
        st.markdown("**Change My Password**")
        with st.form("change_pw_form", clear_on_submit=True):
            cur_pw = st.text_input("Current Password", type="password", key="cur_pw_input")
            new_pw = st.text_input("New Password (10+ chars)", type="password", key="new_pw_input")
            conf_pw = st.text_input("Confirm New Password", type="password", key="conf_pw_input")
            if st.form_submit_button("Update Password", use_container_width=True):
                if new_pw != conf_pw:
                    st.error("New passwords do not match.")
                else:
                    orig_db = database.DB_NAME
                    database.DB_NAME = DB_PATH
                    try:
                        ok, msg = database.update_user_password(username, cur_pw, new_pw, actor=username)
                    finally:
                        database.DB_NAME = orig_db
                    if ok:
                        st.success(msg)
                    else:
                        st.error(msg)

        if is_admin:
            st.divider()
            st.markdown("**User Management (Admin)**")
            orig_db = database.DB_NAME
            database.DB_NAME = DB_PATH
            try:
                users = database.list_users()
            finally:
                database.DB_NAME = orig_db

            if users:
                st.dataframe(
                    pd.DataFrame(users)[["username", "role"]],
                    hide_index=True,
                    width="stretch",
                )

            with st.form("create_user_form", clear_on_submit=True):
                u_name = st.text_input("New Username", key="mgmt_new_user")
                u_pass = st.text_input("Temporary Password (10+ chars)", type="password", key="mgmt_new_pw")
                u_role = st.selectbox("Role", ["viewer", "admin"], key="mgmt_new_role")
                if st.form_submit_button("Create Account", use_container_width=True):
                    orig_db = database.DB_NAME
                    database.DB_NAME = DB_PATH
                    try:
                        ok, msg = database.create_user(u_name.strip(), u_pass, role=u_role, actor=username)
                    finally:
                        database.DB_NAME = orig_db
                    if ok:
                        st.success(msg)
                        st.rerun()
                    else:
                        st.error(msg)

            deletable = [u["username"] for u in users if u["username"] != username]
            if deletable:
                del_target = st.selectbox("Remove Account", deletable, key="mgmt_del_user")
                if st.button("Delete Selected User", key="mgmt_del_btn", use_container_width=True):
                    orig_db = database.DB_NAME
                    database.DB_NAME = DB_PATH
                    try:
                        ok, msg = database.delete_user(del_target, actor=username)
                    finally:
                        database.DB_NAME = orig_db
                    if ok:
                        st.success(msg)
                        st.rerun()
                    else:
                        st.error(msg)


def main() -> None:
    """Render login gate or authenticated SOC console."""
    if not st.session_state.get("authenticated", False):
        _render_login_gate()
        return

    _inject_console_css()

    username = st.session_state.get("username", "viewer")
    role = st.session_state.get("role", "viewer")
    is_admin = role == "admin"
    role_cls = "aegis-role-admin" if is_admin else "aegis-role-viewer"

    st.markdown(
        f"""
        <div class="aegis-top-header">
            <div>
                <div class="aegis-top-title">AegisTriage Threat Triage</div>
                <div class="aegis-top-sub">Real-time indicator enrichment, automated containment, and analyst approval console</div>
            </div>
            <div>
                <span class="{role_cls}">{role.upper()} • {username}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    base_df = load_incidents()
    available_types = (
        sorted(base_df["type_label"].dropna().unique().tolist())
        if not base_df.empty
        else ["IP", "HASH", "DOMAIN"]
    )
    type_options = ["All"] + available_types

    with st.sidebar:
        st.info(f"Signed in as **{username}** (`{role}`)")
        if st.button("Logout", key="logout_btn"):
            st.session_state["authenticated"] = False
            st.session_state["username"] = ""
            st.session_state["role"] = ""
            st.rerun()
        _render_account_security_sidebar(username=username, is_admin=is_admin)
        st.divider()

        is_active, status_detail = load_engine_status()
        if is_active:
            st.success(f"Engine Status: Active ({status_detail})")
        else:
            st.warning(f"Engine Status: Idle / Stopped ({status_detail})")
        st.caption("Run `main.py --watch` to stream logs and process live alerts.")

        caps = system_checks.get_system_capabilities()
        if caps["is_admin"]:
            st.success("Admin / Root: Active (Live firewall blocking ready)")
        else:
            st.warning("Standard User (Dry-run recommended; live firewall requires Admin/sudo)")
        if caps["wazuh_detected"]:
            st.info("Wazuh: Detected")
        else:
            st.caption("Wazuh: Standalone Mode (Not Installed)")
        st.divider()

        st.header("Controls")
        auto_refresh = st.toggle("Auto-refresh every 5s", value=True)
        dry_run_ui = st.toggle("Dry-run firewall on UI actions", value=True)
        ioc_filter = st.selectbox("Indicator type", type_options)
        status_filter = st.selectbox(
            "Decision status",
            ["All", "Blocked & Critical", "Pending Approval", "Monitored", "Ignored"],
        )
        search_query = st.text_input(
            "Search indicator, rule, country, or decision",
            placeholder="e.g. 185.220, brute force, DE",
        )

    @st.fragment(run_every="5s" if auto_refresh else None)
    def live_section() -> None:
        _render_dashboard_body(ioc_filter, status_filter, search_query, dry_run_ui, is_admin, username, role)

    live_section()


if __name__ == "__main__":
    main()
