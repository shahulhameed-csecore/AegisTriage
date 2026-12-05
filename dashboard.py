from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
import pandas as pd
import streamlit as st

from config import ARCHIVE_LOG_DIR, HOT_LOG_DIR
import database
import responder

DB_PATH = "soar.db"

st.set_page_config(
    page_title="Mini-SOAR Threat Triage",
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


def _handle_ui_approval(ioc_type: str, indicator: str, approve: bool, dry_run: bool) -> None:
    """Apply an analyst's Approve or Ignore click directly from the web dashboard."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        norm_type = ioc_type.strip().lower()
        if approve:
            if norm_type == "ip":
                success = responder.block_ip(indicator, dry_run=dry_run)
                if dry_run or success:
                    expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
                    database.update_incident_decision(
                        norm_type, indicator, "BLOCKED (ANALYST APPROVED)", is_blocked=1, expires_at=expires_at
                    )
                else:
                    database.update_incident_decision(
                        norm_type, indicator, "BLOCK_FAILED (ANALYST APPROVED)", is_blocked=0, expires_at=None
                    )
            else:
                responder.flag_non_ip_containment(norm_type, indicator, dry_run=dry_run)
                database.update_incident_decision(
                    norm_type, indicator, "CRITICAL (ANALYST APPROVED)", is_blocked=0, expires_at=None
                )
        else:
            database.update_incident_decision(
                norm_type, indicator, "IGNORED (ANALYST)", is_blocked=0, expires_at=None
            )
    finally:
        database.DB_NAME = orig_db


def unblock_ip_from_ui(ip: str, dry_run: bool) -> bool:
    """Unblock an active blocked IP from the dashboard and mark it `UNBLOCKED (ANALYST)`."""
    orig_db = database.DB_NAME
    database.DB_NAME = DB_PATH
    try:
        success = responder.unblock_ip(ip, dry_run=dry_run)
        if dry_run or success:
            database.update_incident_decision(
                "ip", ip, "UNBLOCKED (ANALYST)", is_blocked=0, expires_at=None
            )
            return True
        return False
    finally:
        database.DB_NAME = orig_db


def _render_pending_queue(df: pd.DataFrame, dry_run: bool) -> None:
    """Show interactive one-click Approve/Ignore controls for PENDING_APPROVAL rows."""
    pending = df[df["action_taken"].str.upper() == "PENDING_APPROVAL"]
    if pending.empty:
        return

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
            if c_approve.button(approve_label, key=f"approve_{idx}_{row['indicator']}", type="primary"):
                _handle_ui_approval(row["ioc_type"], row["indicator"], approve=True, dry_run=dry_run)
                st.rerun()
            if c_ignore.button("Ignore", key=f"ignore_{idx}_{row['indicator']}"):
                _handle_ui_approval(row["ioc_type"], row["indicator"], approve=False, dry_run=dry_run)
                st.rerun()


def _render_override_expander(df: pd.DataFrame, dry_run: bool) -> None:
    """Render the Analyst Containment Override expander to reverse active IP blocks."""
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
        if c_btn.button("Unblock & Mark Safe", key="override_unblock_btn", type="secondary"):
            if unblock_ip_from_ui(selected_ip, dry_run=dry_run):
                st.success(f"Unblocked {selected_ip} and marked as UNBLOCKED (ANALYST).")
                st.rerun()
            else:
                st.error(f"Failed to remove OS firewall rule for {selected_ip}.")


def _render_system_health_tab() -> None:
    """Display SQLite size, hot JSONL file counts, and Zstd archive/manifest health."""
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


def _render_dashboard_body(
    ioc_filter: str,
    status_filter: str,
    search_query: str,
    dry_run_ui: bool,
) -> None:
    """Render KPI cards, pending review queue, and 3-tab interactive console."""
    df = load_incidents()
    if df.empty:
        st.info("No incidents recorded yet. Run main.py to start triaging logs.")
        return

    filtered = apply_filters(df, ioc_filter, status_filter, search_query)

    # Top KPI Metric Cards
    total_iocs = len(filtered)
    blocked_critical = int((filtered["decision_group"] == "Blocked & Critical").sum())
    pending_review = int((filtered["decision_group"] == "Pending Approval").sum())
    monitored_ignored = int(filtered["decision_group"].isin(["Monitored", "Ignored"]).sum())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Triaged", total_iocs, delta="Unique IOCs")
    k2.metric("Blocked & Critical", blocked_critical, delta="Contained threats")
    k3.metric("Pending Analyst Review", pending_review, delta="Awaiting decision")
    k4.metric("Monitored / Ignored", monitored_ignored, delta="Low-risk / cleared")

    _render_pending_queue(filtered, dry_run=dry_run_ui)

    tab_feed, tab_analytics, tab_health = st.tabs([
        "Live Incident Feed",
        "Threat Analytics",
        "Archive & System Health",
    ])

    with tab_feed:
        if filtered.empty:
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
                file_name="mini_soar_incidents.csv",
                mime="text/csv",
            )

        _render_override_expander(df, dry_run=dry_run_ui)

    with tab_analytics:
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
        _render_system_health_tab()


def main() -> None:
    """Render the page header, dynamic sidebar controls, and live dashboard fragment."""
    st.title("Mini-SOAR Threat Triage")
    st.caption("Real-time indicator enrichment, automated containment, and analyst approval console")

    base_df = load_incidents()
    available_types = (
        sorted(base_df["type_label"].dropna().unique().tolist())
        if not base_df.empty
        else ["IP", "HASH", "DOMAIN"]
    )
    type_options = ["All"] + available_types

    with st.sidebar:
        is_active, status_detail = load_engine_status()
        if is_active:
            st.success(f"Engine Status: Active ({status_detail})")
        else:
            st.warning(f"Engine Status: Idle / Stopped ({status_detail})")
        st.caption("Run `main.py --watch` to stream logs and sync Telegram button taps in real time.")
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
        _render_dashboard_body(ioc_filter, status_filter, search_query, dry_run_ui)

    live_section()


if __name__ == "__main__":
    main()
