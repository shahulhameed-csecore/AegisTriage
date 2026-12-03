import os
import sqlite3
import pandas as pd
import streamlit as st

DB_PATH = "soar.db"

st.set_page_config(
    page_title="Mini-SOAR Threat Triage",
    layout="wide",
)


def _normalize_decision(action_taken: str) -> str:
    """Map raw database action strings to plain-English decision labels."""
    action = (action_taken or "").upper()
    if action.startswith("BLOCKED"):
        return "Blocked"
    if action == "PENDING_APPROVAL":
        return "Pending Approval"
    if action.startswith("CRITICAL"):
        return "Critical"
    if action == "MONITOR":
        return "Monitored"
    if action.startswith("IGNORED"):
        return "Ignored"
    return action_taken or "Unknown"


def _format_timestamp(ts: str | None) -> str:
    """Format an ISO or SQLite timestamp string as `YYYY-MM-DD HH:MM`."""
    if not ts or pd.isna(ts):
        return "—"
    parsed = pd.to_datetime(ts, errors="coerce", utc=True)
    if pd.isna(parsed):
        return str(ts)[:16]
    return parsed.strftime("%Y-%m-%d %H:%M")


def load_incidents() -> pd.DataFrame:
    """Load all incidents from `soar.db` in read-only mode without locking writers."""
    if not os.path.exists(DB_PATH):
        return pd.DataFrame()

    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True) as conn:
            cols_df = pd.read_sql_query("PRAGMA table_info(incidents)", conn)
            if cols_df.empty:
                return pd.DataFrame()
            existing_cols = set(cols_df["name"].tolist())
            country_expr = "COALESCE(country, 'N/A') AS country" if "country" in existing_cols else "'N/A' AS country"
            expires_expr = "expires_at" if "expires_at" in existing_cols else "NULL AS expires_at"
            query = f"""
                SELECT
                    ioc_type,
                    indicator,
                    {country_expr},
                    COALESCE(abuse_score, 0) AS abuse_score,
                    COALESCE(vt_malicious, 0) AS vt_malicious,
                    action_taken,
                    timestamp,
                    {expires_expr}
                FROM incidents
                ORDER BY timestamp DESC
            """
            df = pd.read_sql_query(query, conn)
    except sqlite3.Error:
        return pd.DataFrame()

    if df.empty:
        return df

    df["decision_group"] = df["action_taken"].apply(_normalize_decision)
    df["type_label"] = df["ioc_type"].str.upper()
    df["formatted_time"] = df["timestamp"].apply(_format_timestamp)
    df["formatted_expires"] = df["expires_at"].apply(_format_timestamp)
    return df


def _apply_filters(df: pd.DataFrame, ioc_filter: str, status_filter: str, search_query: str) -> pd.DataFrame:
    """Filter incidents by indicator type, decision status, and free-text search."""
    filtered = df.copy()
    if ioc_filter != "All":
        filtered = filtered[filtered["ioc_type"] == ioc_filter.lower()]
    if status_filter != "All":
        filtered = filtered[filtered["decision_group"] == status_filter]
    if search_query.strip():
        q = search_query.strip().lower()
        mask = (
            filtered["indicator"].str.lower().str.contains(q, na=False)
            | filtered["country"].str.lower().str.contains(q, na=False)
            | filtered["action_taken"].str.lower().str.contains(q, na=False)
        )
        filtered = filtered[mask]
    return filtered


def _render_dashboard_body(ioc_filter: str, status_filter: str, search_query: str) -> None:
    """Render KPI cards, visual breakdowns, and the recent incidents table."""
    df = load_incidents()
    if df.empty:
        st.info("No incidents recorded yet. Run main.py to start triaging logs.")
        return

    filtered = _apply_filters(df, ioc_filter, status_filter, search_query)

    # Row 1: 4 Executive KPI Cards
    total_iocs = len(filtered)
    blocked_contained = int(filtered["decision_group"].isin(["Blocked", "Critical"]).sum())
    pending_review = int((filtered["decision_group"] == "Pending Approval").sum())
    monitored_clean = int((filtered["decision_group"] == "Monitored").sum())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total IOCs Triaged", total_iocs)
    k2.metric("Blocked & Contained", blocked_contained)
    k3.metric("Pending Analyst Review", pending_review)
    k4.metric("Monitored / Clean", monitored_clean)

    st.divider()

    # Row 2: Two Visual Breakdowns
    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("Containment breakdown")
        outcomes = ["Blocked", "Critical", "Pending Approval", "Monitored", "Ignored"]
        outcome_counts = (
            filtered["decision_group"]
            .value_counts()
            .reindex(outcomes, fill_value=0)
            .rename_axis("Outcome")
            .to_frame("Count")
        )
        st.bar_chart(outcome_counts, horizontal=True, width="stretch")

    with col_right:
        st.subheader("Top attacker countries")
        ip_countries = filtered[
            (filtered["ioc_type"] == "ip")
            & (~filtered["country"].isin(["N/A", "Unknown", "", None]))
        ]
        if ip_countries.empty:
            st.info("No country metadata recorded for flagged IPs yet.")
        else:
            country_counts = (
                ip_countries["country"]
                .value_counts()
                .head(10)
                .rename_axis("Country")
                .to_frame("Incidents")
            )
            st.bar_chart(country_counts, width="stretch")

    st.divider()

    # Row 3: Live Recent Incidents Table
    st.subheader("Recent incidents")
    if filtered.empty:
        st.info("No incidents match the current sidebar filters.")
        return

    table_df = filtered[[
        "formatted_time",
        "type_label",
        "indicator",
        "country",
        "abuse_score",
        "vt_malicious",
        "action_taken",
        "formatted_expires",
    ]].rename(columns={
        "formatted_time": "Timestamp (UTC)",
        "type_label": "Type",
        "indicator": "Indicator",
        "country": "Country",
        "abuse_score": "Abuse Score",
        "vt_malicious": "AV Detections",
        "action_taken": "Decision",
        "formatted_expires": "Expires At",
    })

    st.dataframe(
        table_df,
        hide_index=True,
        width="stretch",
        column_config={
            "Timestamp (UTC)": st.column_config.TextColumn("Timestamp (UTC)", width="small"),
            "Type": st.column_config.TextColumn("Type", width="small"),
            "Indicator": st.column_config.TextColumn("Indicator", width="medium"),
            "Country": st.column_config.TextColumn("Country", width="small"),
            "Abuse Score": st.column_config.ProgressColumn(
                "Abuse Score",
                min_value=0,
                max_value=100,
                format="%d%%",
            ),
            "AV Detections": st.column_config.NumberColumn("AV Detections", format="%d"),
            "Decision": st.column_config.TextColumn("Decision", width="medium"),
            "Expires At": st.column_config.TextColumn("Expires At", width="small"),
        },
    )


def main() -> None:
    """Render the page header, sidebar controls, and live dashboard fragment."""
    st.title("Mini-SOAR Threat Triage")
    st.caption("Real-time indicator enrichment, automated containment, and analyst approval log")

    with st.sidebar:
        st.header("Controls")
        auto_refresh = st.toggle("Auto-refresh every 5s", value=True)
        ioc_filter = st.selectbox("Indicator type", ["All", "IP", "Hash", "Domain"])
        status_filter = st.selectbox(
            "Decision status",
            ["All", "Blocked", "Pending Approval", "Critical", "Monitored", "Ignored"],
        )
        search_query = st.text_input(
            "Search indicator or country",
            placeholder="e.g. 185.220, US, malware.wicar.org",
        )

    @st.fragment(run_every="5s" if auto_refresh else None)
    def live_section() -> None:
        _render_dashboard_body(ioc_filter, status_filter, search_query)

    live_section()


if __name__ == "__main__":
    main()
