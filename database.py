from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
import secrets
import sqlite3

try:
    from config import HOT_RETENTION_DAYS
except ImportError:
    HOT_RETENTION_DAYS = 7

DB_NAME = "soar.db"


def _connect() -> sqlite3.Connection:
    """Open a SQLite connection with a 15-second lock timeout for concurrent watch/UI access."""
    return sqlite3.connect(DB_NAME, timeout=15.0)


def _ensure_incremental_auto_vacuum(conn: sqlite3.Connection) -> None:
    """Enable SQLite INCREMENTAL auto_vacuum on new or existing databases."""
    cursor = conn.cursor()
    current_mode = cursor.execute("PRAGMA auto_vacuum;").fetchone()[0]
    if current_mode == 2:
        return

    existing_tables = cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' LIMIT 1;"
    ).fetchone()

    cursor.execute("PRAGMA auto_vacuum = INCREMENTAL;")
    if existing_tables is not None and current_mode == 0:
        conn.commit()
        conn.execute("VACUUM;")


def init_db() -> None:
    """Initialize `soar.db` and safely migrate older schemas to support multi-IOC, TTL, and bot state."""
    with _connect() as conn:
        _ensure_incremental_auto_vacuum(conn)
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS bot_state (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analyst_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                analyst_user TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                indicator TEXT NOT NULL,
                details TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'viewer')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cursor.execute("PRAGMA table_info(incidents)")
        columns = [row[1] for row in cursor.fetchall()]

        if not columns:
            cursor.execute("""
                CREATE TABLE incidents (
                    ioc_type TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    country TEXT,
                    abuse_score INTEGER,
                    vt_malicious INTEGER,
                    action_taken TEXT,
                    rule TEXT,
                    actor TEXT DEFAULT 'AUTO_ENGINE',
                    timestamp TEXT,
                    expires_at TEXT,
                    is_blocked INTEGER DEFAULT 0,
                    PRIMARY KEY (ioc_type, indicator)
                )
            """)
            return

        if "ip" in columns and "indicator" not in columns:
            cursor.execute("ALTER TABLE incidents RENAME TO incidents_old")
            cursor.execute("""
                CREATE TABLE incidents (
                    ioc_type TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    country TEXT,
                    abuse_score INTEGER,
                    vt_malicious INTEGER,
                    action_taken TEXT,
                    rule TEXT,
                    actor TEXT DEFAULT 'AUTO_ENGINE',
                    timestamp TEXT,
                    expires_at TEXT,
                    is_blocked INTEGER DEFAULT 0,
                    PRIMARY KEY (ioc_type, indicator)
                )
            """)
            cursor.execute("""
                INSERT INTO incidents (
                    ioc_type, indicator, country, abuse_score, vt_malicious, action_taken, rule, actor, timestamp, expires_at, is_blocked
                )
                SELECT 'ip', ip, NULL, abuse_score, vt_malicious, action_taken, 'Manual / Generic Log', 'AUTO_ENGINE', timestamp, NULL, 0
                FROM incidents_old
            """)
            cursor.execute("DROP TABLE incidents_old")
            return

        if "country" not in columns:
            cursor.execute("ALTER TABLE incidents ADD COLUMN country TEXT")
        if "rule" not in columns:
            cursor.execute("ALTER TABLE incidents ADD COLUMN rule TEXT")
        if "actor" not in columns:
            cursor.execute("ALTER TABLE incidents ADD COLUMN actor TEXT DEFAULT 'AUTO_ENGINE'")
        if "expires_at" not in columns:
            cursor.execute("ALTER TABLE incidents ADD COLUMN expires_at TEXT")
        if "is_blocked" not in columns:
            cursor.execute("ALTER TABLE incidents ADD COLUMN is_blocked INTEGER DEFAULT 0")


def is_ioc_checked(ioc_type: str, indicator: str) -> bool:
    """Return True if the given (ioc_type, indicator) pair is already recorded."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM incidents WHERE ioc_type = ? AND indicator = ?",
            (ioc_type, indicator),
        )
        return cursor.fetchone() is not None


def is_ip_checked(ip: str) -> bool:
    """Backward-compatible helper to check whether an IP has already been triaged."""
    return is_ioc_checked("ip", ip)


def save_incident(
    ioc_type: str,
    indicator: str,
    abuse_score: int,
    vt_malicious: int,
    action_taken: str,
    ttl_hours: int = 24,
    country: str = "N/A",
    rule: str = "Manual / Generic Log",
    actor: str = "AUTO_ENGINE",
) -> None:
    """Insert or update a triaged IOC incident in SQLite, recording rule, actor, country, and TTL."""
    now_utc = datetime.now(timezone.utc)
    now_str = now_utc.strftime("%Y-%m-%d %H:%M:%S")

    if ioc_type in ("ip", "domain") and action_taken.startswith("BLOCKED"):
        is_blocked = 1
        expires_at = (now_utc + timedelta(hours=ttl_hours)).isoformat()
    else:
        is_blocked = 0
        expires_at = None

    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO incidents (
                ioc_type, indicator, country, abuse_score, vt_malicious, action_taken, rule, actor, timestamp, expires_at, is_blocked
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ioc_type, indicator, country, abuse_score, vt_malicious, action_taken, rule, actor, now_str, expires_at, is_blocked),
        )


def get_expired_blocks() -> list[str]:
    """Return all currently blocked IP indicators whose `expires_at` UTC timestamp has passed."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT indicator FROM incidents
            WHERE ioc_type = 'ip'
              AND is_blocked = 1
              AND expires_at IS NOT NULL
              AND expires_at <= ?
            """,
            (now_iso,),
        )
        return [row[0] for row in cursor.fetchall()]


def get_expired_containments() -> list[tuple[str, str]]:
    """Return `(ioc_type, indicator)` pairs for all expired IP and domain blocks."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ioc_type, indicator FROM incidents
            WHERE ioc_type IN ('ip', 'domain')
              AND is_blocked = 1
              AND expires_at IS NOT NULL
              AND expires_at <= ?
            """,
            (now_iso,),
        )
        return [(row[0], row[1]) for row in cursor.fetchall()]


def mark_ioc_unblocked(ioc_type: str, indicator: str) -> None:
    """Mark a previously blocked IP or domain as unblocked and clear its expiration timestamp."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE incidents
            SET is_blocked = 0,
                expires_at = NULL,
                action_taken = action_taken || ' (EXPIRED - UNBLOCKED)'
            WHERE ioc_type = ? AND indicator = ?
            """,
            (ioc_type, indicator),
        )


def mark_ip_unblocked(ip: str) -> None:
    """Mark a previously blocked IP as unblocked and clear its expiration timestamp."""
    mark_ioc_unblocked("ip", ip)


def update_incident_decision(
    ioc_type: str,
    indicator: str,
    action: str,
    is_blocked: int = 0,
    expires_at: str | None = None,
    actor: str = "TELEGRAM_HITL",
) -> None:
    """Update an incident's action, actor, block flag, and expiration after an analyst decision."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE incidents
            SET action_taken = ?,
                is_blocked = ?,
                expires_at = ?,
                actor = ?
            WHERE ioc_type = ? AND indicator = ?
            """,
            (action, is_blocked, expires_at, actor, ioc_type, indicator),
        )


def get_incident_rowid(ioc_type: str, indicator: str) -> int | None:
    """Return the SQLite `rowid` for an existing `(ioc_type, indicator)` record."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT rowid FROM incidents WHERE ioc_type = ? AND indicator = ?",
            (ioc_type, indicator),
        )
        row = cursor.fetchone()
        return int(row[0]) if row else None


def get_incident_by_rowid(rowid: int) -> tuple[str, str] | None:
    """Return `(ioc_type, indicator)` for a given SQLite `rowid`, or None if missing."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT ioc_type, indicator FROM incidents WHERE rowid = ?",
            (rowid,),
        )
        row = cursor.fetchone()
        return (row[0], row[1]) if row else None


def get_last_telegram_offset() -> int:
    """Return the last processed Telegram `update_id` from `bot_state` (0 if unset)."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM bot_state WHERE key = 'telegram_offset'")
        row = cursor.fetchone()
        return int(row[0]) if row and row[0] is not None else 0


def set_last_telegram_offset(offset: int) -> None:
    """Persist the last processed Telegram `update_id` in `bot_state`."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO bot_state (key, value) VALUES ('telegram_offset', ?)",
            (str(offset),),
        )


def set_engine_heartbeat() -> None:
    """Record the current UTC ISO timestamp as the live watch-engine heartbeat."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO bot_state (key, value) VALUES ('engine_heartbeat', ?)",
            (now_iso,),
        )


def clear_engine_heartbeat() -> None:
    """Clear the watch-engine heartbeat when `--watch` shuts down cleanly."""
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO bot_state (key, value) VALUES ('engine_heartbeat', '')",
        )


def log_analyst_action(
    analyst_user: str,
    role: str,
    action: str,
    indicator: str,
    details: str = "",
) -> None:
    """Append an immutable analyst audit trail entry to `analyst_audit_log`."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO analyst_audit_log (timestamp, analyst_user, role, action, indicator, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now_iso, analyst_user, role, action, indicator, details),
        )


def get_analyst_audit_logs(limit: int = 100) -> list[dict]:
    """Return the most recent `limit` entries from `analyst_audit_log`."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, timestamp, analyst_user, role, action, indicator, details
            FROM analyst_audit_log
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


def prune_expired_records(days: int = None) -> int:
    """Delete MONITOR/IGNORED records older than `days` and incrementally vacuum freed pages."""
    retention_days = HOT_RETENTION_DAYS if days is None else days
    cutoff_str = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%d %H:%M:%S")

    with _connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            DELETE FROM incidents
            WHERE (UPPER(action_taken) = 'MONITOR' OR UPPER(action_taken) LIKE 'IGNORED%')
              AND timestamp < ?
            """,
            (cutoff_str,),
        )
        deleted_count = cursor.rowcount
        conn.commit()
        cursor.execute("PRAGMA incremental_vacuum(500);")
        return deleted_count


_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
_WEAK_PASSWORDS = {
    "admin123",
    "admin1234",
    "admin12345",
    "password123",
    "password1234",
    "viewer123",
    "viewer1234",
    "1234567890",
    "qwerty1234",
}
PBKDF2_ITERATIONS = 310_000


def _hash_password(password: str, salt: str) -> str:
    """Compute a salted PBKDF2-HMAC-SHA256 hex digest."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()


def _validate_username(username: str) -> tuple[bool, str]:
    norm = str(username or "").strip()
    if not _USERNAME_RE.match(norm):
        return False, "Username must be 3–32 characters (letters, digits, _, ., -)."
    return True, norm


def _validate_password(password: str) -> tuple[bool, str]:
    pw = str(password or "")
    if len(pw) < 10:
        return False, "Password must be at least 10 characters long."
    if pw.lower() in _WEAK_PASSWORDS:
        return False, "Password is too weak or matches a banned default."
    return True, ""


def has_any_users() -> bool:
    """Return True if at least one user exists in the `users` table."""
    with _connect() as conn:
        row = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        return row is not None


def create_user(
    username: str,
    password: str,
    role: str = "admin",
    actor: str = "SYSTEM",
) -> tuple[bool, str]:
    """Create a new RBAC user with a salted PBKDF2-HMAC-SHA256 password hash."""
    ok_u, res_u = _validate_username(username)
    if not ok_u:
        return False, res_u
    norm_user = res_u

    norm_role = str(role or "").strip().lower()
    if norm_role not in ("admin", "viewer"):
        return False, "Role must be 'admin' or 'viewer'."

    ok_p, err_p = _validate_password(password)
    if not ok_p:
        return False, err_p

    salt = secrets.token_hex(16)
    pw_hash = _hash_password(password, salt)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    try:
        with _connect() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, salt, role, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (norm_user, pw_hash, salt, norm_role, now_str, now_str),
            )
    except sqlite3.IntegrityError:
        return False, f"Username '{norm_user}' already exists."

    log_analyst_action(actor, "admin", "CREATE_USER", norm_user, f"role={norm_role}")
    return True, f"User '{norm_user}' ({norm_role}) created successfully."


def verify_user_credentials(username: str, password: str) -> tuple[bool, str | None]:
    """Verify username/password against `users` using constant-time comparison."""
    norm_user = str(username or "").strip()
    if not norm_user or not password:
        return False, None

    with _connect() as conn:
        row = conn.execute(
            "SELECT password_hash, salt, role FROM users WHERE username = ?",
            (norm_user,),
        ).fetchone()

    if not row:
        return False, None

    stored_hash, salt, role = row
    candidate_hash = _hash_password(password, salt)
    if hmac.compare_digest(candidate_hash, stored_hash):
        return True, str(role)
    return False, None


def update_user_password(
    username: str,
    old_password: str,
    new_password: str,
    actor: str | None = None,
) -> tuple[bool, str]:
    """Verify `old_password` and update `username` to a new salted PBKDF2 hash."""
    norm_user = str(username or "").strip()
    valid, role = verify_user_credentials(norm_user, old_password)
    if not valid or role is None:
        return False, "Current password is incorrect."

    ok_p, err_p = _validate_password(new_password)
    if not ok_p:
        return False, err_p

    if hmac.compare_digest(old_password, new_password):
        return False, "New password must differ from current password."

    new_salt = secrets.token_hex(16)
    new_hash = _hash_password(new_password, new_salt)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    with _connect() as conn:
        conn.execute(
            """
            UPDATE users
            SET password_hash = ?, salt = ?, updated_at = ?
            WHERE username = ?
            """,
            (new_hash, new_salt, now_str, norm_user),
        )

    log_analyst_action(actor or norm_user, role, "CHANGE_PASSWORD", norm_user, "self-service password update")
    return True, "Password updated successfully."


def list_users() -> list[dict]:
    """Return all users (excluding hashes and salts) ordered by id."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, username, role, created_at, updated_at FROM users ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def delete_user(username: str, actor: str = "SYSTEM") -> tuple[bool, str]:
    """Delete a user account while preventing removal of the last remaining admin."""
    norm_user = str(username or "").strip()
    with _connect() as conn:
        row = conn.execute(
            "SELECT role FROM users WHERE username = ?",
            (norm_user,),
        ).fetchone()
        if not row:
            return False, f"User '{norm_user}' not found."

        if row[0] == "admin":
            admin_count = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                return False, "Cannot delete the last remaining admin account."

        conn.execute("DELETE FROM users WHERE username = ?", (norm_user,))

    log_analyst_action(actor, "admin", "DELETE_USER", norm_user, f"removed_role={row[0]}")
    return True, f"User '{norm_user}' deleted."
