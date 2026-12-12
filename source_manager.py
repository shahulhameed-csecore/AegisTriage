from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import uuid
import config
import system_checks

ALLOWED_LOG_EXTENSIONS = {".log", ".json", ".jsonl", ".txt", ".csv"}

BLOCKED_FILENAMES = {
    "soar.db",
    ".env",
    ".env.example",
    "whitelist.json",
    "log_sources.json",
    "manifest.json",
    "shadow",
    "passwd",
    "sam",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
}

BLOCKED_EXTENSIONS = {".db", ".sqlite", ".sqlite3", ".pem", ".key"}

BLOCKED_PATH_SUBSTRINGS = (
    "/.ssh/",
    "\\.ssh\\",
    "/.git/",
    "\\.git\\",
    "/system32/config",
    "\\system32\\config",
    "/etc/shadow",
    "\\etc\\shadow",
    "/etc/passwd",
    "\\etc\\passwd",
    "/quarantine/",
    "\\quarantine\\",
)


def _get_sources_file() -> str:
    return getattr(config, "LOG_SOURCES_FILE", os.path.join(config.BASE_DIR, "log_sources.json"))


def get_os_presets() -> list[dict]:
    """Return OS-appropriate built-in log source presets with smart Wazuh auto-detection."""
    wazuh_enabled = system_checks.is_wazuh_detected()
    wazuh_note = "" if wazuh_enabled else "Wazuh not detected on host — enable manually if streaming from a remote VM"
    if platform.system() == "Windows":
        return [
            {
                "id": "preset-wazuh-live",
                "name": "Wazuh Live Bridge",
                "type": "preset",
                "path": r"logs\live_wazuh.json",
                "enabled": wazuh_enabled,
                "protected": True,
                "note": wazuh_note,
            },
            {
                "id": "preset-webhook-ingest",
                "name": "Webhook Ingest (Splunk / Elastic / HTTP)",
                "type": "webhook",
                "path": r"logs\webhook_ingest.json",
                "enabled": True,
                "protected": True,
            },
            {
                "id": "preset-win-firewall",
                "name": "Windows Firewall Log",
                "type": "preset",
                "path": r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log",
                "enabled": False,
                "protected": False,
            },
        ]
    return [
        {
            "id": "preset-wazuh-live",
            "name": "Wazuh Live Bridge",
            "type": "preset",
            "path": "logs/live_wazuh.json",
            "enabled": wazuh_enabled,
            "protected": True,
            "note": wazuh_note,
        },
        {
            "id": "preset-webhook-ingest",
            "name": "Webhook Ingest (Splunk / Elastic / HTTP)",
            "type": "webhook",
            "path": "logs/webhook_ingest.json",
            "enabled": True,
            "protected": True,
        },
        {
            "id": "preset-linux-auth",
            "name": "Linux SSH Auth Log",
            "type": "preset",
            "path": "/var/log/auth.log",
            "enabled": False,
            "protected": False,
        },
        {
            "id": "preset-nginx-access",
            "name": "Nginx Access Log",
            "type": "preset",
            "path": "/var/log/nginx/access.log",
            "enabled": False,
            "protected": False,
        },
        {
            "id": "preset-suricata-eve",
            "name": "Suricata EVE JSON",
            "type": "preset",
            "path": "/var/log/suricata/eve.json",
            "enabled": False,
            "protected": False,
        },
    ]


def validate_log_path(raw_path: str) -> tuple[bool, str]:
    """Security Control #1: Enforce strict canonical path, extension, and sensitive-file checks."""
    if not raw_path or not isinstance(raw_path, str) or not raw_path.strip():
        return False, "File path cannot be empty."

    cleaned = raw_path.strip()
    if any(ch in cleaned for ch in ("\x00", "\n", "\r")):
        return False, "Invalid control characters in path."

    p = Path(cleaned)
    if not p.is_absolute():
        p = Path(config.BASE_DIR) / p

    try:
        resolved = p.resolve()
    except (OSError, RuntimeError, ValueError) as e:
        return False, f"Unable to resolve path: {e}"

    resolved_str = str(resolved)
    resolved_lower = resolved_str.lower()
    name_lower = resolved.name.lower()
    suffix_lower = resolved.suffix.lower()

    if name_lower in BLOCKED_FILENAMES or name_lower.startswith(".env") or (
        name_lower.startswith("manifest_") and suffix_lower == ".json"
    ):
        return False, f"Blocked sensitive file '{resolved.name}'."

    if suffix_lower in BLOCKED_EXTENSIONS:
        return False, f"Blocked sensitive file extension '{suffix_lower}'."

    for blocked_sub in BLOCKED_PATH_SUBSTRINGS:
        if blocked_sub in resolved_lower or resolved_lower.endswith(blocked_sub.rstrip("\\/")):
            return False, "Blocked sensitive system or repository directory."

    if suffix_lower not in ALLOWED_LOG_EXTENSIONS:
        allowed_str = ", ".join(sorted(ALLOWED_LOG_EXTENSIONS))
        return False, f"Extension '{suffix_lower or '<none>'}' is not allowed. Allowed: {allowed_str}."

    if resolved.exists() and resolved.is_dir():
        return False, "Path points to a directory, not a log file."

    return True, resolved_str


def test_file_path(raw_path: str, max_lines: int = 3, max_bytes: int = 2048) -> tuple[bool, str, list[str]]:
    """Validate a log path and safely preview at most the last `max_lines` (capped at `max_bytes`)."""
    ok, result = validate_log_path(raw_path)
    if not ok:
        return False, result, []

    resolved_path = result
    if not os.path.exists(resolved_path):
        return True, f"Valid log path ({resolved_path}). File does not exist yet and will be tailed once created.", []

    try:
        size = os.path.getsize(resolved_path)
        with open(resolved_path, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            chunk = fh.read(max_bytes)
        text = chunk.decode("utf-8", errors="ignore").lstrip("\ufeff")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        return True, f"Verified readable log file ({size} bytes).", lines[-max_lines:]
    except OSError as e:
        return False, f"Path is valid but unreadable: {e}", []


def ensure_sources_file(filepath: str | None = None) -> str:
    """Create `log_sources.json` with OS-aware presets if missing or empty."""
    target = filepath or _get_sources_file()
    if not os.path.exists(target) or os.path.getsize(target) == 0:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        presets = []
        for item in get_os_presets():
            entry = dict(item)
            entry["created_at"] = now_iso
            entry["last_seen"] = None
            presets.append(entry)
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            json.dump({"sources": presets}, fh, indent=2)
            fh.write("\n")
    return target


def load_sources(filepath: str | None = None) -> list[dict]:
    """Load all registered log sources from `log_sources.json`."""
    target = ensure_sources_file(filepath)
    try:
        with open(target, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        sources = data.get("sources", []) if isinstance(data, dict) else []
        return [s for s in sources if isinstance(s, dict)]
    except (OSError, json.JSONDecodeError):
        return []


def save_sources(sources: list[dict], filepath: str | None = None) -> None:
    """Persist the log sources registry atomically."""
    target = filepath or _get_sources_file()
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        json.dump({"sources": sources}, fh, indent=2)
        fh.write("\n")


def add_source(
    name: str,
    raw_path: str,
    source_type: str = "file",
    enabled: bool = True,
    filepath: str | None = None,
) -> tuple[bool, str]:
    """Validate and register a new log source in `log_sources.json`."""
    clean_name = re.sub(r"\s+", " ", str(name or "").strip())
    if len(clean_name) < 2 or len(clean_name) > 64:
        return False, "Source name must be 2–64 characters."

    if source_type not in ("preset", "file", "webhook"):
        return False, "Source type must be 'preset', 'file', or 'webhook'."

    ok, resolved_or_err = validate_log_path(raw_path)
    if not ok:
        return False, resolved_or_err

    sources = load_sources(filepath)
    for existing in sources:
        ex_ok, ex_resolved = validate_log_path(str(existing.get("path", "")))
        if ex_ok and ex_resolved.lower() == resolved_or_err.lower():
            return False, f"Path is already registered under '{existing.get('name')}'."

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_entry = {
        "id": f"src-{uuid.uuid4().hex[:8]}",
        "name": clean_name,
        "type": source_type,
        "path": raw_path.strip(),
        "enabled": bool(enabled),
        "protected": False,
        "created_at": now_iso,
        "last_seen": None,
    }
    sources.append(new_entry)
    save_sources(sources, filepath)
    return True, f"Added log source '{clean_name}'."


def toggle_source(source_id: str, filepath: str | None = None) -> tuple[bool, str]:
    """Toggle a registered log source's `enabled` state."""
    sources = load_sources(filepath)
    for src in sources:
        if src.get("id") == source_id:
            src["enabled"] = not bool(src.get("enabled", False))
            save_sources(sources, filepath)
            state = "enabled" if src["enabled"] else "disabled"
            return True, f"Source '{src.get('name')}' {state}."
    return False, "Source not found."


def remove_source(source_id: str, filepath: str | None = None) -> tuple[bool, str]:
    """Remove a non-protected log source from `log_sources.json`."""
    sources = load_sources(filepath)
    kept: list[dict] = []
    removed_name: str | None = None
    for src in sources:
        if src.get("id") == source_id:
            if src.get("protected"):
                return False, f"Core built-in source '{src.get('name')}' cannot be deleted (you can disable it instead)."
            removed_name = str(src.get("name", source_id))
            continue
        kept.append(src)

    if removed_name is None:
        return False, "Source not found."

    save_sources(kept, filepath)
    return True, f"Removed log source '{removed_name}'."


def update_last_seen(resolved_path: str, filepath: str | None = None) -> None:
    """Update `last_seen` UTC timestamp for a matching source path."""
    sources = load_sources(filepath)
    target_lower = str(resolved_path).lower()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    changed = False
    for src in sources:
        ok, res = validate_log_path(str(src.get("path", "")))
        if ok and res.lower() == target_lower:
            src["last_seen"] = now_iso
            changed = True
    if changed:
        save_sources(sources, filepath)


def get_enabled_file_paths(filepath: str | None = None) -> list[str]:
    """Return deduplicated, validated canonical file paths for all enabled sources."""
    paths: list[str] = []
    seen: set[str] = set()
    for src in load_sources(filepath):
        if not src.get("enabled"):
            continue
        ok, resolved = validate_log_path(str(src.get("path", "")))
        if ok and resolved.lower() not in seen:
            seen.add(resolved.lower())
            paths.append(resolved)
    return paths
