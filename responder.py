from collections import deque
from datetime import datetime, timedelta, timezone
import json
import platform
import subprocess
import time
import requests
from config import (
    TELEGRAM_BOT_TOKEN,
    TELEGRAM_CHAT_ID,
    TELEGRAM_RATE_LIMIT_MAX,
    TELEGRAM_RATE_LIMIT_WINDOW,
)
import database

_sent_timestamps: deque[float] = deque()
_suppressed_count: int = 0
_suppressed_by_verdict: dict[str, int] = {}
_suppressed_samples: list[str] = []


def _build_firewall_command(ip: str, action: str = "block") -> list[str] | None:
    """Return the OS-appropriate firewall block or unblock command for `ip`."""
    system_name = platform.system()
    if system_name == "Windows":
        if action == "unblock":
            return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=MiniSOAR_Block_{ip}"]
        return [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name=MiniSOAR_Block_{ip}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
        ]
    if system_name == "Linux":
        if action == "unblock":
            return ["sudo", "ufw", "delete", "deny", "from", ip, "to", "any"]
        return ["sudo", "ufw", "deny", "from", ip, "to", "any"]
    if system_name == "Darwin":
        verb = "delete" if action == "unblock" else "add"
        return ["sudo", "pfctl", "-t", "minisoar_blocked", "-T", verb, ip]
    return None


def _run_firewall_command(ip: str, action: str, dry_run: bool) -> bool:
    """Execute or simulate an OS firewall command, handling errors without crashing."""
    system_name = platform.system()
    command = _build_firewall_command(ip, action=action)
    if command is None:
        print(f"[WARNING] Unsupported OS ({system_name}) for automatic firewall {action} of {ip}")
        return False

    if dry_run:
        print(f"[DRY-RUN | {system_name}] Would execute: {' '.join(command)}")
        return True

    try:
        subprocess.run(command, check=True, capture_output=True, text=True)
        verb_past = "unblocked" if action == "unblock" else "blocked"
        print(f"[FIREWALL] Successfully {verb_past} {ip}")
        return True
    except FileNotFoundError as e:
        print(f"[ERROR] Firewall tool not found during {action} for {ip}: {e}")
        return False
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Firewall {action} failed for {ip}: {e.stderr}")
        return False


def block_ip(ip: str, dry_run: bool = True) -> bool:
    """Block a malicious IP using the host OS firewall (or simulate in dry-run mode)."""
    return _run_firewall_command(ip, action="block", dry_run=dry_run)


def unblock_ip(ip: str, dry_run: bool = True) -> bool:
    """Remove an expired IP block from the host OS firewall (or simulate in dry-run mode)."""
    return _run_firewall_command(ip, action="unblock", dry_run=dry_run)


def flag_non_ip_containment(ioc_type: str, indicator: str, dry_run: bool = True) -> str:
    """Log an EDR/DNS containment recommendation for malicious hashes and domains."""
    prefix = "[DRY-RUN] " if dry_run else ""
    if ioc_type == "hash":
        print(f"{prefix}[CONTAINMENT] Malicious Hash {indicator} flagged for EDR quarantine")
        return "CRITICAL / MALICIOUS (EDR_QUARANTINE)"
    print(f"{prefix}[CONTAINMENT] Malicious Domain {indicator} flagged for DNS sinkhole")
    return "CRITICAL / MALICIOUS (DNS_SINKHOLE)"


def _format_alert_message(report: dict, action_taken: str) -> str:
    """Build an HTML-formatted Telegram alert tailored to the IOC type."""
    ioc_type = report.get("ioc_type", "ip")
    indicator = report.get("indicator") or report.get("ip", "Unknown")

    if ioc_type == "ip":
        return (
            f"🚨 <b>Mini-SOAR Security Alert</b> 🚨\n"
            f"<b>IOC Type:</b> IPv4 Address\n"
            f"<b>Indicator:</b> <code>{indicator}</code> ({report.get('country', 'Unknown')})\n"
            f"<b>AbuseIPDB Score:</b> {report.get('abuse_score', 0)}%\n"
            f"<b>VirusTotal Malicious:</b> {report.get('vt_malicious', 0)} vendors\n"
            f"<b>Action Taken:</b> {action_taken}"
        )

    if ioc_type == "hash":
        return (
            f"🚨 <b>Mini-SOAR Security Alert</b> 🚨\n"
            f"<b>IOC Type:</b> SHA-256 File Hash\n"
            f"<b>Indicator:</b> <code>{indicator}</code>\n"
            f"<b>File Type:</b> {report.get('file_type', 'Unknown')}\n"
            f"<b>VirusTotal Malicious:</b> {report.get('vt_malicious', 0)} vendors\n"
            f"<b>Action Taken:</b> {action_taken}"
        )

    return (
        f"🚨 <b>Mini-SOAR Security Alert</b> 🚨\n"
        f"<b>IOC Type:</b> Domain\n"
        f"<b>Indicator:</b> <code>{indicator}</code>\n"
        f"<b>Registrar:</b> {report.get('registrar', 'Unknown')}\n"
        f"<b>VirusTotal Malicious:</b> {report.get('vt_malicious', 0)} vendors\n"
        f"<b>Action Taken:</b> {action_taken}"
    )


def _prune_rate_limit_window(now: float | None = None) -> float:
    """Evict timestamps older than `TELEGRAM_RATE_LIMIT_WINDOW` from the sliding window."""
    current = time.monotonic() if now is None else now
    while _sent_timestamps and (current - _sent_timestamps[0]) >= TELEGRAM_RATE_LIMIT_WINDOW:
        _sent_timestamps.popleft()
    return current


def _send_telegram_payload(endpoint: str, payload: dict, label: str) -> bool:
    """Send an HTTP POST payload to a Telegram Bot API endpoint."""
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{endpoint}"
    try:
        response = requests.post(url, json=payload, timeout=10)
        if response.status_code == 200:
            print(f"[ALERT] Notification sent to Telegram for {label}")
            return True
        print(f"[WARNING] Telegram returned status {response.status_code}: {response.text}")
        return False
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Failed to send Telegram alert: {e}")
        return False


def flush_rate_limit_summary(force: bool = False) -> bool:
    """Send a single consolidated summary for suppressed burst alerts once cooled down (or on exit)."""
    global _suppressed_count
    if _suppressed_count <= 0:
        return False

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False

    now = _prune_rate_limit_window()
    if not force and len(_sent_timestamps) >= TELEGRAM_RATE_LIMIT_MAX:
        return False

    breakdown = ", ".join(f"{k}: {v}" for k, v in sorted(_suppressed_by_verdict.items())) or "None"
    samples_str = ", ".join(_suppressed_samples) if _suppressed_samples else "N/A"
    summary_text = (
        f"⚠️ <b>Burst Cooldown Summary:</b> Suppressed {_suppressed_count} Telegram alerts "
        f"during high-traffic wave ({breakdown}).\n"
        f"<b>Sample IOCs:</b> <code>{samples_str}</code>\n"
        f"Check Streamlit dashboard for full incident table."
    )
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": summary_text,
        "parse_mode": "HTML",
    }
    sent = _send_telegram_payload("sendMessage", payload, "burst-summary")
    if sent:
        _sent_timestamps.append(now)
    _suppressed_count = 0
    _suppressed_by_verdict.clear()
    _suppressed_samples.clear()
    return sent


def _deliver_telegram(payload: dict, label: str, verdict: str = "Alert") -> bool:
    """Apply sliding-window burst rate-limiting before sending a Telegram message."""
    global _suppressed_count
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False

    now = _prune_rate_limit_window()
    if len(_sent_timestamps) < TELEGRAM_RATE_LIMIT_MAX:
        if _suppressed_count > 0:
            flush_rate_limit_summary(force=True)
        sent = _send_telegram_payload("sendMessage", payload, label)
        _sent_timestamps.append(now)
        return sent

    _suppressed_count += 1
    _suppressed_by_verdict[verdict] = _suppressed_by_verdict.get(verdict, 0) + 1
    if len(_suppressed_samples) < 5 and label not in _suppressed_samples:
        _suppressed_samples.append(label)
    print(
        f"[RATE-LIMIT] Suppressed Telegram alert for {label} ({verdict}); "
        f"{len(_sent_timestamps)}/{TELEGRAM_RATE_LIMIT_MAX} sent in last {TELEGRAM_RATE_LIMIT_WINDOW}s "
        f"(suppressed total: {_suppressed_count})."
    )
    return False


def _post_telegram_message(message: str, label: str, verdict: str = "Alert") -> None:
    """Send an HTML message to Telegram (rate-limited), or print locally if unconfigured."""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("\n--- [ALERT OUTPUT (Telegram Not Configured)] ---")
        print(message)
        print("------------------------------------------------\n")
        return

    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
    }
    _deliver_telegram(payload, label, verdict=verdict)


def send_alert(report: dict, action_taken: str) -> None:
    """Send a formatted security alert to Telegram (or print locally if unconfigured)."""
    indicator = report.get("indicator") or report.get("ip", "Unknown")
    verdict = "Blocked" if action_taken.upper().startswith("BLOCKED") else "Critical"
    _post_telegram_message(_format_alert_message(report, action_taken), indicator, verdict=verdict)


def send_unblock_alert(ip: str, dry_run: bool = True) -> None:
    """Send a brief notification when an expired IP block is automatically lifted."""
    mode_tag = " (DRY-RUN)" if dry_run else ""
    message = (
        f"🔓 <b>Mini-SOAR TTL Expiration</b>{mode_tag}\n"
        f"<b>Indicator:</b> <code>{ip}</code>\n"
        f"<b>Action Taken:</b> Automatically unblocked from host firewall"
    )
    _post_telegram_message(message, ip, verdict="TTL Unblock")


def send_approval_request(ioc_type: str, indicator: str, abuse_score: int, vt_malicious: int) -> bool:
    """Send a medium-risk Telegram alert with inline Block/Confirm and Ignore buttons."""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print(
            f"[WARNING] Telegram not configured; cannot send HITL approval buttons for "
            f"{ioc_type.upper()} {indicator}."
        )
        return False

    button_text = "🛡️ Block" if ioc_type == "ip" else "🚨 Confirm Threat"
    rowid = database.get_incident_rowid(ioc_type, indicator)
    if rowid is not None:
        approve_cb = f"approve:{rowid}"
        ignore_cb = f"ignore:{rowid}"
    else:
        approve_cb = f"block:{ioc_type}:{indicator}"[:64]
        ignore_cb = f"ignore:{ioc_type}:{indicator}"[:64]

    message = (
        f"⚠️ <b>Mini-SOAR Analyst Approval Required</b> ⚠️\n"
        f"<b>IOC Type:</b> {ioc_type.upper()}\n"
        f"<b>Indicator:</b> <code>{indicator}</code>\n"
        f"<b>AbuseIPDB Score:</b> {abuse_score}%\n"
        f"<b>VirusTotal Malicious:</b> {vt_malicious} vendors\n"
        f"<b>Status:</b> PENDING_APPROVAL"
    )
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "reply_markup": {
            "inline_keyboard": [[
                {"text": button_text, "callback_data": approve_cb},
                {"text": "⏭️ Ignore", "callback_data": ignore_cb},
            ]]
        },
    }

    sent = _deliver_telegram(payload, f"{ioc_type.upper()} {indicator}", verdict="Pending Review")
    if sent:
        print(f"[HITL] Sent approval request to Telegram for {ioc_type.upper()} {indicator}")
    return sent


def _edit_telegram_decision(chat_id: str, message_id: int, original_text: str, suffix: str) -> None:
    """Replace inline buttons and append the analyst's final decision to the Telegram message."""
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/editMessageText"
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": f"{original_text}{suffix}",
        "reply_markup": {"inline_keyboard": []},
    }
    try:
        requests.post(url, json=payload, timeout=10)
    except requests.exceptions.RequestException as e:
        print(f"[WARNING] Failed to edit Telegram message {message_id}: {e}")


def poll_telegram_approvals(dry_run: bool = True, ttl_hours: int = 24) -> None:
    """Poll Telegram `getUpdates` for analyst button decisions and enforce containment."""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return

    last_offset = database.get_last_telegram_offset()
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates"
    try:
        response = requests.get(
            url,
            params={
                "offset": last_offset + 1,
                "timeout": 1,
                "allowed_updates": json.dumps(["callback_query"]),
            },
            timeout=10,
        )
        if response.status_code != 200:
            return
        updates = response.json().get("result", [])
    except requests.exceptions.RequestException as e:
        print(f"[WARNING] Telegram getUpdates poll error: {e}")
        return

    for update in updates:
        update_id = update.get("update_id", 0)
        if update_id > last_offset:
            last_offset = update_id
            database.set_last_telegram_offset(last_offset)

        callback_query = update.get("callback_query")
        if not callback_query:
            continue

        msg = callback_query.get("message", {})
        chat_id = str(msg.get("chat", {}).get("id", ""))
        if chat_id != str(TELEGRAM_CHAT_ID):
            print(f"[SECURITY] Ignored unauthorized Telegram callback from chat_id={chat_id}")
            continue

        # Stop the loading spinner on the analyst's Telegram client immediately
        try:
            requests.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/answerCallbackQuery",
                json={"callback_query_id": callback_query["id"]},
                timeout=10,
            )
        except requests.exceptions.RequestException:
            pass

        raw_data = callback_query.get("data", "")
        parts = raw_data.split(":", 2)
        if len(parts) == 2 and parts[1].isdigit():
            decision = "block" if parts[0] in ("approve", "block") else parts[0]
            resolved = database.get_incident_by_rowid(int(parts[1]))
            if not resolved:
                print(f"[WARNING] Callback rowid={parts[1]} not found in database.")
                continue
            ioc_type, indicator = resolved
        elif len(parts) == 3:
            decision = "block" if parts[0] in ("approve", "block") else parts[0]
            ioc_type, indicator = parts[1], parts[2]
        else:
            continue

        message_id = msg.get("message_id")
        original_text = msg.get("text", "")

        if decision == "block":
            if ioc_type == "ip":
                success = block_ip(indicator, dry_run=dry_run)
                if dry_run or success:
                    expires_at = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
                    database.update_incident_decision(
                        ioc_type,
                        indicator,
                        "BLOCKED (ANALYST APPROVED)",
                        is_blocked=1,
                        expires_at=expires_at,
                    )
                else:
                    database.update_incident_decision(
                        ioc_type,
                        indicator,
                        "BLOCK_FAILED (ANALYST APPROVED)",
                        is_blocked=0,
                        expires_at=None,
                    )
            else:
                flag_non_ip_containment(ioc_type, indicator, dry_run=dry_run)
                database.update_incident_decision(
                    ioc_type,
                    indicator,
                    "CRITICAL (ANALYST APPROVED)",
                    is_blocked=0,
                    expires_at=None,
                )

            if message_id is not None:
                _edit_telegram_decision(
                    chat_id, message_id, original_text, "\n\n✅ Decision: APPROVED & CONTAINED by Analyst"
                )
        elif decision == "ignore":
            database.update_incident_decision(
                ioc_type,
                indicator,
                "IGNORED (ANALYST)",
                is_blocked=0,
                expires_at=None,
            )
            if message_id is not None:
                _edit_telegram_decision(
                    chat_id, message_id, original_text, "\n\n⏭️ Decision: IGNORED by Analyst"
                )


poll_telegram_callbacks = poll_telegram_approvals
