from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import requests

try:
    import psutil
except ImportError:
    psutil = None

try:
    import allowlist
except ImportError:
    allowlist = None

import config
import database

DEFAULT_PROTECTED_DOMAINS = {"localhost", "github.com", "virustotal.com", "abuseipdb.com"}
DEFAULT_PROTECTED_IPS = {"127.0.0.1", "::1"}
_SAFE_DOMAIN_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


def _is_valid_ip(ip: str) -> bool:
    """Return True if `ip` is a valid IPv4/IPv6 address with no injection characters."""
    try:
        ipaddress.ip_address(str(ip or "").strip())
        return True
    except ValueError:
        return False


def _is_valid_domain(domain: str) -> bool:
    """Return True if `domain` contains only safe hostname characters (no spaces/newlines)."""
    norm = str(domain or "").strip().lower()
    return bool(norm and "." in norm and _SAFE_DOMAIN_RE.match(norm))


def _is_allowlisted(indicator: str, ioc_type: str) -> bool:
    """Return True if `indicator` is protected by `allowlist.py` or core safety defaults."""
    if allowlist is not None and hasattr(allowlist, "is_allowlisted"):
        try:
            res = allowlist.is_allowlisted(indicator, ioc_type=ioc_type)
        except TypeError:
            res = allowlist.is_allowlisted(indicator)
        return bool(res[0]) if isinstance(res, tuple) else bool(res)

    norm = str(indicator or "").strip().lower()
    norm_type = str(ioc_type or "").strip().upper()
    if norm_type == "DOMAIN":
        return norm in DEFAULT_PROTECTED_DOMAINS or norm.endswith((".local", ".lan", ".localhost"))
    if norm_type == "IP":
        return norm in DEFAULT_PROTECTED_IPS
    return False

_last_containment_summary: str = "Single-Host"


def _build_firewall_command(ip: str, action: str = "block") -> list[str] | None:
    """Return the OS-appropriate firewall block or unblock command for `ip`."""
    system_name = platform.system()
    if system_name == "Windows":
        if action == "unblock":
            return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=AegisTriage_Block_{ip}"]
        return [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name=AegisTriage_Block_{ip}",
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
        return ["sudo", "pfctl", "-t", "aegistriage_blocked", "-T", verb, ip]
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


def _wazuh_active_response(
    ip: str,
    action: str = "block",
    dry_run: bool = False,
    ttl_seconds: int = 86400,
) -> str:
    """Broadcast a block or unblock Active Response command across enrolled Wazuh agents."""
    if dry_run or not config.WAZUH_API_URL:
        print(
            f"[DRY-RUN][WAZUH-AR] Would broadcast {action} for {ip} "
            f"to agents_list={config.WAZUH_AGENTS_LIST}"
        )
        return "OK" if dry_run else "SKIPPED"

    auth_url = f"{config.WAZUH_API_URL}/security/user/authenticate"
    try:
        auth_resp = requests.post(
            auth_url,
            auth=(config.WAZUH_API_USER, config.WAZUH_API_PASSWORD),
            verify=config.WAZUH_VERIFY_SSL,
            timeout=5,
        )
        if auth_resp.status_code != 200:
            print(f"[ERROR][WAZUH-AR] Auth failed ({auth_resp.status_code}): {auth_resp.text}")
            return "FAILED"
        token = auth_resp.json()["data"]["token"]

        ar_cmd = (
            config.WAZUH_AR_COMMAND
            if action == "block"
            else f"!{config.WAZUH_AR_COMMAND.lstrip('!')}"
        )
        ar_args = ["-", ip, str(ttl_seconds)] if action == "block" else ["-", ip, "0"]
        ar_url = f"{config.WAZUH_API_URL}/active-response"
        payload = {
            "command": ar_cmd,
            "arguments": ar_args,
            "alert": {
                "data": {"srcip": ip},
                "rule": {"id": "100900", "description": "AegisTriage Network-Wide Containment"},
            },
        }
        ar_resp = requests.put(
            ar_url,
            params={"agents_list": config.WAZUH_AGENTS_LIST},
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
            verify=config.WAZUH_VERIFY_SSL,
            timeout=5,
        )
        if 200 <= ar_resp.status_code < 300:
            print(
                f"[WAZUH-AR] Broadcast {action} for {ip} to agents_list={config.WAZUH_AGENTS_LIST} succeeded."
            )
            return "OK"
        print(f"[ERROR][WAZUH-AR] Active Response failed ({ar_resp.status_code}): {ar_resp.text}")
        return "FAILED"
    except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as e:
        print(f"[ERROR][WAZUH-AR] Network/API error for {ip}: {e}")
        return "FAILED"


def _webhook_firewall_action(
    ip: str,
    action: str = "block",
    ttl_seconds: int = 86400,
    dry_run: bool = False,
) -> str:
    """Send a signed JSON block/unblock webhook to a central firewall or gateway."""
    if dry_run or not config.FIREWALL_WEBHOOK_URL:
        print(
            f"[DRY-RUN][WEBHOOK] Would POST {action} for {ip} (ttl={ttl_seconds}s) "
            f"to {config.FIREWALL_WEBHOOK_URL or '<unconfigured>'}"
        )
        return "OK" if dry_run else "SKIPPED"

    headers = {"Content-Type": "application/json"}
    if config.FIREWALL_WEBHOOK_TOKEN:
        headers["Authorization"] = f"Bearer {config.FIREWALL_WEBHOOK_TOKEN}"

    payload = {
        "action": action,
        "indicator": ip,
        "type": "IP",
        "ttl_seconds": ttl_seconds,
        "source": "aegistriage",
    }
    try:
        resp = requests.post(config.FIREWALL_WEBHOOK_URL, json=payload, headers=headers, timeout=5)
        if 200 <= resp.status_code < 300:
            print(f"[WEBHOOK] Central firewall {action} succeeded for {ip}.")
            return "OK"
        print(f"[ERROR][WEBHOOK] Webhook {action} failed ({resp.status_code}): {resp.text}")
        return "FAILED"
    except requests.exceptions.RequestException as e:
        print(f"[ERROR][WEBHOOK] Network error for {ip}: {e}")
        return "FAILED"


def get_last_containment_summary() -> str:
    """Return the most recent containment scope and per-target status summary."""
    return _last_containment_summary


def _dispatch_containment(
    ip: str,
    action: str,
    dry_run: bool,
    ttl_seconds: int = 86400,
) -> tuple[bool, str]:
    """Execute block/unblock across all configured `CONTAINMENT_MODES` targets."""
    global _last_containment_summary
    modes = config.CONTAINMENT_MODES or ["local"]
    results: list[tuple[str, str]] = []

    for mode in modes:
        if mode == "local":
            ok = _run_firewall_command(ip, action=action, dry_run=dry_run)
            results.append(("local", "OK" if ok else "FAILED"))
        elif mode == "wazuh":
            status = _wazuh_active_response(ip, action=action, dry_run=dry_run, ttl_seconds=ttl_seconds)
            results.append(("wazuh", status))
        elif mode == "webhook":
            status = _webhook_firewall_action(ip, action=action, ttl_seconds=ttl_seconds, dry_run=dry_run)
            results.append(("webhook", status))
        else:
            print(f"[WARNING] Unknown containment mode '{mode}' ignored.")
            results.append((mode, "SKIPPED"))

    summary = ", ".join(f"{m}: {s}" for m, s in results)
    scope = "Network-Wide" if any(m in ("wazuh", "webhook") for m in modes) else "Single-Host"
    _last_containment_summary = f"{scope} ({summary})"
    print(f"[CONTAINMENT][{scope}] {action.upper()} {ip} -> {summary}")
    return any(s == "OK" for _, s in results), _last_containment_summary


def block_ip(ip: str, dry_run: bool = True, ttl_seconds: int = 86400) -> bool:
    """Block a malicious IP across all configured containment targets."""
    if not _is_valid_ip(ip):
        print(f"[SECURITY] Refusing invalid IP input: {ip!r}")
        return False
    if _is_allowlisted(ip, "IP"):
        print(f"[ALLOWLIST-GUARD] Refusing to block protected IP {ip}.")
        return False
    ok, _ = _dispatch_containment(ip, action="block", dry_run=dry_run, ttl_seconds=ttl_seconds)
    return ok


def unblock_ip(ip: str, dry_run: bool = True) -> bool:
    """Remove an IP block across all configured containment targets."""
    if not _is_valid_ip(ip):
        print(f"[SECURITY] Refusing invalid IP input: {ip!r}")
        return False
    ok, _ = _dispatch_containment(ip, action="unblock", dry_run=dry_run, ttl_seconds=0)
    return ok


def _flush_dns_cache(dry_run: bool = False) -> None:
    """Flush the OS DNS resolver cache silently across Windows, Linux, and macOS."""
    system_name = platform.system()
    if dry_run:
        return
    commands: list[list[str]] = []
    if system_name == "Windows":
        commands.append(["ipconfig", "/flushdns"])
    elif system_name == "Linux":
        commands.extend([["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"]])
    elif system_name == "Darwin":
        commands.append(["dscacheutil", "-flushcache"])

    for cmd in commands:
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            break
        except (FileNotFoundError, subprocess.CalledProcessError):
            continue


def _send_domain_webhook(domain: str, action: str, ttl_seconds: int, dry_run: bool) -> None:
    """Forward domain block/unblock events to `FIREWALL_WEBHOOK_URL` when `"webhook"` mode is active."""
    if "webhook" not in (config.CONTAINMENT_MODES or []):
        return
    if dry_run or not config.FIREWALL_WEBHOOK_URL:
        print(
            f"[DRY-RUN][WEBHOOK] Would POST {action} for DOMAIN {domain} (ttl={ttl_seconds}s) "
            f"to {config.FIREWALL_WEBHOOK_URL or '<unconfigured>'}"
        )
        return
    headers = {"Content-Type": "application/json"}
    if config.FIREWALL_WEBHOOK_TOKEN:
        headers["Authorization"] = f"Bearer {config.FIREWALL_WEBHOOK_TOKEN}"
    payload = {
        "action": action,
        "indicator": domain,
        "type": "DOMAIN",
        "ttl_seconds": ttl_seconds,
        "source": "aegistriage",
    }
    try:
        requests.post(config.FIREWALL_WEBHOOK_URL, json=payload, headers=headers, timeout=5)
    except requests.exceptions.RequestException as e:
        print(f"[ERROR][WEBHOOK] Domain {action} webhook failed for {domain}: {e}")


def block_domain(domain: str, ttl_seconds: int = 86400, dry_run: bool = False) -> bool:
    """Sinkhole a malicious domain via tagged `hosts` entries, DNS flush, and optional webhook."""
    norm_domain = str(domain or "").strip().lower()
    if not _is_valid_domain(norm_domain):
        print(f"[SECURITY] Refusing invalid domain input: {domain!r}")
        return False
    if _is_allowlisted(norm_domain, "DOMAIN"):
        print(f"[ALLOWLIST-GUARD] Refusing to sinkhole protected domain {norm_domain}.")
        return False

    if not config.ENABLE_DOMAIN_SINKHOLE:
        print(f"[INFO] Domain sinkholing disabled; skipping {norm_domain}.")
        return False

    hosts_path = config.HOSTS_FILE_PATH
    if dry_run:
        print(f"[DRY-RUN][SINKHOLE] Would sinkhole {norm_domain} to 0.0.0.0 & :: in {hosts_path} and flush DNS")
        _send_domain_webhook(norm_domain, "block", ttl_seconds, dry_run=True)
        return True

    tag = getattr(config, "HOSTS_BLOCK_TAG", "# AEGISTRIAGE-BLOCK")
    ipv4_line = f"0.0.0.0 {norm_domain} {tag}"
    ipv6_line = f":: {norm_domain} {tag}"

    try:
        existing_lines: list[str] = []
        if os.path.exists(hosts_path):
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                existing_lines = f.read().splitlines()

        existing_set = {line.strip() for line in existing_lines}
        to_add = [line for line in (ipv4_line, ipv6_line) if line not in existing_set]
        if to_add:
            parent_dir = os.path.dirname(hosts_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            with open(hosts_path, "a", encoding="utf-8") as f:
                if existing_lines and existing_lines[-1].strip():
                    f.write("\n")
                for line in to_add:
                    f.write(line + "\n")
        _flush_dns_cache(dry_run=False)
        _send_domain_webhook(norm_domain, "block", ttl_seconds, dry_run=False)
        print(f"[SINKHOLE] Sinkholed {norm_domain} in {hosts_path}")
        return True
    except (PermissionError, OSError) as e:
        print(f"[ERROR][SINKHOLE] Failed to update {hosts_path} for {norm_domain}: {e}")
        return False


def unblock_domain(domain: str, dry_run: bool = False) -> bool:
    """Remove `# AEGISTRIAGE-BLOCK` (and legacy `# MINI-SOAR-BLOCK`) entries for `domain` from `hosts`."""
    norm_domain = str(domain or "").strip().lower()
    if not _is_valid_domain(norm_domain):
        print(f"[SECURITY] Refusing invalid domain input: {domain!r}")
        return False
    hosts_path = config.HOSTS_FILE_PATH
    if dry_run:
        print(f"[DRY-RUN][SINKHOLE] Would remove # AEGISTRIAGE-BLOCK entries for {norm_domain} from {hosts_path}")
        _send_domain_webhook(norm_domain, "unblock", 0, dry_run=True)
        return True

    try:
        if os.path.exists(hosts_path):
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()

            kept = [
                line for line in lines
                if not (
                    ("# AEGISTRIAGE-BLOCK" in line or "# MINI-SOAR-BLOCK" in line)
                    and norm_domain in line.lower().split()
                )
            ]
            with open(hosts_path, "w", encoding="utf-8") as f:
                f.write("\n".join(kept) + ("\n" if kept else ""))

        _flush_dns_cache(dry_run=False)
        _send_domain_webhook(norm_domain, "unblock", 0, dry_run=False)
        print(f"[SINKHOLE] Removed sinkhole entries for {norm_domain} from {hosts_path}")
        return True
    except (PermissionError, OSError) as e:
        print(f"[ERROR][SINKHOLE] Failed to remove {norm_domain} from {hosts_path}: {e}")
        return False


def _terminate_processes_for_file(abs_path: str) -> None:
    """Terminate running processes whose executable or open files match `abs_path`."""
    if psutil is None:
        return
    norm_target = os.path.normcase(abs_path)
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            exe = proc.info.get("exe")
            matched = bool(exe and os.path.normcase(os.path.abspath(exe)) == norm_target)
            if not matched:
                for of in proc.open_files():
                    if os.path.normcase(os.path.abspath(of.path)) == norm_target:
                        matched = True
                        break
            if matched:
                proc.terminate()
                proc.wait(timeout=3)
                print(f"[QUARANTINE] Terminated process {proc.info.get('name')} (PID {proc.info.get('pid')})")
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired, OSError):
            continue


def _lock_quarantined_file(dest_path: str) -> None:
    """Strip execute permissions from a quarantined file across Unix and Windows."""
    if platform.system() != "Windows":
        try:
            os.chmod(dest_path, 0o400)
        except OSError:
            pass
        return
    try:
        subprocess.run(
            ["icacls", dest_path, "/deny", "Everyone:(X)"],
            check=False,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, OSError):
        pass


def quarantine_file(
    file_hash: str,
    file_path: str | None = None,
    dry_run: bool = False,
    source_ip: str | None = None,
    source_domain: str | None = None,
) -> bool:
    """Quarantine a malicious file on disk (or block companion network sources for hash-only alerts)."""
    norm_hash = str(file_hash or "").strip().lower()
    if _is_allowlisted(norm_hash, "HASH"):
        print(f"[ALLOWLIST-GUARD] Refusing to quarantine protected hash {norm_hash}.")
        return False

    if not config.ENABLE_FILE_QUARANTINE:
        print(f"[INFO] File quarantine disabled; skipping {norm_hash}.")
        return False

    if dry_run:
        target_desc = file_path if file_path else f"hash-only {norm_hash}"
        print(f"[DRY-RUN][QUARANTINE] Would quarantine {target_desc} into {config.QUARANTINE_DIR}")
        if source_ip:
            block_ip(source_ip, dry_run=True)
        if source_domain:
            block_domain(source_domain, dry_run=True)
        return True

    if file_path and os.path.exists(file_path):
        abs_path = os.path.abspath(file_path)
        _terminate_processes_for_file(abs_path)
        os.makedirs(config.QUARANTINE_DIR, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base_name = os.path.basename(abs_path)
        dest_name = f"{stamp}_{norm_hash[:12]}_{base_name}.quarantined"
        dest_path = os.path.join(config.QUARANTINE_DIR, dest_name)

        try:
            shutil.move(abs_path, dest_path)
            _lock_quarantined_file(dest_path)
            meta = {
                "original_path": abs_path,
                "sha256": norm_hash,
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
            }
            with open(dest_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump(meta, f, indent=2)
            print(f"[QUARANTINE] Moved {abs_path} -> {dest_path}")
        except (PermissionError, OSError) as e:
            print(f"[ERROR][QUARANTINE] Failed to quarantine {abs_path}: {e}")
            return False

    if source_ip:
        block_ip(source_ip, dry_run=False)
    if source_domain:
        block_domain(source_domain, dry_run=False)
    return True


def restore_file(file_hash: str, dry_run: bool = False) -> bool:
    """Restore a quarantined file back to its `original_path` using its `.meta.json` receipt."""
    norm_hash = str(file_hash or "").strip().lower()
    if not os.path.exists(config.QUARANTINE_DIR):
        return False

    for entry in os.listdir(config.QUARANTINE_DIR):
        if not entry.endswith(".meta.json"):
            continue
        meta_path = os.path.join(config.QUARANTINE_DIR, entry)
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue

        if str(meta.get("sha256", "")).lower() != norm_hash:
            continue

        quarantined_path = meta_path[: -len(".meta.json")]
        original_path = meta.get("original_path")
        if dry_run:
            print(f"[DRY-RUN][QUARANTINE] Would restore {quarantined_path} -> {original_path}")
            return True

        try:
            if original_path:
                parent_dir = os.path.dirname(original_path)
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)
                shutil.move(quarantined_path, original_path)
            os.remove(meta_path)
            print(f"[QUARANTINE] Restored {norm_hash} -> {original_path}")
            return True
        except (PermissionError, OSError) as e:
            print(f"[ERROR][QUARANTINE] Failed to restore {norm_hash}: {e}")
            return False

    return False


def contain_ioc(
    ioc_type: str,
    indicator: str,
    ttl_seconds: int = 86400,
    dry_run: bool = False,
    file_path: str | None = None,
    source_ip: str | None = None,
    source_domain: str | None = None,
) -> bool:
    """Unified containment dispatcher for IP, DOMAIN, and HASH indicators."""
    norm_type = str(ioc_type or "").strip().upper()
    if _is_allowlisted(indicator, norm_type):
        print(f"[ALLOWLIST-GUARD] Refusing containment for protected {norm_type} {indicator}.")
        return False
    if norm_type == "IP":
        return block_ip(indicator, dry_run=dry_run, ttl_seconds=ttl_seconds)
    if norm_type == "DOMAIN":
        return block_domain(indicator, ttl_seconds=ttl_seconds, dry_run=dry_run)
    if norm_type == "HASH":
        return quarantine_file(
            indicator,
            file_path=file_path,
            dry_run=dry_run,
            source_ip=source_ip,
            source_domain=source_domain,
        )
    return False


def release_ioc(ioc_type: str, indicator: str, dry_run: bool = False) -> bool:
    """Unified release/unblock dispatcher for IP, DOMAIN, and HASH indicators."""
    norm_type = str(ioc_type or "").strip().upper()
    if norm_type == "IP":
        return unblock_ip(indicator, dry_run=dry_run)
    if norm_type == "DOMAIN":
        return unblock_domain(indicator, dry_run=dry_run)
    if norm_type == "HASH":
        return restore_file(indicator, dry_run=dry_run)
    return False


def flag_non_ip_containment(ioc_type: str, indicator: str, dry_run: bool = True) -> str:
    """Log an EDR/DNS containment recommendation for malicious hashes and domains."""
    prefix = "[DRY-RUN] " if dry_run else ""
    if ioc_type == "hash":
        print(f"{prefix}[CONTAINMENT] Malicious Hash {indicator} flagged for EDR quarantine")
        return "CRITICAL / MALICIOUS (EDR_QUARANTINE)"
    print(f"{prefix}[CONTAINMENT] Malicious Domain {indicator} flagged for DNS sinkhole")
    return "CRITICAL / MALICIOUS (DNS_SINKHOLE)"


def send_alert(report: dict, action_taken: str) -> None:
    """Log a formatted security alert locally (alerts are reviewed in the Web Console)."""
    ioc_type = str(report.get("ioc_type", "ip")).upper()
    indicator = report.get("indicator") or report.get("ip", "Unknown")
    vt = report.get("vt_malicious", 0)
    print(f"[ALERT] {ioc_type} {indicator} | VT={vt} | Action={action_taken} | Scope={_last_containment_summary}")


def send_unblock_alert(ip: str, dry_run: bool = True) -> None:
    """Log a notification when an expired IP or domain block is automatically lifted."""
    mode_tag = " (DRY-RUN)" if dry_run else ""
    print(f"[TTL-UNBLOCK]{mode_tag} Released containment for {ip}")
