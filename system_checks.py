import ctypes
from functools import lru_cache
import os
import platform
import subprocess
import config


@lru_cache(maxsize=1)
def is_admin_or_root() -> bool:
    """Return True if running with Administrator (Windows) or root (POSIX) privileges.

    Cached once at startup so the `--watch` loop never incurs OS-query overhead.
    """
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


@lru_cache(maxsize=1)
def is_wazuh_detected() -> bool:
    """Return True if a Wazuh agent/manager or active live stream is detected on this host.

    Cached once at startup so the `--watch` loop never spawns subprocesses.
    """
    if platform.system() == "Windows":
        agent_dirs = (
            r"C:\Program Files (x86)\ossec-agent",
            r"C:\Program Files\ossec-agent",
        )
        if any(os.path.exists(p) for p in agent_dirs):
            return True
        try:
            res = subprocess.run(
                ["sc", "query", "WazuhSvc"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0 and "WazuhSvc" in res.stdout:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        if os.path.exists("/var/ossec"):
            return True

    live_wazuh = os.path.join(config.BASE_DIR, "logs", "live_wazuh.json")
    if os.path.exists(live_wazuh) and os.path.getsize(live_wazuh) > 0:
        return True

    return False


@lru_cache(maxsize=1)
def get_system_capabilities() -> dict:
    """Return cached startup host capabilities for CLI and dashboard badges."""
    return {
        "os": platform.system(),
        "is_admin": is_admin_or_root(),
        "wazuh_detected": is_wazuh_detected(),
    }
