from collections import defaultdict, deque
import time

try:
    import allowlist
except ImportError:
    allowlist = None

AUTH_FAILURE_TAGS = {
    "authentication_failed",
    "invalid_login",
    "sshd",
    "win_authentication_failed",
    "authentication_failures",
}


def _is_allowlisted_ip(ip: str) -> bool:
    """Return True if `ip` is protected by `allowlist.py` or loopback defaults."""
    norm = str(ip or "").strip()
    if not norm:
        return True
    if allowlist is not None and hasattr(allowlist, "is_allowlisted"):
        try:
            res = allowlist.is_allowlisted(norm, ioc_type="IP")
        except TypeError:
            res = allowlist.is_allowlisted(norm)
        return bool(res[0]) if isinstance(res, tuple) else bool(res)
    return norm in ("127.0.0.1", "::1")


def _prune_deque(dq: deque, cutoff: float) -> None:
    """Evict timestamps older than `cutoff` from the left of a sliding-window deque."""
    while dq and dq[0][0] < cutoff:
        dq.popleft()


class BehavioralVelocityEngine:
    """Pure-Python sliding-window behavioral velocity detector (zero ML dependencies)."""

    def __init__(
        self,
        brute_force_window: int = 60,
        brute_force_threshold: int = 10,
        port_scan_window: int = 30,
        port_scan_threshold: int = 15,
        ransomware_window: int = 10,
        ransomware_threshold: int = 20,
    ) -> None:
        self.brute_force_window = brute_force_window
        self.brute_force_threshold = brute_force_threshold
        self.port_scan_window = port_scan_window
        self.port_scan_threshold = port_scan_threshold
        self.ransomware_window = ransomware_window
        self.ransomware_threshold = ransomware_threshold

        self._auth_failures: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._port_probes: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._file_bursts: dict[str, deque[tuple[float, str]]] = defaultdict(deque)

    def reset(self) -> None:
        """Clear all sliding-window state."""
        self._auth_failures.clear()
        self._port_probes.clear()
        self._file_bursts.clear()

    def _is_auth_failure(self, event: dict) -> bool:
        if event.get("event_type") == "auth_failure":
            return True
        rule = event.get("rule") if isinstance(event.get("rule"), dict) else {}
        groups = set(str(g).lower() for g in (event.get("rule_groups") or rule.get("groups") or []))
        if groups & AUTH_FAILURE_TAGS:
            return True
        level = int(event.get("rule_level") or rule.get("level") or 0)
        desc = str(rule.get("description") or event.get("description") or "").lower()
        return level >= 5 and any(k in desc for k in ("auth", "login", "sshd", "password", "brute"))

    def _is_syscheck_modification(self, event: dict) -> bool:
        if event.get("event_type") in ("file_modified", "file_deleted", "syscheck"):
            return True
        if isinstance(event.get("syscheck"), dict) and event["syscheck"]:
            return True
        rule = event.get("rule") if isinstance(event.get("rule"), dict) else {}
        groups = {str(g).lower() for g in (event.get("rule_groups") or rule.get("groups") or [])}
        return "syscheck" in groups

    def evaluate(self, event: dict, now: float | None = None) -> dict | None:
        """Evaluate a log event against velocity rules and return boost metadata if triggered."""
        if not isinstance(event, dict):
            return None

        ts = time.monotonic() if now is None else now
        source_ip = str(event.get("source_ip") or "").strip()

        # Rule 1: Brute-Force Login Burst (>= 10 auth failures in 60s)
        if source_ip and not _is_allowlisted_ip(source_ip) and self._is_auth_failure(event):
            dq = self._auth_failures[source_ip]
            dq.append((ts, 1))
            _prune_deque(dq, ts - self.brute_force_window)
            if len(dq) >= self.brute_force_threshold:
                return {
                    "triggered": True,
                    "rule_triggered": "BRUTE_FORCE_VELOCITY",
                    "score_boost": 90,
                    "ioc_type": "ip",
                    "indicator": source_ip,
                    "count": len(dq),
                }

        # Rule 2: Port / Service Sweep (>= 15 distinct dst_ports in 30s)
        dst_port = event.get("dst_port") or event.get("dest_port")
        if source_ip and dst_port is not None and not _is_allowlisted_ip(source_ip):
            dq = self._port_probes[source_ip]
            dq.append((ts, str(dst_port)))
            _prune_deque(dq, ts - self.port_scan_window)
            distinct_ports = {p for _, p in dq}
            if len(distinct_ports) >= self.port_scan_threshold:
                return {
                    "triggered": True,
                    "rule_triggered": "PORT_SCAN_VELOCITY",
                    "score_boost": 85,
                    "ioc_type": "ip",
                    "indicator": source_ip,
                    "count": len(distinct_ports),
                }

        # Rule 3: Ransomware / Rapid File-Modification Burst (>= 20 syscheck events in 10s)
        if self._is_syscheck_modification(event):
            host_key = str(event.get("host") or event.get("agent") or "local-host")
            file_path = str(event.get("file_path") or "")
            dq = self._file_bursts[host_key]
            dq.append((ts, file_path))
            _prune_deque(dq, ts - self.ransomware_window)
            if len(dq) >= self.ransomware_threshold:
                return {
                    "triggered": True,
                    "rule_triggered": "RANSOMWARE_FILE_BURST",
                    "score_boost": 95,
                    "ioc_type": "ip" if source_ip else "host",
                    "indicator": source_ip or host_key,
                    "count": len(dq),
                }

        return None


behavior_engine = BehavioralVelocityEngine()
