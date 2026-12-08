import ipaddress
import json
import os
import re
import config

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

DEFAULT_WHITELIST = {
    "description": (
        "AegisTriage Hard Allowlist - Protected IPs, CIDRs, domains, and file hashes "
        "that can NEVER be blocked or quarantined."
    ),
    "ips": ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"],
    "cidrs": ["8.8.8.0/24", "1.1.1.0/24"],
    "domains": [
        "google.com",
        "googleapis.com",
        "microsoft.com",
        "windowsupdate.com",
        "github.com",
        "wazuh.com",
    ],
    "hashes": [],
}

_cache: dict = {
    "path": None,
    "mtime": None,
    "ips": set(),
    "cidrs": [],
    "domains": set(),
    "hashes": set(),
}


def _get_whitelist_path() -> str:
    """Return the configured whitelist file path from `config.WHITELIST_FILE`."""
    return getattr(config, "WHITELIST_FILE", os.path.join(config.BASE_DIR, "whitelist.json"))


def ensure_default_whitelist(filepath: str | None = None) -> str:
    """Create a default `whitelist.json` if missing or empty."""
    target = filepath or _get_whitelist_path()
    if not os.path.exists(target) or os.path.getsize(target) == 0:
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_WHITELIST, f, indent=2)
            f.write("\n")
    return target


def _reload_if_changed(filepath: str | None = None) -> None:
    """Hot-reload `whitelist.json` into memory when file path or `mtime` changes."""
    target = ensure_default_whitelist(filepath)
    try:
        mtime = os.path.getmtime(target)
    except OSError:
        return

    if _cache["path"] == target and _cache["mtime"] == mtime:
        return

    try:
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError):
        return

    if not isinstance(data, dict):
        return

    ips: set[str] = set()
    for raw_ip in data.get("ips", []):
        try:
            ips.add(str(ipaddress.ip_address(str(raw_ip).strip())))
        except ValueError:
            continue

    cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for raw_cidr in data.get("cidrs", []):
        cidr_str = str(raw_cidr).strip()
        if not cidr_str:
            continue
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
            cidrs.append((net, cidr_str))
        except ValueError:
            continue

    domains: set[str] = {
        str(d).strip().lower().strip(".")
        for d in data.get("domains", [])
        if str(d).strip()
    }
    hashes: set[str] = {
        str(h).strip().lower()
        for h in data.get("hashes", [])
        if str(h).strip()
    }

    _cache["path"] = target
    _cache["mtime"] = mtime
    _cache["ips"] = ips
    _cache["cidrs"] = cidrs
    _cache["domains"] = domains
    _cache["hashes"] = hashes


def _detect_ioc_type(indicator: str, ioc_type: str) -> str:
    """Normalize explicit `ioc_type` or infer IP / HASH / DOMAIN when `AUTO`."""
    norm_type = str(ioc_type or "AUTO").strip().upper()
    if norm_type in ("IP", "IPV4", "IPV6"):
        return "IP"
    if norm_type in ("DOMAIN", "URL", "HOSTNAME"):
        return "DOMAIN"
    if norm_type in ("HASH", "MD5", "SHA1", "SHA256"):
        return "HASH"

    try:
        ipaddress.ip_address(indicator)
        return "IP"
    except ValueError:
        pass

    if SHA256_RE.match(indicator):
        return "HASH"
    return "DOMAIN"


def is_allowlisted(indicator: str, ioc_type: str = "AUTO") -> tuple[bool, str]:
    """Check if an indicator is protected by `whitelist.json` or core loopback rules.

    Returns `(True, reason)` if allowlisted, or `(False, "")` otherwise.
    """
    norm = str(indicator or "").strip()
    if not norm:
        return False, ""

    _reload_if_changed()
    resolved_type = _detect_ioc_type(norm, ioc_type)

    if resolved_type == "IP":
        try:
            ip_obj = ipaddress.ip_address(norm)
        except ValueError:
            return False, ""

        ip_str = str(ip_obj)
        if ip_obj.is_loopback:
            return True, f"Core loopback IP ({ip_str})"
        if ip_obj.is_private or ip_obj.is_link_local:
            return True, f"Core private/RFC1918 IP ({ip_str})"
        if ip_str in _cache["ips"]:
            return True, f"Exact allowlisted IP ({ip_str})"
        for net, cidr_str in _cache["cidrs"]:
            if ip_obj in net:
                return True, f"Allowlisted CIDR ({cidr_str})"
        return False, ""

    if resolved_type == "DOMAIN":
        host = norm.lower().strip(".")
        if host == "localhost" or host.endswith((".local", ".lan", ".localhost")):
            return True, f"Core local domain ({host})"
        for allowed in _cache["domains"]:
            if host == allowed or host.endswith(f".{allowed}"):
                return True, f"Allowlisted domain ({allowed})"
        return False, ""

    if resolved_type == "HASH":
        hash_lower = norm.lower()
        if hash_lower in _cache["hashes"]:
            return True, f"Allowlisted hash ({hash_lower[:12]}...)"
        return False, ""

    return False, ""
