import ipaddress
import os
import re
import requests
import config

SHA256_HEX_RE = re.compile(r"^[a-fA-F0-9]{64}$")

_feed_cache: dict = {
    "mtimes": {},
    "ips": {},       # ip_str -> feed_name
    "domains": {},   # domain_str -> feed_name
    "hashes": {},    # hash_str -> feed_name
    "cidrs": [],     # list of (ip_network, feed_name)
}


def ensure_starter_feed(feeds_dir: str | None = None) -> str:
    """Create `THREAT_FEEDS_DIR` and a starter `local_custom_blocklist.txt` if missing."""
    target_dir = config.THREAT_FEEDS_DIR if feeds_dir is None else feeds_dir
    os.makedirs(target_dir, exist_ok=True)
    starter_path = os.path.join(target_dir, "local_custom_blocklist.txt")
    if not os.path.exists(starter_path):
        with open(starter_path, "w", encoding="utf-8") as f:
            f.write(
                "# AegisTriage Local Offline Threat Feed\n"
                "# Add one IP, CIDR (e.g. 203.0.113.0/24), domain, or SHA-256 hash per line.\n"
                "# Lines starting with # or ; are ignored.\n"
            )
    return starter_path


def _parse_feed_token(raw_line: str) -> str | None:
    """Extract the indicator/CIDR token from a blocklist line, stripping comments."""
    line = raw_line.strip()
    if not line or line.startswith("#") or line.startswith(";"):
        return None
    # Handle Spamhaus DROP format: "1.2.3.0/24 ; SBL12345"
    for sep in ("#", ";", ","):
        if sep in line:
            line = line.split(sep, 1)[0].strip()
    return line.split()[0].strip() if line else None


def _reload_if_changed(feeds_dir: str | None = None) -> None:
    """Reload `.txt`/`.csv` threat feeds into memory only when file mtimes change."""
    target_dir = config.THREAT_FEEDS_DIR if feeds_dir is None else feeds_dir
    ensure_starter_feed(target_dir)

    current_mtimes: dict[str, float] = {}
    for entry in sorted(os.listdir(target_dir)):
        if not entry.lower().endswith((".txt", ".csv")):
            continue
        full_path = os.path.join(target_dir, entry)
        if os.path.isfile(full_path):
            current_mtimes[entry] = os.path.getmtime(full_path)

    if current_mtimes == _feed_cache["mtimes"]:
        return

    ips: dict[str, str] = {}
    domains: dict[str, str] = {}
    hashes: dict[str, str] = {}
    cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []

    for fname in current_mtimes:
        full_path = os.path.join(target_dir, fname)
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                for raw_line in f:
                    token = _parse_feed_token(raw_line)
                    if not token:
                        continue
                    if "/" in token:
                        try:
                            net = ipaddress.ip_network(token, strict=False)
                            cidrs.append((net, fname))
                            continue
                        except ValueError:
                            pass
                    try:
                        ip_obj = ipaddress.ip_address(token)
                        ips[str(ip_obj)] = fname
                        continue
                    except ValueError:
                        pass
                    if SHA256_HEX_RE.match(token):
                        hashes[token.lower()] = fname
                    elif "." in token:
                        domains[token.lower().strip(".")] = fname
        except OSError:
            continue

    _feed_cache["mtimes"] = current_mtimes
    _feed_cache["ips"] = ips
    _feed_cache["domains"] = domains
    _feed_cache["hashes"] = hashes
    _feed_cache["cidrs"] = cidrs


def lookup(indicator: str, ioc_type: str | None = None, feeds_dir: str | None = None) -> dict | None:
    """Check local offline threat feeds in memory; return hit metadata or None."""
    _reload_if_changed(feeds_dir=feeds_dir)
    norm = str(indicator or "").strip()
    if not norm:
        return None

    feed_name: str | None = None
    norm_lower = norm.lower()

    if ioc_type in (None, "ip", "IP"):
        if norm in _feed_cache["ips"]:
            feed_name = _feed_cache["ips"][norm]
        else:
            try:
                ip_obj = ipaddress.ip_address(norm)
                for net, fname in _feed_cache["cidrs"]:
                    if ip_obj in net:
                        feed_name = fname
                        break
            except ValueError:
                pass

    if not feed_name and ioc_type in (None, "hash", "HASH"):
        feed_name = _feed_cache["hashes"].get(norm_lower)

    if not feed_name and ioc_type in (None, "domain", "DOMAIN"):
        feed_name = _feed_cache["domains"].get(norm_lower.strip("."))

    if not feed_name:
        return None

    return {
        "matched": True,
        "score": 95,
        "source": f"local_threat_feed:{feed_name}",
        "feed_name": feed_name,
        "api_calls_saved": True,
    }


def sync_threat_feeds(dry_run: bool = False, feeds_dir: str | None = None) -> dict:
    """Download/refresh configured public plain-text blocklists into `THREAT_FEEDS_DIR`."""
    target_dir = config.THREAT_FEEDS_DIR if feeds_dir is None else feeds_dir
    ensure_starter_feed(target_dir)

    updated: list[str] = []
    failed: list[str] = []

    for idx, url in enumerate(config.THREAT_FEED_URLS, start=1):
        fname = os.path.basename(url.split("?", 1)[0]) or f"feed_{idx}.txt"
        if not fname.lower().endswith(".txt"):
            fname = f"{fname}.txt"
        dest_path = os.path.join(target_dir, fname)

        if dry_run:
            print(f"[DRY-RUN][FEEDS] Would download {url} -> {dest_path}")
            updated.append(fname)
            continue

        try:
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200 and resp.text.strip():
                with open(dest_path, "w", encoding="utf-8") as f:
                    f.write(resp.text)
                updated.append(fname)
                print(f"[FEEDS] Synced {fname} from {url}")
            else:
                failed.append(url)
                print(f"[WARNING][FEEDS] Unexpected status {resp.status_code} for {url}")
        except requests.exceptions.RequestException as e:
            failed.append(url)
            print(f"[WARNING][FEEDS] Failed to sync {url}: {e}")

    _feed_cache["mtimes"] = {}
    return {"updated": updated, "failed": failed}
