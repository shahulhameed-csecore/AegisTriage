import ipaddress
import json
import re
from urllib.parse import urlparse

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b")

BENIGN_DOMAINS = {
    "localhost",
    "example.com",
    "schema.org",
    "w3.org",
    "github.com",
    "virustotal.com",
    "abuseipdb.com",
}

LOCAL_TLDS = (".local", ".lan", ".localhost", ".internal")

IGNORED_FILE_EXTENSIONS = {
    "json", "log", "txt", "db", "py", "md", "csv",
    "xml", "yml", "yaml", "exe", "dll", "ps1", "bat", "tmp",
}


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    """Return unique items while preserving their first-seen order."""
    return list(dict.fromkeys(items))


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True only if `ip_str` is a valid, globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    return True


def extract_public_ips_from_text(text: str) -> list[str]:
    """Extract unique globally routable public IPv4 addresses from raw text."""
    public_ips = [ip for ip in IP_PATTERN.findall(text) if is_public_routable_ip(ip)]
    return _dedupe_preserve_order(public_ips)


def extract_sha256_hashes_from_text(text: str) -> list[str]:
    """Extract unique lowercase SHA-256 hex digests from raw text."""
    hashes = [match.lower() for match in SHA256_PATTERN.findall(text)]
    return _dedupe_preserve_order(hashes)


def _is_valid_suspicious_domain(hostname: str) -> bool:
    """Return True if `hostname` is a valid, non-benign, non-local domain name."""
    host = hostname.strip(".").lower()
    if not host or "." not in host:
        return False

    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass

    if host.endswith(LOCAL_TLDS):
        return False

    if any(host == benign or host.endswith(f".{benign}") for benign in BENIGN_DOMAINS):
        return False

    tld = host.rsplit(".", 1)[-1]
    if tld in IGNORED_FILE_EXTENSIONS:
        return False

    return True


def extract_domains_from_text(text: str) -> list[str]:
    """Extract unique suspicious domains (including hostnames from URLs) from raw text."""
    candidates: list[str] = []

    for url in URL_PATTERN.findall(text):
        parsed = urlparse(url)
        if parsed.hostname:
            candidates.append(parsed.hostname)

    # Strip full URLs before matching bare domains so URL path segments (e.g. /eicar.com) aren't misread as domains
    text_without_urls = URL_PATTERN.sub(" ", text)
    for domain in DOMAIN_PATTERN.findall(text_without_urls):
        candidates.append(domain)

    filtered = [d.strip(".").lower() for d in candidates if _is_valid_suspicious_domain(d)]
    return _dedupe_preserve_order(filtered)


def extract_iocs_from_text(text: str) -> dict[str, list[str]]:
    """Extract all supported IOC types (IPs, SHA-256 hashes, domains) from raw text."""
    if not text or not isinstance(text, str):
        return {"ips": [], "hashes": [], "domains": []}
    return {
        "ips": extract_public_ips_from_text(text),
        "hashes": extract_sha256_hashes_from_text(text),
        "domains": extract_domains_from_text(text),
    }


def parse_log_file(filepath: str) -> list[str]:
    """Read an entire log file and return all unique public IPv4 addresses."""
    with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
        log_data = file.read()
    return extract_public_ips_from_text(log_data)


def parse_log_file_iocs(filepath: str) -> dict[str, list[str]]:
    """Read an entire log file and return all unique IPs, SHA-256 hashes, and domains."""
    with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
        log_data = file.read()
    return extract_iocs_from_text(log_data)


def normalize_ioc_type(ioc_type: str) -> str:
    """Normalize an IOC type string to `'IP'`, `'DOMAIN'`, or `'HASH'`."""
    norm = str(ioc_type or "").strip().upper()
    if norm in ("IP", "IPV4", "IPV6"):
        return "IP"
    if norm in ("DOMAIN", "URL", "HOSTNAME"):
        return "DOMAIN"
    if norm in ("HASH", "MD5", "SHA1", "SHA256"):
        return "HASH"
    return norm


def extract_event_metadata(raw_line: str) -> dict[str, str | None]:
    """Extract optional `file_path`, `source_ip`, and `source_domain` from a log line."""
    file_path: str | None = None
    source_ip: str | None = None
    source_domain: str | None = None

    if not raw_line or not isinstance(raw_line, str):
        return {"file_path": None, "source_ip": None, "source_domain": None}

    try:
        obj = json.loads(raw_line.lstrip("\ufeff"))
    except (ValueError, TypeError):
        obj = None

    if isinstance(obj, dict):
        syscheck = obj.get("syscheck") if isinstance(obj.get("syscheck"), dict) else {}
        data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
        result = obj.get("result") if isinstance(obj.get("result"), dict) else {}

        for candidate in (
            syscheck.get("path"),
            data.get("file_path"),
            data.get("path"),
            result.get("file_path"),
            obj.get("file_path"),
        ):
            if isinstance(candidate, str) and candidate.strip():
                file_path = candidate.strip()
                break

        for ip_cand in (
            data.get("srcip"),
            result.get("src_ip"),
            result.get("src"),
            result.get("clientip"),
            result.get("dest"),
            obj.get("source_ip"),
            obj.get("ip"),
            obj.get("indicator"),
        ):
            if isinstance(ip_cand, str) and is_public_routable_ip(ip_cand):
                source_ip = ip_cand.strip()
                break

        for dom_cand in (
            obj.get("source_domain"),
            obj.get("domain"),
            result.get("domain"),
            result.get("url"),
            data.get("url"),
            obj.get("url"),
        ):
            if isinstance(dom_cand, str) and dom_cand.strip():
                domains = extract_domains_from_text(dom_cand)
                if domains:
                    source_domain = domains[0]
                    break

    if not source_ip:
        ips = extract_public_ips_from_text(raw_line)
        if ips:
            source_ip = ips[0]
    if not source_domain:
        domains = extract_domains_from_text(raw_line)
        if domains:
            source_domain = domains[0]

    return {
        "file_path": file_path,
        "source_ip": source_ip,
        "source_domain": source_domain,
    }
