import requests
from config import ABUSEIPDB_KEY, VIRUSTOTAL_KEY
import threat_feeds


def _query_virustotal(endpoint: str, label: str) -> dict | None:
    """Query a VirusTotal v3 endpoint and return the `data` object, or None on error/404."""
    if not VIRUSTOTAL_KEY:
        print(f"[WARNING] VIRUSTOTAL_API_KEY not configured; skipping VirusTotal lookup for {label}.")
        return None

    url = f"https://www.virustotal.com/api/v3/{endpoint}"
    headers = {"x-apikey": VIRUSTOTAL_KEY, "accept": "application/json"}

    try:
        response = requests.get(url, headers=headers, timeout=20)
        if response.status_code == 200:
            return response.json().get("data", {})
        if response.status_code == 404:
            print(f"[VT] {label} not found in VirusTotal (404).")
            return None
        if response.status_code == 429:
            print("VirusTotal rate limit reached!")
            return None
        print(f"VirusTotal unexpected status for {label}: {response.status_code}")
        return None
    except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as e:
        print(f"VirusTotal network/parse error for {label}: {e}")
        return None


def check_abuseipdb(ip: str) -> dict:
    """Query AbuseIPDB v2 check endpoint for a public IPv4 address."""
    if not ABUSEIPDB_KEY:
        print(f"[WARNING] ABUSEIPDB_API_KEY not configured; skipping AbuseIPDB lookup for {ip}.")
        return {"abuse_score": 0, "country": "Unknown"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=20)
        if response.status_code == 200:
            data = response.json()
            return {
                "abuse_score": data["data"]["abuseConfidenceScore"],
                "country": data["data"].get("countryCode") or "Unknown",
            }
        if response.status_code == 429:
            print("AbuseIPDB rate limit reached!")
            return {"abuse_score": 0, "country": "Unknown"}
        print(f"AbuseIPDB unexpected status: {response.status_code}")
        return {"abuse_score": 0, "country": "Unknown"}
    except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as e:
        print(f"AbuseIPDB network/parse error: {e}")
        return {"abuse_score": 0, "country": "Unknown"}


def check_virustotal(ip: str) -> int:
    """Return the VirusTotal malicious vendor count for an IPv4 address."""
    data = _query_virustotal(f"ip_addresses/{ip}", ip)
    if not data:
        return 0
    stats = data.get("attributes", {}).get("last_analysis_stats", {})
    return stats.get("malicious", 0)


def enrich_ip(ip: str) -> dict:
    """Enrich an IPv4 address via local offline threat feeds first, then AbuseIPDB + VirusTotal."""
    feed_hit = threat_feeds.lookup(ip, ioc_type="ip")
    if feed_hit:
        print(f"[FEED-HIT] IP {ip} matched {feed_hit['source']} (API calls saved).")
        return {
            "ioc_type": "ip",
            "indicator": ip,
            "ip": ip,
            "abuse_score": feed_hit["score"],
            "country": "Feed",
            "vt_malicious": 10,
            "source": feed_hit["source"],
            "api_calls_saved": True,
        }

    abuse_data = check_abuseipdb(ip)
    vt_malicious = check_virustotal(ip)
    return {
        "ioc_type": "ip",
        "indicator": ip,
        "ip": ip,
        "abuse_score": abuse_data["abuse_score"],
        "country": abuse_data["country"],
        "vt_malicious": vt_malicious,
        "source": "external_api",
        "api_calls_saved": False,
    }


def enrich_hash(sha256: str) -> dict:
    """Enrich a SHA-256 hash via local offline threat feeds first, then VirusTotal."""
    feed_hit = threat_feeds.lookup(sha256, ioc_type="hash")
    if feed_hit:
        print(f"[FEED-HIT] HASH {sha256} matched {feed_hit['source']} (API calls saved).")
        return {
            "ioc_type": "hash",
            "indicator": sha256,
            "country": "N/A",
            "abuse_score": feed_hit["score"],
            "vt_malicious": 10,
            "vt_suspicious": 0,
            "file_type": "Threat Feed Match",
            "source": feed_hit["source"],
            "api_calls_saved": True,
        }

    data = _query_virustotal(f"files/{sha256}", sha256)
    attributes = data.get("attributes", {}) if data else {}
    stats = attributes.get("last_analysis_stats", {})
    file_type = (
        attributes.get("type_description")
        or attributes.get("meaningful_name")
        or "Unknown"
    )
    return {
        "ioc_type": "hash",
        "indicator": sha256,
        "country": "N/A",
        "abuse_score": 0,
        "vt_malicious": stats.get("malicious", 0),
        "vt_suspicious": stats.get("suspicious", 0),
        "file_type": file_type,
        "source": "external_api",
        "api_calls_saved": False,
    }


def enrich_domain(domain: str) -> dict:
    """Enrich a domain via local offline threat feeds first, then VirusTotal."""
    feed_hit = threat_feeds.lookup(domain, ioc_type="domain")
    if feed_hit:
        print(f"[FEED-HIT] DOMAIN {domain} matched {feed_hit['source']} (API calls saved).")
        return {
            "ioc_type": "domain",
            "indicator": domain,
            "country": "N/A",
            "abuse_score": feed_hit["score"],
            "vt_malicious": 10,
            "vt_suspicious": 0,
            "registrar": "Threat Feed Match",
            "categories": {},
            "source": feed_hit["source"],
            "api_calls_saved": True,
        }

    data = _query_virustotal(f"domains/{domain}", domain)
    attributes = data.get("attributes", {}) if data else {}
    stats = attributes.get("last_analysis_stats", {})
    return {
        "ioc_type": "domain",
        "indicator": domain,
        "country": "N/A",
        "abuse_score": 0,
        "vt_malicious": stats.get("malicious", 0),
        "vt_suspicious": stats.get("suspicious", 0),
        "registrar": attributes.get("registrar", "Unknown"),
        "categories": attributes.get("categories", {}),
        "source": "external_api",
        "api_calls_saved": False,
    }
