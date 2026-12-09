import os
import platform
from dotenv import load_dotenv

load_dotenv()
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ABUSEIPDB_KEY=os.getenv("ABUSEIPDB_API_KEY")
VIRUSTOTAL_KEY=os.getenv("VIRUSTOTAL_API_KEY")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

# Log Lifecycle & Retention Settings
HOT_LOG_DIR = os.getenv("HOT_LOG_DIR", "logs/hot")
ARCHIVE_LOG_DIR = os.getenv("ARCHIVE_LOG_DIR", "logs/archive")
HOT_RETENTION_DAYS = int(os.getenv("HOT_RETENTION_DAYS", "7"))
NORMAL_ARCHIVE_DAYS = int(os.getenv("NORMAL_ARCHIVE_DAYS", "90"))
MALICIOUS_ARCHIVE_DAYS = int(os.getenv("MALICIOUS_ARCHIVE_DAYS", "180"))

# Telegram Alert Rate-Limiting Settings
TELEGRAM_RATE_LIMIT_MAX = int(os.getenv("TELEGRAM_RATE_LIMIT_MAX", "5"))
TELEGRAM_RATE_LIMIT_WINDOW = int(os.getenv("TELEGRAM_RATE_LIMIT_WINDOW", "300"))

# Multi-Target Network Containment Settings ("local", "wazuh", "webhook")
CONTAINMENT_MODES = [
    m.strip().lower()
    for m in os.getenv("CONTAINMENT_MODES", "local").split(",")
    if m.strip()
]

# Wazuh Manager REST API Active Response Settings
WAZUH_API_URL = os.getenv("WAZUH_API_URL", "").rstrip("/")
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "")
WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD") or os.getenv("WAZUH_API_PASS", "")
WAZUH_VERIFY_SSL = os.getenv("WAZUH_VERIFY_SSL", "False").strip().lower() in ("true", "1", "yes")
WAZUH_AR_COMMAND = os.getenv("WAZUH_AR_COMMAND", "firewall-drop")
WAZUH_AGENTS_LIST = os.getenv("WAZUH_AGENTS_LIST", "all")

# Central Firewall / Gateway Webhook Settings
FIREWALL_WEBHOOK_URL = os.getenv("FIREWALL_WEBHOOK_URL", "")
FIREWALL_WEBHOOK_TOKEN = os.getenv("FIREWALL_WEBHOOK_TOKEN", "")

# Domain Sinkholing & File Quarantine Settings
QUARANTINE_DIR = os.getenv("QUARANTINE_DIR", os.path.join(BASE_DIR, "quarantine"))
_DEFAULT_HOSTS_FILE = (
    r"C:\Windows\System32\drivers\etc\hosts"
    if platform.system() == "Windows"
    else "/etc/hosts"
)
HOSTS_FILE_PATH = os.getenv("HOSTS_FILE_PATH", _DEFAULT_HOSTS_FILE)
ENABLE_DOMAIN_SINKHOLE = os.getenv("ENABLE_DOMAIN_SINKHOLE", "True").strip().lower() in ("true", "1", "yes")
ENABLE_FILE_QUARANTINE = os.getenv("ENABLE_FILE_QUARANTINE", "True").strip().lower() in ("true", "1", "yes")

# Offline Threat Feeds Settings
THREAT_FEEDS_DIR = os.getenv("THREAT_FEEDS_DIR", os.path.join(BASE_DIR, "feeds"))
_DEFAULT_FEED_URLS = (
    "https://www.spamhaus.org/drop/drop.txt,"
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
)
THREAT_FEED_URLS = [
    u.strip()
    for u in os.getenv("THREAT_FEED_URLS", _DEFAULT_FEED_URLS).split(",")
    if u.strip()
]

# Database, Allowlist, Log Sources & Hosts Tag Compatibility
DB_PATH = os.getenv("DB_PATH", "soar.db")
WHITELIST_FILE = os.getenv("WHITELIST_FILE", os.path.join(BASE_DIR, "whitelist.json"))
LOG_SOURCES_FILE = os.getenv("LOG_SOURCES_FILE", os.path.join(BASE_DIR, "log_sources.json"))
HOSTS_BLOCK_TAG = "# AEGISTRIAGE-BLOCK"

# Universal Webhook Receiver Settings
WEBHOOK_ENABLED = os.getenv("WEBHOOK_ENABLED", "true").strip().lower() in ("true", "1", "yes")
WEBHOOK_HOST = os.getenv("WEBHOOK_HOST", "127.0.0.1").strip() or "127.0.0.1"
WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "8080"))
WEBHOOK_SECRET_TOKEN = os.getenv("WEBHOOK_SECRET_TOKEN", "").strip()
WEBHOOK_INGEST_FILE = os.getenv("WEBHOOK_INGEST_FILE", os.path.join(BASE_DIR, "logs", "webhook_ingest.json"))

# Dashboard Authentication & Role-Based Access Control (RBAC)
DASHBOARD_ADMIN_USER = os.getenv("DASHBOARD_ADMIN_USER", "admin")
DASHBOARD_ADMIN_PASS = os.getenv("DASHBOARD_ADMIN_PASS", "admin123")
DASHBOARD_VIEWER_USER = os.getenv("DASHBOARD_VIEWER_USER", "viewer")
DASHBOARD_VIEWER_PASS = os.getenv("DASHBOARD_VIEWER_PASS", "viewer123")
