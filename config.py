import os
from dotenv import load_dotenv

load_dotenv()
ABUSEIPDB_KEY=os.getenv("ABUSEIPDB_API_KEY")
VIRUSTOTAL_KEY=os.getenv("VIRUSTOTAL_API_KEY")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
