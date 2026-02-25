from apscheduler.schedulers.background import BackgroundScheduler
from utils import vt_lookup, abuseipdb_lookup
from models import insert_ioc
import random
from datetime import datetime

def update_feeds():
    """Fetch new IOCs from a static list (simulate real feed)."""
    # In production, replace with actual feed API calls (e.g., AlienVault OTX)
    sample_iocs = [
        {'value': '185.130.5.133', 'type': 'ip'},
        {'value': '91.240.118.77', 'type': 'ip'},
        {'value': '45.155.205.233', 'type': 'ip'},
        {'value': 'malicious-site.com', 'type': 'domain'},
        {'value': 'phishing.org', 'type': 'domain'},
    ]
    for ioc in sample_iocs:
        if ioc['type'] == 'ip':
            vt = vt_lookup(ioc['value'])
            abuse = abuseipdb_lookup(ioc['value'])
            # Determine threat level
            malicious = vt.get('malicious', 0) if not isinstance(vt, dict) or 'error' not in vt else 0
            abuse_score = abuse.get('abuse_confidence', 0) if not isinstance(abuse, dict) or 'error' not in abuse else 0
            if malicious > 5 or abuse_score > 50:
                level = 'High'
            elif malicious > 0 or abuse_score > 10:
                level = 'Medium'
            else:
                level = 'Low'
            insert_ioc({
                'value': ioc['value'],
                'type': ioc['type'],
                'threat_level': level,
                'source': 'VirusTotal+AbuseIPDB',
                'tags': [],
                'last_seen': datetime.utcnow(),
                'details': {'virustotal': vt, 'abuseipdb': abuse}
            })
        else:
            vt = vt_lookup(ioc['value'])
            malicious = vt.get('malicious', 0) if not isinstance(vt, dict) or 'error' not in vt else 0
            level = 'High' if malicious > 5 else 'Medium' if malicious > 0 else 'Low'
            insert_ioc({
                'value': ioc['value'],
                'type': ioc['type'],
                'threat_level': level,
                'source': 'VirusTotal',
                'tags': [],
                'last_seen': datetime.utcnow(),
                'details': {'virustotal': vt}
            })
    print(f"Threat feed updated at {datetime.utcnow()}")

def start_scheduler():
    scheduler = BackgroundScheduler()
    scheduler.add_job(func=update_feeds, trigger="interval", seconds=300)
    scheduler.start()