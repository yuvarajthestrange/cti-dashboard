import requests
import re
from config import VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY

def vt_lookup(ip_domain):
    if not VIRUSTOTAL_API_KEY:
        return {'error': 'VirusTotal API key missing'}
    # Determine if IP or domain
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip_domain):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_domain}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{ip_domain}"
    headers = {'x-apikey': VIRUSTOTAL_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        data = r.json()
        attributes = data['data']['attributes']
        stats = attributes.get('last_analysis_stats', {})
        # Extract popular threat categories if available
        categories = attributes.get('popular_threat_category', [])
        if not categories:
            categories = attributes.get('tags', [])  # fallback
        return {
            'malicious': stats.get('malicious', 0),
            'suspicious': stats.get('suspicious', 0),
            'harmless': stats.get('harmless', 0),
            'undetected': stats.get('undetected', 0),
            'categories': categories
        }
    except Exception as e:
        return {'error': str(e)}

def abuseipdb_lookup(ip):
    if not ABUSEIPDB_API_KEY:
        return {'error': 'AbuseIPDB API key missing'}
    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    params = {'ipAddress': ip, 'maxAgeInDays': 90}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=10)
        r.raise_for_status()
        data = r.json()['data']
        return {
            'abuse_confidence': data.get('abuseConfidenceScore', 0),
            'country': data.get('countryCode'),
            'total_reports': data.get('totalReports', 0),
            'last_reported': data.get('lastReportedAt')
        }
    except Exception as e:
        return {'error': str(e)}

def calculate_risk(vt_results, abuse_results=None):
    """Calculate a risk score 0-100 based on VT and AbuseIPDB data."""
    risk = 0
    if 'error' not in vt_results:
        risk += vt_results.get('malicious', 0) * 15
        risk += vt_results.get('suspicious', 0) * 3
    if abuse_results and 'error' not in abuse_results:
        risk += abuse_results.get('abuse_confidence', 0) * 0.5
    return min(int(risk), 100)