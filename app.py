from flask import Flask, render_template, jsonify, request, Response
import csv
from io import StringIO
from datetime import datetime
from models import (
    init_db, get_recent_iocs, get_threat_trend, get_type_distribution,
    get_threat_level_distribution, get_stats, get_ip_addresses,
    add_tag, save_lookup, get_lookup_history, insert_ioc
)
from utils import vt_lookup, abuseipdb_lookup, calculate_risk
from config import SECRET_KEY, SEED_SECRET
from threat_updater import start_scheduler
import threading

app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY

# Initialize DB indexes
init_db()

# Start background scheduler
threading.Thread(target=start_scheduler, daemon=True).start()

# -------------------- API Routes --------------------
@app.route('/api/iocs')
def api_iocs():
    iocs = get_recent_iocs(50)
    for ioc in iocs:
        ioc['_id'] = str(ioc['_id'])
        ioc['last_seen'] = ioc['last_seen'].isoformat()
        if 'created_at' in ioc:
            ioc['created_at'] = ioc['created_at'].isoformat()
    return jsonify(iocs)

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

@app.route('/api/trend')
def api_trend():
    return jsonify(get_threat_trend(7))

@app.route('/api/types')
def api_types():
    return jsonify(get_type_distribution())

@app.route('/api/threat-levels')
def api_threat_levels():
    levels = get_threat_level_distribution()
    # Convert to dict for easy consumption
    result = {'High': 0, 'Medium': 0, 'Low': 0}
    for item in levels:
        result[item['_id']] = item['count']
    return jsonify(result)

@app.route('/api/geoips')
def api_geoips():
    ips = get_ip_addresses(50)
    return jsonify([ip['value'] for ip in ips])

@app.route('/tag', methods=['POST'])
def tag_ioc():
    data = request.json
    value = data.get('value')
    tag = data.get('tag')
    if not value or not tag:
        return jsonify({'error': 'Missing value or tag'}), 400
    success = add_tag(value, tag)
    if not success:
        return jsonify({'error': 'IOC not found'}), 404
    return jsonify({'success': True})

@app.route('/api/add_ioc', methods=['POST'])
def add_ioc():
    """Manually add an IOC from lookup page."""
    data = request.json
    value = data.get('value')
    ioc_type = data.get('type')
    tags = data.get('tags', '').split(',') if data.get('tags') else []
    vt_result = data.get('vt_result')
    abuse_result = data.get('abuse_result')
    if not value or not ioc_type:
        return jsonify({'error': 'Missing data'}), 400
    # Determine threat level based on VT malicious count
    malicious = vt_result.get('malicious', 0) if vt_result else 0
    if malicious > 5:
        level = 'High'
    elif malicious > 0:
        level = 'Medium'
    else:
        level = 'Low'
    # Clean tags
    tags = [t.strip() for t in tags if t.strip()]
    insert_ioc({
        'value': value,
        'type': ioc_type,
        'threat_level': level,
        'source': 'Manual lookup',
        'tags': tags,
        'last_seen': datetime.utcnow(),
        'details': {'virustotal': vt_result, 'abuseipdb': abuse_result}
    })
    return jsonify({'success': True})

@app.route('/api/lookup_history/<target>')
def lookup_history(target):
    history = get_lookup_history(target)
    return jsonify(history)

# -------------------- Page Routes --------------------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/lookup', methods=['GET', 'POST'])
def lookup():
    if request.method == 'POST':
        target = request.form.get('target', '').strip()
        if not target:
            return render_template('lookup.html', error='Please enter an IP or domain')
        import re
        is_ip = re.match(r'^\d+\.\d+\.\d+\.\d+$', target)
        results = {}
        vt = vt_lookup(target)
        results['virustotal'] = vt
        if is_ip:
            results['abuseipdb'] = abuseipdb_lookup(target)
        else:
            results['abuseipdb'] = None
        # Calculate risk score
        risk = calculate_risk(vt, results.get('abuseipdb'))
        # Save lookup
        save_lookup(target, is_ip, results)
        # Fetch history
        history = get_lookup_history(target)
        return render_template('lookup.html', target=target, results=results,
                               is_ip=is_ip, risk=risk, history=history)
    return render_template('lookup.html')

@app.route('/export/csv')
def export_csv():
    iocs = get_recent_iocs(10000)
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['Value', 'Type', 'Threat Level', 'Last Seen', 'Tags', 'Source'])
    for ioc in iocs:
        cw.writerow([
            ioc['value'],
            ioc.get('type', ''),
            ioc.get('threat_level', ''),
            ioc.get('last_seen', ''),
            ', '.join(ioc.get('tags', [])),
            ioc.get('source', '')
        ])
    return Response(si.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename=iocs.csv'})

@app.route('/seed')
def seed():
    """Seed the database with sample IOCs (protected by secret)."""
    secret = request.args.get('secret')
    if secret != SEED_SECRET:
        return "Unauthorized", 401
    from datetime import timedelta
    import random
    sample_iocs = [
        {'value': '185.130.5.133', 'type': 'ip', 'threat_level': 'High', 'source': 'AbuseIPDB', 'tags': ['botnet']},
        {'value': '91.240.118.77', 'type': 'ip', 'threat_level': 'High', 'source': 'AbuseIPDB', 'tags': ['malware']},
        {'value': '45.155.205.233', 'type': 'ip', 'threat_level': 'Medium', 'source': 'VirusTotal', 'tags': ['scanner']},
        {'value': 'evil-site.com', 'type': 'domain', 'threat_level': 'High', 'source': 'VirusTotal', 'tags': ['phishing']},
        {'value': 'malicious.net', 'type': 'domain', 'threat_level': 'Medium', 'source': 'VirusTotal', 'tags': []},
        {'value': 'test.com', 'type': 'domain', 'threat_level': 'Low', 'source': 'Manual', 'tags': []},
    ]
    for s in sample_iocs:
        s['last_seen'] = datetime.utcnow() - timedelta(days=random.randint(0,5))
        s['details'] = {}
        insert_ioc(s)
    return "Database seeded with sample IOCs."

if __name__ == '__main__':
    app.run(debug=True, threaded=True)