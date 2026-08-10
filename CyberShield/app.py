import os
import re
import pickle
import sqlite3
import csv
import io
from collections import Counter
from datetime import datetime, timedelta
from urllib.parse import urlparse
from flask import Flask, Response, render_template, request, redirect, url_for, session, jsonify
from modules.packet_monitor import alerts, start_monitor
from threading import Thread


def detect_phishing(url):
    score = 0
    reasons = []

    normalized_url = url if '://' in url else 'http://' + url
    parsed_url = urlparse(normalized_url)
    hostname = parsed_url.hostname.lower() if parsed_url.hostname else ''
    path = parsed_url.path or ''
    query = parsed_url.query or ''
    netloc = parsed_url.netloc.lower()
    url_lower = normalized_url.lower()

    # 1. No HTTPS
    if not normalized_url.startswith('https://'):
        score += 25
        reasons.append('No HTTPS')

    # 2. Malformed hostname or missing host
    if not hostname:
        score += 40
        reasons.append('Malformed URL or missing hostname')

    # 3. IP address in hostname
    if re.search(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', hostname):
        score += 40
        reasons.append('Uses IP address instead of domain')

    # 4. Suspicious hostname formatting
    if hostname.startswith('-') or hostname.endswith('-'):
        score += 15
        reasons.append('Invalid hyphen placement in hostname')

    if '..' in hostname:
        score += 20
        reasons.append('Double dot in hostname')

    if hostname.startswith('xn--') or 'xn--' in hostname:
        score += 25
        reasons.append('Punycode/IDN domain detected')

    if parsed_url.port and parsed_url.port not in (80, 443):
        score += 15
        reasons.append('Nonstandard port found in URL')

    suspicious_tlds = ['.ml', '.tk', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.bid', '.win', '.loan', '.review', '.stream']
    if any(hostname.endswith(tld) for tld in suspicious_tlds):
        score += 25
        reasons.append('Suspicious domain extension')

    if hostname.endswith('trycloudflare.com'):
        score += 40
        reasons.append('TryCloudflare-hosted URL flagged as suspicious')

    domain_parts = hostname.split('.') if hostname else []
    subdomain_parts = domain_parts[:-2] if len(domain_parts) > 2 else []

    if len(subdomain_parts) >= 1 and domain_parts[0] not in ('www', 'm', 'app'):
        score += 15
        reasons.append('Unusual subdomain structure detected')

    if len(subdomain_parts) >= 2:
        score += 18
        reasons.append('Multiple subdomains detected')

    if len(subdomain_parts) >= 3:
        score += 20
        reasons.append('Deep subdomain structure detected')

    if len(subdomain_parts) >= 4:
        score += 25
        reasons.append('Excessive subdomain depth detected')

    if any(len(label) > 20 for label in domain_parts):
        score += 18
        reasons.append('Unusually long domain segment detected')

    if any(label.count('-') >= 3 for label in domain_parts):
        score += 20
        reasons.append('Highly hyphenated domain label detected')

    if any(part.isnumeric() and len(part) > 2 for part in domain_parts):
        score += 15
        reasons.append('Numeric domain segment detected')

    if any(token in label for label in subdomain_parts for token in ['secure', 'login', 'signin', 'auth', 'update', 'verify', 'account', 'portal', 'support']):
        score += 25
        reasons.append('Suspicious token found in subdomain')

    # 5. Suspicious URL keywords and path patterns
    suspicious_keywords = [
        'verify', 'secure', 'update', 'account',
        'bank', 'password', 'confirm', 'auth', 'ebay', 'paypal', 'checkout',
        'hack', 'hacked', 'recover', 'recovery', 'reset', 'support', 'security',
        'phishing', 'alert', 'billing', 'invoice', 'ticket', 'fraud', 'scam', 'help'
    ]

    keyword_matches = [word for word in suspicious_keywords if word in url_lower]
    score += len(keyword_matches) * 12
    if keyword_matches:
        reasons.append(f"{len(keyword_matches)} suspicious keyword(s) found")

    # Extra weighting for explicit 'hack' or 'hacked' presence — these are high-risk
    if 'hack' in url_lower or 'hacked' in url_lower:
        # If either appears, add an additional boost beyond keyword matches
        extra = 30
        score += extra
        reasons.append("Explicit 'hack' or 'hacked' token found — increased risk")

    suspicious_paths = ['signin', 'verify', 'auth' , 'secure', 'confirm', 'update', 'account', 'reset', 'recover', 'phishing', 'fraud', 'scam', 'alert', 'billing', 'invoice', 'help', 'support']
    if any(path.lower().startswith('/' + pattern) or '/'+pattern+'/' in path.lower() for pattern in suspicious_paths):
        score += 35
        reasons.append('Suspicious path detected')

    if any(keyword in path.lower() for keyword in ['phishing', 'fraud', 'scam', 'alert', 'billing', 'invoice']):
        score += 30
        reasons.append('Phishing-style path detected')

    if any(param + '=' in query.lower() for param in ['redirect', 'url', 'next', 'return', 'continue', 'dest', 'callback']):
        score += 18
        reasons.append('Potential open redirect parameter found')

    if '@' in normalized_url:
        score += 35
        reasons.append('@ symbol detected in URL')

    if re.search(r'%[0-9A-Fa-f]{2}', normalized_url):
        score += 12
        reasons.append('Encoded characters found in URL')

    if len(url) > 90:
        score += 15
        reasons.append('Very long URL')

    if len(path) > 40:
        score += 12
        reasons.append('Excessively long path segment')

    if len(query) > 25:
        score += 12
        reasons.append('Long query string present')

    if netloc.count('.') > 4:
        score += 18
        reasons.append('Too many dots in hostname or host')

    if '//' in path and not path.startswith('//'):
        score += 10
        reasons.append('Suspicious double slash in URL path')

    known_brand_domains = ['instagram.com', 'facebook.com', 'paypal.com', 'google.com', 'microsoft.com', 'apple.com', 'bankofamerica.com', 'chase.com', 'netflix.com', 'dropbox.com']
    brand_sensitive_paths = ['verify', 'secure', 'auth', 'account', 'reset', 'phishing', 'fraud', 'scam', 'alert', 'billing', 'invoice']

    if any(is_official_brand_domain(hostname, brand) for brand in known_brand_domains):
        if any(path.lower().startswith('/' + pattern) or '/'+pattern+'/' in path.lower() for pattern in brand_sensitive_paths):
            score += 40
            reasons.append('Sensitive path on a known brand domain')
        if any(keyword in path.lower() for keyword in ['phishing', 'fraud', 'scam', 'alert', 'billing', 'invoice']):
            score += 35
            reasons.append('Suspicious brand-domain path detected')
    else:
        for brand in known_brand_domains:
            brand_key = brand.split('.')[0]
            if brand_key in hostname and not is_official_brand_domain(hostname, brand):
                score += 40
                reasons.append(f'Possible fake {brand_key} domain')
                break

    if any(brand in hostname for brand in ['paypal', 'google', 'facebook', 'amazon', 'microsoft', 'apple', 'bank', 'netflix', 'dropbox']):
        if not any(is_official_brand_domain(hostname, f'{brand}.com') for brand in ['paypal', 'google', 'facebook', 'amazon', 'microsoft', 'apple', 'netflix', 'dropbox']):
            score += 25
            reasons.append('Potential brand impersonation in hostname')

    if 'login' in path.lower() and not hostname.endswith('.com'):
        score += 10
        reasons.append('Credential-related path on unusual domain')

    if phishing_model is not None:
        keyword_count = len(keyword_matches)
        model_features = [[len(normalized_url), int(normalized_url.startswith('https://')), keyword_count]]
        try:
            prediction = phishing_model.predict(model_features)[0]
            if prediction == 1:
                score += 20
                reasons.append('ML model flagged this URL as phishing')
            if hasattr(phishing_model, 'predict_proba'):
                probability = phishing_model.predict_proba(model_features)[0][1]
                if probability > 0.70:
                    score += 10
                    reasons.append('ML model probability strongly suspicious')
        except Exception:
            pass

    score = min(score, 100)
    if score >= 60:
        result = 'PHISHING'
    elif score >= 35:
        result = 'SUSPICIOUS'
    else:
        result = 'SAFE'

    return result, score, reasons


def init_db():
    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT,
        score INTEGER,
        result TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)

    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT OR IGNORE INTO users(username,password) VALUES(?,?)",
            ('admin', 'admin')
        )

    conn.commit()
    conn.close()


app = Flask(__name__)
app.secret_key = 'cybershield_secret_key'


@app.route('/', methods=['GET','POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('cybershield.db')
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username,password)
        )

        user = cursor.fetchone()

        conn.close()

        if user:
            session['username'] = username
            return redirect('/dashboard')

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('cybershield.db')
        cursor = conn.cursor()

        cursor.execute(
            "INSERT INTO users(username,password) VALUES(?,?)",
            (username, password)
        )

        conn.commit()
        conn.close()

        return redirect('/')

    return render_template('register.html')


@app.route('/dashboard')
def dashboard():

    if 'username' not in session:
        return redirect('/')

    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scans")
    total_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM scans WHERE result='PHISHING'"
    )
    phishing_count = cursor.fetchone()[0]

    conn.close()

    score = max(0, 100 - (phishing_count * 5))

    return render_template(
        'dashboard.html',
        username=session['username'],
        total_scans=total_scans,
        phishing_count=phishing_count,
        score=score
    )


def build_dashboard_graph_data():
    now = datetime.now()
    labels = []
    data = []

    for index in range(6, -1, -1):
        window_start = now - timedelta(minutes=(index + 1) * 5)
        window_end = now - timedelta(minutes=index * 5)
        labels.append(window_start.strftime('%H:%M'))

        bucket_count = 0
        for alert in alerts:
            try:
                alert_time = datetime.strptime(alert.get('time', '00:00:00'), '%H:%M:%S').replace(
                    year=now.year,
                    month=now.month,
                    day=now.day
                )
                if window_start <= alert_time < window_end:
                    bucket_count += 1
            except ValueError:
                continue

        data.append(bucket_count)

    return {'labels': labels, 'data': data}


@app.route('/dashboard/graph-data')
def dashboard_graph_data():
    if 'username' not in session:
        return jsonify({'labels': [], 'data': []})

    return jsonify(build_dashboard_graph_data())


@app.route('/dashboard/incidents-data')
def dashboard_incidents_data():
    if 'username' not in session:
        return jsonify([])

    incidents = []
    for alert in alerts[:8]:
        incidents.append({
            'time': alert.get('time', ''),
            'ip': alert.get('ip', ''),
            'message': alert.get('message', 'Network Activity Detected')
        })

    return jsonify(incidents)


@app.route('/phishing')
def phishing():
    return render_template('phishing.html')


def is_official_brand_domain(hostname, brand):
    hostname = hostname.lower()
    brand = brand.lower()
    return hostname == brand or hostname.endswith('.' + brand)


def load_phishing_model():
    model_path = 'phishing_model.pkl'
    if os.path.exists(model_path):
        try:
            with open(model_path, 'rb') as f:
                return pickle.load(f)
        except Exception:
            return None
    return None


phishing_model = load_phishing_model()


@app.route('/scan', methods=['POST'])
def scan():

    url = request.form['url'].strip()
    if not url:
        return redirect('/phishing')

    result, score, reasons = detect_phishing(url)

    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO scans(url,score,result) VALUES(?,?,?)',
        (url, score, result)
    )
    conn.commit()
    conn.close()

    return render_template(
        'result.html',
        url=url,
        score=score,
        result=result,
        reasons=reasons
    )


@app.route('/history')
def history():

    conn = sqlite3.connect('cybershield.db')

    cursor = conn.cursor()

    cursor.execute("SELECT * FROM scans")

    scans = cursor.fetchall()

    conn.close()

    return render_template(
        "history.html",
        scans=scans
    )


@app.route('/report')
def report():

    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()

    cursor.execute("SELECT id, url, score, result FROM scans ORDER BY id DESC")
    scans = cursor.fetchall()

    conn.close()

    ids_report = []
    for alert in alerts:
        ids_report.append({
            'time': alert.get('time', ''),
            'ip': alert.get('ip', ''),
            'message': alert.get('message', 'Network Activity Detected')
        })

    return render_template(
        'report.html',
        scans=scans,
        ids_report=ids_report
    )


@app.route('/report/download')
def download_report():
    """Download the phishing and current IDS reports as a CSV file."""
    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, url, score, result FROM scans ORDER BY id DESC")
    scans = cursor.fetchall()
    conn.close()

    output = io.StringIO(newline='')
    writer = csv.writer(output)
    generated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    writer.writerow(['CYBERSHIELD SECURITY REPORT'])
    writer.writerow(['Generated', generated_at])
    writer.writerow(['Phishing scans', len(scans)])
    writer.writerow(['IDS alerts', len(alerts)])
    writer.writerow([])

    writer.writerow(['PHISHING SCAN RESULTS'])
    writer.writerow(['ID', 'URL', 'Risk Score', 'Result'])

    for scan_id, url, score, result in scans:
        writer.writerow([scan_id, url, score, result])

    writer.writerow([])
    writer.writerow(['IDS ALERTS'])
    writer.writerow(['Time', 'Source IP', 'Severity', 'Alert'])

    for alert in alerts:
        writer.writerow([
            alert.get('time', ''), alert.get('ip', ''), alert.get('severity', 'warning'),
            alert.get('message', 'Network Activity Detected')
        ])

    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=cybershield-report-{timestamp}.csv'}
    )


@app.route('/analytics')
def analytics():

    conn = sqlite3.connect('cybershield.db')
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scans")
    total_scans = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scans WHERE result='PHISHING'")
    phishing_count = cursor.fetchone()[0]

    cursor.execute("SELECT AVG(score) FROM scans")
    average_risk_score = cursor.fetchone()[0] or 0

    conn.close()

    score = max(0, 100 - (phishing_count * 5))
    total_ids_events = len(alerts)
    critical_ids_events = sum(1 for alert in alerts if alert.get('severity') == 'critical')
    warning_ids_events = total_ids_events - critical_ids_events
    phishing_rate = round((phishing_count / total_scans) * 100) if total_scans else 0
    top_sources = Counter(alert.get('ip', 'Unknown') for alert in alerts).most_common(5)
    detection_types = Counter(
        alert.get('message', 'Network Activity Detected') for alert in alerts
    ).most_common(5)

    return render_template(
        'analytics.html',
        total_scans=total_scans,
        phishing_count=phishing_count,
        score=score,
        total_ids_events=total_ids_events,
        critical_ids_events=critical_ids_events,
        warning_ids_events=warning_ids_events,
        phishing_rate=phishing_rate,
        average_risk_score=round(average_risk_score, 1),
        top_sources=top_sources,
        detection_types=detection_types,
        recent_alerts=alerts[:8]
    )


@app.route('/live_ids')
def live_ids():

    return render_template(
        'live_ids.html',
        alerts=alerts
    )


@app.route('/live_ids/alerts')
def live_alerts():
    summary = {
        'total': len(alerts),
        'critical': sum(1 for alert in alerts if alert.get('severity') == 'critical'),
        'warning': sum(1 for alert in alerts if alert.get('severity', 'warning') == 'warning')
    }

    payload = {
        'summary': summary,
        'alerts': [
            {
                'time': alert.get('time', ''),
                'ip': alert.get('ip', ''),
                'message': alert.get('message', 'Network Activity Detected'),
                'severity': alert.get('severity', 'warning')
            }
            for alert in alerts
        ]
    }

    return jsonify(payload)


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect('/')


if __name__ == '__main__':
    init_db()
    # Start packet monitor in a background daemon thread so live IDs update
    try:
        t = Thread(target=start_monitor, daemon=True)
        t.start()
    except Exception:
        # If starting the monitor fails (permissions, missing scapy), continue running the app
        print('Warning: could not start packet monitor in background')

    app.run(debug=True)
