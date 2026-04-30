import os
import re
import json
import sqlite3
from collections import defaultdict
from datetime import datetime
import sys

# Ensure we can import from the backend directory if needed
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'backend')))

try:
    from db import init_db
except ImportError:
    # Fallback if db.py is strictly in backend folder
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
    from db import init_db

# --- DYNAMIC PATH CONFIGURATION ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__)) # scripts/
ROOT_DIR = os.path.abspath(os.path.join(BASE_DIR, '..')) # Project Root

# Adjusted to your backend/logs requirement
LOG_DIR = os.path.join(ROOT_DIR, 'backend', 'logs') 
DB_PATH = os.path.join(ROOT_DIR, 'backend', 'soc.db')
REPORT_DIR = os.path.join(ROOT_DIR, 'backend', 'reports')
TIMELINE_PATH = os.path.join(REPORT_DIR, 'timeline.csv')
CASES_FILE = os.path.join(REPORT_DIR, "cases.json")

# Ensure directories exist
os.makedirs(REPORT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

# ------------------------------
# 1. HELPERS
# ------------------------------
def generate_incident_id():
    counter_file = os.path.join(REPORT_DIR, "incident_counter.txt")
    if not os.path.exists(counter_file):
        with open(counter_file, "w") as f: f.write("1")
        return "INC-2026-0001"
    with open(counter_file, "r+") as f:
        content = f.read().strip()
        count = int(content) + 1 if content else 1
        f.seek(0)
        f.write(str(count))
        f.truncate()
    return f"INC-2026-{count:04d}"

def extract_timestamp_and_message(line):
    # FORCE current time so the SLA timer is always active for the demo
    return datetime.now().isoformat(), line.strip()

# ------------------------------
# 2. DETECTION ENGINES
# ------------------------------
def detect_bruteforce(events):
    failed = defaultdict(int)
    alerts = []
    for ts, msg in events:
        m = re.search(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", msg)
        if m:
            ip = m.group(1)
            failed[ip] += 1
            if failed[ip] in [3, 5]:
                severity = "MEDIUM" if failed[ip] == 3 else "HIGH"
                alerts.append({
                    "incident_id": generate_incident_id(), 
                    "timestamp": ts, 
                    "description": f"Brute-force detected from {ip}", 
                    "severity": severity
                })
    return alerts

def detect_privilege_escalation(events):
    alerts = []
    for ts, msg in events:
        if "sudo:" in msg and "COMMAND=" in msg:
            alerts.append({
                "incident_id": generate_incident_id(), 
                "timestamp": ts, 
                "description": "Privilege escalation via sudo", 
                "severity": "HIGH"
            })
    return alerts

def detect_malware(events):
    alerts = []
    for ts, msg in events:
        if re.search(r"(wget|curl|base64|/tmp/|/dev/shm)", msg):
            alerts.append({
                "incident_id": generate_incident_id(), 
                "timestamp": ts, 
                "description": "Suspicious malware activity", 
                "severity": "HIGH"
            })
    return alerts

def detect_outbound(events):
    hits = defaultdict(int)
    alerts = []

    for ts, msg in events:
        m = re.search(r"(CONNECT|curl).*?(\d+\.\d+\.\d+\.\d+)", msg)
        if m:
            ip = m.group(2)
            hits[ip] += 1

            if hits[ip] >= 3:
                alerts.append({
                    "incident_id": generate_incident_id(),
                    "timestamp": ts,
                    "description": f"Suspicious outbound traffic to {ip}",
                    "severity": "HIGH"
                })

    return alerts

# ------------------------------
# 3. DATABASE SYNC BRIDGE
# ------------------------------
def sync_to_db(alerts):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    for a in alerts:
        cur.execute("SELECT 1 FROM alerts WHERE description = ? AND timestamp = ?", (a['description'], a['timestamp']))
        if not cur.fetchone():
            cur.execute("""
                INSERT INTO alerts (alert_id, source, severity, description, status, timestamp)
                VALUES (?, ?, ?, ?, 'OPEN', ?)
            """, (a['incident_id'], "LOG", a['severity'], a['description'], a['timestamp']))
    conn.commit()
    conn.close()

# ------------------------------
# 4. MAIN ENGINE
# ------------------------------
def main():
    print(f"🔍 Starting Correlation Engine...")
    print(f"📂 Monitoring Path: {LOG_DIR}")
    
    # Ensure DB Table exists
    init_db()

    events = []
    log_files = [f for f in os.listdir(LOG_DIR) if f.endswith(".log")]
    
    if not log_files:
        print(f"⚠️ No .log files found in {LOG_DIR}. Add logs to trigger alerts.")
        return

    for file in log_files:
        with open(os.path.join(LOG_DIR, file), "r", errors="ignore") as f:
            for line in f:
                ts, msg = extract_timestamp_and_message(line.strip())
                if ts: events.append((ts, msg))

    alerts = []
    alerts += detect_bruteforce(events)
    alerts += detect_privilege_escalation(events)
    alerts += detect_malware(events)

    if alerts:
        with open(CASES_FILE, "w") as f: 
            json.dump(alerts, f, indent=4)
        sync_to_db(alerts)
        
        # Log to Forensic Timeline
        with open(TIMELINE_PATH, "a") as f:
            for a in alerts:
                f.write(f"{datetime.now().isoformat()}, {a['incident_id']}, SYSTEM: Incident Detected - {a['description']}\n")

    print(f"✅ Success: {len(alerts)} alerts synced to {DB_PATH}.")

if __name__ == "__main__":
    main()
