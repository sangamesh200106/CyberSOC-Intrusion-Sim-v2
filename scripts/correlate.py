import os
import re
import json
import sqlite3
from collections import defaultdict
from datetime import datetime
from attack_chain import AttackChainDetector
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
        with open(counter_file, "w") as f: 
            f.write("1")
        return "INC-2026-0001"
    with open(counter_file, "r+") as f:
        content = f.read().strip()
        count = int(content) + 1 if content else 1
        f.seek(0)
        f.write(str(count))
        f.truncate()
    return f"INC-2026-{count:04d}"

def extract_timestamp_and_message(line):
    """Extract real timestamp from log line (FIXED)"""
    try:
        # Handle both space and tab separation
        parts = line.split(None, 1)  # Split on any whitespace
        if not parts:
            return None, line.strip()
        
        raw_ts = parts[0]
        
        # Try to parse ISO timestamp
        dt = datetime.fromisoformat(raw_ts.replace('Z', '+00:00'))
        clean_ts = dt.strftime("%Y-%m-%d %H:%M:%S")
        message = parts[1] if len(parts) > 1 else ""
        
        return clean_ts, message.strip()
    except (ValueError, IndexError, AttributeError):
        # If timestamp extraction fails, use current time as fallback
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S"), line.strip()

# ------------------------------
# 2. DETECTION ENGINES
# ------------------------------
def detect_bruteforce(events):
    failed = defaultdict(int)
    alerts = []
    for ts, msg in events:
        # Match failed password attempts
        m = re.search(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", msg)
        if m:
            ip = m.group(1)
            failed[ip] += 1
            if failed[ip] == 3:
                alerts.append({
                    "incident_id": generate_incident_id(), 
                    "timestamp": ts, 
                    "description": f"Brute-force attack from {ip} (3 failures)", 
                    "severity": "MEDIUM"
                })
            elif failed[ip] == 5:
                alerts.append({
                    "incident_id": generate_incident_id(), 
                    "timestamp": ts, 
                    "description": f"Brute-force attack from {ip} (5+ failures)", 
                    "severity": "HIGH"
                })
    return alerts

def detect_privilege_escalation(events):
    alerts = []
    for ts, msg in events:
        # Detect sudo usage
        if "sudo:" in msg and "COMMAND=" in msg:
            # Extract command for better context
            cmd_match = re.search(r"COMMAND=(.+)", msg)
            command = cmd_match.group(1) if cmd_match else "unknown command"
            
            alerts.append({
                "incident_id": generate_incident_id(), 
                "timestamp": ts, 
                "description": f"Privilege escalation via sudo: {command[:100]}", 
                "severity": "HIGH"
            })
        
        # Detect user added to sudo/admin group
        elif "add '" in msg and "to group 'sudo'" in msg:
            user_match = re.search(r"add '(\w+)'", msg)
            username = user_match.group(1) if user_match else "unknown"
            alerts.append({
                "incident_id": generate_incident_id(), 
                "timestamp": ts, 
                "description": f"User {username} added to sudo group (privilege escalation risk)", 
                "severity": "CRITICAL"
            })
    return alerts

def detect_malware(events):
    alerts = []
    for ts, msg in events:
        # Detect suspicious patterns
        if re.search(r"(wget|curl|base64|/tmp/|/dev/shm|chmod \+x|nc |netcat)", msg, re.IGNORECASE):
            alerts.append({
                "incident_id": generate_incident_id(), 
                "timestamp": ts, 
                "description": f"Suspicious malware activity detected: {msg[:150]}", 
                "severity": "HIGH"
            })
    return alerts

def detect_outbound(events):
    hits = defaultdict(int)
    alerts = []

    for ts, msg in events:
        # Detect outbound connections
        m = re.search(r"(CONNECT|curl|wget|nc).*?(\d+\.\d+\.\d+\.\d+)", msg, re.IGNORECASE)
        if m:
            ip = m.group(2)
            hits[ip] += 1

            if hits[ip] == 3:
                alerts.append({
                    "incident_id": generate_incident_id(),
                    "timestamp": ts,
                    "description": f"Suspicious outbound traffic to {ip} (3 connections)",
                    "severity": "MEDIUM"
                })
            elif hits[ip] >= 5:
                alerts.append({
                    "incident_id": generate_incident_id(),
                    "timestamp": ts,
                    "description": f"Suspicious outbound traffic to {ip} ({hits[ip]} connections)",
                    "severity": "HIGH"
                })
    return alerts

def detect_user_management(events):
    """Detect user account changes"""
    alerts = []
    for ts, msg in events:
        # New user creation
        if "new user:" in msg.lower():
            name_match = re.search(r"name=(\w+)", msg)
            username = name_match.group(1) if name_match else "unknown"
            alerts.append({
                "incident_id": generate_incident_id(),
                "timestamp": ts,
                "description": f"New user account created: {username}",
                "severity": "MEDIUM"
            })
        
        # Password changes
        elif "password changed" in msg.lower() or "password for" in msg.lower():
            user_match = re.search(r"for '?(\w+)'?", msg)
            username = user_match.group(1) if user_match else "unknown"
            alerts.append({
                "incident_id": generate_incident_id(),
                "timestamp": ts,
                "description": f"Password changed for user: {username}",
                "severity": "HIGH"
            })
    
    return alerts

def detect_system_events(events):
    """Detect important system events"""
    alerts = []
    for ts, msg in events:
        # System reboot
        if "reboot" in msg.lower() or "The system will reboot" in msg:
            alerts.append({
                "incident_id": generate_incident_id(),
                "timestamp": ts,
                "description": "System reboot detected (potential unauthorized restart)",
                "severity": "HIGH"
            })
        
        # New session (login)
        elif "New session" in msg and "user" in msg:
            user_match = re.search(r"user (\w+)", msg)
            username = user_match.group(1) if user_match else "unknown"
            alerts.append({
                "incident_id": generate_incident_id(),
                "timestamp": ts,
                "description": f"New session established for user: {username}",
                "severity": "MEDIUM"
            })
    
    return alerts

def sort_alerts_by_recent(alerts):
    """Sort alerts with most recent first"""
    return sorted(alerts, key=lambda x: x['timestamp'], reverse=True)

# ------------------------------
# 3. DATABASE SYNC BRIDGE
# ------------------------------
def sync_to_db(alerts):
    if not alerts:
        return 0
    
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    new_alerts = 0
    
    for a in alerts:
        # Check if alert already exists
        cur.execute("SELECT 1 FROM alerts WHERE description = ? AND timestamp = ?", 
                   (a['description'], a['timestamp']))
        if not cur.fetchone():
            cur.execute("""
                INSERT INTO alerts (alert_id, source, severity, description, status, timestamp)
                VALUES (?, ?, ?, ?, 'OPEN', ?)
            """, (a['incident_id'], "LOG", a['severity'], a['description'], a['timestamp']))
            new_alerts += 1
    
    conn.commit()
    conn.close()
    return new_alerts

def main():
    print(f"🔍 Starting Correlation Engine ...")
    print(f"📂 Monitoring Path: {LOG_DIR}")

    # Ensure DB Table exists
    init_db()

    events = []
    log_files = [f for f in os.listdir(LOG_DIR) if f.endswith(".log")]

    if not log_files:
        print(f"⚠️ No log files found in {LOG_DIR}. Add logs to trigger alerts.")
        return

    print(f"📄 Found {len(log_files)} log file(s)")

    for file in log_files:
        file_path = os.path.join(LOG_DIR, file)
        print(f"  → Processing: {file}")

        with open(file_path, "r", errors="ignore") as f:
            for line_num, line in enumerate(f, 1):
                ts, msg = extract_timestamp_and_message(line.strip())
                if ts and msg:
                    events.append((ts, msg))

    print(f"📊 Processed {len(events)} log events")

    # Run all detection engines
    alerts = []
    alerts += detect_bruteforce(events)
    alerts += detect_privilege_escalation(events)
    alerts += detect_malware(events)
    alerts += detect_outbound(events)
    alerts += detect_user_management(events)
    alerts += detect_system_events(events)

    # Remove duplicates based on description and timestamp
    unique_alerts = []
    seen = set()
    for alert in alerts:
        key = (alert['description'], alert['timestamp'])
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)

    # Sort by recent (newest first)
    unique_alerts = sort_alerts_by_recent(unique_alerts)

    # Save to files and DB
    if unique_alerts:
        with open(CASES_FILE, "w") as f:
            json.dump(unique_alerts, f, indent=4)

        new_count = sync_to_db(unique_alerts)

        # Log to Forensic Timeline
        with open(TIMELINE_PATH, "a") as f:
            for a in unique_alerts:
                f.write(f"{datetime.now().isoformat()}, {a['incident_id']}, ALERT: {a['description']} (Severity: {a['severity']})\n")

        # Print alerts to console
        print(f"\n{'='*60}")
        print(f"🚨 GENERATED {len(unique_alerts)} ALERT(S)")
        print(f"{'='*60}")
        for alert in unique_alerts:
            print(f"\n[{alert['severity']}] {alert['timestamp']}")
            print(f"  → {alert['description']}")
            print(f"  📝 ID: {alert['incident_id']}")

        print(f"\n✅ Success: {new_count} new alerts synced to {DB_PATH}")

    else:
        print(f"\n✅ No alerts generated. {len(events)} events processed.")


if __name__ == "__main__":
    main()
