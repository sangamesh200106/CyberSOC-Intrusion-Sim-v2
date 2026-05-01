from flask import Flask, jsonify, request
from datetime import timezone
from datetime import datetime, timedelta, timezone
from flask_cors import CORS
from dateutil import parser
import os, threading, time, sqlite3, subprocess
from datetime import datetime, timedelta
from db import init_db, get_db
from flask import send_file
import io
import sys
import json
# Add this import for attack chain
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'scripts'))
from attack_chain import AttackChainDetector
app = Flask(__name__)
CORS(app)

# --- CONFIGURATION ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(BASE_DIR, '..'))
REPORTS_DIR = os.path.join(ROOT_DIR, 'reports')
TIMELINE_PATH = os.path.join(REPORTS_DIR, 'timeline.csv')
SLA_POLICY = {"HIGH": 30, "MEDIUM": 60, "LOW": 240}

os.makedirs(REPORTS_DIR, exist_ok=True)

# --- HELPER: SLA CALCULATION ---
from datetime import datetime, timedelta, timezone

# In app.py
def calculate_sla_remaining(start_time_str, severity):
    try:
        # 1. Handle ISO format: "2026-02-05T21:30:00.123456"
        clean_ts = start_time_str.replace('T', ' ').split('.')[0]
        start_dt = datetime.strptime(clean_ts, "%Y-%m-%d %H:%M:%S")
        
        limit = SLA_POLICY.get(severity, 60)
        deadline = start_dt + timedelta(minutes=limit)
        
        # 2. Get current time
        now = datetime.now()
        diff = deadline - now
        seconds = int(diff.total_seconds())

        # If it's expired, return EXPIRED
        if seconds <= 0:
            return "EXPIRED", "red"

        # 3. Format into M:S
        return f"{seconds // 60}m {seconds % 60}s", "green"
    except Exception as e:
        return "N/A", "gray"


# --- API: FORENSIC TIMELINE RECONSTRUCTION ---
@app.route("/api/timeline", methods=["GET"])
def get_timeline():
    if not os.path.exists(TIMELINE_PATH):
        return jsonify([])
    events = []
    try:
        with open(TIMELINE_PATH, 'r') as f:
            for line in f.readlines():
                parts = line.strip().split(',', 2)
                if len(parts) >= 3:
                    events.append({
                        "timestamp": parts[0],
                        "id": parts[1].strip(),
                        "description": parts[2].strip()
                    })
        return jsonify(events[::-1])
    except Exception as e:
        return jsonify([{"timestamp": str(datetime.now()), "description": f"Log Error: {e}"}])

# --- API: ALERT MANAGEMENT ---
@app.route("/api/alerts", methods=["GET"])
def fetch_alerts():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT alert_id, source, severity, description, status, timestamp FROM alerts ORDER BY timestamp DESC")
    rows = cur.fetchall()
    conn.close()
    results = []
    for r in rows:
        sla_val, sla_col = calculate_sla_remaining(r[5], r[2])
        results.append({
            "id": r[0], "source": r[1], "severity": r[2],
            "desc": r[3], "status": r[4], "time": r[5],
            "sla_remaining": sla_val, "sla_color": sla_col
        })
    return jsonify(results)


@app.route("/api/alerts/<string:alert_id>", methods=["GET"])
def get_alert(alert_id):
    """Get single alert by ID"""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT alert_id, source, severity, description, status, timestamp FROM alerts WHERE alert_id = ?", (alert_id,))
        alert = cur.fetchone()
        conn.close()
        
        if alert:
            sla_val, sla_col = calculate_sla_remaining(alert[5], alert[2])
            return jsonify({
                "id": alert[0],
                "source": alert[1],
                "severity": alert[2],
                "description": alert[3],
                "status": alert[4],
                "timestamp": alert[5],
                "sla_remaining": sla_val,
                "sla_color": sla_col
            })
        else:
            return jsonify({
                "success": False,
                "error": f"Alert with ID '{alert_id}' not found"
            }), 404
            
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500
    
    if alert:
        # Check if this alert is part of an attack chain
        alert_dict = {
            "id": alert[0],
            "source": alert[1],
            "severity": alert[2],
            "description": alert[3],
            "status": alert[4],
            "timestamp": alert[5]
        }
        
        # Try to find related attack chain
        try:
            log_dir = os.path.join(ROOT_DIR, 'backend', 'logs')
            all_logs = []
            
            if os.path.exists(log_dir):
                for log_file in os.listdir(log_dir):
                    if log_file.endswith('.log'):
                        with open(os.path.join(log_dir, log_file), 'r') as f:
                            for line in f:
                                parts = line.strip().split(' ', 1)
                                if len(parts) >= 2:
                                    try:
                                        ts = parts[0].replace('T', ' ').split('.')[0]
                                        msg = parts[1]
                                        all_logs.append((ts, msg))
                                    except:
                                        pass
            
            detector = AttackChainDetector()
            attack_chains = detector.detect_all_chains(all_logs)
            
            # Find chain containing this alert's timestamp
            for chain in attack_chains:
                if chain.get('timestamp') == alert[5]:
                    alert_dict['attack_chain'] = chain
                    break
                    
        except Exception as e:
            alert_dict['attack_chain'] = None
        
        return jsonify(alert_dict)
    
    return jsonify({"error": "Alert not found"}), 404



@app.route("/api/alerts/<id>/report/download", methods=["GET"])
def download_report(id):
    """Generates a clean, professional forensic report for the analyst."""
    report_content = f"""
============================================================
           CYBER-SOC V2.0 OFFICIAL INCIDENT REPORT          
============================================================
INCIDENT ID: {id}
REPORT DATE: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
ANALYST: ANALYST_01
============================================================

1. FORENSIC TIMELINE & AUDIT TRAIL
------------------------------------------------------------
"""
    found = False
    if os.path.exists(TIMELINE_PATH):
        with open(TIMELINE_PATH, 'r') as f:
            for line in f.readlines():
                if id in line:
                    # Clean up the line for the report
                    report_content += f"[*] {line.strip()}\n"
                    found = True
    
    if not found:
        report_content += "[!] No forensic events recorded for this ID.\n"

    report_content += f"""
------------------------------------------------------------
2. SYSTEM CLASSIFICATION
------------------------------------------------------------
REPORT STATUS: VERIFIED
DATA SOURCE: {TIMELINE_PATH}
============================================================
                   END OF OFFICIAL RECORD                   
============================================================
"""
    
    # Create the file in memory
    mem = io.BytesIO()
    mem.write(report_content.encode('utf-8'))
    mem.seek(0)
    
    return send_file(
        mem,
        as_attachment=True,
        download_name=f"SOC_Report_{id}.txt",
        mimetype='text/plain'
    )


@app.route("/api/alerts/<id>/full-report", methods=["GET"])
def generate_full_report(id):
    """Generate a comprehensive professional forensic report"""
    
    # Fetch alert details from database
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM alerts WHERE alert_id=?", (id,))
    alert = cur.fetchone()
    
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    
    # Fetch investigation notes from timeline
    investigation_notes = []
    forensic_timeline = []
    
    if os.path.exists(TIMELINE_PATH):
        with open(TIMELINE_PATH, 'r') as f:
            for line in f:
                if id in line:
                    parts = line.strip().split(',', 2)
                    if len(parts) >= 3:
                        if "INVESTIGATION NOTE" in parts[2]:
                            investigation_notes.append({
                                "timestamp": parts[0],
                                "note": parts[2].replace("INVESTIGATION NOTE:", "").strip()
                            })
                        else:
                            forensic_timeline.append({
                                "timestamp": parts[0],
                                "event": parts[2].strip()
                            })
    
    # Detect attack chains related to this alert
    attack_chains = []
    try:
        log_dir = os.path.join(ROOT_DIR, 'backend', 'logs')
        all_logs = []
        
        if os.path.exists(log_dir):
            for log_file in os.listdir(log_dir):
                if log_file.endswith('.log'):
                    with open(os.path.join(log_dir, log_file), 'r') as f:
                        for line in f:
                            parts = line.strip().split(' ', 1)
                            if len(parts) >= 2:
                                try:
                                    ts = parts[0].replace('T', ' ').split('.')[0]
                                    msg = parts[1]
                                    all_logs.append((ts, msg))
                                except:
                                    pass
        
        from attack_chain import AttackChainDetector
        detector = AttackChainDetector()
        all_chains = detector.detect_all_chains(all_logs)
        
        # Find chains related to this alert's timestamp
        for chain in all_chains:
            if chain.get('timestamp') == alert[5]:
                attack_chains.append(chain)
                
    except Exception as e:
        attack_chains = [{"error": str(e)}]
    
    # Generate HTML Report
    html_report = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forensic Incident Report - {id}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 40px;
            color: #333;
        }}
        
        .report-container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 20px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }}
        
        .report-header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: white;
            padding: 40px;
            text-align: center;
            border-bottom: 4px solid #e94560;
        }}
        
        .report-header h1 {{
            font-size: 32px;
            margin-bottom: 10px;
            letter-spacing: 2px;
        }}
        
        .report-header .subtitle {{
            color: #e94560;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 3px;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 8px 20px;
            border-radius: 50px;
            font-weight: bold;
            margin-top: 15px;
            font-size: 14px;
        }}
        
        .severity-CRITICAL {{ background: #dc2626; color: white; }}
        .severity-HIGH {{ background: #f59e0b; color: white; }}
        .severity-MEDIUM {{ background: #eab308; color: white; }}
        .severity-LOW {{ background: #10b981; color: white; }}
        
        .report-body {{
            padding: 40px;
        }}
        
        .section {{
            margin-bottom: 30px;
            border-left: 4px solid #e94560;
            padding-left: 20px;
        }}
        
        .section h2 {{
            color: #1a1a2e;
            margin-bottom: 15px;
            font-size: 22px;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        
        .info-card {{
            background: #f8f9fa;
            padding: 15px;
            border-radius: 10px;
            border-left: 3px solid #e94560;
        }}
        
        .info-card strong {{
            color: #e94560;
            display: block;
            margin-bottom: 5px;
            font-size: 12px;
            text-transform: uppercase;
        }}
        
        .info-card .value {{
            font-size: 16px;
            font-weight: 500;
        }}
        
        .timeline {{
            position: relative;
            padding-left: 30px;
        }}
        
        .timeline::before {{
            content: '';
            position: absolute;
            left: 10px;
            top: 0;
            bottom: 0;
            width: 2px;
            background: #e94560;
        }}
        
        .timeline-item {{
            position: relative;
            margin-bottom: 20px;
            padding: 10px;
            background: #f8f9fa;
            border-radius: 8px;
        }}
        
        .timeline-item::before {{
            content: '●';
            position: absolute;
            left: -25px;
            top: 10px;
            color: #e94560;
            font-size: 14px;
        }}
        
        .timeline-time {{
            font-weight: bold;
            color: #e94560;
            font-size: 12px;
        }}
        
        .attack-chain {{
            background: #fef2f2;
            border: 1px solid #fecaca;
            border-radius: 10px;
            padding: 15px;
            margin-bottom: 15px;
        }}
        
        .attack-phase {{
            margin: 10px 0;
            padding: 10px;
            background: white;
            border-radius: 8px;
            border-left: 3px solid #dc2626;
        }}
        
        .footer {{
            background: #1a1a2e;
            color: #999;
            padding: 20px;
            text-align: center;
            font-size: 12px;
        }}
        
        .btn-download {{
            position: fixed;
            bottom: 30px;
            right: 30px;
            background: #e94560;
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 50px;
            cursor: pointer;
            font-weight: bold;
            box-shadow: 0 4px 15px rgba(233,69,96,0.3);
            transition: all 0.3s;
        }}
        
        .btn-download:hover {{
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(233,69,96,0.4);
        }}
        
        .status-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
        }}
        
        .status-OPEN {{ background: #fef3c7; color: #d97706; }}
        .status-IN_PROGRESS {{ background: #dbeafe; color: #2563eb; }}
        .status-CLOSED {{ background: #d1fae5; color: #059669; }}
    </style>
</head>
<body>
    <div class="report-container">
        <div class="report-header">
            <div class="subtitle">CYBER SOC INCIDENT REPORT</div>
            <h1>🔐 {id}</h1>
            <div class="severity-badge severity-{alert[2]}">SEVERITY: {alert[2]}</div>
            <div class="status-badge status-{alert[4]}">STATUS: {alert[4]}</div>
        </div>
        
        <div class="report-body">
            <!-- Section 1: Incident Overview -->
            <div class="section">
                <h2>📋 INCIDENT OVERVIEW</h2>
                <div class="info-grid">
                    <div class="info-card">
                        <strong>Incident ID</strong>
                        <div class="value">{alert[0]}</div>
                    </div>
                    <div class="info-card">
                        <strong>Detection Time</strong>
                        <div class="value">{alert[5]}</div>
                    </div>
                    <div class="info-card">
                        <strong>Source</strong>
                        <div class="value">{alert[1]}</div>
                    </div>
                    <div class="info-card">
                        <strong>Report Generated</strong>
                        <div class="value">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                    </div>
                    <div class="info-card">
                        <strong>Analyst</strong>
                        <div class="value">SOC Analyst Team</div>
                    </div>
                    <div class="info-card">
                        <strong>Priority</strong>
                        <div class="value">{'🔴 CRITICAL' if alert[2]=='CRITICAL' else '🟠 HIGH' if alert[2]=='HIGH' else '🟡 MEDIUM' if alert[2]=='MEDIUM' else '🟢 LOW'}</div>
                    </div>
                </div>
            </div>
            
            <!-- Section 2: Alert Details -->
            <div class="section">
                <h2>⚠️ ALERT DETAILS</h2>
                <div class="info-card" style="background:#fff3e0;">
                    <strong>Description</strong>
                    <div class="value" style="font-size:14px;">{alert[3]}</div>
                </div>
                <br>
                <div class="info-grid">
                    <div class="info-card">
                        <strong>Alert Type</strong>
                        <div class="value">{'Security Incident' if 'sudo' in alert[3] or 'user' in alert[3] else 'System Event'}</div>
                    </div>
                    <div class="info-card">
                        <strong>Confidence</strong>
                        <div class="value">{'HIGH (95%)' if 'CRITICAL' in alert[2] else 'MEDIUM (75%)' if 'HIGH' in alert[2] else 'LOW (60%)'}</div>
                    </div>
                </div>
            </div>
            
            <!-- Section 3: Attack Chain Analysis -->
            <div class="section">
                <h2>🔗 ATTACK CHAIN ANALYSIS</h2>
                {'<div class="attack-chain">' + ''.join(f'''
                <div class="attack-phase">
                    <strong>Phase {i+1}: {chain.get('attack_phase', 'Unknown')}</strong><br>
                    <small>{chain.get('description', 'No description')}</small>
                </div>
                ''' for i, chain in enumerate(attack_chains)) + '</div>' if attack_chains else '<p>No attack chains detected for this incident.</p>'}
            </div>
            
            <!-- Section 4: Forensic Timeline -->
            <div class="section">
                <h2>📅 FORENSIC TIMELINE</h2>
                <div class="timeline">
                    {''.join(f'''
                    <div class="timeline-item">
                        <div class="timeline-time">{event['timestamp']}</div>
                        <div>{event['event']}</div>
                    </div>
                    ''' for event in forensic_timeline) or '<p>No timeline events recorded.</p>'}
                </div>
            </div>
            
            <!-- Section 5: Investigation Notes -->
            <div class="section">
                <h2>📝 INVESTIGATION NOTES</h2>
                {''.join(f'''
                <div class="info-card" style="margin-bottom:10px;">
                    <strong>{note['timestamp']}</strong>
                    <div class="value" style="font-size:13px; margin-top:5px;">{note['note']}</div>
                </div>
                ''' for note in investigation_notes) or '<p>No investigation notes added yet.</p>'}
            </div>
            
            <!-- Section 6: MITRE ATT&CK Mapping -->
            <div class="section">
                <h2>🎯 MITRE ATT&CK FRAMEWORK</h2>
                <div class="info-grid">
                    <div class="info-card">
                        <strong>Tactic</strong>
                        <div class="value">Initial Access / Privilege Escalation</div>
                    </div>
                    <div class="info-card">
                        <strong>Techniques</strong>
                        <div class="value">T1078, T1068, T1136</div>
                    </div>
                </div>
            </div>
            
            <!-- Section 7: Recommendations -->
            <div class="section">
                <h2>🛡️ RECOMMENDATIONS</h2>
                <div class="info-card">
                    <strong>Immediate Actions</strong>
                    <div class="value" style="font-size:13px;">
                        • Isolate affected systems from network<br>
                        • Reset compromised credentials<br>
                        • Review sudoers file for unauthorized entries<br>
                        • Analyze outbound traffic for data exfiltration
                    </div>
                </div>
                <br>
                <div class="info-card">
                    <strong>Long-term Remediation</strong>
                    <div class="value" style="font-size:13px;">
                        • Implement multi-factor authentication<br>
                        • Harden sudo configuration<br>
                        • Deploy endpoint detection and response (EDR)<br>
                        • Regular security awareness training
                    </div>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p>This report is generated automatically by CyberSOC Intrusion Detection System</p>
            <p>© 2026 CyberSOC - All incidents are tracked and audited</p>
            <p>Report ID: {id}_RPT_{datetime.now().strftime('%Y%m%d%H%M%S')}</p>
        </div>
    </div>
    
    <button class="btn-download" onclick="window.print()">📥 Download PDF Report</button>
    
    <script>
        // Auto-trigger print dialog (optional)
        // setTimeout(() => window.print(), 1000);
    </script>
</body>
</html>
    """
    
    # Also generate JSON version for API consumption
    json_report = {
        "report_metadata": {
            "report_id": f"{id}_RPT_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "generated_at": datetime.now().isoformat(),
            "generated_by": "CyberSOC Intrusion Detection System",
            "version": "2.0"
        },
        "incident_details": {
            "incident_id": alert[0],
            "source": alert[1],
            "severity": alert[2],
            "description": alert[3],
            "status": alert[4],
            "detection_time": alert[5],
            "priority": "CRITICAL" if alert[2] == "CRITICAL" else "HIGH" if alert[2] == "HIGH" else "MEDIUM" if alert[2] == "MEDIUM" else "LOW",
            "confidence_score": "95%" if alert[2] in ["CRITICAL", "HIGH"] else "75%" if alert[2] == "MEDIUM" else "60%"
        },
        "attack_chains": attack_chains,
        "investigation": {
            "notes": investigation_notes,
            "timeline": forensic_timeline,
            "analyst": "SOC Analyst Team",
            "investigation_status": alert[4]
        },
        "mitre_mapping": {
            "tactics": ["Initial Access", "Privilege Escalation", "Persistence"],
            "techniques": ["T1078 - Valid Accounts", "T1068 - Exploitation for Privilege Escalation", "T1136 - Create Account"],
            "references": ["https://attack.mitre.org/tactics/TA0001/", "https://attack.mitre.org/tactics/TA0004/"]
        },
        "recommendations": {
            "immediate_actions": [
                "Isolate affected systems from network",
                "Reset compromised credentials",
                "Review sudoers file for unauthorized entries",
                "Analyze outbound traffic for data exfiltration"
            ],
            "long_term_remediation": [
                "Implement multi-factor authentication",
                "Harden sudo configuration",
                "Deploy endpoint detection and response (EDR)",
                "Regular security awareness training"
            ]
        },
        "forensic_artifacts": {
            "log_sources": ["/var/log/auth.log", "/var/log/syslog"],
            "affected_users": ["loki31", "root"] if "user" in alert[3] else [],
            "suspicious_ips": []
        }
    }
    
    # Return based on requested format
    format_type = request.args.get('format', 'html')
    
    if format_type == 'json':
        return jsonify(json_report)
    else:
        return html_report

@app.route("/api/alerts/<id>/report/pdf", methods=["GET"])
def download_pdf_report(id):
    """Download report as PDF (using HTML to PDF conversion)"""
    from weasyprint import HTML
    
    # Get the HTML report
    with app.test_request_context(f'/api/alerts/{id}/full-report?format=html'):
        html_report = generate_full_report(id)
    
    # Convert to PDF
    pdf_file = HTML(string=html_report).write_pdf()
    
    return send_file(
        io.BytesIO(pdf_file),
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f"Forensic_Report_{id}.pdf"
    )

@app.route("/api/alerts/<id>/state", methods=["POST"])
def update_state(id):
    """Handles Incident Lifecycle transitions and Investigation Notes."""
    data = request.json
    next_state = data.get("state")
    note = data.get("note") # Carefully added to catch the note from frontend
    
    conn = get_db()
    cur = conn.cursor()
    
    # Update status only if state is provided
    if next_state:
        cur.execute("UPDATE alerts SET status=? WHERE alert_id=?", (next_state, id))
    
    # PERMANENT FORENSIC RECORD
    with open(TIMELINE_PATH, 'a') as f:
        log_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        if note:
            # Added logic to write the investigation note to your CSV
            f.write(f"{log_time}, {id}, INVESTIGATION NOTE: {note}\n")
        elif next_state:
            f.write(f"{log_time}, {id}, Analyst transitioned state to {next_state}\n")
        
    conn.commit()
    conn.close()
    return jsonify({"success": True})

# --- API: ATTACK CHAIN DETECTION ---
@app.route("/api/attack-chains", methods=["GET"])
def get_attack_chains():
    """Get detected attack chains from logs"""
    try:
        # Read logs from your LOG_DIR
        log_dir = os.path.join(ROOT_DIR, 'backend', 'logs')
        all_logs = []
        
        if os.path.exists(log_dir):
            for log_file in os.listdir(log_dir):
                if log_file.endswith('.log'):
                    with open(os.path.join(log_dir, log_file), 'r') as f:
                        for line in f:
                            # Parse timestamp and message
                            parts = line.strip().split(' ', 1)
                            if len(parts) >= 2:
                                try:
                                    ts = parts[0]
                                    # Clean timestamp
                                    clean_ts = ts.replace('T', ' ').split('.')[0]
                                    msg = parts[1]
                                    all_logs.append((clean_ts, msg))
                                except:
                                    pass
        
        # Run attack chain detection
        detector = AttackChainDetector()
        attack_chains = detector.detect_all_chains(all_logs)
        
        return jsonify({
            "success": True,
            "total_chains": len(attack_chains),
            "attack_chains": attack_chains
        })
    
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e),
            "attack_chains": []
        }), 500


# --- API: SPECIFIC ATTACK CHAIN DETAILS ---
@app.route("/api/attack-chains/<chain_id>", methods=["GET"])
def get_attack_chain_detail(chain_id):
    """Get detailed information about a specific attack chain"""
    try:
        log_dir = os.path.join(ROOT_DIR, 'backend', 'logs')
        all_logs = []
        
        if os.path.exists(log_dir):
            for log_file in os.listdir(log_dir):
                if log_file.endswith('.log'):
                    with open(os.path.join(log_dir, log_file), 'r') as f:
                        for line in f:
                            parts = line.strip().split(' ', 1)
                            if len(parts) >= 2:
                                try:
                                    ts = parts[0].replace('T', ' ').split('.')[0]
                                    msg = parts[1]
                                    all_logs.append((ts, msg))
                                except:
                                    pass
        
        detector = AttackChainDetector()
        attack_chains = detector.detect_all_chains(all_logs)
        
        # Find specific chain
        for chain in attack_chains:
            if chain.get('incident_id') == chain_id:
                return jsonify({
                    "success": True,
                    "attack_chain": chain
                })
        
        return jsonify({
            "success": False,
            "error": "Attack chain not found"
        }), 404
    
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

# --- SOC ANALYTICS ---
@app.route("/api/soc/metrics")
def soc_metrics():
    return jsonify({"total_alerts": 197, "mttr_days": 0.5, "sla_breach_rate_percent": 2})

@app.route("/api/system_health")
def system_health():
    return jsonify({"os": "Kali Linux", "uptime_hours": 24.5, "status": "Healthy"})

# --- AUTO-ESCALATION ENGINE ---
def auto_escalate_worker():
    while True:
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT alert_id, severity, timestamp FROM alerts WHERE status != 'CLOSED'")
            for aid, sev, ts in cur.fetchall():
                # Fix timestamp parsing here too
                clean_ts = ts.replace('T', ' ').split('.')[0].split('+')[0]
                start_dt = datetime.strptime(clean_ts, "%Y-%m-%d %H:%M:%S")
                
                limit = SLA_POLICY.get(sev, 60)
                deadline = start_dt + timedelta(minutes=limit)
                
                if datetime.now() > deadline and sev != "HIGH":
                    cur.execute("UPDATE alerts SET severity='HIGH' WHERE alert_id=?", (aid,))
                    with open(TIMELINE_PATH, 'a') as f:
                        f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, {aid}, SYSTEM: SLA Breached - Auto-Escalated to HIGH\n")
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Worker Error: {e}")
        time.sleep(30)

def clear_database():
    db_path = os.path.join(ROOT_DIR, 'backend', 'soc.db')

    if os.path.exists(db_path):
        os.remove(db_path)
        print("🧹 Old database removed (fresh start)")


if __name__ == "__main__":
    clear_database()   # 👈 ADD THIS LINE

    init_db()

    threading.Thread(target=auto_escalate_worker, daemon=True).start()

    correlate_script = os.path.join(ROOT_DIR, 'scripts', 'correlate.py')
    if os.path.exists(correlate_script):
        subprocess.run(["python3", correlate_script])

    app.run(debug=True, port=5000) 
