import sqlite3
import subprocess
import os
from flask import Flask, render_template, jsonify
from datetime import datetime, timedelta

app = Flask(__name__)

DB_PATH = os.path.expanduser("/home/pi/nids_project/logs/alerts.db")
print(f"[*] DB path: {DB_PATH}")
print(f"[*] DB exists: {os.path.exists(DB_PATH)}")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/alerts")
def api_alerts():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/stats")
def api_stats():
    conn = get_db()

    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    total_blocked = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM alerts WHERE blocked=1").fetchone()[0]

    one_hour_ago = (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    alerts_last_hour = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE timestamp >= ?", (one_hour_ago,)
    ).fetchone()[0]

    top_port_row = conn.execute(
        "SELECT dst_port, COUNT(*) as c FROM alerts GROUP BY dst_port ORDER BY c DESC LIMIT 1"
    ).fetchone()
    most_targeted_port = top_port_row["dst_port"] if top_port_row else None

    top_ip_row = conn.execute(
        "SELECT src_ip, COUNT(*) as c FROM alerts GROUP BY src_ip ORDER BY c DESC LIMIT 1"
    ).fetchone()
    top_attacker_ip = top_ip_row["src_ip"] if top_ip_row else None

    conn.close()
    return jsonify({
        "total_alerts": total_alerts,
        "total_blocked": total_blocked,
        "alerts_last_hour": alerts_last_hour,
        "most_targeted_port": most_targeted_port,
        "top_attacker_ip": top_attacker_ip,
    })

@app.route("/api/blocked")
def api_blocked():
    conn = get_db()
    rows = conn.execute(
        """SELECT src_ip, MAX(timestamp) as last_seen, reason
           FROM alerts WHERE blocked=1
           GROUP BY src_ip ORDER BY last_seen DESC"""
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    # Basic IP validation
    import re
    if not re.match(r"^[\d.]+$", ip):
        return jsonify({"error": "Invalid IP"}), 400

    try:
        subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=False)
        subprocess.run(["sudo", "iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP"], check=False)

        conn = get_db()
        conn.execute("UPDATE alerts SET blocked=0 WHERE src_ip=?", (ip,))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "ip": ip})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

