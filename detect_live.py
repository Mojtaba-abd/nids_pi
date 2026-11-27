import warnings
warnings.filterwarnings("ignore")

import time
import os
import subprocess
import sqlite3
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from collections import defaultdict

import numpy as np
import pandas as pd
import joblib
from scapy.all import sniff, IP, TCP, UDP, ICMP

# --- Config ---
INTERFACE           = "wlan0"
MODEL_PATH          = "./models/iso_model.pkl"
SCALER_PATH         = "./models/scaler.pkl"
DB_PATH             = "/home/pi/nids_project/logs/alerts.db"

FEATURES = ["pkt_len", "ip_proto", "ttl", "src_port",
            "dst_port", "tcp_flags", "udp_len", "icmp_type"]

# Rate thresholds
RATE_ALERT          = 50
RATE_BLOCK          = 500

# Isolation Forest thresholds
IF_ALERT            = -0.15
IF_BLOCK            = -0.25

# Port scan thresholds
PORT_SCAN_THRESHOLD = 20
PORT_SCAN_WINDOW    = 10

# SSH/Telnet brute force thresholds
BRUTE_ALERT         = 8   # attempts before alert
BRUTE_BLOCK         = 15   # attempts before block
BRUTE_WINDOW        = 120   # seconds to track attempts

# Network
LOCAL_PREFIX        = "10.3.141."
WHITELIST           = {"127.0.0.1", "10.3.141.1", "10.3.141.72"}

# --- Email Config ---
EMAIL_ENABLED   = True
EMAIL_FROM      = "m8688665@gmail.com"      # change this
EMAIL_TO        = "m8688665@gmail.com"      # change this
EMAIL_PASSWORD  = "wxvo ajxy ekqr nnoq"       # 16-char app password
EMAIL_SMTP      = "smtp.gmail.com"
EMAIL_PORT      = 587

# --- Load model ---
print("[*] Loading Isolation Forest model...")
model  = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
print("[+] Model loaded\n")

# --- SQLite ---
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
conn = sqlite3.connect(DB_PATH, check_same_thread=False)
conn.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip    TEXT,
        dst_ip    TEXT,
        dst_port  INTEGER,
        pkt_len   INTEGER,
        proto     INTEGER,
        tcp_flags INTEGER,
        reason    TEXT,
        score     REAL,
        blocked   INTEGER DEFAULT 0
    )
""")
conn.commit()

blocked_ips   = set()
packet_counts = defaultdict(int)
port_tracker  = defaultdict(dict)
brute_tracker = defaultdict(dict)  # {src_ip: {timestamp: dst_port}}
last_reset    = time.time()

# --- Email ---
def send_email_alert(attack_type, src_ip, dst_ip, dst_port, reason, score=None):
    if not EMAIL_ENABLED:
        return
    try:
        subject = f"[NIDS ALERT] {attack_type} detected — {src_ip}"

        body = f"""
NIDS Security Alert
===================
Time        : {time.strftime('%Y-%m-%d %H:%M:%S')}
Attack Type : {attack_type}
Source IP   : {src_ip}
Target IP   : {dst_ip}
Target Port : {dst_port}
Reason      : {reason}
"""
        if score is not None:
            body += f"IF Score    : {score:.4f}\n"

        body += f"""
Action      : IP BLOCKED via iptables
===================
Raspberry Pi NIDS — Isolation Forest Engine
"""
        msg = MIMEMultipart()
        msg["From"]    = EMAIL_FROM
        msg["To"]      = EMAIL_TO
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(EMAIL_SMTP, EMAIL_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASSWORD)
            server.send_message(msg)

        print(f"[EMAIL] Alert sent for {src_ip}")
    except Exception as e:
        print(f"[EMAIL] Failed to send: {e}")

# --- Helpers ---
def log_alert(src_ip, dst_ip, dst_port, pkt_len,
              proto, flags, reason, score=0.0, blocked=0):
    conn.execute("""
        INSERT INTO alerts
        (timestamp,src_ip,dst_ip,dst_port,pkt_len,
         proto,tcp_flags,reason,score,blocked)
        VALUES (?,?,?,?,?,?,?,?,?,?)
    """, (time.strftime("%Y-%m-%d %H:%M:%S"),
          src_ip, dst_ip, dst_port, pkt_len,
          proto, flags, reason, round(score, 4), blocked))
    conn.commit()

def block_ip(ip, reason, score=0.0, attack_type="Unknown",
             dst_ip="", dst_port=0):
    if ip in blocked_ips or ip in WHITELIST:
        return
    if not ip.startswith(LOCAL_PREFIX):
        print(f"[~] External IP {ip} — alert only, not blocked")
        return
    blocked_ips.add(ip)
    subprocess.run(["iptables", "-A", "INPUT",   "-s", ip, "-j", "DROP"])
    subprocess.run(["iptables", "-A", "FORWARD", "-s", ip, "-j", "DROP"])
    print(f"\n{'='*60}")
    print(f"  [BLOCKED]  {ip}")
    print(f"  Type     : {attack_type}")
    print(f"  Reason   : {reason}")
    if score != 0.0:
        print(f"  IF Score : {score:.4f}")
    print(f"  Time     : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    conn.execute(
        "UPDATE alerts SET blocked=1 WHERE src_ip=? AND blocked=0", (ip,))
    conn.commit()
    # Send email alert
    send_email_alert(attack_type, ip, dst_ip, dst_port, reason, score if score != 0.0 else None)

def extract_features(pkt):
    row = {
        "pkt_len":   len(pkt),
        "ip_proto":  pkt[IP].proto,
        "ttl":       pkt[IP].ttl,
        "src_port":  0, "dst_port":  0,
        "tcp_flags": 0, "udp_len":   0, "icmp_type": 0,
    }
    if pkt.haslayer(TCP):
        row["src_port"]  = pkt[TCP].sport
        row["dst_port"]  = pkt[TCP].dport
        row["tcp_flags"] = int(pkt[TCP].flags)
    elif pkt.haslayer(UDP):
        row["src_port"] = pkt[UDP].sport
        row["dst_port"] = pkt[UDP].dport
        row["udp_len"]  = pkt[UDP].len
    elif pkt.haslayer(ICMP):
        row["icmp_type"] = pkt[ICMP].type
    return pd.DataFrame([row], columns=FEATURES)

# --- Main ---
def process_packet(pkt):
    global last_reset
    if not pkt.haslayer(IP):
        return

    src_ip   = pkt[IP].src
    dst_ip   = pkt[IP].dst
    dst_port = (pkt[TCP].dport if pkt.haslayer(TCP) else
                pkt[UDP].dport if pkt.haslayer(UDP) else 0)
    flags    = int(pkt[TCP].flags) if pkt.haslayer(TCP) else 0

    if src_ip in WHITELIST or src_ip in blocked_ips:
        return

    now = time.time()

    # Reset rate counter every second
    if now - last_reset > 1.0:
        packet_counts.clear()
        last_reset = now

    packet_counts[src_ip] += 1
    rate = packet_counts[src_ip]

    # ── Port scan — sliding window ───────────────────────────────
    port_tracker[src_ip][dst_port] = now
    port_tracker[src_ip] = {
        p: t for p, t in port_tracker[src_ip].items()
        if now - t < PORT_SCAN_WINDOW
    }
    unique_ports = len(port_tracker[src_ip])

    # ── SSH/Telnet brute force — sliding window ──────────────────
    # Only track SYN packets to port 22 or 23
    is_syn = pkt.haslayer(TCP) and (flags == 2)
    is_brute_port = dst_port in (22, 23, 2222)

    if is_syn and is_brute_port:
        brute_tracker[src_ip][now] = dst_port
        # Clean old entries outside window
        brute_tracker[src_ip] = {
            t: p for t, p in brute_tracker[src_ip].items()
            if now - t < BRUTE_WINDOW
        }
        attempts = len(brute_tracker[src_ip])
        service = "SSH" if dst_port in (22, 2222) else "Telnet"

        if attempts >= BRUTE_BLOCK:
            reason = f"{service} brute force — {attempts} attempts in {BRUTE_WINDOW}s"
            print(f"[BRUTE BLOCK] {src_ip} — {service} {attempts} attempts "
                  f"in {BRUTE_WINDOW}s  [blocking]")
            log_alert(src_ip, dst_ip, dst_port,
                      len(pkt), pkt[IP].proto, flags, reason, blocked=1)
            block_ip(src_ip, reason,
                     attack_type=f"{service} Brute Force",
                     dst_ip=dst_ip, dst_port=dst_port)
            return

        elif attempts >= BRUTE_ALERT:
            reason = f"{service} brute force — {attempts} attempts in {BRUTE_WINDOW}s"
            print(f"[BRUTE ALERT] {src_ip} → {dst_ip}:{dst_port} — "
                  f"{service} {attempts} attempts  [watching]")
            log_alert(src_ip, dst_ip, dst_port,
                      len(pkt), pkt[IP].proto, flags, reason, blocked=0)
            return

    # ── TIER 1: Hard DoS rate block ──────────────────────────────
    if rate > RATE_BLOCK:
        reason = f"DoS flood — {rate} pkt/s"
        print(f"[HARD BLOCK] {src_ip} — {rate} pkt/s")
        log_alert(src_ip, dst_ip, dst_port,
                  len(pkt), pkt[IP].proto, flags, reason, blocked=1)
        block_ip(src_ip, reason,
                 attack_type="DoS Flood",
                 dst_ip=dst_ip, dst_port=dst_port)
        return

    # ── TIER 2: Port scan detection ──────────────────────────────
    if unique_ports >= PORT_SCAN_THRESHOLD:
        reason = (f"port scan — {unique_ports} unique ports "
                  f"in {PORT_SCAN_WINDOW}s")
        print(f"[PORT  SCAN] {src_ip} — {unique_ports} unique ports "
              f"in {PORT_SCAN_WINDOW}s")
        log_alert(src_ip, dst_ip, dst_port,
                  len(pkt), pkt[IP].proto, flags, reason, blocked=1)
        block_ip(src_ip, reason,
                 attack_type="Port Scan",
                 dst_ip=dst_ip, dst_port=dst_port)
        return

    # ── TIER 3: Isolation Forest ML ──────────────────────────────
    if rate % 5 != 0:
        return

    X_df     = extract_features(pkt)
    X_scaled = scaler.transform(X_df)
    score    = model.decision_function(X_scaled)[0]

    if score >= IF_ALERT:
        if rate > RATE_ALERT:
            print(f"[RATE ALERT] {src_ip} → {dst_ip}:{dst_port} "
                  f"rate={rate} pkt/s  "
                  f"[ML: score={score:.3f} — normal]")
        return

    if score < IF_BLOCK:
        reason = f"ML anomaly — score={score:.3f} rate={rate} pkt/s"
        print(f"[ML   BLOCK] {src_ip} → {dst_ip}:{dst_port} "
              f"score={score:.3f} flags={flags} rate={rate} pkt/s")
        log_alert(src_ip, dst_ip, dst_port,
                  len(pkt), pkt[IP].proto, flags, reason, score, blocked=1)
        block_ip(src_ip, reason, score,
                 attack_type="ML Anomaly",
                 dst_ip=dst_ip, dst_port=dst_port)
    else:
        reason = f"ML anomaly — score={score:.3f} rate={rate} pkt/s"
        print(f"[ML   ALERT] {src_ip} → {dst_ip}:{dst_port} "
              f"score={score:.3f} flags={flags} rate={rate} pkt/s")
        log_alert(src_ip, dst_ip, dst_port,
                  len(pkt), pkt[IP].proto, flags, reason, score, blocked=0)


# --- Startup banner ---
print("=" * 60)
print("  NIDS — Isolation Forest + Rule Engine   |   wlan0")
print("=" * 60)
print(f"  [HARD BLOCK] DoS flood     : > {RATE_BLOCK} pkt/s")
print(f"  [PORT  SCAN] Port scan     : >= {PORT_SCAN_THRESHOLD} ports/{PORT_SCAN_WINDOW}s")
print(f"  [BRUTE BLOK] SSH/Telnet    : >= {BRUTE_BLOCK} attempts/{BRUTE_WINDOW}s")
print(f"  [BRUTE ALRT] SSH/Telnet    : >= {BRUTE_ALERT} attempts/{BRUTE_WINDOW}s")
print(f"  [ML   ALERT] IF anomaly    : score < {IF_ALERT}")
print(f"  [ML   BLOCK] IF hard block : score < {IF_BLOCK}")
print(f"  Email alerts               : {'ON' if EMAIL_ENABLED else 'OFF'}")
print(f"  Whitelist                  : {WHITELIST}")
print("=" * 60 + "\n")

sniff(iface=INTERFACE, prn=process_packet, store=False)
