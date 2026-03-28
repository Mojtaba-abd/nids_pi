from scapy.all import sniff, IP, TCP, UDP, ICMP
import pandas as pd
import time
import os

INTERFACE = "wlan0"   
DURATION  = 1800      # 30 minutes in seconds
OUTPUT    = "normal_traffic.csv"

records = []

def extract_features(pkt):
    if not pkt.haslayer(IP):
        return

    record = {
        "timestamp":    time.time(),
        "pkt_len":      len(pkt),
        "ip_proto":     pkt[IP].proto,
        "ttl":          pkt[IP].ttl,
        "src_port":     0,
        "dst_port":     0,
        "tcp_flags":    0,
        "udp_len":      0,
        "icmp_type":    0,
    }

    if pkt.haslayer(TCP):
        record["src_port"]  = pkt[TCP].sport
        record["dst_port"]  = pkt[TCP].dport
        record["tcp_flags"] = int(pkt[TCP].flags)

    elif pkt.haslayer(UDP):
        record["src_port"] = pkt[UDP].sport
        record["dst_port"] = pkt[UDP].dport
        record["udp_len"]  = pkt[UDP].len

    elif pkt.haslayer(ICMP):
        record["icmp_type"] = pkt[ICMP].type

    records.append(record)

print(f"[*] Capturing normal traffic on {INTERFACE} for {DURATION//60} minutes...")
print("[*] Browse normally, use your phone, stream something.")

sniff(iface=INTERFACE, prn=extract_features, timeout=DURATION, store=False)

df = pd.DataFrame(records)
df.to_csv(OUTPUT, index=False)
print(f"[+] Saved {len(df)} packets to {OUTPUT}")
