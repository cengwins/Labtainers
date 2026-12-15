#!/usr/bin/env python3
import os
import sys
import time
import json
import argparse
from datetime import datetime
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, sniff, conf

sys.path.insert(0, "/opt/rogue-dhcp")
from policy_checker import block_rogue

conf.verb = 0

def load_config(path="/etc/rogue-dhcp/config.env"):
    cfg = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg

CFG = load_config()
WHITELIST_IP = CFG.get("LEGIT_SERVER_IP", "10.10.10.10")
WHITELIST_MAC = CFG.get("LEGIT_SERVER_MAC", "aa:ab:ac:ad:00:10").lower()
DETECTOR_LOG = "/var/log/detector.log"

SEEN_OFFERS_BY_XID = {}

def write_log(record):
    line = json.dumps(record)
    print(f"[DETECTOR] {line}", flush=True)
    with open(DETECTOR_LOG, "a") as f:
        f.write(line + "\n")

def process_packet(pkt, defend=False):
    if DHCP not in pkt or BOOTP not in pkt or IP not in pkt or Ether not in pkt:
        return
    if pkt[BOOTP].op != 2:  # Sadece sunucu yanitlari (BOOTREPLY: OFFER=2, ACK=5)
        return

    msg_type = None
    server_id = pkt[IP].src
    offered_gw = None
    offered_dns = None

    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple):
            if opt[0] == "message-type":
                msg_type = opt[1]
            elif opt[0] == "server_id":
                server_id = opt[1]
            elif opt[0] == "router":
                offered_gw = opt[1]
            elif opt[0] == "name_server":
                offered_dns = opt[1]

    if msg_type not in (2, 5):  # 2=DHCPOFFER, 5=DHCPACK
        return

    msg_name = "DHCPOFFER" if msg_type == 2 else "DHCPACK"
    src_mac = pkt[Ether].src.lower()
    src_ip = pkt[IP].src
    xid = pkt[BOOTP].xid
    yiaddr = pkt[BOOTP].yiaddr

    # Coklu teklif takibi (ayni xid icin birden fazla sunucu)
    xid_servers = SEEN_OFFERS_BY_XID.setdefault(xid, set())
    xid_servers.add((src_mac, server_id))
    multi_offer = len(xid_servers) > 1

    is_authorized = (src_mac == WHITELIST_MAC) and (server_id == WHITELIST_IP) and (src_ip == WHITELIST_IP)

    record = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "epoch": round(time.time(), 4),
        "msg_type": msg_name,
        "xid": hex(xid),
        "src_mac": src_mac,
        "src_ip": src_ip,
        "server_id": server_id,
        "yiaddr": yiaddr,
        "offered_gw": offered_gw,
        "offered_dns": offered_dns,
        "multi_offer_anomaly": multi_offer,
        "status": "LEGIT_DHCP_VERIFIED" if is_authorized else "ALERT_ROGUE_DHCP",
    }
    write_log(record)

    if not is_authorized and defend:
        block_rogue(src_mac, server_id, reason=f"UNAUTHORIZED_{msg_name}")

def main():
    parser = argparse.ArgumentParser(description="Rogue DHCP Detector & Automated Defense")
    parser.add_argument("--iface", default="br0", help="Bridge interface to sniff")
    parser.add_argument("--defend", action="store_true", help="Enable automatic ebtables/iptables mitigation")
    args = parser.parse_args()

    mode = "DETECT+DEFEND" if args.defend else "DETECT_ONLY"
    print(f"[DETECTOR] Baslatildi | iface={args.iface} mode={mode} whitelist={WHITELIST_IP} ({WHITELIST_MAC})", flush=True)
    sniff(
        iface=args.iface,
        lfilter=lambda p: UDP in p and (p[UDP].sport in (67, 68) or p[UDP].dport in (67, 68)),
        prn=lambda p: process_packet(p, defend=args.defend),
        store=0,
    )

if __name__ == "__main__":
    main()
