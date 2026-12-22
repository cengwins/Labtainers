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
WHITELIST_GW = CFG.get("LEGIT_GATEWAY", "10.10.10.1")
WHITELIST_DNS = CFG.get("LEGIT_DNS", "10.10.10.10")
DETECTOR_LOG = "/var/log/detector.log"
DEFENSE_LOG = "/var/log/defense.log"

SEEN_OFFERS_BY_XID = {}

def _extract_ips(opt_tuple):
    ips = []
    for item in opt_tuple[1:]:
        if isinstance(item, (list, tuple)):
            ips.extend(str(x) for x in item if x is not None)
        elif item is not None:
            ips.append(str(item))
    return ips

def write_log(record, path=DETECTOR_LOG, tag="DETECTOR"):
    line = json.dumps(record)
    print(f"[{tag}] {line}", flush=True)
    with open(path, "a") as f:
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
    offered_gws = []
    offered_dns_list = []

    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            if opt[0] == "message-type":
                msg_type = opt[1]
            elif opt[0] == "server_id":
                server_id = opt[1]
            elif opt[0] == "router":
                offered_gw = opt[1]
                offered_gws.extend(_extract_ips(opt))
            elif opt[0] == "name_server":
                offered_dns = opt[1]
                offered_dns_list.extend(_extract_ips(opt))

    if msg_type not in (2, 5):  # 2=DHCPOFFER, 5=DHCPACK
        return

    msg_name = "DHCPOFFER" if msg_type == 2 else "DHCPACK"
    src_mac = pkt[Ether].src.lower()
    src_ip = pkt[IP].src
    xid = pkt[BOOTP].xid
    yiaddr = pkt[BOOTP].yiaddr

    # Coklu teklif takibi (yalnizca anomali telemetrisi; engelleme kararinda kullanilmaz)
    xid_servers = SEEN_OFFERS_BY_XID.setdefault(xid, set())
    xid_servers.add((src_mac, server_id))
    multi_offer = len(xid_servers) > 1

    identity_ok = (src_mac == WHITELIST_MAC) and (server_id == WHITELIST_IP) and (src_ip == WHITELIST_IP)
    gw_ok = (not offered_gws) or all(ip == WHITELIST_GW for ip in offered_gws)
    dns_ok = (not offered_dns_list) or all(ip == WHITELIST_DNS for ip in offered_dns_list)
    options_ok = gw_ok and dns_ok
    is_authorized = identity_ok and options_ok

    reasons = []
    if not identity_ok:
        reasons.append("IDENTITY_MISMATCH")
    if not gw_ok:
        reasons.append("UNEXPECTED_GATEWAY")
    if not dns_ok:
        reasons.append("UNEXPECTED_DNS")
    alert_reason = "|".join(reasons) if reasons else "OK"

    mitigation_action = "NONE"
    if not is_authorized and defend:
        if src_mac == WHITELIST_MAC:
            mitigation_action = "BLOCK_SKIPPED_WHITELIST_MAC"
        else:
            mitigation_action = "BLOCK_REQUESTED"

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
        "identity_ok": identity_ok,
        "options_ok": options_ok,
        "alert_reason": alert_reason,
        "mitigation_action": mitigation_action,
        "status": "LEGIT_DHCP_VERIFIED" if is_authorized else "ALERT_ROGUE_DHCP",
    }
    write_log(record)

    if not is_authorized and defend:
        if src_mac == WHITELIST_MAC:
            alert_record = {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "epoch": round(time.time(), 4),
                "action": "CRITICAL_WHITELIST_MAC_SPOOF",
                "reason": f"{alert_reason}_{msg_name}",
                "src_mac": src_mac,
                "src_ip": src_ip,
                "server_id": server_id,
                "offered_gw": offered_gw,
                "offered_dns": offered_dns,
                "note": "Auto-block skipped to prevent self-DoS on authorized server MAC; port-based DHCP snooping required.",
            }
            write_log(alert_record, path=DEFENSE_LOG, tag="DEFENSE")
        else:
            block_rogue(src_mac, server_id, reason=f"{alert_reason}_{msg_name}")

def main():
    parser = argparse.ArgumentParser(description="Rogue DHCP Detector & Automated Defense")
    parser.add_argument("--iface", default="br0", help="Bridge interface to sniff")
    parser.add_argument("--defend", action="store_true", help="Enable automatic ebtables mitigation")
    args = parser.parse_args()

    mode = "DETECT+DEFEND" if args.defend else "DETECT_ONLY"
    print(
        f"[DETECTOR] Baslatildi | iface={args.iface} mode={mode} "
        f"whitelist={WHITELIST_IP} ({WHITELIST_MAC}) gw={WHITELIST_GW} dns={WHITELIST_DNS}",
        flush=True,
    )
    sniff(
        iface=args.iface,
        lfilter=lambda p: UDP in p and (p[UDP].sport in (67, 68) or p[UDP].dport in (67, 68)),
        prn=lambda p: process_packet(p, defend=args.defend),
        store=0,
    )

if __name__ == "__main__":
    main()
