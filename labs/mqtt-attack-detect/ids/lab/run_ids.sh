#!/bin/bash
# run_ids.sh -- start the MQTT IDS on the Labtainers tap capture.
#
# The hidden tap streams the mirrored IOT_LAN traffic to this container, where
# it is appended to a pcap under /taps/ (no live IOT_LAN interface exists here).
# Same pattern as the Labtainers sharktap: replay the growing pcap from its
# first byte into a FIFO and let the IDS follow it.

TAPS=/taps
FIFO=/tmp/ids.fifo

PCAP=""
while [ -z "$PCAP" ]; do
    PCAP=$(ls -t $TAPS/IOT_LAN*.pcap 2>/dev/null | head -n 1)
    if [ -z "$PCAP" ]; then
        PCAP=$(ls -t $TAPS/*.pcap 2>/dev/null | grep -v '/TAP_LAN[^/]*\.pcap$' | head -n 1)
    fi
    [ -z "$PCAP" ] && sleep 2
done
echo "run_ids.sh: following $PCAP"

mkfifo $FIFO 2>/dev/null || true
tail -f -c +0 "$PCAP" > $FIFO &
exec python3 /home/ubuntu/mqtt_ids.py --follow $FIFO
