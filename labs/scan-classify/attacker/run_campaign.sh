#!/bin/bash
#
# run_campaign.sh - scripted attack campaign for the scan-classify lab.
#
#   ./run_campaign.sh basic   vertical scan of your target + horizontal sweep of your port
#   ./run_campaign.sh full    basic + mixed scan + shuffled scan + slow (evasive) scan
#
# Your personal target host and port are in ~/mission.txt.
# Each step waits so that the scans fall into different detector windows.
#
source /etc/scanlab/lab.conf
MODE=${1:-basic}
TARGET=192.168.1.$VTARGET
cd "$(dirname "$0")"

step() { echo; echo "=== $(date '+%H:%M:%S') $* ==="; }

step "1/2 vertical scan of $TARGET (ports 1-5000)"
./scanner.py vertical --target $TARGET --ports 1-5000 --rate 300 --label campaign-vertical
sleep 45

step "2/2 horizontal sweep of 192.168.1.1-100 on port $HPORT"
./scanner.py horizontal --hosts 192.168.1.1-100 --port $HPORT --rate 50 --label campaign-horizontal

if [ "$MODE" = "full" ]; then
    sleep 45
    step "3 mixed scan: ports 20-120 on 192.168.1.1-40"
    ./scanner.py mixed --hosts 192.168.1.1-40 --ports 20-120 --rate 300 --label campaign-mixed
    sleep 45
    step "4 shuffled vertical scan of 192.168.1.30 (ports 1-2000, random order)"
    ./scanner.py vertical --target 192.168.1.30 --ports 1-2000 --rate 300 --shuffle --label campaign-shuffled
    sleep 45
    step "5 slow vertical scan of 192.168.1.20 (60 ports, one probe every 4 s)"
    ./scanner.py vertical --target 192.168.1.20 --ports 1-60 --delay 4 --label campaign-slow
fi
echo
echo "Campaign '$MODE' finished at $(date '+%H:%M:%S')."
