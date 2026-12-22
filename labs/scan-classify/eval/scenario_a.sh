#!/bin/bash
# Run on the Labtainers host while the lab is running; results go to $OUT (default ./results).
mkdir -p ${OUT:-./results}
# Experiment A: labelled attack scenario with live benign traffic, captured on the monitor.
A="docker exec -u ubuntu -w /home/ubuntu scan-classify.attacker.student"
M=scan-classify.monitor.student
docker exec scan-classify.gateway.student /usr/local/sbin/unblock_all.sh >/dev/null
$A bash -c "mkdir -p old; mv scan_*.csv old/ 2>/dev/null"
docker exec $M pkill tcpdump
docker exec -d $M bash -c "tcpdump -i eth0 -w /tmp/expA.pcap 'tcp[tcpflags] & tcp-syn != 0' 2>/tmp/expA.err"
log() { echo "$(date +%s.%N) $*" | tee -a ${OUT:-./results}/scenario_a.log; }
gap() { sleep ${1:-40}; }
log START; gap 60
log V1;  $A ./scanner.py vertical --target 192.168.1.10 --ports 1-1024 --rate 300 --label fast-vertical-web >/dev/null; gap
log V2;  $A ./scanner.py vertical --target 192.168.1.30 --ports 1-5000 --rate 500 --label fast-vertical-db >/dev/null; gap
log V3;  $A ./scanner.py vertical --target 192.168.1.20 --ports 1-200 --rate 20 --label medium-vertical-file >/dev/null; gap
log H1;  $A ./scanner.py horizontal --hosts 192.168.1.1-100 --port 22 --rate 100 --label fast-horizontal-22 >/dev/null; gap
log H2;  $A ./scanner.py horizontal --hosts 192.168.1.1-60 --port 3306 --rate 10 --label medium-horizontal-3306 >/dev/null; gap
log H3;  $A ./scanner.py horizontal --hosts 192.168.1.1-254 --port 445 --rate 200 --shuffle --label shuffled-horizontal-445 >/dev/null; gap
log M1;  $A ./scanner.py mixed --hosts 192.168.1.1-40 --ports 20-120 --rate 300 --label fast-mixed >/dev/null; gap
log M2;  $A ./scanner.py mixed --hosts 192.168.1.1-20 --ports 1-50 --rate 100 --shuffle --label shuffled-mixed >/dev/null; gap
log V4;  $A ./scanner.py vertical --target 192.168.1.10 --ports 1-2000 --rate 300 --shuffle --label shuffled-vertical-web >/dev/null; gap
log N1;  $A bash -c "T0=\$(date +%s.%N); sudo nmap -sS -n -Pn -p 1-1000 --max-rate 300 192.168.1.30 >/dev/null; T1=\$(date +%s.%N); echo \"nmap-v-\$\$,vertical,nmap-syn-vertical,203.0.113.66,\$T0,\$T1,1,1000,1000,0,1,192.168.1.30,1\" >> scan_runs.csv"; gap
log N2;  $A bash -c "T0=\$(date +%s.%N); sudo nmap -sS -n -Pn -p 80 --max-rate 100 192.168.1.1-100 >/dev/null; T1=\$(date +%s.%N); echo \"nmap-h-\$\$,horizontal,nmap-syn-horizontal,203.0.113.66,\$T0,\$T1,100,1,100,0,1,192.168.1.1,80\" >> scan_runs.csv"; gap
log S1;  $A ./scanner.py vertical --target 192.168.1.30 --ports 1-30 --delay 2 --label slow-vertical-2s >/dev/null; gap
log S2;  $A ./scanner.py vertical --target 192.168.1.10 --ports 1-30 --delay 4 --label slow-vertical-4s >/dev/null; gap
log S3;  $A ./scanner.py horizontal --hosts 192.168.1.1-40 --port 21 --delay 3 --label slow-horizontal-3s >/dev/null; gap
log S4;  $A ./scanner.py vertical --target 192.168.1.20 --ports 1-30 --delay 8 --label slow-vertical-8s >/dev/null; gap 60
log END
docker exec $M pkill tcpdump; sleep 2
docker cp $M:/tmp/expA.pcap ${OUT:-./results}/expA.pcap
docker cp scan-classify.attacker.student:/home/ubuntu/scan_runs.csv ${OUT:-./results}/expA_runs.csv
docker cp scan-classify.client.student:/var/log/scanlab/client.log ${OUT:-./results}/expA_client.log
docker cp scan-classify.mgmt.student:/var/log/scanlab/mgmt.log ${OUT:-./results}/expA_mgmt.log
log COPIED
