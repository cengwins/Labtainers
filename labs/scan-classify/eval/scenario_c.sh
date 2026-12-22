#!/bin/bash
# Run on the Labtainers host while the lab is running; results go to $OUT (default ./results).
mkdir -p ${OUT:-./results}
# Experiment C: detection + automatic blocking in the live lab (reference detector).
L=scan-classify; A="docker exec -u ubuntu -w /home/ubuntu $L.attacker.student"
M=$L.monitor.student; G=$L.gateway.student
OUT=${OUT:-./results}/expC; mkdir -p $OUT
docker exec $G /usr/local/sbin/unblock_all.sh >/dev/null
docker exec $M bash -c "rm -f /home/ubuntu/alerts_c.log"
$A bash -c "mkdir -p oldA; mv scan_*.csv oldA/ 2>/dev/null"
docker exec -d -u ubuntu -w /home/ubuntu $M bash -c "sudo python3 detector.py --alerts /home/ubuntu/alerts_c.log > /tmp/detC.out 2>&1"
sleep 3
docker exec -d -u ubuntu -w /home/ubuntu $M bash -c "python3 blocker.py --alerts /home/ubuntu/alerts_c.log > /tmp/blkC.out 2>&1"
sleep 20
date +%s.%N > $OUT/t_start
$A ./scanner.py vertical --target 192.168.1.30 --ports 1-5000 --rate 300 --label blocked-vertical > $OUT/vertical.out
sleep 40
$A ./scanner.py horizontal --hosts 192.168.1.1-100 --port 22 --rate 100 --label blocked-horizontal > $OUT/horizontal.out
sleep 40
date +%s.%N > $OUT/t_end
# CPU time used by the detector so far
docker exec $M bash -c "ps -C python3 -o pid,etimes,times,args | grep detector" > $OUT/detector_cpu.txt
docker exec $M pkill -INT -f detector.py; docker exec $M pkill -f blocker.py
docker cp $L.attacker.student:/home/ubuntu/scan_log.csv $OUT/scan_log.csv
docker cp $L.attacker.student:/home/ubuntu/scan_runs.csv $OUT/scan_runs.csv
docker cp $M:/home/ubuntu/alerts_c.log $OUT/alerts.log
docker cp $M:/tmp/blkC.out $OUT/blocker.out
docker cp $G:/var/log/scanlab/blocks.log $OUT/blocks.log
docker cp $L.client.student:/var/log/scanlab/client.log $OUT/client.log
docker cp $L.mgmt.student:/var/log/scanlab/mgmt.log $OUT/mgmt.log
echo done
