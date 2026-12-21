#!/bin/bash
# harden.sh -- apply the defensive configuration (task: Defense).
#  * require authentication (allow_anonymous false, password file)
#  * enforce a per-topic ACL (least privilege by role)
#  * add broker + iptables rate/connection limits
# Run as:  sudo /home/ubuntu/lab/harden.sh
set -e
LAB=/home/ubuntu/lab

echo "[harden] building password file from ${LAB}/users.txt"
rm -f /etc/mosquitto/passwd
touch /etc/mosquitto/passwd
while IFS=: read -r u p; do
    [[ -z "$u" || "$u" == \#* ]] && continue
    mosquitto_passwd -b /etc/mosquitto/passwd "$u" "$p" > /dev/null
done < "${LAB}/users.txt"
chmod 600 /etc/mosquitto/passwd

echo "[harden] installing per-topic ACL"
cp "${LAB}/acl.conf" /etc/mosquitto/acl.conf

echo "[harden] installing hardened broker config"
cp "${LAB}/hardened.conf" /etc/mosquitto/conf.d/lab.conf

echo "[harden] applying iptables connection/rate limits on 1883"
iptables -F MQTT_LIMIT 2>/dev/null || iptables -N MQTT_LIMIT
iptables -F MQTT_LIMIT
# cap concurrent connections per source host
iptables -A MQTT_LIMIT -p tcp --syn --dport 1883 \
    -m connlimit --connlimit-above 5 --connlimit-mask 32 -j DROP
# cap new-connection rate per source host
iptables -A MQTT_LIMIT -p tcp --syn --dport 1883 \
    -m hashlimit --hashlimit-name mqtt --hashlimit-above 10/sec \
    --hashlimit-burst 20 --hashlimit-mode srcip -j DROP
iptables -C INPUT -p tcp --dport 1883 -j MQTT_LIMIT 2>/dev/null || \
    iptables -I INPUT -p tcp --dport 1883 -j MQTT_LIMIT

echo "[harden] restarting broker"
systemctl restart mosquitto
sleep 2
echo "[harden] done. anonymous access disabled, ACL + limits active."
