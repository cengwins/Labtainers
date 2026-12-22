#!/bin/bash
sudo cp /home/ubuntu/haproxy.cfg /etc/haproxy/haproxy.cfg
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
sudo timeout 8 systemctl restart haproxy >/dev/null 2>&1 \
    || sudo sh -c 'pkill haproxy >/dev/null 2>&1 || true; haproxy -f /etc/haproxy/haproxy.cfg -D'
echo "haproxy edge cap disabled"
