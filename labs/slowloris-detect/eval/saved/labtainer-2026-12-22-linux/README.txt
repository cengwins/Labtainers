Source: /root/labtainer_xfer/slowloris-detect/linux-check_at_example.com.slowloris-detect.lab
Collected 2026-12-22 by checkwork for linux-check@example.com on Ubuntu 24.04.5 LTS.
Labtainers wrote that archive and graded it in the same invocation. All five
goals were yes under the current assessment hook, including MITIGATION_VERIFIED.

Host: Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, Docker 29.1.3.
No macOS tar or docker wrapper was used. The lab was started headlessly:
gnome-terminal was a stub, and the student commands were run with docker exec.

This seed drew victim 172.25.0.31:18086, N=79, drip 10 s, detector defaults
conc_threshold=14 and slow_seconds=2. HAProxy listened on 18086 with
roundrobin and three backends.
