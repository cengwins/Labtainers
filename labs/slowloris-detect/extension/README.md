# HAProxy extension

Separate from the graded victim. The proxy shares SLNET with the graded
hosts and also has 172.25.3.1 on BACKEND_NET.

- `haproxy` at 172.25.0.PROXYHOST and 172.25.3.1
- `backend1` 172.25.3.10, `backend2` 172.25.3.11, and `backend3` 172.25.3.12
  when the draw includes a third backend. All are prefork Apache.
- `haproxy/fixlocal.sh` writes `~/haproxy.cfg` (TCP, no cap) and
  `~/haproxy.cfg.defend` (stick-table cap of 12) for this student's port
- `haproxy/defend_on.sh` installs the cap
- `haproxy/compare.py` reads that config and prints success through the
  proxy plus BusyWorkers on each configured backend

Core goals read only attacker, benign-gen, and victim logs.

Question 6, measured by `eval/docker_haproxy.sh` with 80 attack sockets and
two 28-worker backends (`eval/results_haproxy.csv`):

- open proxy: 0/10 probes, both status pages timed out
- backend timeout alone: 10/10 probes, 13 busy workers on each backend
- stick-table cap 12: 10/10 probes, 1 busy worker on each backend

The Docker script uses its own addresses (client network 172.25.1.0/24).
Those addresses are not the lab LAN.
