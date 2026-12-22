# HAProxy startup and HTTP health

From `labs/slowloris-detect`, with Python 3.8+, Docker access and the local
`slowloris-detect.haproxy.student` image:

```sh
bash -n haproxy/_bin/fixlocal.sh
python3 eval/test_proxy_health.py
```

The test uses five disposable containers (`--pull=never --rm --network none`),
no host mounts or published ports. `NET_ADMIN` lets the test assign backend
addresses to the container's loopback interface. Python HTTP stubs bind
`172.25.3.10`, `.11` and, when selected, `.12` on the configured port.
Linux `SO_REUSEPORT` lets the specific addresses coexist with HAProxy's
wildcard bind. All client requests go to `127.0.0.1` through HAProxy.

## Recorded run — 2026-12-16

Passed on Docker Desktop for Apple silicon, running the local Linux/amd64
image (Docker warned about the architecture mismatch), HAProxy
`2.0.33-0ubuntu0.1`, container Python `3.8.5`. Image ID:
`sha256:384361f38c8406c5f4a2eff104a0aec0ba612892d71c3ee6931f836d25178ee8`.
Tested `fixlocal.sh` SHA-256:
`fa41f6b570814ed5eb34aea3008c3e244dd16dc147d065a0d5feab271dd11a3e`.

The driver checked the required startup markers and one occurrence of each
parameter token. It substituted the three values in the **workspace script**,
sent it to the image's startup path and ran it as `ubuntu` with the image's
passwordless sudo. The script started the normal config in direct daemon mode.
The test compared the installed file byte-for-byte with `haproxy.cfg`, checked
both generated files with `haproxy -c`, and checked bind, algorithm, server
lines and presence or absence of the defended rules. It stopped the normal
daemon, verified the listener disappeared and started HAProxy directly with
the generated `haproxy.cfg.defend`.

Both variants passed for each case:

- 2 backends: `roundrobin` on 18080 and `leastconn` on 18085.
- 3 backends: `roundrobin` on 18086 and `leastconn` on 18090.

All 40 sequential `GET /health` requests returned HTTP 200. Each of the eight
runs used twice the backend count in fresh connections; the set of response
bodies matched the configured backend addresses in every run.

Negative checks passed: unresolved tokens, ports 18079, 18091 and `18080x`,
balance ID 2 and backend count 4 failed before changing configs. A directory
at the install path, an empty install (copy to `/dev/null`), a busy wildcard
socket, a conflicting loopback socket and an unavailable systemd bus all
produced nonzero exits. No proxy listener remained after the failure checks.
No test containers remained after the run.

## Limits

This checked startup and routing, not balancing under load or enforcement of
the connection limit. The systemd check forced the failure branch by creating
`/run/systemd/system` without a manager; successful systemd boot/restart and
password prompts were not tested. No full lab, other lab scripts (including
the defense toggles and `verify_local.sh`), real Apache backends, attack traffic
or image rebuild were involved. The test emulates parameter replacement; it
does not verify Labtainers packaging or the script previously baked into the image.
