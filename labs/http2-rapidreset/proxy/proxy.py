#!/usr/bin/env python3
import argparse
import asyncio
import csv
import os
import ssl
import sys
import time
from typing import Optional
import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings

# Ensure sibling state_defense.py imports cleanly regardless of working directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from state_defense import ConnectionReputation, CreditDefenseConfig

# Module-level set keeps in-flight Phantom Stream tasks alive even after client socket closes
BG_TASKS = set()
CSV_WRITER = None
CSV_FILE = None
CSV_PENDING = 0
DEFENSE_LOG_FILE = None

def now_ms() -> int:
    return int(time.time() * 1000)

def log_defense(line: str) -> None:
    if DEFENSE_LOG_FILE is None:
        return
    DEFENSE_LOG_FILE.write(f"{now_ms()} {line}\n")
    DEFENSE_LOG_FILE.flush()

def log_proxy_event(peer, event: str, stream_id: int, stats: dict, active_count: int, 
                    rep: Optional[ConnectionReputation] = None, force_flush: bool = False) -> None:
    global CSV_PENDING
    if CSV_WRITER is None:
        return
    ip, port = (peer[0], peer[1]) if peer else ("unknown", 0)
    if rep is not None:
        credit = f"{rep.credit:.2f}"
        zone = rep.zone
        strikes = rep.strikes
        allowed = rep.last_sent_max_streams
    else:
        credit = "100.00"
        zone = "OFF"
        strikes = 0
        allowed = 100

    CSV_WRITER.writerow([
        now_ms(),
        ip,
        port,
        event,
        stream_id,
        stats["opened"],
        stats["completed"],
        stats["client_rst"],
        stats["server_rst"],
        active_count,
        credit,
        zone,
        strikes,
        allowed,
    ])
    CSV_PENDING += 1
    if force_flush or CSV_PENDING >= 20:
        CSV_FILE.flush()
        CSV_PENDING = 0


class H2ProxySession:
    def __init__(self, reader, writer, backend_host: str, backend_port: int, defense_cfg: Optional[CreditDefenseConfig] = None):
        self.reader = reader
        self.writer = writer
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.peer = writer.get_extra_info("peername")

        config = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        self.conn = h2.connection.H2Connection(config=config)
        self.active_streams = set()
        self.write_lock = asyncio.Lock()
        self.stats = {"opened": 0, "completed": 0, "client_rst": 0, "server_rst": 0}
        self.defense = ConnectionReputation(defense_cfg) if defense_cfg is not None else None
        self.closed = False
        self.sent_goaway = False

    async def flush(self) -> None:
        async with self.write_lock:
            data = self.conn.data_to_send()
            if data:
                self.writer.write(data)
                await self.writer.drain()

    async def send_forceful_goaway(self, reason: str) -> None:
        if self.sent_goaway:
            return
        self.sent_goaway = True
        self.closed = True
        try:
            self.conn.close_connection(
                error_code=h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
                additional_data=reason.encode("ascii", errors="ignore")[:64],
            )
            await self.flush()
        except Exception:
            pass

    def _apply_defense_decision(self, decision: dict, stream_id: int) -> bool:
        """Applies SETTINGS clamping and logs transitions. Returns True if connection must drop."""
        if self.defense is None:
            return False

        if decision["send_settings"]:
            try:
                self.conn.update_settings(
                    {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: decision["allowed_streams"]}
                )
            except Exception:
                pass

        if decision["zone_changed"] or decision["action"] == "GOAWAY":
            line = (
                f"PEER={self.peer[0]}:{self.peer[1]} "
                f"ZONE={decision['zone']} "
                f"ACTION={decision['action']} "
                f"REASON={decision['reason']} "
                f"STREAM={stream_id} "
                f"CREDIT={decision['credit']:.2f} "
                f"STRIKES={decision['strikes']} "
                f"MAX_STREAMS={decision['allowed_streams']}"
            )
            log_defense(line)
            if decision["zone"] in ("YELLOW", "RED"):
                print(f"[DEFENSE] {line}", flush=True)

        return decision["action"] == "GOAWAY"

    async def forward_to_backend(self, stream_id: int, method: str, path: str, pacing_delay_s: float = 0.0) -> None:
        try:
            # Inbound request pacing in Yellow Zone: if stream is reset during delay, skip backend entirely
            if pacing_delay_s > 0.0:
                await asyncio.sleep(pacing_delay_s)
                if self.closed or stream_id not in self.active_streams:
                    return

            if self.defense is not None and (self.closed or stream_id not in self.active_streams):
                return

            up_reader, up_writer = await asyncio.open_connection(
                self.backend_host, self.backend_port
            )
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {self.backend_host}:{self.backend_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            up_writer.write(req)
            await up_writer.drain()

            raw_response = await up_reader.read()
            up_writer.close()
            await up_writer.wait_closed()

            header_blob, _, body = raw_response.partition(b"\r\n\r\n")
            status_line = header_blob.split(b"\r\n", 1)[0].decode("latin1")
            parts = status_line.split(" ")
            status_code = parts[1] if len(parts) >= 2 else "502"

            if self.closed or stream_id not in self.active_streams:
                return

            self.conn.send_headers(
                stream_id=stream_id,
                headers=[
                    (":status", status_code),
                    ("content-type", "application/json"),
                    ("content-length", str(len(body))),
                ],
            )
            self.conn.send_data(stream_id=stream_id, data=body, end_stream=True)
            await self.flush()

            self.active_streams.discard(stream_id)
            self.stats["completed"] += 1
            if self.defense is not None:
                decision = self.defense.on_complete()
                if self._apply_defense_decision(decision, stream_id):
                    await self.send_forceful_goaway(decision["reason"])
                elif decision["send_settings"]:
                    await self.flush()
            log_proxy_event(
                self.peer, "STREAM_DONE", stream_id, self.stats, len(self.active_streams), self.defense
            )
        except h2.exceptions.StreamClosedError:
            self.active_streams.discard(stream_id)
        except Exception as exc:
            if not self.closed and stream_id in self.active_streams:
                try:
                    self.conn.send_headers(
                        stream_id=stream_id,
                        headers=[(":status", "502"), ("content-length", "0")],
                        end_stream=True,
                    )
                    await self.flush()
                except Exception:
                    pass
                self.active_streams.discard(stream_id)
                log_proxy_event(self.peer, "UPSTREAM_ERR", stream_id, self.stats, len(self.active_streams), self.defense)
                print(f"[PROXY] Upstream error for {self.peer}: {exc}", flush=True)

    async def handle(self) -> None:
        self.conn.initiate_connection()
        self.conn.update_settings({h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 100})  # [RFC 9113 Sec 6.5.2] Recommended stream limit
        await self.flush()
        log_proxy_event(self.peer, "CONN_OPEN", 0, self.stats, 0, self.defense, force_flush=True)

        try:
            while not self.closed:
                data = await self.reader.read(65536)  # [RFC 9113 Sec 6.9.2] 64 KiB initial flow-control window
                if not data:
                    break

                try:
                    events = self.conn.receive_data(data)
                except h2.exceptions.ProtocolError as exc:
                    self.stats["server_rst"] += 1
                    reason = type(exc).__name__
                    if self.defense is not None:
                        decision = self.defense.on_protocol_error(reason)
                        self._apply_defense_decision(decision, 0)
                        log_proxy_event(self.peer, "SERVER_RST", 0, self.stats,
                                        len(self.active_streams), self.defense, force_flush=True)
                        await self.send_forceful_goaway(reason)
                    else:
                        log_proxy_event(self.peer, "SERVER_RST", 0, self.stats,
                                        len(self.active_streams), None, force_flush=True)
                        await self.flush()
                    break

                saw_request = False
                should_drop = False
                drop_reason = ""
                terminate_conn = False

                for event in events:
                    if isinstance(event, h2.events.RequestReceived):
                        saw_request = True
                        headers = dict(event.headers)
                        method = headers.get(":method", "GET")
                        path = headers.get(":path", "/")
                        self.active_streams.add(event.stream_id)
                        self.stats["opened"] += 1
                        pacing_s = self.defense.current_pacing_delay_s() if self.defense is not None else 0.0
                        log_proxy_event(self.peer, "STREAM_OPEN", event.stream_id,
                                        self.stats, len(self.active_streams), self.defense)
                        task = asyncio.create_task(self.forward_to_backend(event.stream_id, method, path, pacing_s))
                        BG_TASKS.add(task)
                        task.add_done_callback(BG_TASKS.discard)
                    elif isinstance(event, h2.events.StreamReset):
                        # remote_reset=True -> client sent RST_STREAM; False -> server sent RST_STREAM
                        if getattr(event, "remote_reset", True):
                            self.stats["client_rst"] += 1
                            rst_type = "CLIENT_RST"
                        else:
                            self.stats["server_rst"] += 1
                            rst_type = "SERVER_RST"
                        self.active_streams.discard(event.stream_id)
                        if self.defense is not None:
                            decision = self.defense.on_reset(rst_type)
                            if self._apply_defense_decision(decision, event.stream_id):
                                should_drop = True
                                drop_reason = decision["reason"]
                        log_proxy_event(self.peer, rst_type, event.stream_id,
                                        self.stats, len(self.active_streams), self.defense, force_flush=True)
                        if should_drop:
                            break
                    elif isinstance(event, h2.events.ConnectionTerminated):
                        terminate_conn = True
                        break

                if should_drop:
                    await self.send_forceful_goaway(drop_reason)
                    break

                await self.flush()

                if terminate_conn:
                    break

                # Yellow-zone socket read pacing for TCP backpressure (after processing resets in this chunk)
                if self.defense is not None and saw_request and self.defense.zone == "YELLOW":
                    pace = self.defense.current_pacing_delay_s()
                    if pace > 0.0:
                        await asyncio.sleep(pace)
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass
        finally:
            self.closed = True
            log_proxy_event(
                self.peer, "CONN_CLOSE", 0, self.stats,
                len(self.active_streams), self.defense, force_flush=True
            )
            self.active_streams.clear()

            if self.defense is not None:
                summary = (
                    f"CONN_SUMMARY PEER={self.peer[0]}:{self.peer[1]} "
                    f"OPENED={self.stats['opened']} COMPLETED={self.stats['completed']} "
                    f"CLIENT_RST={self.stats['client_rst']} SERVER_RST={self.stats['server_rst']} "
                    f"FINAL_ZONE={self.defense.zone} FINAL_CREDIT={self.defense.credit:.2f} "
                    f"MIN_CREDIT={self.defense.min_credit:.2f} STRIKES={self.defense.strikes} "
                    f"YELLOW_ENTRIES={self.defense.yellow_entries} "
                    f"DROPPED_BY_DEFENSE={self.defense.dropped}"
                )
                log_defense(summary)
                print(f"[PROXY] {summary}", flush=True)
            else:
                print(
                    f"[PROXY] Closed {self.peer} | "
                    f"OPENED={self.stats['opened']} "
                    f"COMPLETED={self.stats['completed']} "
                    f"CLIENT_RST={self.stats['client_rst']} "
                    f"SERVER_RST={self.stats['server_rst']}",
                    flush=True,
                )
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass


async def start_proxy(args) -> None:
    global CSV_WRITER, CSV_FILE, DEFENSE_LOG_FILE
    CSV_FILE = open("/home/ubuntu/proxy_events.csv", "w", newline="")
    CSV_WRITER = csv.writer(CSV_FILE)
    CSV_WRITER.writerow([
        "timestamp_ms", "peer_ip", "peer_port", "event", "stream_id",
        "opened", "completed", "client_rst", "server_rst", "active_streams",
        "credit", "zone", "strikes", "allowed_streams",
    ])
    CSV_FILE.flush()

    defense_cfg = None
    if args.defense:
        defense_cfg = CreditDefenseConfig(
            p_benign=args.p_benign,
            burst_mult=args.burst_mult,
            alpha=args.alpha,
            gamma=args.gamma,
            max_pace_ms=args.max_pace_ms,
            cold_start_streams=args.cold_start,
            max_strikes=args.max_strikes,
            decay_s=args.decay_s,
        )
        DEFENSE_LOG_FILE = open("/home/ubuntu/defense.log", "w")
        log_defense(
            f"DEFENSE_ENABLED p_benign={defense_cfg.p_benign:.4f} "
            f"p_tol={defense_cfg.p_tol:.4f} alpha={defense_cfg.alpha:.2f} "
            f"gamma={defense_cfg.gamma:.4f} max_pace_ms={args.max_pace_ms:.1f} "
            f"cold_start={defense_cfg.cold_start_streams} "
            f"max_strikes={defense_cfg.max_strikes} decay_s={defense_cfg.decay_s:.1f}"
        )

    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(
        certfile="/home/ubuntu/proxy.crt",
        keyfile="/home/ubuntu/proxy.key",
    )
    ssl_ctx.set_alpn_protocols(["h2"])

    server = await asyncio.start_server(
        lambda r, w: H2ProxySession(r, w, args.backend_host, args.backend_port, defense_cfg).handle(),
        host=args.host,
        port=args.port,
        ssl=ssl_ctx,
    )
    mode = (
        f"DEFENSE=ON (p_benign={defense_cfg.p_benign:.3f}, gamma={defense_cfg.gamma:.4f})"
        if defense_cfg is not None
        else "DEFENSE=OFF (Baseline)"
    )
    print(
        f"[PROXY] HTTP/2 TLS Proxy listening on {args.host}:{args.port} "
        f"-> {args.backend_host}:{args.backend_port} [{mode}]",
        flush=True,
    )
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="HTTP/2 Reverse Proxy with Optional AIMD Credit Defense")
    parser.add_argument("--host", default="0.0.0.0")  # [OS] Bind all container interfaces
    parser.add_argument("--port", type=int, default=8443)  # [OS] Unprivileged HTTPS alternate port (>1023)
    parser.add_argument("--backend-host", default="172.16.0.10")  # [TOPOLOGY] Backend INTERNAL_NET IP
    parser.add_argument("--backend-port", type=int, default=8080)  # [OS] Unprivileged backend port (>1023)
    parser.add_argument("--defense", action="store_true", help="Enable per-connection AIMD credit defense")  # [LAB] Off for baseline/attack runs, on for mitigation
    parser.add_argument("--p-benign", type=float, default=0.03, help="Expected normal benign cancel rate")  # [RANDOM] Expected 3% abort rate (matches benign_client fallback)
    parser.add_argument("--burst-mult", type=float, default=3.0, help="Burst tolerance multiplier for p_tol")  # [RANDOM] Tolerate 3x benign rate (p_tol=0.09) at Green border
    parser.add_argument("--alpha", type=float, default=1.0, help="Credit reward per completed stream")  # [RANDOM] Additive gain (+1) per completion; scales gamma
    parser.add_argument("--gamma", type=float, default=None, help="Optional manual override for gamma")  # [DERIVED] Auto-computed from p_benign, burst_mult, alpha, C_green=70 (~0.856)
    parser.add_argument("--max-pace-ms", type=float, default=50.0, help="Max Yellow-zone inbound pacing delay (ms)")  # [RANDOM] Scales Yellow ingress sleep: 15ms (C=70) to 40ms (C=20, ~25 rps)
    parser.add_argument("--cold-start", type=int, default=10, help="Streams before Yellow strikes increment")  # [RANDOM] Grace streams before strikes count (credit still drops from #1)
    parser.add_argument("--max-strikes", type=int, default=3, help="Yellow entries before strike-limit GOAWAY")  # [RANDOM] Repeated Yellow entries allowed before Red drop
    parser.add_argument("--decay-s", type=float, default=10.0, help="Continuous Green seconds to decay 1 strike")  # [RANDOM] Time-based cooldown in Green (blocks request-spam forgiveness)
    args = parser.parse_args()
    try:
        asyncio.run(start_proxy(args))
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
