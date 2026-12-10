#!/usr/bin/env python3
import asyncio
import csv
import ssl
import time
import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.settings

# Module-level set keeps in-flight Phantom Stream tasks alive even after client socket closes
BG_TASKS = set()
CSV_WRITER = None
CSV_FILE = None

def now_ms():
    return int(time.time() * 1000)

def log_proxy_event(peer, event, stream_id, stats, active_count):
    if CSV_WRITER is None:
        return
    ip, port = (peer[0], peer[1]) if peer else ("unknown", 0)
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
    ])
    CSV_FILE.flush()

class BaselineH2Proxy:
    def __init__(self, reader, writer, backend_host, backend_port):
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

    async def flush(self):
        async with self.write_lock:
            data = self.conn.data_to_send()
            if data:
                self.writer.write(data)
                await self.writer.drain()

    async def forward_to_backend(self, stream_id, method, path):
        try:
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

            if stream_id not in self.active_streams:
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
            log_proxy_event(self.peer, "STREAM_DONE", stream_id, self.stats, len(self.active_streams))
        except h2.exceptions.StreamClosedError:
            self.active_streams.discard(stream_id)
        except Exception as exc:
            if stream_id in self.active_streams:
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
            log_proxy_event(self.peer, "UPSTREAM_ERR", stream_id, self.stats, len(self.active_streams))
            print(f"[PROXY] Upstream error for {self.peer}: {exc}", flush=True)

    async def handle(self):
        self.conn.initiate_connection()
        self.conn.update_settings(
            {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 100})  # [RFC 9113 Sec 6.5.2] Recommended stream limit
        await self.flush()
        log_proxy_event(self.peer, "CONN_OPEN", 0, self.stats, 0)

        try:
            while True:
                data = await self.reader.read(65536)  # [RFC 9113 Sec 6.9.2] 64 KiB initial flow-control window
                if not data:
                    break

                try:
                    events = self.conn.receive_data(data)
                except h2.exceptions.ProtocolError:
                    self.stats["server_rst"] += 1
                    log_proxy_event(self.peer, "SERVER_RST", 0, self.stats, len(self.active_streams))
                    await self.flush()
                    break

                for event in events:
                    if isinstance(event, h2.events.RequestReceived):
                        headers = dict(event.headers)
                        method = headers.get(":method", "GET")
                        path = headers.get(":path", "/")
                        self.active_streams.add(event.stream_id)
                        self.stats["opened"] += 1
                        log_proxy_event(self.peer, "STREAM_OPEN", event.stream_id, self.stats, len(self.active_streams))
                        task = asyncio.create_task(
                            self.forward_to_backend(event.stream_id, method, path)
                        )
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
                        log_proxy_event(self.peer, rst_type, event.stream_id, self.stats, len(self.active_streams))
                    elif isinstance(event, h2.events.ConnectionTerminated):
                        break

                await self.flush()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass
        finally:
            log_proxy_event(self.peer, "CONN_CLOSE", 0, self.stats, len(self.active_streams))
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


async def start_proxy():
    global CSV_WRITER, CSV_FILE
    CSV_FILE = open("/home/ubuntu/proxy_events.csv", "w", newline="")
    CSV_WRITER = csv.writer(CSV_FILE)
    CSV_WRITER.writerow([
        "timestamp_ms", "peer_ip", "peer_port", "event", "stream_id",
        "opened", "completed", "client_rst", "server_rst", "active_streams"
    ])
    CSV_FILE.flush()

    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(
        certfile="/home/ubuntu/proxy.crt",
        keyfile="/home/ubuntu/proxy.key",
    )
    ssl_ctx.set_alpn_protocols(["h2"])

    server = await asyncio.start_server(
        lambda r, w: BaselineH2Proxy(r, w, "172.16.0.10", 8080).handle(),  # [TOPOLOGY/OS] Backend IP & unprivileged port
        host="0.0.0.0",  # [OS] Bind all container interfaces
        port=8443,       # [OS] Unprivileged HTTPS alternate port (>1023)
        ssl=ssl_ctx,
    )
    print("[PROXY] Baseline HTTP/2 TLS Proxy listening on 0.0.0.0:8443 -> 172.16.0.10:8080", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(start_proxy())
    except KeyboardInterrupt:
        pass
