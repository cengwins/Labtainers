#!/usr/bin/env python3
import argparse
import asyncio
import csv
import os
import random
import ssl
import time
import h2.config
import h2.connection
import h2.errors
import h2.events


def now_ms():
    return int(time.time() * 1000)

def load_default_cancel_rate(path="/home/ubuntu/lab_params.conf", fallback=0.03):
    if not os.path.isfile(path):
        return fallback
    try:
        with open(path, "r") as f:
            for line in f:
                if line.startswith("BENIGN_CANCEL_PCT="):
                    val = line.split("=", 1)[1].strip()
                    return max(0.0, min(0.5, float(val) / 100.0))
    except Exception:
        pass
    return fallback

def percentile(sorted_data, p):
    if not sorted_data:
        return 0.0
    index = (len(sorted_data) - 1) * (p / 100.0)
    floor_idx = int(index)
    ceil_idx = min(floor_idx + 1, len(sorted_data) - 1)
    return sorted_data[floor_idx] + (sorted_data[ceil_idx] - sorted_data[floor_idx]) * (index - floor_idx)


class BenignH2Client:
    def __init__(self, host, port, path):
        self.host = host
        self.port = port
        self.path = path
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        )
        self.io_lock = asyncio.Lock()
        self.pending = {}
        self.statuses = {}
        self.reader = None
        self.writer = None

    async def flush(self):
        data = self.conn.data_to_send()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def connect(self):
        # [RANDOM] Disable CA check for offline self-signed cert while keeping TLS 1.3 + ALPN 'h2'
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        ssl_ctx.set_alpn_protocols(["h2"])

        # [RFC 9113 Sec 9.1] Multiplex all streams over 1 persistent TCP/TLS connection
        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port, ssl=ssl_ctx
        )
        async with self.io_lock:
            self.conn.initiate_connection()
            await self.flush()

    async def read_loop(self):
        try:
            while True:
                data = await self.reader.read(65536)  # [RFC 9113 Sec 6.9.2] 64 KiB initial flow-control window
                if not data:
                    break
                async with self.io_lock:
                    events = self.conn.receive_data(data)
                    for event in events:
                        if isinstance(event, h2.events.ResponseReceived):
                            headers = dict(event.headers)
                            self.statuses[event.stream_id] = int(headers.get(":status", "500"))
                        elif isinstance(event, h2.events.DataReceived):
                            if event.flow_controlled_length > 0:
                                self.conn.acknowledge_received_data(
                                    event.flow_controlled_length, event.stream_id
                                )
                        elif isinstance(event, h2.events.StreamEnded):
                            fut = self.pending.pop(event.stream_id, None)
                            status = self.statuses.pop(event.stream_id, 500)
                            if fut and not fut.done():
                                fut.set_result(status)
                        elif isinstance(event, h2.events.StreamReset):
                            fut = self.pending.pop(event.stream_id, None)
                            self.statuses.pop(event.stream_id, None)
                            if fut and not fut.done():
                                fut.set_exception(RuntimeError("Stream reset by server"))
                    await self.flush()
        except Exception:
            pass
        finally:
            for fut in self.pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError("Connection closed"))
            self.pending.clear()

    async def close(self):
        try:
            async with self.io_lock:
                self.conn.close_connection()
                await self.flush()
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass


async def single_request(client, sem, cancel_prob, req_timeout, latencies, stats, csv_writer):
    start = time.perf_counter()
    deadline = start + req_timeout
    acquired = False
    stream_id = 0

    try:
        # Wait for an RFC-compliant stream slot; latency includes queueing delay in open-loop mode
        remaining = max(0.0, deadline - time.perf_counter())
        await asyncio.wait_for(sem.acquire(), timeout=remaining)
        acquired = True

        loop = asyncio.get_running_loop()
        fut = loop.create_future()

        async with client.io_lock:
            stream_id = client.conn.get_next_available_stream_id()
            client.pending[stream_id] = fut
            client.conn.send_headers(
                stream_id=stream_id,
                headers=[
                    (":method", "GET"),
                    (":path", client.path),
                    (":scheme", "https"),
                    (":authority", f"{client.host}:{client.port}"),
                ],
                end_stream=True,
            )
            await client.flush()

        if random.random() < cancel_prob:
            await asyncio.sleep(random.uniform(0.002, 0.008))  # [RANDOM] 2-8ms abort window (< 15ms backend delay)
            if not fut.done():
                client.pending.pop(stream_id, None)
                client.statuses.pop(stream_id, None)
                fut.cancel()
                async with client.io_lock:
                    try:
                        client.conn.reset_stream(stream_id, error_code=h2.errors.ErrorCodes.CANCEL)
                        await client.flush()
                    except Exception:
                        pass
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                stats["cancelled"] += 1
                csv_writer.writerow([now_ms(), stream_id, "CANCELLED", 0, f"{elapsed_ms:.2f}"])
                return

        remaining = max(0.0, deadline - time.perf_counter())
        status = await asyncio.wait_for(fut, timeout=remaining)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if status == 200:
            latencies.append(elapsed_ms)
            stats["completed"] += 1
            csv_writer.writerow([now_ms(), stream_id, "COMPLETED", status, f"{elapsed_ms:.2f}"])
        else:
            stats["errors"] += 1
            csv_writer.writerow([now_ms(), stream_id, "ERROR", status, f"{elapsed_ms:.2f}"])
    except asyncio.TimeoutError:
        if stream_id:
            client.pending.pop(stream_id, None)
            client.statuses.pop(stream_id, None)
            async with client.io_lock:
                try:
                    client.conn.reset_stream(stream_id, error_code=h2.errors.ErrorCodes.CANCEL)
                    await client.flush()
                except Exception:
                    pass
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        stats["errors"] += 1
        csv_writer.writerow([now_ms(), stream_id, "ERROR", 0, f"{elapsed_ms:.2f}"])
    except Exception:
        if stream_id:
            client.pending.pop(stream_id, None)
            client.statuses.pop(stream_id, None)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        stats["errors"] += 1
        csv_writer.writerow([now_ms(), stream_id, "ERROR", 0, f"{elapsed_ms:.2f}"])
    finally:
        if acquired:
            sem.release()


async def run_traffic(args):
    latencies = []
    stats = {"completed": 0, "cancelled": 0, "errors": 0}
    client = BenignH2Client(args.host, args.port, args.path)
    sem = asyncio.Semaphore(args.max_inflight)

    csv_file = open("/home/ubuntu/benign_requests.csv", "w", newline="")
    csv_writer = csv.writer(csv_file)
    csv_writer.writerow(["timestamp_ms", "stream_id", "outcome", "status_code", "latency_ms"])

    await client.connect()
    reader_task = asyncio.create_task(client.read_loop())

    inflight_tasks = set()
    end_time = float("inf") if args.continuous else (time.monotonic() + args.duration)
    try:
        while time.monotonic() < end_time:
            batch_coros = [
                single_request(client, sem, args.cancel_rate, args.timeout, latencies, stats, csv_writer)
                for _ in range(args.concurrency)
            ]
            if args.traffic_model == "closed":
                await asyncio.gather(*batch_coros)
            else:
                for coro in batch_coros:
                    task = asyncio.create_task(coro)
                    inflight_tasks.add(task)
                    task.add_done_callback(inflight_tasks.discard)
            csv_file.flush()
            await asyncio.sleep(args.interval)
    except asyncio.CancelledError:
        pass
    finally:
        if inflight_tasks:
            await asyncio.gather(*list(inflight_tasks), return_exceptions=True)
        reader_task.cancel()
        await client.close()
        csv_file.flush()
        csv_file.close()

    latencies.sort()
    attempted = stats["completed"] + stats["errors"]
    comp_rate = (stats["completed"] / attempted * 100.0) if attempted > 0 else 0.0
    min_ms = latencies[0] if latencies else 0.0
    mean_ms = (sum(latencies) / len(latencies)) if latencies else 0.0
    p50_ms = percentile(latencies, 50)
    p95_ms = percentile(latencies, 95)
    p99_ms = percentile(latencies, 99)
    max_ms = latencies[-1] if latencies else 0.0

    sla_flag = ""
    if args.tag == "defense_on":
        passed = (stats["completed"] >= 100 and comp_rate >= 95.0 and p50_ms < 100.0)
        sla_flag = f" SLA_UNDER_DEFENSE={'PASS' if passed else 'FAIL'}"

    summary = (
        f"TAG={args.tag} "
        f"MODEL={args.traffic_model} "
        f"CANCEL_RATE={args.cancel_rate:.2f} "
        f"COMPLETED={stats['completed']} "
        f"CANCELLED={stats['cancelled']} "
        f"ERRORS={stats['errors']} "
        f"COMPLETION_RATE={comp_rate:.2f}% "
        f"MIN_MS={min_ms:.2f} "
        f"MEAN_MS={mean_ms:.2f} "
        f"P50_MS={p50_ms:.2f} "
        f"P95_MS={p95_ms:.2f} "
        f"P99_MS={p99_ms:.2f} "
        f"MAX_MS={max_ms:.2f}"
        f"{sla_flag}"
    )
    print(f"[BENIGN] {summary}", flush=True)
    with open("/home/ubuntu/benign_results.log", "w") as f:
        f.write(summary + "\n")
    with open("/home/ubuntu/benign_history.log", "a") as f:
        f.write(f"{now_ms()} {summary}\n")


def main():
    default_cancel = load_default_cancel_rate()
    parser = argparse.ArgumentParser(description="HTTP/2 Multiplexed Benign Traffic Generator")
    parser.add_argument("--host", default="192.168.10.2")  # [TOPOLOGY] Proxy EXTERNAL_NET IP
    parser.add_argument("--port", type=int, default=8443)  # [OS] Unprivileged port (>1023)
    parser.add_argument("--path", default="/api/data")
    parser.add_argument("--duration", type=int, default=15)  # [RANDOM] 15s test window
    parser.add_argument("--concurrency", type=int, default=10)  # [RANDOM] < 100 RFC stream limit
    parser.add_argument("--interval", type=float, default=0.15, help="0.15s -> ~1000 reqs in 15s (open-loop)")  # [RANDOM] Batch cadence
    parser.add_argument("--cancel-rate", type=float, default=default_cancel)  # [RANDOM] benign abort noise
    parser.add_argument("--timeout", type=float, default=5.0)  # [RANDOM] 5.0s SLA bound
    parser.add_argument("--max-inflight", type=int, default=90, help="Max concurrent open streams (keeps below proxy limit 100)")
    parser.add_argument("--traffic-model", choices=["open", "closed"], default="open",
                        help="open = fixed-schedule arrivals (no survivorship bias); closed = wait for batch completion")
    parser.add_argument("--tag", default="run", help="Label for benign_history.log (e.g. baseline, defense_off, defense_on)")
    parser.add_argument("--continuous", action="store_true", help="Run until interrupted (Ctrl+C)")
    args = parser.parse_args()
    try:
        asyncio.run(run_traffic(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
