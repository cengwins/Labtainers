#!/usr/bin/env python3
import argparse
import csv
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ACTIVE_WORKERS = 0
LOCK = threading.Lock()
TOTAL_PROCESSED = 0
CSV_LOCK = threading.Lock()
CSV_WRITER = None
CSV_FILE = None

def now_ms():
    return int(time.time() * 1000)

def log_metric(event, processed, workers, service_ms=0.0):
    if CSV_WRITER is None:
        return
    with CSV_LOCK:
        CSV_WRITER.writerow([now_ms(), event, processed, workers, f"{service_ms:.2f}"])
        CSV_FILE.flush()

def sampler_loop(interval_s=0.1):
    # [RANDOM] 100ms periodic sampling for continuous ActiveWorkers time-series plots
    while True:
        time.sleep(interval_s)
        with LOCK:
            p, w = TOTAL_PROCESSED, ACTIVE_WORKERS
        log_metric("SAMPLE", p, w, 0.0)


class ConfigurableThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 512  # [OS/TCP] Override default listen(5) backlog so bursts don't drop SYNs

    def __init__(self, server_address, handler_class, max_workers=0):
        super().__init__(server_address, handler_class)
        self.max_workers = max_workers
        self.pool = ThreadPoolExecutor(max_workers=max_workers) if max_workers > 0 else None

    def process_request(self, request, client_address):
        if self.pool is not None:
            self.pool.submit(self.process_request_thread, request, client_address)
        else:
            super().process_request(request, client_address)

    def server_close(self):
        super().server_close()
        if self.pool is not None:
            self.pool.shutdown(wait=False)


class BackendHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # [RFC 9112] Enables persistent connections

    def do_GET(self):
        global ACTIVE_WORKERS, TOTAL_PROCESSED
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        start = time.perf_counter()
        with LOCK:
            ACTIVE_WORKERS += 1
            current = ACTIVE_WORKERS

        try:
            time.sleep(0.015)  # [RANDOM] Arbitrary 15ms delay to simulate backend work
            body = f'{{"status":"ok","active_workers":{current}}}\n'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            with LOCK:
                ACTIVE_WORKERS -= 1
                TOTAL_PROCESSED += 1
                p, w = TOTAL_PROCESSED, ACTIVE_WORKERS
                if p % 100 == 0:  # [RANDOM] Log every 100 requests to terminal
                    print(f"[BACKEND] Processed={p} ActiveWorkers={w}", flush=True)
            log_metric("REQ_DONE", p, w, elapsed_ms)

    def log_message(self, format, *args):
        pass


def main():
    global CSV_WRITER, CSV_FILE
    parser = argparse.ArgumentParser(description="Backend HTTP/1.1 Application Service")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address")  # [TOPOLOGY] All interfaces incl. 172.16.0.10
    parser.add_argument("--port", type=int, default=8080, help="Listen port")  # [OS] Unprivileged port (>1023)
    parser.add_argument(
        "--max-workers",
        type=int,
        default=256,  # [RANDOM] Bounded 256-thread worker pool (0 = unlimited threads)
        help="Max concurrent worker threads (0 = unlimited)",
    )
    args = parser.parse_args()

    CSV_FILE = open("/home/ubuntu/backend_metrics.csv", "w", newline="")
    CSV_WRITER = csv.writer(CSV_FILE)
    CSV_WRITER.writerow(["timestamp_ms", "event", "total_processed", "active_workers", "service_ms"])
    CSV_FILE.flush()

    threading.Thread(target=sampler_loop, daemon=True).start()

    server = ConfigurableThreadingHTTPServer((args.host, args.port), BackendHandler, args.max_workers)
    mode = f"bounded(max_workers={args.max_workers})" if args.max_workers > 0 else "unlimited-threads"
    print(f"[BACKEND] Listening on {args.host}:{args.port} [{mode}]", flush=True)
    server.serve_forever()

if __name__ == "__main__":
    main()
