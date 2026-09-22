#!/usr/bin/env python3
"""Exercise bounded Quack HTTP admission with real client and HTTP counts.

This is intentionally an integration probe rather than a SQLLogicTest: the
probe must count refused concurrent HTTP clients and send malformed HTTP and
oversized bodies. It starts only a local DuckDB process and does not alter a
live server.
"""

import argparse
import http.client
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def run_client(duckdb, extension, address, sql):
    command = [
        duckdb,
        "-unsigned",
        "-init",
        "/dev/null",
        "-noheader",
        "-csv",
        "-c",
        f"LOAD '{extension}'; SELECT * FROM quack_query('{address}', $$ {sql} $$, token='asdf');",
    ]
    return subprocess.run(command, capture_output=True, text=True, timeout=15)


def wait_for_server(host, port, process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"server exited early with status {process.returncode}")
        try:
            with http.client.HTTPConnection(host, port, timeout=1) as connection:
                connection.request("GET", "/")
                if connection.getresponse().status == 200:
                    return
        except (ConnectionError, OSError, http.client.HTTPException):
            time.sleep(0.05)
    raise TimeoutError("server did not become ready")


def raw_status(host, port, request):
    with socket.create_connection((host, port), timeout=5) as connection:
        connection.sendall(request)
        data = connection.recv(128)
    first_line = data.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    return int(first_line.split()[1])


def http_status(host, port, body, payload_limit):
    with http.client.HTTPConnection(host, port, timeout=10) as connection:
        connection.request(
            "POST",
            "/quack",
            body=body,
            headers={
                "Content-Type": "application/vnd.duckdb",
                "Content-Length": str(len(body)),
            },
        )
        response = connection.getresponse()
        response.read()
        return response.status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duckdb", required=True, help="DuckDB CLI built from this worktree")
    parser.add_argument("--extension", required=True, help="quack extension built from this worktree")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()

    host = "127.0.0.1"
    if args.port:
        port = args.port
    else:
        with socket.socket() as probe:
            probe.bind((host, 0))
            port = probe.getsockname()[1]

    address = f"quack:{host}:{port}"
    server_sql = (
        f"LOAD '{args.extension}'; "
        "SET quack_server_worker_threads=1; "
        "SET quack_server_max_pending_requests=1; "
        "SET quack_server_payload_max_length=8388608; "
        "SET quack_server_read_timeout=3; "
        "SET quack_server_write_timeout=3; "
        f"CALL quack_serve('{address}', token='asdf');"
    )
    server = subprocess.Popen(
        [args.duckdb, "-unsigned", "-init", "/dev/null", "-cmd", server_sql],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_server(host, port, server)

        baseline = run_client(args.duckdb, args.extension, address, "SELECT count(*) FROM range(1000)")
        if baseline.returncode != 0 or baseline.stdout.strip().splitlines()[-1:] != ["1000"]:
            raise AssertionError(
                f"baseline query failed: status={baseline.returncode} stdout={baseline.stdout!r} stderr={baseline.stderr!r}"
            )
        print("baseline_success=1 baseline_failure=0")

        # A one-worker/one-pending server must refuse at least one of this burst.
        # sleep_ms keeps the worker occupied long enough for the admission count
        # to be observable; client retries remain disabled by the extension.
        with ThreadPoolExecutor(max_workers=8) as pool:
            clients = list(
                pool.map(
                    lambda _: run_client(args.duckdb, args.extension, address, "SELECT sleep_ms(1000)"),
                    range(8),
                )
            )
        overload_successes = sum(client.returncode == 0 for client in clients)
        overload_failures = len(clients) - overload_successes
        print(f"overload_successes={overload_successes} overload_failures={overload_failures}")
        if overload_successes == 0 or overload_failures == 0:
            details = "\n".join(client.stderr.strip() for client in clients if client.stderr.strip())
            raise AssertionError(f"overload did not produce both real counts: {details}")

        malformed = raw_status(
            host,
            port,
            f"POST /quack HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: nope\r\n\r\n".encode(),
        )
        print(f"malformed_status={malformed}")
        if malformed != 400:
            raise AssertionError(f"malformed HTTP request returned {malformed}, expected 400")

        oversized = b"x" * (8 * 1024 * 1024 + 1)
        oversized_status = http_status(host, port, oversized, 8 * 1024 * 1024)
        print(f"oversized_status={oversized_status}")
        if oversized_status != 413:
            raise AssertionError(f"oversized HTTP request returned {oversized_status}, expected 413")
    finally:
        if server.stdin:
            server.stdin.close()
        try:
            server.terminate()
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        raise
