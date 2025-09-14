#!/usr/bin/env python3
import argparse
import json
import os
import random
import selectors
import socket
import sys
import threading
import time
from datetime import datetime


DEFAULTS = {
    "listen_host": "0.0.0.0",
    "listen_port": 443,
    "backend_host": "127.0.0.1",
    "backend_port": 1194,
    "probe_delay_ms_min": 120,
    "probe_delay_ms_max": 480,
    "fragment_initial_handshake": True,
    "fragment_chunk_bytes_min": 16,
    "fragment_chunk_bytes_max": 96,
    "fragment_inter_chunk_ms_min": 8,
    "fragment_inter_chunk_ms_max": 40,
    "fronting_mode": "random",
    "log_level": "info",
}


def now():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def log(level, msg):
    levels = {"debug": 10, "info": 20, "warn": 30, "error": 40}
    current = levels.get(CONFIG.get("log_level", "info"), 20)
    if levels[level] >= current:
        print(f"[{now()}] {level.upper()}: {msg}")
        sys.stdout.flush()


def tls_like_client_hello(data: bytes) -> bool:
    # TLS record: type(1)=0x16, ver(2)=0x03 0x0x, len(2)
    if len(data) < 5:
        return False
    if data[0] != 0x16:
        return False
    if data[1] != 0x03 or data[2] not in (0, 1, 2, 3, 4):
        return False
    length = (data[3] << 8) | data[4]
    if length <= 0 or length > 16384:
        return False
    # Further quick checks could be added but keep it broad to avoid false negatives.
    return True


def rand_ms(min_ms: int, max_ms: int) -> float:
    return random.uniform(min_ms / 1000.0, max_ms / 1000.0)


def decoy_http(conn: socket.socket):
    # Minimal HTTP/1.1 400 response with a plausible Server header
    date = datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S GMT")
    body = b"<html><body><h1>400 Bad Request</h1></body></html>"
    resp = (
        f"HTTP/1.1 400 Bad Request\r\n"
        f"Server: nginx/1.{random.randint(14,22)}.\r\n"
        f"Date: {date}\r\n"
        f"Content-Type: text/html\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        conn.sendall(resp)
    except Exception:
        pass


def decoy_ssh(conn: socket.socket):
    # SSH banner; many servers send banner immediately upon connect
    banner = f"SSH-2.0-OpenSSH_8.{random.randint(0,9)}p1 Ubuntu-4ubuntu0.{random.randint(1,9)}\r\n".encode("ascii")
    try:
        conn.sendall(banner)
    except Exception:
        pass


def decoy_tls_alert(conn: socket.socket):
    # TLS Alert: level=fatal(2), description=handshake_failure(40=0x28)
    # Record: type=alert(0x15), ver=TLS1.2 (0x03 0x03)
    alert = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
    try:
        conn.sendall(alert)
    except Exception:
        pass


def choose_decoy(mode: str):
    if mode == "http":
        return decoy_http
    if mode == "ssh":
        return decoy_ssh
    if mode == "tls":
        return decoy_tls_alert
    # random
    return random.choice([decoy_http, decoy_ssh, decoy_tls_alert])


def pipe_stream(src: socket.socket, dst: socket.socket, label: str):
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except Exception as e:
        log("debug", f"{label} stopped: {e}")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass


def fragment_and_send(dst: socket.socket, data: bytes):
    min_b = max(1, int(CONFIG.get("fragment_chunk_bytes_min", 16)))
    max_b = max(min_b, int(CONFIG.get("fragment_chunk_bytes_max", 96)))
    dmin = int(CONFIG.get("fragment_inter_chunk_ms_min", 8))
    dmax = int(CONFIG.get("fragment_inter_chunk_ms_max", 40))
    i = 0
    n = len(data)
    while i < n:
        chunk = random.randint(min_b, max_b)
        end = min(n, i + chunk)
        try:
            dst.sendall(data[i:end])
        except Exception as e:
            log("debug", f"fragment send error: {e}
")
            return
        i = end
        if i < n:
            time.sleep(rand_ms(dmin, dmax))


def handle_client(client: socket.socket, addr):
    client.settimeout(3.0)
    pmin = int(CONFIG.get("probe_delay_ms_min", 120))
    pmax = int(CONFIG.get("probe_delay_ms_max", 480))
    front_mode = CONFIG.get("fronting_mode", "random")
    try:
        # Peek at initial data (do not block forever)
        try:
            initial = client.recv(2048, socket.MSG_PEEK)
        except (BlockingIOError, socket.timeout):
            initial = b""

        if not initial:
            # No data yet; jitter and send decoy (most probes will close after)
            time.sleep(rand_ms(pmin, pmax))
            choose_decoy(front_mode)(client)
            return

        if tls_like_client_hello(initial):
            log("info", f"TLS-like handshake from {addr[0]}:{addr[1]} -> forwarding")
            # Connect to backend
            backend = socket.create_connection((CONFIG["backend_host"], int(CONFIG["backend_port"])), timeout=5.0)
            backend.settimeout(5.0)
            # Consume the peeked data from client
            initial_consumed = client.recv(len(initial))
            if CONFIG.get("fragment_initial_handshake", True):
                fragment_and_send(backend, initial_consumed)
            else:
                backend.sendall(initial_consumed)

            # Start bidirectional piping
            t1 = threading.Thread(target=pipe_stream, args=(client, backend, f"c->{addr}"), daemon=True)
            t2 = threading.Thread(target=pipe_stream, args=(backend, client, f"b->{addr}"), daemon=True)
            t1.start(); t2.start()
            t1.join(); t2.join()
            backend.close()
        else:
            # Randomize delay and send decoy
            delay = rand_ms(pmin, pmax)
            time.sleep(delay)
            choose_decoy(front_mode)(client)
            log("info", f"Decoy sent to non-TLS traffic from {addr[0]}:{addr[1]} (delay={int(delay*1000)}ms)")
    except Exception as e:
        log("debug", f"client {addr} error: {e}")
    finally:
        try:
            client.close()
        except Exception:
            pass


def serve():
    host = CONFIG.get("listen_host", "0.0.0.0")
    port = int(CONFIG.get("listen_port", 443))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(256)
        log("info", f"Front-guard listening on {host}:{port} -> backend {CONFIG['backend_host']}:{CONFIG['backend_port']}")
        while True:
            try:
                conn, addr = s.accept()
                log("debug", f"incoming {addr[0]}:{addr[1]}")
                t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                t.start()
            except KeyboardInterrupt:
                log("info", "Shutting down")
                break
            except Exception as e:
                log("error", f"accept error: {e}")
                time.sleep(0.1)


def load_config(path: str):
    cfg = DEFAULTS.copy()
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            cfg.update(data)
    return cfg


def parse_args():
    p = argparse.ArgumentParser(description="Active Probe Resistance Front Guard for OpenVPN (TCP)")
    p.add_argument("--config", default=os.environ.get("FRONT_GUARD_CONFIG", ""), help="Path to settings.json")
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    CONFIG = load_config(args.config)
    random.seed()
    serve()

