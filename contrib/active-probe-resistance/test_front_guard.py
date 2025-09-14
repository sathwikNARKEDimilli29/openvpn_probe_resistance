#!/usr/bin/env python3
import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


HERE = os.path.dirname(os.path.abspath(__file__))
FRONT_GUARD = os.path.join(HERE, 'front_guard.py')


def find_free_port() -> int:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DummyBackend(threading.Thread):
    def __init__(self, host: str, port: int, timeout=5.0):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.timeout = timeout
        self.received = bytearray()
        self.ready = threading.Event()
        self._srv = None
        self._stop = threading.Event()

    def run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
            s.listen(5)
            self._srv = s
            self.ready.set()
            s.settimeout(self.timeout)
            try:
                conn, _ = s.accept()
            except Exception:
                return
            with conn:
                conn.settimeout(self.timeout)
                start = time.time()
                while time.time() - start < self.timeout and not self._stop.is_set():
                    try:
                        data = conn.recv(4096)
                        if not data:
                            break
                        self.received.extend(data)
                    except socket.timeout:
                        break
                    except Exception:
                        break

    def stop(self):
        self._stop.set()
        try:
            if self._srv:
                # Nudge accept/recv
                with contextlib.closing(socket.create_connection((self.host, self.port), timeout=0.2)):
                    pass
        except Exception:
            pass


def wait_port(host: str, port: int, timeout=5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with contextlib.closing(socket.create_connection((host, port), timeout=0.2)):
                return True
        except Exception:
            time.sleep(0.05)
    return False


def start_guard(backend_host: str, backend_port: int, guard_host: str, guard_port: int, mode: str = 'http'):
    cfg = {
        "listen_host": guard_host,
        "listen_port": guard_port,
        "backend_host": backend_host,
        "backend_port": backend_port,
        "probe_delay_ms_min": 10,
        "probe_delay_ms_max": 20,
        "fragment_initial_handshake": True,
        "fragment_chunk_bytes_min": 8,
        "fragment_chunk_bytes_max": 24,
        "fragment_inter_chunk_ms_min": 2,
        "fragment_inter_chunk_ms_max": 5,
        "fronting_mode": mode,
        "log_level": "debug",
    }
    tmp = tempfile.NamedTemporaryFile('w+', delete=False, suffix='.json')
    json.dump(cfg, tmp)
    tmp.flush(); tmp.close()
    proc = subprocess.Popen([sys.executable, FRONT_GUARD, '--config', tmp.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ok = wait_port(guard_host, guard_port, timeout=5.0)
    if not ok:
        try:
            out = proc.stdout.read().decode('utf-8', errors='ignore') if proc.stdout else ''
        except Exception:
            out = ''
        proc.terminate()
        raise RuntimeError(f"Front guard did not start listening on {guard_host}:{guard_port}. Output: {out}")
    return proc, tmp.name


def stop_guard(proc, cfg_path):
    with contextlib.suppress(Exception):
        proc.terminate()
    try:
        proc.wait(timeout=2)
    except Exception:
        with contextlib.suppress(Exception):
            proc.kill()
    with contextlib.suppress(Exception):
        os.unlink(cfg_path)


def make_tls_like_record(payload_len=0):
    # TLS record header: 0x16 0x03 0x03 <len_hi> <len_lo>
    length = payload_len & 0xFFFF
    header = bytes([0x16, 0x03, 0x03, (length >> 8) & 0xFF, length & 0xFF])
    body = bytes(payload_len)
    return header + body


def test_tls_forwarding():
    backend_port = find_free_port()
    guard_port = find_free_port()
    backend = DummyBackend('127.0.0.1', backend_port)
    backend.start()
    backend.ready.wait(timeout=2.0)
    proc, cfg = start_guard('127.0.0.1', backend_port, '127.0.0.1', guard_port, mode='http')
    try:
        rec = make_tls_like_record(32)
        with socket.create_connection(('127.0.0.1', guard_port), timeout=2.0) as s:
            s.sendall(rec)
            # Close client to allow backend to finish reading
            s.shutdown(socket.SHUT_WR)
            time.sleep(0.1)
        # Give backend up to 2 seconds to receive
        deadline = time.time() + 2.0
        while time.time() < deadline and len(backend.received) < len(rec):
            time.sleep(0.05)
        assert backend.received.startswith(rec[:5]), f"Backend did not receive TLS header; got {backend.received[:16]!r}"
        assert len(backend.received) >= 5, "Backend received too little data"
        print("[PASS] TLS forwarding with fragmentation")
    finally:
        stop_guard(proc, cfg)
        backend.stop()


def test_decoy_http():
    backend_port = find_free_port()
    guard_port = find_free_port()
    backend = DummyBackend('127.0.0.1', backend_port)
    backend.start()
    backend.ready.wait(timeout=2.0)
    proc, cfg = start_guard('127.0.0.1', backend_port, '127.0.0.1', guard_port, mode='http')
    try:
        with socket.create_connection(('127.0.0.1', guard_port), timeout=2.0) as s:
            s.sendall(b'HELLO')  # not TLS-like
            s.settimeout(2.0)
            data = s.recv(1024)
        assert data.startswith(b'HTTP/1.1 400'), f"Expected HTTP 400 decoy, got: {data[:40]!r}"
        # Ensure backend did not get this probe
        time.sleep(0.2)
        assert len(backend.received) == 0, "Probe should not have been forwarded to backend"
        print("[PASS] HTTP decoy for non-TLS probe")
    finally:
        stop_guard(proc, cfg)
        backend.stop()


def main():
    failures = 0
    try:
        test_tls_forwarding()
    except Exception as e:
        failures += 1
        print(f"[FAIL] TLS forwarding: {e}")
    try:
        test_decoy_http()
    except Exception as e:
        failures += 1
        print(f"[FAIL] HTTP decoy: {e}")

    if failures:
        print(f"Tests completed with {failures} failure(s)")
        sys.exit(1)
    print("All tests passed")


if __name__ == '__main__':
    main()

