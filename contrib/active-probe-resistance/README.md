Active Probe Resistance Front Guard
===================================

This directory provides a lightweight TCP front-guard that sits in front of an OpenVPN server and implements three active probe resistance strategies:

- Probe-Delay Randomization: Adds randomized response and inter-packet delays to make timing-based probing unreliable.
- Fake Service Fronting: Responds to unknown traffic with decoy protocol behavior (HTTP/SSH/TLS) before real authentication occurs.
- Fragmented Handshake: Splits the initial client handshake into multiple TCP writes with variable delays to hinder signature matching.

Overview
--------

The guard listens on a public port and relays to OpenVPN on a loopback port. It inspects the very first bytes from a client; if they look like a TLS ClientHello (typical for OpenVPN over TCP), the connection is allowed through to the backend with the first record fragmented and delayed. Otherwise, the guard responds with a decoy protocol response and closes the connection after a randomized delay.

This approach avoids modifying OpenVPN or the OpenVPN client while providing cover traffic for active probes.

Files
-----

- `contrib/active-probe-resistance/front_guard.py`: Front-guard TCP proxy (Python 3, standard library only).
- `contrib/active-probe-resistance/settings.json`: Configuration (ports, delays, decoy behavior).
- `contrib/active-probe-resistance/start_front_guard.ps1`: Convenience launcher for Windows/PowerShell.
- `contrib/active-probe-resistance/openvpn-server.conf.example`: OpenVPN server config (TCP, loopback-bound) to use behind the guard.
- `contrib/active-probe-resistance/start_server_and_guard.ps1`: Launches OpenVPN with the example config and the guard.
- `contrib/active-probe-resistance/test_front_guard.py`: Self-contained tests for the front-guard.
- `contrib/active-probe-resistance/run_tests.ps1`: PowerShell runner for the tests.

Quick Start
-----------

1) Adjust OpenVPN to listen only on loopback, e.g. in your server conf add:

   - `local 127.0.0.1`
   - `port 1194` (or change as desired)

   Then restart the OpenVPN server.

2) Edit `contrib/active-probe-resistance/settings.json` as needed. Defaults:

   - Guard listens on `0.0.0.0:443` and forwards to `127.0.0.1:1194`.
   - Randomized probe delay between 120–480 ms.
   - Decoy protocol selection mode `random`.
   - Initial handshake fragmentation enabled.

3) Launch the guard:

   - PowerShell: `contrib/active-probe-resistance/start_front_guard.ps1`
   - Python directly: `python contrib/active-probe-resistance/front_guard.py --config contrib/active-probe-resistance/settings.json`

Notes
-----

- This is a best-effort user-space mitigation. It does not guarantee invisibility but raises the bar against simple and some active DPI probes.
- Decoy responses are intentionally simple and timing-jittered. They do not fully implement real protocols.
- Works for TCP mode only. If you use OpenVPN over UDP, this guard does not apply.
- Ensure your firewall exposes only the guard’s public port, not the OpenVPN loopback port.

Server Configuration
--------------------

Use `openvpn-server.conf.example` as a starting point. Key lines that incorporate the active probe resistance design:

- `local 127.0.0.1` — binds OpenVPN to loopback only; probes never reach it directly.
- `proto tcp-server` — use TCP so the guard can implement delay randomization, decoys, and fragmentation.
- `port 1194` — backend port (must match `backend_port` in `settings.json`).

Then set the guard’s `settings.json` to a public `listen_host`/`listen_port` (e.g. `0.0.0.0:443`). The guard implements:

- Probe-Delay Randomization — `probe_delay_ms_min/max`.
- Fake Service Fronting — `fronting_mode` (http/ssh/tls/random).
- Fragmented Handshake — `fragment_*` options.

Start both with PowerShell:

- `contrib/active-probe-resistance/start_server_and_guard.ps1`

Testing
-------

- PowerShell: `contrib/active-probe-resistance/run_tests.ps1`
- Python directly: `python contrib/active-probe-resistance/test_front_guard.py`

The tests spin up a dummy backend TCP server, launch the guard on ephemeral ports, then verify:

- TLS-like handshakes are forwarded to the backend (fragmented).
- Non-TLS probes receive an HTTP decoy when configured.

Configuration Reference
-----------------------

`settings.json` keys:

- `listen_host` (string): Public bind address, e.g. `0.0.0.0`.
- `listen_port` (int): Public port, e.g. `443`.
- `backend_host` (string): OpenVPN bind, typically `127.0.0.1`.
- `backend_port` (int): OpenVPN port, e.g. `1194`.
- `probe_delay_ms_min` (int): Minimum randomized delay for probe/decoy responses.
- `probe_delay_ms_max` (int): Maximum randomized delay for probe/decoy responses.
- `fragment_initial_handshake` (bool): Enable initial write fragmentation to backend.
- `fragment_chunk_bytes_min` (int): Min chunk size when fragmenting.
- `fragment_chunk_bytes_max` (int): Max chunk size when fragmenting.
- `fragment_inter_chunk_ms_min` (int): Min delay between chunks.
- `fragment_inter_chunk_ms_max` (int): Max delay between chunks.
- `fronting_mode` (string): `random`, `http`, `ssh`, or `tls` selects the decoy behavior.
- `log_level` (string): `info` or `debug`.

Security Considerations
-----------------------

- By default, the guard passively detects TLS-like ClientHello and forwards it; no pre-shared secret is required. If you want a stricter gate, extend `front_guard.py` to require a token in the first bytes.
- Keep the guard process updated and minimize its exposed attack surface (run as non-admin where possible).
