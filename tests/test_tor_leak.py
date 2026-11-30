"""Phase 1 tests: Prove zero clearnet/DNS packets escape when --tor-only is active."""

from __future__ import annotations

import socket
import threading

import pytest

from ghostprint.network.tor_client import (
    ClearnetLeakBlockedError,
    TorConfig,
    TorHttpClient,
    TorKillSwitch,
    rotate_circuit,
)


def test_kill_switch_blocks_direct_clearnet_socket_connect() -> None:
    with TorKillSwitch(allowed_loopback_ports=(9050, 7656)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(ClearnetLeakBlockedError, match="Clearnet egress blocked"):
                sock.connect(("93.184.216.34", 80))
        finally:
            sock.close()


def test_kill_switch_blocks_create_connection_to_clearnet() -> None:
    with (
        TorKillSwitch(allowed_loopback_ports=(9050, 7656)),
        pytest.raises(ClearnetLeakBlockedError, match="Clearnet egress blocked"),
    ):
        socket.create_connection(("example.com", 443), timeout=1.0)


def test_kill_switch_blocks_local_dns_resolution() -> None:
    with (
        TorKillSwitch(allowed_loopback_ports=(9050, 7656)),
        pytest.raises(ClearnetLeakBlockedError, match="Local DNS resolution blocked"),
    ):
        socket.getaddrinfo("example.com", 80)


def test_kill_switch_blocks_unapproved_loopback_port() -> None:
    with (
        TorKillSwitch(allowed_loopback_ports=(9050,)),
        pytest.raises(ClearnetLeakBlockedError, match="not in allowed Tor/I2P ports"),
    ):
        socket.create_connection(("127.0.0.1", 8080), timeout=1.0)


def test_kill_switch_allows_loopback_tor_proxy_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        with (
            TorKillSwitch(allowed_loopback_ports=(port,)),
            socket.create_connection(("127.0.0.1", port), timeout=1.0) as client,
        ):
            assert client.getpeername()[1] == port


def test_tor_http_client_enforces_socks5h_and_strict_onion() -> None:
    cfg = TorConfig(tor_only=True, strict_onion_only=True)
    assert cfg.socks5h_url == "socks5h://127.0.0.1:9050"
    with TorHttpClient(cfg) as client, pytest.raises(ClearnetLeakBlockedError, match="non-.onion"):
        client.get("https://example.com/")


def test_tor_config_rejects_non_loopback_socks_host() -> None:
    cfg = TorConfig(socks_host="198.51.100.10", tor_only=True)
    with pytest.raises(ClearnetLeakBlockedError, match="must be loopback"):
        _ = cfg.socks5h_url


def test_rotate_circuit_over_loopback_control_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _serve() -> None:
            conn, _ = srv.accept()
            with conn:
                _ = conn.recv(1024)
                conn.sendall(b"250 OK\r\n")
                _ = conn.recv(1024)
                conn.sendall(b"250 OK\r\n")

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        ok, msg = rotate_circuit(TorConfig(control_port=port, tor_only=True))
        t.join(timeout=2.0)
        assert ok is True
        assert "NEWNYM" in msg
