"""Strict Tor SOCKS5 / I2P SAM egress isolation and DNS/clearnet leak kill-switch."""

from __future__ import annotations

import ipaddress
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any
from urllib.parse import urlparse

import httpx


class ClearnetLeakBlockedError(RuntimeError):
    """Raised when any socket or DNS call attempts to bypass Tor/I2P isolation."""


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class TorConfig:
    """Configuration for Tor SOCKS5 and optional I2P SAM bridge egress."""

    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    control_port: int = 9051
    control_password: str = ""
    i2p_sam_host: str = "127.0.0.1"
    i2p_sam_port: int = 7656
    tor_only: bool = True
    strict_onion_only: bool = False
    timeout_seconds: float = 30.0
    rate_limit_seconds: float = 0.0
    max_retries: int = 2
    backoff_base_seconds: float = 0.5
    extra_allowed_loopback_ports: frozenset[int] = field(default_factory=frozenset)

    @property
    def socks5h_url(self) -> str:
        if not _is_loopback_host(self.socks_host) and self.tor_only:
            raise ClearnetLeakBlockedError(
                "Tor SOCKS5 proxy host must be loopback when tor_only=True, "
                f"got {self.socks_host!r}"
            )
        return f"socks5h://{self.socks_host}:{self.socks_port}"

    def allowed_ports(self) -> set[int]:
        return {
            self.socks_port,
            self.control_port,
            self.i2p_sam_port,
            *self.extra_allowed_loopback_ports,
        }


class TorKillSwitch:
    """Process-scoped socket & DNS kill-switch preventing clearnet packet leaks."""

    def __init__(
        self,
        *,
        allowed_loopback_ports: Iterable[int] = (9050, 7656),
        enabled: bool = True,
    ) -> None:
        self._allowed_ports: set[int] = set(allowed_loopback_ports)
        self._enabled = enabled
        self._orig_getaddrinfo: Any = None
        self._orig_create_connection: Any = None
        self._orig_socket_connect: Any = None

    def _validate_target(self, host: str, port: int | str) -> None:
        if not _is_loopback_host(host):
            raise ClearnetLeakBlockedError(
                f"Clearnet egress blocked by TorKillSwitch: {host}:{port}"
            )
        try:
            port_num = int(port)
        except (TypeError, ValueError) as exc:
            raise ClearnetLeakBlockedError(
                f"Invalid port {port!r} blocked by TorKillSwitch"
            ) from exc
        if port_num not in self._allowed_ports:
            raise ClearnetLeakBlockedError(
                f"Loopback port {port_num} not in allowed Tor/I2P ports "
                f"{sorted(self._allowed_ports)}"
            )

    def __enter__(self) -> TorKillSwitch:
        if not self._enabled:
            return self

        self._orig_getaddrinfo = socket.getaddrinfo
        self._orig_create_connection = socket.create_connection
        self._orig_socket_connect = socket.socket.connect
        kill_switch = self

        def guarded_getaddrinfo(  # noqa: PLR0917
            host: Any,
            port: Any,
            family: int = 0,
            type: int = 0,  # noqa: A002
            proto: int = 0,
            flags: int = 0,
        ) -> list[Any]:
            host_str = str(host) if host is not None else ""
            if not _is_loopback_host(host_str):
                raise ClearnetLeakBlockedError(
                    f"Local DNS resolution blocked by TorKillSwitch for host {host_str!r}"
                )
            return kill_switch._orig_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[no-any-return]

        def guarded_create_connection(
            address: tuple[str, int],
            timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
            source_address: tuple[str, int] | None = None,
            *,
            all_errors: bool = False,
        ) -> socket.socket:
            host, port = address[0], address[1]
            kill_switch._validate_target(host, port)
            return kill_switch._orig_create_connection(  # type: ignore[no-any-return]
                address,
                timeout=timeout,
                source_address=source_address,
                all_errors=all_errors,
            )

        def guarded_socket_connect(sock: socket.socket, address: Any) -> None:
            if isinstance(address, tuple) and len(address) >= 2:
                kill_switch._validate_target(str(address[0]), address[1])
            elif sock.family in (socket.AF_INET, socket.AF_INET6):
                raise ClearnetLeakBlockedError(
                    f"Unrecognized socket address {address!r} blocked by TorKillSwitch"
                )
            kill_switch._orig_socket_connect(sock, address)

        socket.getaddrinfo = guarded_getaddrinfo
        socket.create_connection = guarded_create_connection  # type: ignore[assignment]
        socket.socket.connect = guarded_socket_connect  # type: ignore[method-assign,assignment]
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if not self._enabled:
            return
        if self._orig_getaddrinfo is not None:
            socket.getaddrinfo = self._orig_getaddrinfo
        if self._orig_create_connection is not None:
            socket.create_connection = self._orig_create_connection
        if self._orig_socket_connect is not None:
            socket.socket.connect = self._orig_socket_connect  # type: ignore[method-assign]


class TorHttpClient:
    """Passive HTTP client enforcing socks5h:// Tor routing and kill-switch isolation."""

    def __init__(self, config: TorConfig | None = None) -> None:
        self.config = config or TorConfig()
        self._kill_switch = TorKillSwitch(
            allowed_loopback_ports=self.config.allowed_ports(),
            enabled=self.config.tor_only,
        )
        proxy_url = self.config.socks5h_url if self.config.tor_only else None
        self._client = httpx.Client(
            proxy=proxy_url,
            timeout=self.config.timeout_seconds,
            trust_env=False,
            follow_redirects=False,
        )
        self._last_request_ts: float = 0.0

    def _check_url_policy(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ClearnetLeakBlockedError(f"Unsupported URL scheme {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if self.config.strict_onion_only and not host.endswith(".onion"):
            raise ClearnetLeakBlockedError(
                f"strict_onion_only=True rejects non-.onion host {host!r}"
            )

    def _apply_rate_limit(self) -> None:
        if self.config.rate_limit_seconds <= 0.0:
            return
        now = time.monotonic()
        elapsed = now - self._last_request_ts
        if self._last_request_ts > 0.0 and elapsed < self.config.rate_limit_seconds:
            time.sleep(self.config.rate_limit_seconds - elapsed)
        self._last_request_ts = time.monotonic()

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> httpx.Response:
        self._check_url_policy(url)
        last_exc: Exception | None = None
        attempts = max(1, self.config.max_retries + 1)
        for attempt in range(attempts):
            self._apply_rate_limit()
            try:
                with self._kill_switch:
                    resp = self._client.get(url, headers=headers)
                if resp.status_code in (429, 503) and attempt + 1 < attempts:
                    time.sleep(self.config.backoff_base_seconds * (2**attempt))
                    continue
                return resp
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(self.config.backoff_base_seconds * (2**attempt))
        assert last_exc is not None
        raise last_exc

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> TorHttpClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


class I2pSamClient:
    """Minimal passive I2P SAM v3.1 bridge client (127.0.0.1:7656)."""

    def __init__(self, config: TorConfig | None = None) -> None:
        self.config = config or TorConfig()
        if not _is_loopback_host(self.config.i2p_sam_host):
            raise ClearnetLeakBlockedError(
                f"I2P SAM bridge host must be loopback, got {self.config.i2p_sam_host!r}"
            )

    def hello(self) -> str:
        """Perform a SAM v3.1 HELLO handshake against the local I2P router."""
        kill_switch = TorKillSwitch(
            allowed_loopback_ports=self.config.allowed_ports(),
            enabled=self.config.tor_only,
        )
        with (
            kill_switch,
            socket.create_connection(
                (self.config.i2p_sam_host, self.config.i2p_sam_port),
                timeout=self.config.timeout_seconds,
            ) as sock,
        ):
            sock.sendall(b"HELLO VERSION MIN=3.1 MAX=3.1\n")
            return sock.recv(1024).decode("utf-8", errors="replace").strip()


def rotate_circuit(config: TorConfig | None = None) -> tuple[bool, str]:
    """Request a new Tor circuit via ControlPort (9051) SIGNAL NEWNYM."""
    cfg = config or TorConfig()
    if not _is_loopback_host(cfg.socks_host):
        raise ClearnetLeakBlockedError(f"ControlPort host must be loopback, got {cfg.socks_host!r}")
    kill_switch = TorKillSwitch(
        allowed_loopback_ports=cfg.allowed_ports(),
        enabled=cfg.tor_only,
    )
    auth_cmd = (
        f'AUTHENTICATE "{cfg.control_password}"\r\n' if cfg.control_password else "AUTHENTICATE\r\n"
    )
    try:
        with (
            kill_switch,
            socket.create_connection((cfg.socks_host, cfg.control_port), timeout=5.0) as sock,
        ):
            sock.sendall(auth_cmd.encode("utf-8"))
            auth_resp = sock.recv(1024).decode("utf-8", errors="replace").strip()
            if not auth_resp.startswith("250"):
                return False, f"ControlPort auth failed: {auth_resp}"
            sock.sendall(b"SIGNAL NEWNYM\r\n")
            sig_resp = sock.recv(1024).decode("utf-8", errors="replace").strip()
            if sig_resp.startswith("250"):
                return True, "SIGNAL NEWNYM accepted"
            return False, f"SIGNAL NEWNYM rejected: {sig_resp}"
    except OSError as exc:
        return False, f"ControlPort unreachable ({cfg.socks_host}:{cfg.control_port}): {exc}"


def check_tor_socks5(config: TorConfig | None = None) -> tuple[bool, str]:
    """Verify Tor SOCKS5 proxy port is reachable and responds to SOCKS5 greeting."""
    cfg = config or TorConfig()
    kill_switch = TorKillSwitch(
        allowed_loopback_ports=cfg.allowed_ports(),
        enabled=cfg.tor_only,
    )
    try:
        with (
            kill_switch,
            socket.create_connection((cfg.socks_host, cfg.socks_port), timeout=3.0) as sock,
        ):
            # SOCKS5 greeting: version=5, nmethods=1, method=0 (no auth)
            sock.sendall(b"\x05\x01\x00")
            reply = sock.recv(2)
            if len(reply) == 2 and reply[0] == 0x05:
                return True, f"Tor SOCKS5 active at {cfg.socks_host}:{cfg.socks_port}"
            return (
                False,
                f"Unexpected SOCKS5 handshake reply from {cfg.socks_host}:{cfg.socks_port}",
            )
    except OSError as exc:
        return False, f"Tor SOCKS5 unreachable ({cfg.socks_host}:{cfg.socks_port}): {exc}"
