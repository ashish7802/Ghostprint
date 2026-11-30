# Research Brief: Tor / I2P Egress Isolation & Clearnet Leak Kill-Switch

## 1. Methodology
When `--tor-only` is active in GhostPrint v3, 100% of passive collector traffic must traverse Tor SOCKS5 (`socks5h://127.0.0.1:9050`) or the local I2P SAM v3.1 bridge (`127.0.0.1:7656`).

Two classic leak vectors in Python OSINT tooling are:
1. **Local DNS Leaks:** Using `socks5://` instead of `socks5h://` causes `socket.getaddrinfo()` to resolve target hostnames on the local clearnet DNS resolver before connecting to the SOCKS proxy.
2. **Environment / Library Bypass:** Third-party libraries or misconfigured `httpx` / `urllib` calls that honor `NO_PROXY` or fall back to direct `socket.socket.connect()`.

## 2. Kill-Switch Design
`TorKillSwitch` wraps Python's `socket.getaddrinfo`, `socket.create_connection`, and `socket.socket.connect` at the interpreter boundary:
- **Permitted destinations:** Loopback addresses (`127.0.0.1`, `::1`, `localhost`) on the configured Tor SOCKS5 port (`9050`), Tor Control port (`9051`), or I2P SAM port (`7656`).
- **Blocked destinations:** Any external IPv4/IPv6 address or external hostname DNS lookup raises `ClearnetLeakBlockedError` *before* any syscall or packet leaves the host.
- **HTTP Client:** `TorHttpClient` uses `httpx.Client(proxy="socks5h://...", trust_env=False)` so `HTTP_PROXY`/`NO_PROXY` environment variables cannot override isolation.

## 3. Edge Cases & False-Positive Scenarios
- **Local unit tests & loopback mock servers:** Tests spinning up `127.0.0.1:<ephemeral_port>` would be blocked if only port `9050` is whitelisted. `TorKillSwitch` accepts an explicit `allowed_loopback_ports` set (default `{9050, 7656}`), and tests can pass their ephemeral loopback port without weakening external clearnet blocking.
- **IPv6 loopback (`::1`):** Must be normalized via `ipaddress.ip_address()` so `0:0:0:0:0:0:0:1` is handled identically to `::1`.
