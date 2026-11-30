# Research Brief: Onion OPSEC & Clearnet Pivot Scanner

## 1. Methodology
Misconfigured Tor hidden services (`.onion`) frequently leak infrastructure identity through passive HTTP/TLS/SSH metadata:
- **MurmurHash3 Favicon Hash:** Shodan indexes `http.favicon.hash` as the signed 32-bit MurmurHash3 (`seed=0`) of the standard base64-encoded favicon (wrapped at 76 characters per RFC 2045). Matching a `.onion` favicon hash against an offline Shodan/Censys export identifies clearnet mirrors without active scanning.
- **HTTP Headers & `server-status` Leaks:** `Server` banners with exact OS/package versions (e.g., `nginx/1.24.0 (Ubuntu)`), `X-Powered-By`, `ETag` inode/mtime formats, and exposed `/server-status` (Apache) or `/nginx_status` endpoints.
- **Clock-Skew Fingerprinting:** Comparing the HTTP `Date` header against a synchronized UTC reference reveals persistent NTP drift (e.g., `+42s` skew across a `.onion` and a clearnet IP).

## 2. Edge Cases & False-Positive Scenarios
- **Generic Frameworks & Default Favicons:** Default Nginx, Apache, or Tor-friendly CMS favicons (e.g., WordPress, Roundcube) share identical MurmurHash3 values across thousands of unrelated servers. A favicon match alone must be weighted cautiously and never exceed the single-category Bayesian cap.
- **1-Second HTTP `Date` Quantization:** HTTP `Date` headers have 1-second resolution; network Tor circuit latency (0.5–3.0s) introduces jitter. Only persistent skews (`|skew| >= 5s` or consistent sub-second/multi-second offset across multiple samples) are meaningful.
- **CDN/Reverse-Proxy Normalization:** Cloudflare/nginx proxies strip or rewrite `ETag` and `Date` headers on clearnet mirrors.
