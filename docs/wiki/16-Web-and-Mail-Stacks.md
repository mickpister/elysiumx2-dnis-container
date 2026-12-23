# 16 — Nginx, Apache & Hardened Service Defaults

During Phase 2 (`scripts/elysium-install.sh`), users choose a web stack (`none`, `nginx`, or `apache`) and optional mail stack (`none`, `light-mail`, or `full-mail`).

## Hardened Defaults Applied Automatically
- **Server Tokens Off:** Nginx (`server_tokens off;`) and Apache (`ServerTokens Prod`, `ServerSignature Off`) hide OS and version fingerprints.
- **UTC Timezone Lock:** `TZ=UTC` prevents local host timezone correlation across HTTP `Date` and mail headers.
- **No Telemetry or Clearnet NTP:** Container clocks inherit sanitized monotonic offsets from the host hypervisor without clearnet UDP 123 queries.
- **Internal High-Level ZK-TLS Binding:** Web listeners terminate TLS using the container's ECDSA P-384 + hybrid PQC certificate minted in Phase 1.5.
