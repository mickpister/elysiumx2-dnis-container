# 12 — Bidirectional IP-Free Virtual Bridge

`DnisVirtualBridge` (`src/bridge/virtual-bridge.ts`) allows unmodified Linux applications (`apt`, `apk`, `xbps`, `nginx`, `apache2`, `postfix`) to operate using standard sockets without ever touching a real IP address or host firewall table.

## How It Works
- **Synthetic Subnets:** Allocates per-container virtual IPs from `100.64.0.0/10` (IPv4) and `fd00:dnis::/48` (IPv6), with the local resolver fixed at `100.64.0.53`.
- **RAM-Only IC-Pinned Table:** Every synthetic IP maps in volatile RAM to either a preformatted `.dnis` repo host or a distributed ID pinned to its 512-bit `IC_container`. Attempting to rebind a distributed ID to a different IC throws `IDENTITY_PIN_MISMATCH`.
- **Fail-Closed Outbound Drop:** Any packet aimed at a public IP (`8.8.8.8`, `1.1.1.1`), RFC1918 LAN IP (`192.168.x`, `10.x`), or unmapped synthetic IP is dropped immediately.
- **DNIS-Only Inbound Routing:** Inbound garlic streams must carry a canonical distributed ID and matching 512-bit IC pin; IP-addressed ingress is unconditionally dropped.
