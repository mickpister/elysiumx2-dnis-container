# 08 — Intermittent Garlic Routing (2+2 / 3+3 Hops)

`src/transport/garlic.ts` implements multi-hop onion-encrypted garlic clove routing engineered specifically for intermittent P2P connections.

## Cryptographic & Framing Details
- **Hop Profiles:** Default **2+2 hops** (4 total hops) for balanced latency and privacy; optional **3+3 hops** (6 total hops) for high-sensitivity workloads.
- **Hybrid Hop Keying:** Ephemeral X25519 ECDH mixed with each hop's ML-KEM-768 public key commitment via HKDF-SHA3-256, encrypting every layer with **ChaCha20-Poly1305 AEAD**.
- **Traffic-Analysis Resistance:** Payloads are framed into fixed **1 KiB, 4 KiB, or 16 KiB** padded link records and segmented into **1,024-byte cells**.
- **Daily-Rotating Encrypted LeaseSets:** 6 leases per LeaseSet with a 10-minute TTL, encrypted with a daily key derived from `IC_container`.
- **Resumable Streams:** `GarlicResumableStream` decouples stream IDs from tunnel lifecycles and uses HTTP `Range` + `If-Range` headers to resume interrupted transfers automatically when a hop drops.

## Zero-IP-Leak Intermittent Reconnect & Daemon Resume Protocol
DNIS operates with **zero persistent network nodes**. When a host idles or drops connectivity, the hosted container goes offline **fail-closed** with zero clearnet IP fallback (`DnisReconnectManager` in `src/transport/reconnect.ts`):
1. `OFFLINE → VALIDATING_LOCAL`: Before opening a single network socket, reloads encrypted local state and cryptographically re-validates the Browser Handshake Certificate, `IC_container`, dual-matched `PCHMessageStart`, and `GENESIS_ANCHOR`. Any mismatch refuses transmission fail-closed.
2. `VALIDATING_LOCAL → REBUILDING_CLOVES`: Rotates fresh ephemeral garlic relay hops and session keys so stale endpoints and host IPs are never reused, then rebinds the synthetic `100.64.x.x` / `fd00:dnis::/48` bridge and `127.0.0.1:2222+` BusyBox SSH.
3. `ONLINE | SOLO_LOCAL`: Broadcasts an incremented `epoch + 1` signed availability lease over garlic-wrapped gossip when peers are reachable, or enters `SOLO_LOCAL` with jittered exponential backoff and zero clearnet DNS/IP probes while keeping localhost BusyBox SSH and Solo Bootstrap Mode operational.
