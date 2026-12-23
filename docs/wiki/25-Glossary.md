# 25 — Troubleshooting & Glossary

## Common Troubleshooting
- **Badge is Yellow after Auto-Build:** Your local zero-leak checks (`L1–L17`) and negative bit-flip tests passed, but fewer than `K = 3` swarm peers are currently online. Wait for peers to join or verify Solo Bootstrap Mode is expected.
- **Badge is Red with `CONFIG_DRIFT`:** Ensure both client and container share the exact same `SwarmConfig` (public vs. private admission key) and `suiteId`.
- **Padlock is Amber:** The High-Level ZK-TLS certificate is cryptographically valid, but either the local browser has not yet synced the settled rollup epoch or the certificate expires within 7 days.
- **Tier Validation Error:** Debian Slim, Ubuntu Minimal, and Devuan Slim require at least Tier M (250 MB); full mail stacks require Tier L (500 MB).

## Glossary
- **BHC:** Browser Handshake Certificate minted in the ElysiumX² browser keystore.
- **DNIS:** Distributed Network Identity System.
- **DUAL_BIND:** 32-byte SHA3-256 commitment binding `PCH_GLOBAL`, `PCH_NAME`, `PCH_LITERAL`, and 512-bit `IC_container`.
- **IC_container:** 512-bit `SHA512²` cryptographic identity commitment generated during BusyBox PoW.
- **PCH_GLOBAL / PCH_NAME:** Dual-matched 8×32-bit (32-byte) network and deterministic name magic values verified in constant time.
- **Solo Bootstrap Mode:** Flagged Tier 3 fallback allowing a lone Day-1 node to fetch signed upstream packages and seed Mirror #1 locally until swarm peers join.
