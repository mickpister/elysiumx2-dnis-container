# 21 — Zero-Leak Threat Model & 3-Step Self-Test Gate

`runThreeStepSelfTest` (`src/container/self-test.ts`) enforces a strict launch gate before any container is advertised as live.

## Three Verification Steps
1. **Step 1 — Local Leak Probes (`L1–L17`):** Tests real bridge drops on `8.8.8.8`, `1.1.1.1`, public IPv6, and RFC1918 LAN targets; verifies `100.64.0.53` resolver access; diffs host firewall snapshots (`iptables`/`nftables`/`ufw`); and scans outer wire ciphertext to confirm zero plaintext `PCH_GLOBAL` or `PCH_NAME` leakage.
2. **Step 2 — Peer ZK Quorum:** Verifies the container's `ZkAcceptanceProof` against the settled epoch rollup and confirms `>= K` peers (default `K = 3`).
3. **Step 3 — Remote Garlic Loopback & 6 Negative Tests:** Confirms HTTP 200 with clean headers and executes 6 mandatory negative tests (1-bit flips in `PCH_GLOBAL`, `PCH_NAME`, both, `DUAL_BIND`, 512-bit `IC`, and cipher suite downgrade).

## Badge Semantics
- **Green:** Steps 1, 2, and 3 all pass.
- **Yellow:** Local zero-leak and all 6 negative tests pass, but peer quorum or remote loopback is transiently unreachable.
- **Red:** Any leak, firewall drift, ZK failure, or negative test failure.
