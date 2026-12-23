# 01 — Architecture Overview

ElysiumX² unifies web browsing, a 100%-DNIS zero-knowledge `gopher://` relay, an `elysium-irc://` gossip mesh, distributed store-and-forward mail, and sealed Linux container hosting inside a single sovereign node.

## Core Design Principles
- **Zero IP-Relational Exposure:** Containers never see a physical NIC, clearnet default route, or real host IP address. Both inbound and outbound container flows are 100% DNIS-specific via synthetic virtual IPs (`100.64.0.0/10` and `fd00:dnis::/48`).
- **Zero Host Firewall Manipulation:** The Host DNIS Virtual Bridge operates entirely in user-space without modifying host `iptables`, `nftables`, or `ufw`.
- **Pure Distributed Address Network IDs:** Every hosted container is addressed by `<label>.<14-char-base58>` derived deterministically from its 512-bit `SHA512²` identity commitment (`IC_container`).
- **Internal High-Level ZK-TLS:** Containers mint internal ECDSA P-384 + Ed25519/ML-DSA-65 hybrid certificates bound to their settled ZK Acceptance Proof, verified natively by ElysiumX² browsers for a Green Padlock.

## Five-Layer Stack
1. **Identity & Rollup Layer (`src/crypto/`):** BHC, BusyBox PoW, 512-bit `IC_container`, dual-matched 8×32-bit `PCHMessageStart`, Sparse Merkle Epoch Rollup, and High-Level ZK-TLS.
2. **Intermittent Transport Layer (`src/transport/`):** 2+2 / 3+3 hop garlic routing with ChaCha20-Poly1305 + X25519/ML-KEM-768, 6-peer gossip mesh, `elysium-irc://`, and 100%-DNIS `gopher://` relay.
3. **Bidirectional Virtual Bridge (`src/bridge/`):** Synthetic IP allocator, `100.64.0.53` resolver, 3-tier repo cascade, and `127.0.0.1:2222+` SSH multiplexer.
4. **Container Hypervisor Layer (`src/container/`, `recipes/`, `scripts/`):** 150/250/500 MB tiers, BusyBox Phase 1.5 bootstrap, 5 official Linux flavors, and the 3-step Zero-Leak Self-Test Gate.
5. **Browser Connector SDK (`src/browser-sdk/`):** Shared verification and Auto-Build contract for ElysiumX² on macOS, Windows, Android, and iOS.
