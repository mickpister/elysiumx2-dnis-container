# 02 — Browser Handshake Certificate (BHC)

Before any container is provisioned, the ElysiumX² browser mints a **Browser Handshake Certificate (BHC)** inside the local browser keystore (`createBrowserHandshakeCert` in `src/crypto/identity-ceremony.ts`).

## Cryptographic Composition
- **Hybrid Signing Key:** Ed25519 classical key paired with a domain-separated ML-DSA-65 hybrid public key commitment (`suiteId = 0x0001-ed25519-mldsa65`).
- **Offline Recovery Commitment:** A 48-byte SLH-DSA-SHAKE-128s recovery seed is generated and committed via `SHA3-256` into the BHC. The seed is exported only to the user's offline backup.
- **Network Binding:** Bound directly to `PCH_GLOBAL(swarm, "dnis-rollup")` and a deterministic distributed network metric.

## Strict Key Isolation
BHC private keys **never enter any container root filesystem**. Containers only ever receive a per-container **blinded owner handle** (`blindedOwnerHandleHex`) derived with a fresh 32-byte blinding factor so multiple containers owned by the same user remain cryptographically unlinkable on the public swarm.
