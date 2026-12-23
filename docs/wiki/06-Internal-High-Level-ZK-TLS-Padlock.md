# 06 — Internal High-Level ZK-TLS Padlock

ElysiumX² containers do not rely on external certificate authorities or public transparency logs. Instead, each container mints an **Internal High-Level ZK-TLS Certificate** (`src/crypto/zk-tls.ts`) verified natively by the ElysiumX² browser.

## Certificate Structure
- **Leaf Key:** ECDSA P-384 (`secp384r1`) signing the canonical To-Be-Signed (TBS) digest with SHA-384.
- **Hybrid PQC Binding:** Container Ed25519 + ML-DSA-65 signature binding the ECDSA leaf key directly to `IC_container`, `<label>.<14-char-base58>`, `PCH_GLOBAL`, `PCH_NAME`, and `DUAL_BIND`.
- **ZK Acceptance Proof:** Embeds the container's settled Sparse Merkle Epoch inclusion proof and Fiat-Shamir ZK witness response.

## Native Browser Padlock States
- **Green Padlock:** ECDSA P-384 signature, hybrid PQC binding, dual-matched PCH, 512-bit IC pin, validity window, and settled ZK Rollup proof all pass.
- **Amber Padlock:** Cryptographic signatures and dual-match pass, but the local rollup engine has not yet synced the epoch or the certificate expires within 7 days.
- **Red Padlock:** Any signature failure, magic mismatch, IC pin mismatch, expiry, revocation, or equivocation freeze.
