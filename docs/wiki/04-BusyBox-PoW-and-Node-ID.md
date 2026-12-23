# 04 — BusyBox PoW & Distributed Node ID Ceremony

Every container establishes its own sovereign network identity inside the tiny (~2–4 MB) BusyBox environment during Phase 1.5 (`runBusyBoxPowCeremony` in `src/crypto/identity-ceremony.ts` and `scripts/busybox-pow-ceremony.sh`).

## Step-by-Step Ceremony
1. **Keypair Generation:** The container generates a fresh hybrid Ed25519 + ML-DSA-65 container keypair.
2. **Memory-Hard KDF:** Derives `kdfMaterial` using scrypt over the container public keys salted with `PCH_GLOBAL`.
3. **Proof-of-Work Loop:** Searches for `powNonce` such that `SHA3-256("ElysiumX2/BusyBox/PoW/v1" || kdfMaterial || label || nonce)` has at least `powDifficultyBits` leading zero bits (default 16-bit anti-Sybil work factor).
4. **512-Bit Identity Commitment (`IC_container`):** Computes `SHA512²("ElysiumX2/DNIS/IC_container/v1" || PCH_GLOBAL || kdfMaterial || powDigest || containerPqcPk)`.
5. **14-Character Base58 Node ID:** Derives 16 bytes via HKDF-SHA3-256 from `IC_container`, Base58-encodes them, and takes the deterministic 14-character ID to form `<label>.<14-char-base58>`.
6. **Challenge-Bound CSR:** Signs the challenge over `distributedId`, `IC_container`, `DUAL_BIND`, and `blindedOwnerHandleHex`.
