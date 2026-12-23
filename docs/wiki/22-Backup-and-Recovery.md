# 22 — Backup, Offline SLH-DSA Recovery & Key Rotation

## What to Back Up
1. **Offline Recovery Seed (`offlineRecoverySeedHex`):** The 48-byte SLH-DSA-SHAKE-128s seed generated during BHC creation. Store offline on encrypted removable media or paper backup.
2. **Browser Keystore Export:** Encrypted backup of the BHC keypair and per-container `ownerBlindingFactorHex` values.
3. **Container Persistent Volume:** User web content, mail spool, and service configuration inside the sparse container volume.

## Safe Key Rotation & Revocation
- Submit a `ROTATE` operation with the next sequence number (`sequence + 1`) to roll container keys cleanly without triggering an equivocation freeze.
- Never reuse a sequence number with a different payload digest; the rollup permanently freezes equivocating identities.
- If a container is compromised, submit a `REVOKE` operation to transition all browsers' padlocks for that `IC_container` to **Red**.
