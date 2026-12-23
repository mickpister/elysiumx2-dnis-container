# 07 — Recursive Epoch Rollup & Non-Equivocation

The `EpochRollupEngine` (`src/crypto/rollup.ts`) maintains global consensus over distributed container registrations across intermittent peers without storing private owner keys or exposing cross-container linkage.

## Epoch Cadence & Accumulator
- **10-Minute Epochs (`EPOCH_DURATION_MS = 600_000`):** Permissionless batching collects `REGISTER`, `ROTATE`, and `REVOKE` operations into a binary SHA3-256 Merkle tree.
- **Recursive Accumulator:** Each sealed epoch header folds the previous accumulator, previous root, new state root, and epoch number via domain-separated SHA3-256.
- **Non-Equivocation Freeze:** If two conflicting operations arrive for the same `IC_container` and sequence number with different payload digests, the rollup immediately freezes that identity with an `EquivocationRecord`, causing all browsers to downgrade its padlock to **Red**.
