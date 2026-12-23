# 07 — Recursive Epoch Rollup & Non-Equivocation

The `EpochRollupEngine` (`src/crypto/rollup.ts`) maintains global consensus over distributed container registrations across intermittent peers without storing private owner keys or exposing cross-container linkage.

## Epoch Cadence & Accumulator
- **10-Minute Epochs (`EPOCH_DURATION_MS = 600_000`):** Permissionless batching collects `REGISTER`, `ROTATE`, and `REVOKE` operations into a binary SHA3-256 Merkle tree.
- **Recursive Accumulator:** Each sealed epoch header folds the previous accumulator, previous root, new state root, and epoch number via domain-separated SHA3-256.
- **Non-Equivocation Freeze:** If two conflicting operations arrive for the same `IC_container` and sequence number with different payload digests, the rollup immediately freezes that identity with an `EquivocationRecord`, causing all browsers to downgrade its padlock to **Red**.

## Immutable Dec 23, 2026 Anti-Backdating Genesis Anchor (Leaf 0)
Every `EpochRollupEngine` tree unconditionally anchors **Leaf 0** to the immutable anti-backdating Genesis Anchor (`src/crypto/genesis.ts`):
- **Frozen Statement:** `The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs`
- **Derivation:**
  1. `H1 = SHA-512(PCH_GLOBAL_BYTES)` (64 bytes)
  2. `GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(GENESIS_STATEMENT)))` (64 bytes)
  3. `MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)` (32 bytes, anchored as Leaf 0)
- **Zero Persistent Network Nodes:** Because uniqueness is cryptographically derived from `PCHMessageStart`, `GENESIS_ANCHOR`, and BusyBox PoW, verification works identically offline with zero persistent nodes and zero peers online.
