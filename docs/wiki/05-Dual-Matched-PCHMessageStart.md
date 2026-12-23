# 05 — Dual-Matched 8×32-bit PCHMessageStart

DNIS wire frames inside encrypted link records use a **redundant, dual-matched 8×32-bit (32-byte) magic pair** (`src/crypto/pch-magic.ts`). Both magics must match simultaneously in constant time — never either/or.

## The Four Components
1. **`PCH_GLOBAL` (32 B / 8×uint32):** Derived from `SHA3-256("ElysiumX2/DNIS/PCHMessageStart/v1")` XOR-mixed with 8-byte `network_id` (incorporating swarm name + optional Private Swarm admission PIN) and 4-byte `ns_tag(namespace)` across 9 isolated namespaces (`dnis-web`, `dnis-mail`, `dnis-repo`, `elysium-irc`, `dnis-rollup`, `dnis-bridge`, `dnis-index`, `dnis-transport`, `dnis-gopher`).
2. **`PCH_NAME` (32 B / 8×uint32):** `SHA512²("ElysiumX2/DNIS/PCHName/v1" || lp16(canonicalDistributedId))[0..32]`. Every single letter of `<label>.<14-char-base58>` shapes all 32 bytes.
3. **`PCH_LITERAL` (32 B):** Right-padded ASCII bytes for IDs ≤ 31 bytes (with length in byte 31), or `0xFF || SHA3-256(id)[0..31]` for IDs > 31 bytes.
4. **`DUAL_BIND` (32 B):** `SHA3-256` commitment binding `PCH_GLOBAL || PCH_NAME || PCH_LITERAL || IC_container`.

## Constant-Time M1–M7 Verification
`verifyDualMatchFrame` evaluates all 7 checks without short-circuiting and fails closed with exact diagnostic codes: `NET_MAGIC_MISMATCH`, `NAME_MAGIC_MISMATCH`, `BOTH_MAGIC_MISMATCH`, `LITERAL_MAGIC_MISMATCH`, `IDENTITY_PIN_MISMATCH`, `DUAL_BIND_MISMATCH`, `CONFIG_DRIFT`, or `FRAME_COMMITMENT_MISMATCH`.
