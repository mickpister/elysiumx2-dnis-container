# 20 — Private Swarm Mode

Organizations, families, or closed research groups can isolate their DNIS containers completely from the public mainnet by configuring a `SwarmConfig` with `mode: "private"`, a custom `networkName`, and an `admissionKey`.

## Cryptographic Isolation
- `computePchGlobal` mixes `SHA3-256(admissionKey)` into `network_id`, producing an unrelated 32-byte `PCH_GLOBAL`.
- `computeConfigDigest` binds `mode`, `networkName`, and `SHA3-256(admissionKey)` into check `M7`.
- Any frame from the public swarm or a mismatched private swarm fails closed immediately with `NET_MAGIC_MISMATCH` or `CONFIG_DRIFT`.
