# 19 — One-Click Auto-Build Orchestrator

`runContainerAutoBuild` (`src/container/autobuild.ts`) executes all five lifecycle phases in one deterministic workflow while preserving manual BusyBox SSH access for power users and recovery.

## Invocation
```sh
node dist/cli/dnisctl.js autobuild mynode 250 debian-slim nginx light-mail
```

Auto-Build validates the BHC and tier budget, seals the Virtual Bridge, runs the BusyBox PoW & High-Level ZK-TLS ceremony, settles the ZK Rollup epoch, allocates the `127.0.0.1:2222+` SSH Name Card, and runs the 3-step Zero-Leak Self-Test Gate before reporting a **Green** status.
