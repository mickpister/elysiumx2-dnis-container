# 18 — Preformatted 3-Tier Repo Cascade & Solo Bootstrap

Containers stay 100% unchanged regardless of swarm size because package routing lives inside the Host DNIS Bridge (`src/bridge/repo-cascade.ts`).

## The 3-Tier Cascade
1. **Tier 1 — Swarm Mirror (Primary):** Serves byte-identical upstream packages in 256 KiB resumable chunks over garlic from volunteer `.dnis` mirror peers, enforcing TUF anti-rollback epoch pins and native distro GPG/RSA verification.
2. **Tier 2 — Swarm Repo Gateway (Cache-Miss Fallback):** Volunteer peer gateways fetch missing signed packages from upstream on behalf of the swarm using the gateway's connection, cache them into the swarm, and stream them back over garlic.
3. **Tier 3 — Self-Served Solo Bootstrap Mode (Day-1 Zero-Peer Fallback):** When **0 swarm peers** are online, the Host DNIS Bridge pulls signed upstream packages from the preformatted official table, verifies hashes and distro signatures, caches them locally as **Seed Mirror #1**, and displays an explicit `SOLO BOOTSTRAP MODE` banner. The instant other peers join, it automatically switches back to Tier 1 Swarm Mirror mode.
