# 23 — Browser Connector SDK (macOS, Windows, Android, iOS)

`src/browser-sdk/index.ts` exposes a clean, zero-dependency TypeScript contract for Phase 2 integration across all four ElysiumX² browsers (`macos`, `windows`, `android`, `ios`).

## Exported Functions
- `parseDistributedAddress(input)`: Parses `https://`, `gopher://`, `elysium-irc://`, or `dnis://` URIs into canonical `<label>.<14-char-base58>` components.
- `mintBrowserHandshake(params?)` & `verifyBrowserHandshake(cert, swarm?)`: Manages Browser Handshake Certificates inside the browser keystore.
- `verifyDistributedPadlock({ address, certificate, rollup?, swarm? })`: Returns `{ lockState: "green" | "amber" | "red", reason, distributedId, icFingerprint, certFingerprint, checks }` for additive padlock rendering alongside existing ElysiumX² PQC overlay and Certbot lock tiers.
- `launchAutoBuildTerminal(request, rollup?)`: Drives the in-browser Auto-Build Hypervisor Terminal.
