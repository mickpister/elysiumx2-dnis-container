# 23 — Browser Connector SDK (macOS, Windows, Android, iOS)

`src/browser-sdk/index.ts` exposes a clean, zero-dependency TypeScript contract for Phase 2 integration across all four ElysiumX² browsers (`macos`, `windows`, `android`, `ios`).

## Exported Functions
- `parseDistributedAddress(input)`: Parses `https://`, `gopher://`, `elysium-irc://`, or `dnis://` URIs into canonical `<label>.<14-char-base58>` components.
- `mintBrowserHandshake(params?)` & `verifyBrowserHandshake(cert, swarm?)`: Manages Browser Handshake Certificates inside the browser keystore.
- `verifyDistributedPadlock({ address, certificate, rollup?, swarm? })`: Returns `{ lockState: "green" | "amber" | "red", reason, distributedId, icFingerprint, certFingerprint, checks }` for additive padlock rendering alongside existing ElysiumX² PQC overlay and Certbot lock tiers.
- `launchAutoBuildTerminal(request, rollup?)`: Drives the in-browser Auto-Build Hypervisor Terminal.

## Guided 6-Step In-Browser Onboarding & BusyBox SSH Credential Pack
`runGuidedBrowserOnboarding` provides a turnkey browser workflow across macOS, Windows, Android, and iOS:
1. Optional DNIS daemon toggle & live confirmation (`confirmDaemonRunning`)
2. Network-wide token issuance (Browser Handshake Certificate)
3. Self-unique cryptographic DNIS name registration (`<label>.<14-char-base58>` bound to `PCHMessageStart` + `GENESIS_ANCHOR` + PoW, with zero central registry queries)
4. Signed in-browser import descriptor for `mickpister/elysiumx2-dnis-container`
5. Complete BusyBox SSH credential pack (`generateBusyBoxSshCredentialPack`: Ed25519 private/public keypair, SHA-256 pinned host key fingerprint, `127.0.0.1:2222+` SSH config snippet, and Container Name Card)
6. Ready-to-paste `elysium-install` flavor command (`alpine`, `void`, `debian`, `ubuntu`, `devuan`) via `buildElysiumInstallCommand`.
