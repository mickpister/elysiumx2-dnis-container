# ElysiumX² DNIS & Containerization Engine (`elysiumx2-dnis-container`)

**ElysiumX² DNIS Container** is an open-source, IP-free **zero-knowledge containerization**, **distributed network identity system (DNIS)**, **internal High-Level ZK-TLS**, **intermittent garlic routing**, **gossip protocol**, **post-quantum hybrid cryptography**, **dual-matched 8×32-bit PCHMessageStart**, **sparse Merkle epoch rollup**, **100%-DNIS Gopher relay**, **elysium-irc decentralized chat**, **sealed store-and-forward mail**, **bidirectional virtual network bridge**, **BusyBox Proof-of-Work bootstrap**, **localhost key-only SSH multiplexer**, **Termux mobile SSH**, **signed Linux container recipes**, **3-tier repository cascade**, and **zero-leak self-test** engine for sovereign self-hosting across **Alpine**, **Void musl**, **Debian Slim**, **Ubuntu Minimal**, and **Devuan Slim**.

---

## Key Architectural Highlights

- **Pure Distributed Address Network IDs (`<label>.<14-char-base58>`):** Sovereign addresses derived deterministically from 512-bit `SHA512²` identity commitments (`IC_container`) — no external certificate authorities and no external top-level domain dependencies.
- **Internal High-Level ZK-TLS Padlock (`src/crypto/zk-tls.ts`):** ECDSA P-384 + Ed25519/ML-DSA-65 hybrid leaf certificates bound to `IC_container`, dual-matched PCH, and a settled ZK Acceptance Proof — verified natively by ElysiumX² browsers for **Green / Amber / Red** padlock status (100% additive alongside existing ElysiumX² PQC overlay and Certbot lock tiers).
- **Redundant Dual-Matched 8×32-bit `PCHMessageStart` (`src/crypto/pch-magic.ts`):** Constant-time `M1–M7` verification requiring both `PCH_GLOBAL` and `SHA512²` `PCH_NAME` plus `PCH_LITERAL` and `DUAL_BIND` simultaneously, with Public Swarm and Private Swarm Mode isolation.
- **Intermittent Garlic + Gossip + 100%-DNIS Gopher Relay (`src/transport/`):** 2+2 default (3+3 optional) ChaCha20-Poly1305 + X25519/ML-KEM-768 layered garlic routing, 1/4/16 KiB padded records, 1,024-byte cells, daily-rotating encrypted LeaseSets, HTTP `Range`/`If-Range` resume, 6-peer gossip mesh, `elysium-irc://` bounded ring buffers, 3-of-5 bonded mail, and a zero-IP `gopher://` relay.
- **Bidirectional IP-Free Virtual Bridge (`src/bridge/`):** Synthetic `100.64.0.0/10` + `fd00:dnis::/48` virtual IPs, `100.64.0.53` local resolver, RAM-only 512-bit IC-pinned translation table, fail-closed drops on raw public/LAN IPs, **zero host `iptables`/`nftables`/`ufw` edits**, and a preformatted 3-tier repo cascade (**Swarm Mirror → Swarm Repo Gateway → flagged Solo Bootstrap Mode**).
- **One-Click Auto-Build & 150 / 250 / 500 MB Tiers (`src/container/`, `recipes/`, `scripts/`):** Phase 0 BHC → Phase 1 Bridge Seal → Phase 1.5 ~2–4 MB BusyBox PoW & ZK-TLS → Phase 2 `elysium-install` → Phase 3 3-Step Zero-Leak & Discoverability Gate (`L1–L17` + peer quorum + remote loopback + 6 negative single-bit-flip tests).
- **Immutable Dec 23, 2026 Anti-Backdating Genesis Anchor (`src/crypto/genesis.ts`):** Anchors the frozen headline `The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs` via `H1 = SHA-512(PCH_GLOBAL)`, `GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(GENESIS_STATEMENT)))`, and `MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)` as **Leaf 0** of `EpochRollupEngine`. Self-verifies offline with **zero persistent network nodes** and zero peers online.
- **Zero-IP-Leak Intermittent Reconnect Protocol (`src/transport/reconnect.ts`):** Fail-closed state machine (`OFFLINE → VALIDATING_LOCAL → REBUILDING_CLOVES → ONLINE | SOLO_LOCAL`) that re-validates BHC, `IC_container`, dual-matched `PCHMessageStart`, and `GENESIS_ANCHOR` before opening any socket, rotates fresh ephemeral garlic cloves, publishes an `epoch + 1` signed gossip lease, rebinds `100.64.x.x` / `127.0.0.1:2222+` SSH, and backs off silently with zero clearnet IP/DNS probes.
- **Guided In-Browser Onboarding & BusyBox SSH Credential Pack (`src/browser-sdk/index.ts`):** 6-step onboarding flow covering daemon toggle/confirmation, BHC token issuance, self-unique cryptographic DNIS name registration (zero central registry), signed repo import descriptor, complete Ed25519 SSH keypair + pinned host key fingerprint + config snippet, and ready-to-paste `elysium-install` flavor commands.
- **Localhost SSH & Termux (`src/bridge/localhost-ssh.ts`, `src/cli/dnis-termux.ts`):** Strict `127.0.0.1:2222+` key-only SSH multiplexer, Container Name Cards, and Termux `ProxyCommand` scripts.

---

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Typecheck, build, and run the automated test suite
npm run typecheck
npm run build
npm test

# 3. Run One-Click Auto-Build via CLI
node dist/cli/dnisctl.js autobuild mynode 250 debian-slim nginx light-mail

# 4. Dry-run deterministic flavor installer
DRY_RUN=1 ./scripts/elysium-install.sh alpine nginx none
```

---

## Browser Connector SDK (Phase 2 — macOS, Windows, Android, iOS)

Import `@elysiumx2/dnis-container/browser-sdk` (or `src/browser-sdk/index.ts`) to integrate native distributed-ID padlock verification, Browser Handshake Certificate minting, and the Auto-Build Hypervisor Terminal across all four ElysiumX² browser platforms:

```ts
import {
  mintBrowserHandshake,
  launchAutoBuildTerminal,
  verifyDistributedPadlock,
  EpochRollupEngine
} from "@elysiumx2/dnis-container/browser-sdk";

const bhcBundle = mintBrowserHandshake();
const rollup = new EpochRollupEngine();

const container = launchAutoBuildTerminal(
  {
    label: "johnsmith",
    tierMb: 250,
    flavor: "debian-slim",
    webStack: "nginx",
    mailStack: "light-mail",
    bhcBundle
  },
  rollup
);

const padlock = verifyDistributedPadlock({
  address: `https://${container.distributedId}/`,
  certificate: container.zkTlsCertificate,
  rollup
});

console.log(padlock.lockState); // "green"
```

---

## Documentation & 25-Chapter Wiki

- **[Wiki Home (25 Chapters)](docs/wiki/Home.md)** — Full architectural, cryptographic, transport, bridge, containerization, and operations guide.
- **[110-Question Practical Q&A Index](docs/wiki/QA-Index-110.md)** — Fast answers across every layer of the stack.

---

## Repository Layout

```text
src/
  crypto/        # primitives, dual-matched PCHMessageStart, BHC/BusyBox PoW, Epoch Rollup, High-Level ZK-TLS
  transport/     # 2+2/3+3 garlic routing, 6-peer gossip/IRC/mail, 100%-DNIS ZK gopher:// relay
  bridge/        # bidirectional synthetic-IP virtual bridge, 3-tier repo cascade, localhost SSH multiplexer
  container/     # 150/250/500 MB tier validator, Phase 0-3 Auto-Build, 3-step L1-L17 self-test gate
  browser-sdk/   # zero-dependency connector SDK for macOS, Windows, Android, iOS browsers
  cli/           # dnisctl & dnis-termux CLIs
recipes/         # signed-format deterministic recipes for BusyBox + 5 Linux flavors
scripts/         # executable BusyBox PoW, elysium-install, Termux SSH, and 5 flavor provisioners
docs/wiki/       # 25-chapter Wiki + 110-Q&A index
tests/           # vitest unit & integration test suites
```

## License

MIT — see [LICENSE](LICENSE).

---

## Live DNIS Site Gateway (`dnis-serve`) & Containerization Verification

`dnis-serve` (also `dnis-termux serve`) runs the local browser gateway on **127.0.0.1:17777** and the garlic/gossip peer listener on **17778**.

```bash
npm run build
node dist/cli/dnis-serve.js --label mynode --state-dir ~/.elysiumx2-dnis/mynode \
  --peer http://peer-host:17778 --zk-discoverable 1
# Open in the browser: http://127.0.0.1:17777/dnis/<label>.<nodeId>/
```

- **Canonical ceremony identity:** at startup the daemon reads `container-params.json` from the state dir (CLI flags and env override it). When the wizard supplies `--distributed-id` / `container-params.json`, the daemon advertises exactly that browser canonical `<label>.<nodeId>`. If a ceremony keypair (`ceremony-keypair.json`, `container-keypair.json`, `ceremony-bundle.json`, or `--ceremony-keys <file>`) is present, the daemon signs as the ceremony key; otherwise it publishes a signed canonical binding. Remote devices resolve and verify the same address (no local-only alias).
- **Registration token & hybrid handshake:** a signed container registration token binds the container instance to `<label>.<nodeId>` and its sub-protocol slots (`site`, `irc`, `gopher`). Garlic cloves use real **ML-KEM-768 + X25519** hybrid encapsulation (Node 24 native ML-KEM) plus Ed25519/ML-DSA-65 hybrid signatures.
- **Verification endpoints (gateway 17777):** `GET /health` and `GET /api/verify-registration` report `registered`, `handshakeMode`, `canonicalAddress`, `registrationTokenFingerprint`, `subProtocols`, `zkDiscoverable`, `zkLivenessVerified`. `GET /api/gossip-ping?address=<label.id>` performs an internal DNIS gossip ping (`POST /dnis-peer/ping` on the peer port) that verifies the node's ZK liveness proof, registration token binding and IP Replacement Table reachability.
- **Zero-Knowledge liveness gossip:** every signed LeaseSet carries a short-lived, epoch-bound Schnorr/Fiat-Shamir ZK liveness proof (Ed25519 + SHA3-512) bound to the epoch, `GENESIS_ANCHOR_HEX`, the node public commitment and the canonical address. Peers update the **IP Replacement Table** (`GET /api/ip-replacement-table`) only after lease signature, identity binding and ZK liveness verification succeed.
- **Approve Network Discoverability over Zero-Knowledge:** `DNIS_ZK_DISCOVERABLE=1|0`, `--zk-discoverable 1|0`, or `POST /api/discoverability` `{ "approved": true|false }`. When not approved, the node stays local / direct-invite only and relays do not propagate it network-wide.
- **Peer discovery without intermediaries:** `--peer` / `DNIS_PEERS` (comma-separated), signed invite cards `dnis-peer://<host:port>/?address=<label.id>` (`POST /api/peer-card`), and optional LAN UDP multicast discovery (`--lan-discovery` or `DNIS_LAN_DISCOVERY=1`). Bidirectional peer exchange includes each node's advertised endpoint (`--advertise-endpoint` / `DNIS_ADVERTISE_ENDPOINT`). Expired cached leases are refreshed through gossip and retried once before `502`.
- **Sub-protocol slots:** `POST /api/register-service` `{ "service": "irc", "endpoint": "http://127.0.0.1:17780" }` (or `--irc-endpoint`) registers a local isolated IRC container; it is propagated in the LeaseSet and reachable at `/dnis-irc/<label.id>/...`.
- **View-only default network page:** if `www/` has no `index.html`, `GET /dnis/<label.id>/` serves a strictly view-only (read-only CSP, no forms, no scripts, non-GET rejected with 405) Apache-style page showing the verified Network ID, ZK liveness, registration, hybrid handshake, active sub-protocols and peer count. Custom sites get root-relative `href`/`src`/`action` links rewritten under `/dnis/<label.id>/`.
- **Termux ProxyCommand:** `dnis-termux proxy [--port 2222]` is a real stdio-to-`127.0.0.1:<port>` TCP bridge.
