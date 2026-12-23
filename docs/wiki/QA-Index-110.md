# ElysiumX² DNIS & Containerization — 110-Question Practical Q&A Index

A concise, searchable reference of 110 practical questions and answers covering identity ceremonies, dual-matched `PCHMessageStart`, Internal High-Level ZK-TLS, garlic/gossip transport, 100%-DNIS Gopher relay, the bidirectional virtual bridge, 3-tier repo cascade, localhost SSH/Termux, and container tiers.

### Q1. What is ElysiumX² DNIS?
The Distributed Network Identity System that replaces IP-relational networking with cryptographic `<label>.<14-char-base58>` distributed addresses routed over garlic and gossip.

### Q2. Why are there no external top-level domains in DNIS?
Removing external domain authorities keeps every distributed address sovereign, self-authenticated, and immune to external censorship or public transparency log leaks.

### Q3. What format does a canonical distributed address use?
`<label>.<14-char-base58>`, such as `johnsmith.9kP3mX7qR2vT8a`, where the label is lowercase alphanumeric/hyphen and the 14-character suffix is Base58.

### Q4. How is the 14-character Base58 node ID generated?
Deterministically via HKDF-SHA3-256 over the container's 512-bit `IC_container` commitment, encoded with the DNIS Base58 alphabet.

### Q5. What is `IC_container`?
A 64-byte (512-bit) `SHA512²` identity commitment computed during the BusyBox Proof-of-Work ceremony inside Phase 1.5.

### Q6. What is a Browser Handshake Certificate (BHC)?
A hybrid Ed25519 + ML-DSA-65 certificate minted inside the ElysiumX² browser keystore before container creation, carrying an offline SLH-DSA recovery commitment.

### Q7. Do BHC private keys ever enter a container?
No. BHC private keys stay strictly inside the browser keystore; containers receive only a per-container blinded owner handle.

### Q8. Can two containers owned by the same user be linked on the public swarm?
No. Each container uses a fresh 32-byte blinding factor to derive an unlinkable `blindedOwnerHandleHex`.

### Q9. What is Private Owner Delegation?
A hybrid signature from the user's BHC authorizing a specific container's `IC_container` and blinded handle without revealing the user's identity to the public rollup.

### Q10. Why does BusyBox run a Proof-of-Work ceremony?
To deter Sybil flooding of the distributed registry and cryptographically anchor `IC_container` before any Linux distribution is installed.

### Q11. What is the default BusyBox PoW difficulty?
16 leading zero bits over `SHA3-256` combined with a memory-hard scrypt KDF (configurable for testing or higher anti-Sybil policies).

### Q12. How large is the Phase 1.5 BusyBox bootstrap environment?
Approximately 2–4 MiB, containing static BusyBox, key-only Dropbear SSH, and the DNIS PoW helper.

### Q13. Can power users still SSH into BusyBox manually?
Yes. One-click Auto-Build automates the entire flow, while localhost SSH into BusyBox remains available for manual inspection and recovery.

### Q14. What happens if a container label contains uppercase letters?
`normalizeDistributedId` lowercases the human label while preserving exact case on the 14-character Base58 node ID.

### Q15. How long is `SHA512²`?
64 bytes (512 bits), computed as `SHA-512(SHA-512(x))` to prevent length-extension attacks and provide 256-bit classical collision resistance.

### Q16. Which post-quantum algorithms are structured in the hybrid envelopes?
ML-DSA-65 (signatures), ML-KEM-768 (garlic hop keying), and SLH-DSA-SHAKE-128s (offline recovery commitments), paired with Ed25519, ECDSA P-384, and X25519.

### Q17. Why does ElysiumX² use hybrid cryptography instead of classical-only?
Hybrid envelopes maintain proven classical security today while providing post-quantum transcript binding against harvest-now-decrypt-later adversaries.

### Q18. What is the `suiteId` for the default signing profile?
`0x0001-ed25519-mldsa65`, with `0x0002-mldsa65-slhdsa` available for pure post-quantum high-assurance profiles.

### Q19. How does a user back up their identity?
By exporting the 48-byte `offlineRecoverySeedHex`, the encrypted browser keystore, and the container's persistent data volume.

### Q20. Can an identity be revoked if a container is compromised?
Yes. Submitting a `REVOKE` operation to the Epoch Rollup immediately turns all browsers' padlocks for that `IC_container` Red.

### Q21. What is `PCH_GLOBAL`?
A 32-byte (8×32-bit) network and namespace magic derived from `SHA3-256('ElysiumX2/DNIS/PCHMessageStart/v1')` XOR-mixed with `network_id` and `ns_tag(namespace)`.

### Q22. What is `PCH_NAME`?
A 32-byte (8×32-bit) deterministic magic computed via `SHA512²` over the canonical distributed address `<label>.<14-char-base58>`.

### Q23. Does DNIS accept a frame if only `PCH_GLOBAL` or only `PCH_NAME` matches?
No. Both are required together as a redundant dual-matched pair (logical AND).

### Q24. What is `PCH_LITERAL`?
A 32-byte literal binding: right-padded ASCII bytes with length in byte 31 for IDs ≤ 31 bytes, or `0xFF || SHA3-256(id)[0..31]` for longer IDs.

### Q25. What is `DUAL_BIND`?
A 32-byte `SHA3-256` commitment binding `PCH_GLOBAL`, `PCH_NAME`, `PCH_LITERAL`, and the 512-bit `IC_container` together.

### Q26. How many DNIS namespaces exist?
Nine: `dnis-web`, `dnis-mail`, `dnis-repo`, `elysium-irc`, `dnis-rollup`, `dnis-bridge`, `dnis-index`, `dnis-transport`, and `dnis-gopher`.

### Q27. Are `PCH_GLOBAL` or `PCH_NAME` ever transmitted in plaintext on the outer wire?
Never. They travel strictly inside ChaCha20-Poly1305 encrypted garlic link records, verified by check `L16`.

### Q28. What are the M1–M7 checks?
Constant-time verification of `PCH_GLOBAL` (M1), `PCH_NAME` (M2), `PCH_LITERAL` (M3), `DUAL_BIND` (M4), `frame_commitment` (M5), 512-bit `IC` pin (M6), and `config_digest` (M7).

### Q29. Why are all 7 M1–M7 checks evaluated without short-circuiting?
To prevent timing side-channels from leaking which specific field failed during constant-time byte comparison.

### Q30. What diagnostic code fires when a single bit flips in `PCH_GLOBAL`?
`NET_MAGIC_MISMATCH`.

### Q31. What diagnostic code fires when a single bit flips in `PCH_NAME`?
`NAME_MAGIC_MISMATCH`.

### Q32. What diagnostic code fires when both magics are corrupted simultaneously?
`BOTH_MAGIC_MISMATCH`.

### Q33. What diagnostic code fires on a cipher suite downgrade attempt?
`CONFIG_DRIFT`.

### Q34. What diagnostic code fires if a 512-bit IC pin is altered?
`IDENTITY_PIN_MISMATCH`.

### Q35. How does Private Swarm Mode isolate traffic?
By mixing `SHA3-256(admissionKey)` into `network_id` and `config_digest`, ensuring public swarm frames fail closed immediately.

### Q36. What is an Internal High-Level ZK-TLS Certificate?
A container-minted ECDSA P-384 + Ed25519/ML-DSA-65 hybrid certificate bound to `IC_container`, dual-matched PCH, and a settled ZK Acceptance Proof.

### Q37. Why doesn't DNIS use external certificate authorities?
External CAs cannot validate sovereign distributed addresses and publish certificates to public transparency logs; ElysiumX² verifies High-Level ZK-TLS natively.

### Q38. What triggers a Green Padlock in ElysiumX² browsers?
Valid ECDSA P-384 signature, valid hybrid PQC binding, valid dual-matched PCH, valid 512-bit IC pin, valid time window, and settled ZK Rollup proof.

### Q39. What triggers an Amber Padlock?
Cryptographically valid signatures and dual-match when the local rollup has not yet synced the epoch or the certificate expires within 7 days.

### Q40. What triggers a Red Padlock?
Any invalid signature, magic mismatch, IC pin mismatch, expiry, revocation, or equivocation freeze.

### Q41. How does the High-Level ZK-TLS padlock interact with existing ElysiumX² lock tiers?
It is 100% additive alongside existing PQC overlay and ElysiumX² Certbot lock tiers across macOS, Windows, Android, and iOS.

### Q42. How often do Epoch Rollups settle?
Every 10 minutes (`EPOCH_DURATION_MS = 600_000`) via permissionless batching into a Sparse Merkle Tree.

### Q43. What is a ZK Acceptance Proof?
A non-interactive Fiat-Shamir transcript proving Merkle inclusion in a settled epoch root plus valid PoW and private delegation without revealing the BHC identity.

### Q44. What is a non-equivocation freeze?
An automatic permanent freeze triggered if two conflicting operations share the same `IC_container` and sequence number with different payload digests.

### Q45. Can a frozen identity still show a Green Padlock?
No. `verifyZkAcceptanceProof` rejects frozen identities immediately, turning the padlock Red.

### Q46. What curve does the High-Level ZK-TLS leaf key use?
ECDSA P-384 (`secp384r1`) with SHA-384 signing.

### Q47. What is the default High-Level ZK-TLS certificate validity window?
90 days (configurable via `ttlDays`).

### Q48. How is the certificate fingerprint calculated?
Via 512-bit `SHA512²` over the canonical TBS digest and ECDSA P-384 signature.

### Q49. Does the ZK Rollup store user IP addresses?
Never. It stores only distributed IDs, 512-bit `IC_container` commitments, blinded owner handles, sequence numbers, and payload digests.

### Q50. How do browsers verify Merkle inclusion paths?
Using `verifyMerklePath` with SHA3-256 internal node hashing (`0x01 || left || right`) against the settled epoch state root.

### Q51. What hop counts does Garlic Routing support?
2+2 hops (4 total) by default, and 3+3 hops (6 total) as an optional high-privacy profile.

### Q52. Which cipher protects every garlic layer?
ChaCha20-Poly1305 AEAD with hop-specific associated data (AAD) and ephemeral X25519 + ML-KEM-768 derived keys.

### Q53. What sizes are padded garlic link records?
Fixed 1 KiB, 4 KiB, or 16 KiB records, further segmented into 1,024-byte cells.

### Q54. What is a daily-rotating encrypted LeaseSet?
A set of 6 tunnel leases (10-minute TTL) encrypted under a daily key derived via HKDF-SHA3-256 from `IC_container`.

### Q55. How do downloads survive intermittent garlic hop drops?
`GarlicResumableStream` decouples the stream ID from tunnels and automatically sends HTTP `Range` + `If-Range` requests after tunnel rebuilds.

### Q56. What happens if an upstream file changes mid-download?
An `If-Range` ETag mismatch resets the chunk buffer cleanly so corrupted hybrid files are never assembled.

### Q57. How many peers does the Gossip mesh maintain per node?
Up to 6 active peers (`GOSSIP_MESH_DEGREE = 6`).

### Q58. How are duplicate gossip messages suppressed?
Via a memory-efficient `RotatingBloomFilter` that rotates bitsets automatically after configurable insert counts.

### Q59. What are the retention limits for `elysium-irc://` channels?
2,000 messages, 4 MiB total payload, and 7 days maximum age per channel ring buffer.

### Q60. How do intermittent peers catch up on missed `elysium-irc://` messages?
By comparing sorted message-ID SHA3-256 anti-entropy digests and fetching only missing messages via `diffMissingForPeer`.

### Q61. How does store-and-forward distributed mail achieve reliability?
Sealed envelopes are replicated to 5 bonded relays and accepted once at least 3-of-5 quorum receipts are returned.

### Q62. Are mail headers sanitized before leaving the container?
Yes. `Received` and `Message-ID` headers are stripped of hostnames and IPs, carrying only distributed DNIS IDs.

### Q63. How does the `gopher://` relay work?
It runs 100% over DNIS on the `dnis-gopher` and `dnis-index` namespaces with zero IP-relational traffic.

### Q64. What happens if someone submits an IPv4 or IPv6 address to the Gopher relay?
`assertZeroIpRelationalHost` rejects it immediately before indexing.

### Q65. Does the Gopher relay require ZK proofs for indexed entries?
Yes. Every published entry must carry a valid settled `ZkAcceptanceProof` matching its `distributedHost`.

### Q66. What format does `renderGopherMenu` output?
Standard RFC-1436 tab-delimited Gopher menu lines referencing canonical distributed IDs and virtual port 70.

### Q67. Can one ElysiumX² node browse the web, relay Gopher, and host containers simultaneously?
Yes. All functions share the integrated browser node and unified DNIS bridge.

### Q68. How are garlic cloves demultiplexed at the destination?
Each clove carries its `namespace`, `destinationId`, and `streamId` inside the innermost decrypted bundle.

### Q69. Why use 1,024-byte cells underneath link records?
Fixed cell sizes make packet-length fingerprinting harder for passive observers on intermittent links.

### Q70. Can `elysium-irc://` operate without central IRC servers?
Yes. Rooms are purely peer-to-peer gossip pubsub topics with bounded anti-entropy ring buffers.

### Q71. Does the DNIS Virtual Bridge modify host `iptables`, `nftables`, or `ufw`?
Never. `hostFirewallModified` is strictly `false`, verified by before/after firewall snapshots in Step 1 of the self-test.

### Q72. Which synthetic IP ranges does the Virtual Bridge allocate?
`100.64.0.0/10` for IPv4 and `fd00:dnis::/48` for IPv6.

### Q73. What is the container's local synthetic DNS resolver address?
`100.64.0.53`.

### Q74. Where is the synthetic-IP-to-DNIS translation table stored?
Exclusively in volatile host RAM per container, pinned to 512-bit `IC_container`.

### Q75. What happens if a container process tries to connect to `8.8.8.8` or `192.168.1.1`?
The bridge drops the packet fail-closed and increments `droppedPacketCount`.

### Q76. What happens if inbound traffic addresses an IP instead of a distributed DNIS ID?
`routeInbound` rejects it fail-closed; both inbound and outbound routing are 100% DNIS-specific.

### Q77. Which 5 preformatted `.dnis` repository hosts are built into the bridge?
`apk.alpine.dnis`, `repo-default.voidlinux.dnis`, `deb.debian.dnis`, `archive.ubuntu.dnis`, and `deb.devuan.dnis`.

### Q78. Do containers need to change `/etc/apt/sources.list` when peers join or leave?
No. Container repo configs stay 100% static; the Host DNIS Bridge handles the 3-tier cascade transparently.

### Q79. What is Tier 1 of the Repo Cascade?
Swarm Mirror: byte-identical upstream packages served over garlic in 256 KiB resumable chunks with TUF epoch freshness checks.

### Q80. What is Tier 2 of the Repo Cascade?
Swarm Repo Gateway: volunteer gateways fetch cache-missed signed packages upstream and cache them into the swarm.

### Q81. What is Tier 3 (Solo Bootstrap Mode)?
When 0 swarm peers exist on Day 1, the Host Bridge fetches signed upstream packages, verifies hashes/signatures, caches them locally as Seed Mirror #1, and displays an explicit banner.

### Q82. When does Solo Bootstrap Mode turn off?
Automatically the moment at least one Swarm Mirror peer joins.

### Q83. Do `apt`, `apk`, and `xbps` still verify official upstream distro signatures?
Yes. Packages are served byte-identically so native distro keyrings verify every release and package end to end.

### Q84. What port range does the Localhost SSH Multiplexer use?
`127.0.0.1:2222`, incrementing to `2223`, `2224`, etc. per container.

### Q85. Is SSH password authentication allowed?
No. `PasswordAuthentication no` and `KbdInteractiveAuthentication no` are enforced unconditionally.

### Q86. Can localhost SSH bind to `0.0.0.0`?
No. `SSH_BIND_HOST` is locked to `127.0.0.1`.

### Q87. What is a Container Name Card?
A structured summary generated after Auto-Build containing the SSH handle, distributed ID, short IC fingerprint, `127.0.0.1:<port>`, SSH command, Termux command, and config snippet.

### Q88. Where are per-container SSH configs written?
`~/.ssh/config.d/elysium-<handle>.conf`.

### Q89. How does Termux connect to containers?
Via `scripts/dnis-termux-connect.sh` for local loopback SSH or `dnis-termux proxy` as an SSH `ProxyCommand` over garlic.

### Q90. Why is `IdentitiesOnly yes` set in every generated SSH config?
To prevent SSH clients from offering unrelated personal SSH keys to the container daemon.

### Q91. What are the three official container size tiers?
Tier S (150 MB / 143 MiB), Tier M (250 MB / 238 MiB), and Tier L (500 MB / 477 MiB).

### Q92. Which Linux flavors fit inside Tier S (150 MB)?
Alpine Linux (~8 MiB base) and Void Linux musl (~35 MiB base) with Nginx.

### Q93. Which tier is the minimum for Debian Slim, Ubuntu Minimal, or Devuan Slim?
Tier M (250 MB).

### Q94. Which tier is required for a full mail stack (`full-mail`)?
Tier L (500 MB).

### Q95. What happens if user web content exceeds its tier quota?
The web root switches read-only so the container OS and logs are never corrupted.

### Q96. What are the RAM and inode quotas for Tier S / M / L?
128 / 256 / 512 MiB RAM and 20,000 / 40,000 / 100,000 inodes respectively.

### Q97. Does ElysiumX² maintain custom Linux distribution forks?
No. It ships signed deterministic recipes that consume official upstream rootfs tarballs so upstream security updates keep flowing.

### Q98. What timezone do all containers run in?
UTC (`TZ=UTC`) to eliminate local timezone fingerprinting.

### Q99. Are Nginx and Apache server version tokens disabled by default?
Yes. All flavor recipes enforce hardened defaults with server tokens off.

### Q100. How many local leak checks run in Step 1 of the 3-Step Self-Test?
17 checks (`L1` through `L17`), covering DNS, raw IPv4/IPv6, RFC1918 LAN, firewall snapshot diff, outer-wire magic scan, and ingress isolation.

### Q101. What is the default peer quorum `K` in Step 2 of the Self-Test?
`K = 3` verified peers returning matching descriptors and valid ZK proofs.

### Q102. What are the 6 mandatory negative tests in Step 3?
1-bit flips in `PCH_GLOBAL`, `PCH_NAME`, both simultaneously, `DUAL_BIND`, 512-bit `IC`, and a cipher suite downgrade.

### Q103. When should a user re-run `dnis selftest`?
After OS updates, host resume from sleep, or network interface changes.

### Q104. What does a Yellow self-test badge mean?
Local zero-leak checks and all 6 negative cryptographic tests passed, but remote peer quorum or garlic loopback is transiently unreachable.

### Q105. What does a Red self-test badge mean?
A leak vector, host firewall drift, ZK proof error, or negative bit-flip test failed; publishing is halted immediately.

### Q106. What is the Phase 2 Browser Connector SDK?
`src/browser-sdk/index.ts`, a zero-dependency TypeScript interface for integrating distributed-ID padlock verification, BHC minting, and Auto-Build across macOS, Windows, Android, and iOS.

### Q107. How do browsers verify a distributed address padlock via the SDK?
Call `verifyDistributedPadlock({ address, certificate, rollup, swarm })` and render the returned `green`, `amber`, or `red` state.

### Q108. How do I run the full local verification suite?
Run `npm run typecheck && npm run build && npm test` in the repository root.

### Q109. How can I test `elysium-install.sh` safely without modifying `/etc`?
Run `DRY_RUN=1 ./scripts/elysium-install.sh alpine nginx none`.

### Q110. Where can I find the full 25-chapter architecture documentation?
Start at `docs/wiki/Home.md` in this repository.
