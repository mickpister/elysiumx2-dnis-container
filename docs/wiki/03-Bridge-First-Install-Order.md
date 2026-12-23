# 03 — Bridge-First Install Order

ElysiumX² enforces a strict **Bridge-First** installation sequence so that a container is never born on the clearnet and even its very first package download traverses the sealed DNIS layer.

## Exact Phase Order
1. **Phase 0 — BHC & Tier Validation:** Verify the Browser Handshake Certificate and confirm the selected Linux flavor, web server, and mail stack fit inside the chosen 150 / 250 / 500 MB tier.
2. **Phase 1 — Bidirectional DNIS Virtual Bridge:** Stand up the user-space virtual interface (`100.64.0.0/10`, `fd00:dnis::/48`), pin the local resolver at `100.64.0.53`, snapshot host firewall state, and verify fail-closed drops on raw IPs.
3. **Phase 1.5 — Sealed BusyBox Bootstrap (~2–4 MB):** Boot BusyBox + key-only Dropbear SSH on `127.0.0.1:2222+`, run the PoW ceremony, generate `IC_container` and `<label>.<14-char-base58>`, settle the ZK Rollup registration, and mint the internal High-Level ZK-TLS Certificate.
4. **Phase 2 — Flavor Installation (`elysium-install`):** Install Alpine, Void musl, Debian Slim, Ubuntu Minimal, or Devuan Slim exclusively through preformatted `.dnis` repository addresses.
5. **Phase 3 — Publish & 3-Step Self-Test:** Run `L1–L17` leak probes, verify `>= K` peer ZK quorum, pass remote multi-hop loopback + 6 negative single-bit-flip tests, and confirm the Green Padlock.
