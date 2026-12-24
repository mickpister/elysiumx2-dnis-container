import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Multi-node / crypto integration tests perform real ML-KEM-768, ML-DSA-65, ceremony PoW/KDF
    // and ZK liveness operations; the default 5 s timeout is too small on slow CI runners.
    testTimeout: 60_000,
    hookTimeout: 60_000,
    env: {
      // Local multi-node tests talk to peers on 127.0.0.1; outbound SSRF policy blocks loopback otherwise.
      DNIS_ALLOW_LOOPBACK_PEERS: "1"
    }
  }
});
