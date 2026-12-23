# 10 — Gossip Protocol & elysium-irc:// Rooms

`src/transport/gossip.ts` powers real-time group chat (`elysium-irc://`) and swarm state propagation over an intermittent peer-to-peer mesh.

## Mesh & Anti-Entropy Guarantees
- **6-Peer Epidemic Mesh (`GOSSIP_MESH_DEGREE = 6`):** Each node maintains up to 6 active gossip peers.
- **Rotating Bloom Filter:** Suppresses duplicate gossip forwards across rotating epochs with minimal RAM overhead.
- **Bounded Channel Ring Buffer:** Every `elysium-irc://<channel>` room caps local retention at **2,000 messages**, **4 MiB** total payload, and **7 days** age, automatically pruning oldest entries.
- **Anti-Entropy Catch-Up:** Peers exchange sorted message-ID digests (`getAntiEntropyDigest`) and stream only missing messages (`diffMissingForPeer`) when rejoining after offline intervals.
