# 11 — Sealed Store-and-Forward Distributed Mail

Because DNIS peers blink online and offline intermittently, mail delivery uses sealed store-and-forward envelopes (`enqueueSealedMail` in `src/transport/gossip.ts`).

## 3-of-5 Bonded Relay Quorum
- Outbound mail is end-to-end encrypted before leaving the sender's container and dispatched to **5 bonded relays** on the `dnis-mail` namespace.
- Delivery acceptance requires signed storage receipts from at least **3 of the 5 relays** (`MAIL_QUORUM_MIN = 3`).
- Mail headers (`Received`, `Message-ID`) are sanitized to reference only canonical distributed DNIS IDs — never hostnames or IP addresses.
- When the recipient's node next announces on the swarm, `drainMailFor` retrieves all queued sealed envelopes automatically.
