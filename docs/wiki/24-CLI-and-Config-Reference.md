# 24 — CLI & Configuration Reference

## `dnisctl` Commands
- `dnisctl bhc` — Mint a new Browser Handshake Certificate and print JSON.
- `dnisctl tiers` — Display exact 150 / 250 / 500 MB tier budgets.
- `dnisctl autobuild <label> [tierMb] [flavor] [webStack] [mailStack]` — Run full Phase 0–3 Auto-Build and output distributed ID, padlock state, self-test badge, and localhost SSH Name Card.

## `dnis-termux` Commands
- `dnis-termux ssh-config <handle> <label.14charBase58>` — Render key-only Termux SSH config.
- `dnis-termux proxy --id <distributedId> --port <port>` — Run stdio ProxyCommand bridge for remote garlic SSH.
