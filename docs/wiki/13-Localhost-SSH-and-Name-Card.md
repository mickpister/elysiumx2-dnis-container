# 13 — Localhost SSH Multiplexer & Container Name Card

`LocalhostSshMultiplexer` (`src/bridge/localhost-ssh.ts`) provides frictionless, hardened SSH access to every container while keeping attack surface strictly local.

## Security Properties
- **Strict Loopback Binding:** Binds exclusively to `127.0.0.1` starting at port `2222` and incrementing (`2223`, `2224`, …) per container. Never binds `0.0.0.0` or LAN interfaces.
- **Key-Only Authentication:** Forces `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, and `IdentitiesOnly yes`.
- **Container Name Card:** Auto-Build outputs a ready-to-use Container Name Card containing the handle (`elysium-<label>`), distributed ID, short IC fingerprint, `127.0.0.1:<port>` endpoint, ready-to-paste SSH command, and `~/.ssh/config.d/elysium-<handle>.conf` snippet.
