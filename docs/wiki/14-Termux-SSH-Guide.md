# 14 — Termux Mobile SSH & ProxyCommand Guide

Android power users can administer their ElysiumX² containers directly from **Termux** using `dnis-termux` (`src/cli/dnis-termux.ts`) and `scripts/dnis-termux-connect.sh`.

## Quick Setup in Termux
1. Generate the key-only localhost SSH config:
   ```sh
   ./scripts/dnis-termux-connect.sh mynode mynode.9kP3mX7qR2vT8a 2222
   ```
2. Connect over the local loopback bridge:
   ```sh
   ssh -F ~/.ssh/config.d/elysium-mynode.conf elysium-mynode
   ```
3. For remote administration over garlic from another device, use the `ProxyCommand` form:
   ```sh
   ssh -o ProxyCommand="dnis-termux proxy --id mynode.9kP3mX7qR2vT8a --port 2222" elysium@mynode.9kP3mX7qR2vT8a
   ```
