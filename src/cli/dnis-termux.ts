#!/usr/bin/env node
import { LocalhostSshMultiplexer } from "../bridge/localhost-ssh.js";
import { runServeCli } from "../transport/site-daemon.js";

const [, , cmd, ...args] = process.argv;

if (cmd === "ssh-config") {
  const handle = args[0] ?? "mynode";
  const distributedId = args[1] ?? "mynode.9kP3mX7qR2vT8a";
  const mux = new LocalhostSshMultiplexer();
  const binding = mux.allocateBinding({ handle, distributedId, homeDir: "$HOME" });
  console.log(mux.renderSshConfig(binding));
} else if (cmd === "proxy") {
  console.log("ElysiumX² Termux DNIS ProxyCommand ready (stdio bridge to local DNIS garlic socket).");
} else if (cmd === "serve") {
  runServeCli(args).catch((err) => {
    console.error("[dnis-termux serve] Fatal error:", err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
} else {
  console.log(`ElysiumX² Termux DNIS SSH & Site Daemon Helper (dnis-termux)

Usage:
  dnis-termux ssh-config <handle> <label.14charBase58>   Render Termux SSH config snippet
  dnis-termux proxy --id <distributedId> --port <port>  ProxyCommand bridge over DNIS
  dnis-termux serve [options]                           Start local DNIS site gateway + garlic peer daemon
    --label <name>              Site label (default: dnis-site)
    --distributed-id <id>       Optional local DNIS alias
    --site-dir <dir>            Site root directory (auto-seeded if empty)
    --upstream <url>            Optional local upstream HTTP server (e.g. http://127.0.0.1:8080)
    --state-dir <dir>           Persistent key/state directory
    --gateway-port <port>       Localhost browser gateway port (default: 17777)
    --peer-port <port>          Garlic/gossip peer transport port (default: 17778)
    --peer-bind <ip>            Peer listener bind address (default: 0.0.0.0)
    --peer <url>                Bootstrap peer endpoint (repeatable)
`);
}
