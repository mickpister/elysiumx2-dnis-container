#!/usr/bin/env node
import { LocalhostSshMultiplexer } from "../bridge/localhost-ssh.js";
import { runServeCli } from "../transport/site-daemon.js";
import { runStdioTcpBridge } from "./termux-proxy.js";

const [, , cmd, ...args] = process.argv;

if (cmd === "ssh-config") {
  const handle = args[0] ?? "mynode";
  const distributedId = args[1] ?? "mynode.9kP3mX7qR2vT8a";
  const mux = new LocalhostSshMultiplexer();
  const binding = mux.allocateBinding({ handle, distributedId, homeDir: "$HOME" });
  console.log(mux.renderSshConfig(binding));
} else if (cmd === "proxy") {
  runStdioTcpBridge(args).then((code) => {
    process.exitCode = code;
  });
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
    --peer <url>                Bootstrap peer endpoint (repeatable, or dnis-peer:// invite card)
    --zk-discoverable <1|0>     Approve Network Discoverability over Zero-Knowledge (default: 1)
    --ceremony-keys <file>      Ceremony container keypair JSON (canonical <label>.<nodeId> identity)
    --advertise-endpoint <url>  Reachable peer endpoint advertised in bidirectional PEX gossip
    --lan-discovery             Enable LAN UDP multicast peer discovery
    --irc-endpoint <url>        Local isolated IRC container endpoint (e.g. http://127.0.0.1:17780)

  dnis-termux proxy [--port <port>]                     stdio <-> 127.0.0.1:<port> TCP bridge (default port 2222)
`);
}
