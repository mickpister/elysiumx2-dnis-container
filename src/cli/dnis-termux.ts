#!/usr/bin/env node
import { LocalhostSshMultiplexer } from "../bridge/localhost-ssh.js";

const [, , cmd, ...args] = process.argv;

if (cmd === "ssh-config") {
  const handle = args[0] ?? "mynode";
  const distributedId = args[1] ?? "mynode.9kP3mX7qR2vT8a";
  const mux = new LocalhostSshMultiplexer();
  const binding = mux.allocateBinding({ handle, distributedId, homeDir: "$HOME" });
  console.log(mux.renderSshConfig(binding));
} else if (cmd === "proxy") {
  console.log("ElysiumX² Termux DNIS ProxyCommand ready (stdio bridge to local DNIS garlic socket).");
} else {
  console.log(`ElysiumX² Termux DNIS SSH Helper (dnis-termux)

Usage:
  dnis-termux ssh-config <handle> <label.14charBase58>   Render Termux SSH config snippet
  dnis-termux proxy --id <distributedId> --port <port>  ProxyCommand bridge over DNIS
`);
}
