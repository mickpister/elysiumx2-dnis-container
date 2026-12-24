import { connect } from "node:net";

/**
 * Real stdio <-> TCP bridge used by OpenSSH ProxyCommand on Termux / iSH / desktop shells.
 * Bridges process stdin/stdout to a localhost TCP listener (default 127.0.0.1:2222, the DNIS localhost SSH listener).
 */
export function parseProxyArgs(args: string[]): { host: string; port: number } {
  let host = "127.0.0.1";
  let port = 2222;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const next = args[i + 1];
    if ((a === "--port" || a === "-p") && next) {
      const n = Number.parseInt(next, 10);
      if (Number.isInteger(n) && n > 0 && n < 65536) port = n;
      i++;
    } else if (a === "--host" && next) {
      if (next === "127.0.0.1" || next === "localhost" || next === "::1") host = next;
      i++;
    } else if (a && /^\d+$/.test(a)) {
      const n = Number.parseInt(a, 10);
      if (n > 0 && n < 65536) port = n;
    }
  }
  return { host, port };
}

export function runStdioTcpBridge(args: string[]): Promise<number> {
  const { host, port } = parseProxyArgs(args);
  return new Promise((resolvePromise) => {
    const socket = connect({ host, port });
    socket.on("connect", () => {
      process.stdin.pipe(socket);
      socket.pipe(process.stdout);
    });
    socket.on("error", (err) => {
      process.stderr.write(`[dnis-termux proxy] cannot connect to ${host}:${port}: ${err.message}\n`);
      resolvePromise(1);
    });
    socket.on("close", () => resolvePromise(0));
    process.stdin.on("end", () => socket.end());
  });
}
