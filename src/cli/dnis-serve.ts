#!/usr/bin/env node
import { runServeCli } from "../transport/site-daemon.js";

runServeCli(process.argv.slice(2)).catch((err) => {
  console.error("[dnis-serve] Fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
