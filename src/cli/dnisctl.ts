#!/usr/bin/env node
import { createBrowserHandshakeCert } from "../crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../crypto/rollup.js";
import { runContainerAutoBuild } from "../container/autobuild.js";
import { TIER_BUDGETS, type MailStack, type TierSizeMb, type WebStack } from "../container/tiers.js";
import type { LinuxFlavor } from "../bridge/repo-cascade.js";

function printHelp(): void {
  console.log(`ElysiumX² DNIS Container Control CLI (dnisctl)

Usage:
  dnisctl bhc                                  Mint a Browser Handshake Certificate (BHC)
  dnisctl tiers                                Print 150 / 250 / 500 MB tier budgets
  dnisctl autobuild <label> [tier] [flavor]    Run one-click Auto-Build (default: 250 debian-slim)
  dnisctl help                                 Show this help message
`);
}

const [, , cmd, ...args] = process.argv;

switch (cmd) {
  case "bhc": {
    const bundle = createBrowserHandshakeCert();
    console.log(JSON.stringify(bundle.certificate, null, 2));
    break;
  }
  case "tiers": {
    console.log(JSON.stringify(TIER_BUDGETS, null, 2));
    break;
  }
  case "autobuild": {
    const label = args[0] ?? "mynode";
    const tierMb = (Number(args[1] ?? 250) as TierSizeMb);
    const flavor = (args[2] ?? "debian-slim") as LinuxFlavor;
    const webStack = (args[3] ?? "nginx") as WebStack;
    const mailStack = (args[4] ?? "none") as MailStack;

    const bhcBundle = createBrowserHandshakeCert();
    const rollup = new EpochRollupEngine();
    const res = runContainerAutoBuild(
      {
        label,
        tierMb,
        flavor,
        webStack,
        mailStack,
        bhcBundle,
        powDifficultyBits: 10
      },
      { rollup }
    );
    console.log(
      JSON.stringify(
        {
          ok: res.ok,
          distributedId: res.distributedId,
          icShortFingerprint: res.icFingerprintHex.slice(0, 16),
          padlock: res.padlockVerification.lockState,
          selfTestBadge: res.selfTest.badge,
          localhostSsh: res.sshNameCard.localhostEndpoint,
          sshCommand: res.sshNameCard.sshCommand,
          phases: res.phases
        },
        null,
        2
      )
    );
    break;
  }
  default:
    printHelp();
    break;
}
