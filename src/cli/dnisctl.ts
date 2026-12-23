#!/usr/bin/env node
import { createBrowserHandshakeCert, runBusyBoxPowCeremony } from "../crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../crypto/rollup.js";
import { runContainerAutoBuild } from "../container/autobuild.js";
import { TIER_BUDGETS, type MailStack, type TierSizeMb, type WebStack } from "../container/tiers.js";
import type { LinuxFlavor } from "../bridge/repo-cascade.js";
import {
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX
} from "../crypto/genesis.js";
import { PUBLIC_SWARM_CONFIG } from "../crypto/pch-magic.js";
import { DnisReconnectManager } from "../transport/reconnect.js";

function printHelp(): void {
  console.log(`ElysiumX² DNIS Container Control CLI (dnisctl)

Usage:
  dnisctl genesis                              Print the Dec 23, 2026 Genesis Anchor & Merkle Leaf 0 root
  dnisctl bhc                                  Mint a Browser Handshake Certificate (BHC)
  dnisctl tiers                                Print 150 / 250 / 500 MB tier budgets
  dnisctl autobuild <label> [tier] [flavor]    Run one-click Auto-Build (default: 250 debian-slim)
  dnisctl reconnect <label> [peers]            Simulate fail-closed offline -> reconnect resume flow
  dnisctl help                                 Show this help message
`);
}

const [, , cmd, ...args] = process.argv;

switch (cmd) {
  case "genesis": {
    console.log(
      JSON.stringify(
        {
          statement: GENESIS_STATEMENT,
          genesisAnchorHex: GENESIS_ANCHOR_HEX,
          merkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
          persistentNodesRequired: false
        },
        null,
        2
      )
    );
    break;
  }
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
    const tierMb = Number(args[1] ?? 250) as TierSizeMb;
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
          genesisAnchorHex: GENESIS_ANCHOR_HEX.slice(0, 16),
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
  case "reconnect": {
    const label = args[0] ?? "mynode";
    const peerCount = Number(args[1] ?? 3);
    const bhcBundle = createBrowserHandshakeCert();
    const ceremonyBundle = runBusyBoxPowCeremony({
      label,
      bhc: bhcBundle.certificate,
      powDifficultyBits: 8
    });
    const mgr = new DnisReconnectManager({ containerId: `ctr-${label}`, initialEpoch: 1 });
    mgr.goOffline();
    const audit = mgr.resumeFromLocalState({
      onlinePeerCount: peerCount,
      localState: {
        distributedId: ceremonyBundle.ceremony.distributedId,
        handle: label,
        icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
        bhc: bhcBundle.certificate,
        ceremony: ceremonyBundle.ceremony,
        containerKeyPair: ceremonyBundle.containerKeyPair,
        genesisAnchorHex: GENESIS_ANCHOR_HEX,
        merkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
        lastEpoch: 1,
        swarm: PUBLIC_SWARM_CONFIG
      }
    });
    console.log(JSON.stringify(audit, null, 2));
    break;
  }
  default:
    printHelp();
    break;
}
