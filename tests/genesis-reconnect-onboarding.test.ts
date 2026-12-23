import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  deriveGenesisAnchor,
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX,
  verifyGenesisAnchor
} from "../src/crypto/genesis.js";
import {
  computeDualMatchBundle,
  computePchGlobal,
  PUBLIC_SWARM_CONFIG
} from "../src/crypto/pch-magic.js";
import {
  createBrowserHandshakeCert,
  createOwnerDelegation,
  runBusyBoxPowCeremony
} from "../src/crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../src/crypto/rollup.js";
import { sha512, sha512Squared } from "../src/crypto/primitives.js";
import {
  computeJitteredBackoffMs,
  DnisReconnectManager
} from "../src/transport/reconnect.js";
import {
  confirmDaemonRunning,
  runGuidedBrowserOnboarding
} from "../src/browser-sdk/index.js";

describe("Dec 23, 2026 Genesis Anchor, Intermittent Reconnect & Guided Browser Onboarding", () => {
  it("derives exact GENESIS_ANCHOR and MERKLE_GENESIS_ROOT offline and anchors Leaf 0 in EpochRollupEngine", () => {
    expect(GENESIS_STATEMENT).toBe(
      "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs"
    );

    const pchGlobal = computePchGlobal(PUBLIC_SWARM_CONFIG, "dnis-rollup");
    const expectedH1 = sha512(pchGlobal);
    const expectedAnchor = sha512Squared(Buffer.concat([expectedH1, Buffer.from(GENESIS_STATEMENT, "utf8")]));
    const expectedRoot = createHash("sha256").update(expectedAnchor).digest();

    expect(expectedH1.length).toBe(64);
    expect(expectedAnchor.length).toBe(64);
    expect(expectedRoot.length).toBe(32);

    const derived = deriveGenesisAnchor(pchGlobal, GENESIS_STATEMENT);
    expect(derived.genesisAnchorHex).toBe(expectedAnchor.toString("hex"));
    expect(derived.merkleGenesisRootHex).toBe(expectedRoot.toString("hex"));
    expect(GENESIS_ANCHOR_HEX).toBe(expectedAnchor.toString("hex"));
    expect(MERKLE_GENESIS_ROOT_HEX).toBe(expectedRoot.toString("hex"));

    // Verify PCH DualMatchBundle carries Genesis Anchor fields
    const ic = sha512Squared("genesis-dual-bundle-ic");
    const bundle = computeDualMatchBundle(PUBLIC_SWARM_CONFIG, "dnis-rollup", "alice.9kP3mX7qR2vT8a", ic);
    expect(bundle.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(bundle.merkleGenesisRootHex).toBe(MERKLE_GENESIS_ROOT_HEX);

    // Verify Leaf 0 anchoring in EpochRollupEngine with zero peers online
    const rollup = new EpochRollupEngine(PUBLIC_SWARM_CONFIG);
    const bhc = createBrowserHandshakeCert();
    const cer = runBusyBoxPowCeremony({ label: "genesisnode", bhc: bhc.certificate, powDifficultyBits: 8 });
    const del = createOwnerDelegation({
      bhcBundle: bhc,
      ceremony: cer.ceremony,
      ownerBlindingFactorHex: cer.ownerBlindingFactorHex
    });
    const { epochHeader, zkProof } = rollup.registerAndSettle({
      ceremony: cer.ceremony,
      delegation: del,
      bhc: bhc.certificate
    });
    expect(epochHeader.genesisLeaf0Hex).toBe(MERKLE_GENESIS_ROOT_HEX);
    expect(epochHeader.prevEpochRootHex).toBe(MERKLE_GENESIS_ROOT_HEX);
    expect(rollup.verifyZkAcceptanceProof(zkProof).valid).toBe(true);
  });

  it("rejects single-bit tampers on PCH_GLOBAL or GENESIS_STATEMENT fail-closed", () => {
    const pchGlobal = computePchGlobal(PUBLIC_SWARM_CONFIG, "dnis-rollup");
    const flippedPch = Buffer.from(pchGlobal);
    flippedPch[0] = flippedPch[0]! ^ 0x01;

    const badPch = verifyGenesisAnchor({
      pchGlobal: flippedPch,
      presentedGenesisAnchorHex: GENESIS_ANCHOR_HEX,
      presentedMerkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX
    });
    expect(badPch.valid).toBe(false);
    expect(badPch.reason).toContain("GENESIS_ANCHOR_MISMATCH");

    const badStmt = verifyGenesisAnchor({
      pchGlobal,
      presentedGenesisAnchorHex: GENESIS_ANCHOR_HEX,
      presentedMerkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
      statement: GENESIS_STATEMENT.replace("34,000", "34,001")
    });
    expect(badStmt.valid).toBe(false);
    expect(badStmt.reason).toContain("GENESIS_ANCHOR_MISMATCH");

    const badRoot = verifyGenesisAnchor({
      pchGlobal,
      presentedGenesisAnchorHex: GENESIS_ANCHOR_HEX,
      presentedMerkleGenesisRootHex: "0".repeat(64)
    });
    expect(badRoot.valid).toBe(false);
    expect(badRoot.reason).toContain("MERKLE_GENESIS_ROOT_MISMATCH");
  });

  it("executes OFFLINE -> VALIDATING_LOCAL -> REBUILDING_CLOVES -> ONLINE / SOLO_LOCAL with zero IP leaks and epoch increment", () => {
    const bhc = createBrowserHandshakeCert();
    const cer = runBusyBoxPowCeremony({ label: "resumenode", bhc: bhc.certificate, powDifficultyBits: 8 });
    const mgr = new DnisReconnectManager({ containerId: "ctr-resume", initialEpoch: 4 });

    const off = mgr.goOffline();
    expect(off.state).toBe("OFFLINE");
    expect(off.clearnetFallbackUsed).toBe(false);

    const baseLocalState = {
      distributedId: cer.ceremony.distributedId,
      handle: "resumenode",
      icFingerprintHex: cer.ceremony.icFingerprintHex,
      bhc: bhc.certificate,
      ceremony: cer.ceremony,
      containerKeyPair: cer.containerKeyPair,
      genesisAnchorHex: GENESIS_ANCHOR_HEX,
      merkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
      lastEpoch: 4,
      swarm: PUBLIC_SWARM_CONFIG
    };

    // Solo / 0 peers online -> SOLO_LOCAL with jittered backoff and zero clearnet probes
    const solo = mgr.resumeFromLocalState({
      localState: baseLocalState,
      onlinePeerCount: 0,
      jitterFraction: 0.5
    });
    expect(solo.state).toBe("SOLO_LOCAL");
    expect(solo.stateHistory).toEqual(["OFFLINE", "VALIDATING_LOCAL", "REBUILDING_CLOVES", "SOLO_LOCAL"]);
    expect(solo.socketsOpenedBeforeValidation).toBe(0);
    expect(solo.clearnetProbesAttempted).toBe(0);
    expect(solo.clearnetFallbackUsed).toBe(false);
    expect(solo.soloBootstrapOperational).toBe(true);
    expect(solo.localhostSsh?.bindHost).toBe("127.0.0.1");
    expect(solo.backoffMs).toBeGreaterThan(0);

    const firstHops = [...solo.freshHopIds];

    // Reconnect with peers online -> rotates fresh ephemeral hops & increments epoch to 5
    mgr.goOffline();
    const online = mgr.resumeFromLocalState({
      localState: baseLocalState,
      onlinePeerCount: 5
    });
    expect(online.state).toBe("ONLINE");
    expect(online.stateHistory).toEqual(["OFFLINE", "VALIDATING_LOCAL", "REBUILDING_CLOVES", "ONLINE"]);
    expect(online.socketsOpenedBeforeValidation).toBe(0);
    expect(online.clearnetProbesAttempted).toBe(0);
    expect(online.clearnetFallbackUsed).toBe(false);
    expect(online.epochBroadcast?.epoch).toBe(5);
    expect(online.epochBroadcast?.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(online.freshHopIds).not.toEqual(firstHops);

    // Fail-closed refusal on tampered Genesis Anchor before opening any socket
    mgr.goOffline();
    const bad = mgr.resumeFromLocalState({
      localState: { ...baseLocalState, genesisAnchorHex: "f".repeat(128) },
      onlinePeerCount: 5
    });
    expect(bad.state).toBe("OFFLINE");
    expect(bad.localValidationPassed).toBe(false);
    expect(bad.socketsOpenedBeforeValidation).toBe(0);
    expect(bad.freshHopIds).toHaveLength(0);

    expect(computeJitteredBackoffMs(0, 1000, 60_000, 0.5)).toBe(1000);
    expect(computeJitteredBackoffMs(3, 1000, 60_000, 0.5)).toBe(8000);
  });

  it("completes the 6-step Guided In-Browser Onboarding & BusyBox SSH Credential Pack", () => {
    const disabled = confirmDaemonRunning({ enabled: false, daemonAlive: false });
    expect(disabled.mode).toBe("daemon-disabled");
    expect(disabled.clearnetFallbackDisabled).toBe(true);

    const onboarding = runGuidedBrowserOnboarding({
      label: "pister",
      tierMb: 250,
      flavor: "debian",
      webStack: "nginx",
      mailStack: "light-mail",
      powDifficultyBits: 8
    });

    expect(onboarding.step1Daemon.running).toBe(true);
    expect(onboarding.step1Daemon.genesisVerified).toBe(true);
    expect(onboarding.step2NetworkToken.certificate.version).toBe(1);
    expect(onboarding.step3CryptographicRegistration.centralRegistryQueried).toBe(false);
    expect(onboarding.step3CryptographicRegistration.persistentNodesRequired).toBe(false);
    expect(onboarding.step3CryptographicRegistration.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(onboarding.step4ImportDescriptor.repository).toBe("mickpister/elysiumx2-dnis-container");
    expect(onboarding.step5BusyBoxSshCredentials.clientPrivateKeyPem).toContain("BEGIN PRIVATE KEY");
    expect(onboarding.step5BusyBoxSshCredentials.clientPublicKeyPem).toContain("BEGIN PUBLIC KEY");
    expect(onboarding.step5BusyBoxSshCredentials.pinnedHostKeyFingerprint).toMatch(/^SHA256:/);
    expect(onboarding.step5BusyBoxSshCredentials.binding.bindHost).toBe("127.0.0.1");
    expect(onboarding.step5BusyBoxSshCredentials.sshConfigSnippet).toContain("PasswordAuthentication no");
    expect(onboarding.step6FlavorInstallCommand.canonicalFlavor).toBe("debian-slim");
    expect(onboarding.step6FlavorInstallCommand.command).toBe("./scripts/elysium-install.sh debian-slim nginx light-mail");
  });
});
