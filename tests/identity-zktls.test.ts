import { describe, expect, it } from "vitest";
import {
  createBrowserHandshakeCert,
  createOwnerDelegation,
  runBusyBoxPowCeremony,
  verifyBrowserHandshakeCert,
  verifyBusyBoxPowCeremony,
  verifyOwnerDelegation
} from "../src/crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../src/crypto/rollup.js";
import { mintHighLevelZkTlsCert, verifyHighLevelZkTlsCert } from "../src/crypto/zk-tls.js";
import { parseDistributedAddress, verifyDistributedPadlock } from "../src/browser-sdk/index.js";

describe("BHC -> BusyBox PoW -> ZK Rollup -> Internal High-Level ZK-TLS", () => {
  it("runs full 3-step ceremony, produces unlinkable blinded owner handles, and verifies Green Padlock", () => {
    const bhcBundle = createBrowserHandshakeCert();
    expect(verifyBrowserHandshakeCert(bhcBundle.certificate).valid).toBe(true);

    const c1 = runBusyBoxPowCeremony({
      label: "alice",
      bhc: bhcBundle.certificate,
      powDifficultyBits: 8
    });
    const c2 = runBusyBoxPowCeremony({
      label: "alice-blog",
      bhc: bhcBundle.certificate,
      powDifficultyBits: 8
    });

    expect(c1.ceremony.nodeIdB58).toHaveLength(14);
    expect(c1.ceremony.distributedId).toMatch(/^alice\.[1-9A-HJ-NP-Za-km-z]{14}$/);
    expect(c1.ceremony.blindedOwnerHandleHex).not.toBe(c2.ceremony.blindedOwnerHandleHex);
    expect(verifyBusyBoxPowCeremony(c1.ceremony).valid).toBe(true);

    const delegation = createOwnerDelegation({
      bhcBundle,
      ceremony: c1.ceremony,
      ownerBlindingFactorHex: c1.ownerBlindingFactorHex
    });
    expect(verifyOwnerDelegation(delegation, bhcBundle.certificate)).toBe(true);

    const rollup = new EpochRollupEngine();
    const { epochHeader, zkProof } = rollup.registerAndSettle({
      ceremony: c1.ceremony,
      delegation,
      bhc: bhcBundle.certificate
    });
    expect(epochHeader.epochNumber).toBe(1);
    expect(rollup.verifyZkAcceptanceProof(zkProof).valid).toBe(true);

    const zkTls = mintHighLevelZkTlsCert({
      distributedId: c1.ceremony.distributedId,
      icFingerprintHex: c1.ceremony.icFingerprintHex,
      containerKeyPair: c1.containerKeyPair,
      zkAcceptanceProof: zkProof
    });

    const green = verifyDistributedPadlock({
      address: `https://${c1.ceremony.distributedId}/index.html`,
      certificate: zkTls.certificate,
      rollup
    });
    expect(green.lockState).toBe("green");
    expect(green.checks.ecdsaP384Valid).toBe(true);
    expect(green.checks.hybridBindingValid).toBe(true);
    expect(green.checks.dualMatchValid).toBe(true);
    expect(green.checks.zkRollupSettled).toBe(true);

    // Amber when rollup is not yet synced
    const amber = verifyHighLevelZkTlsCert({
      certificate: zkTls.certificate,
      expectedDistributedId: c1.ceremony.distributedId
    });
    expect(amber.lockState).toBe("amber");

    // Red on tampered signature
    const tampered = {
      ...zkTls.certificate,
      ecdsaP384SignatureBase64: Buffer.from("forged-sig").toString("base64")
    };
    const red = verifyHighLevelZkTlsCert({
      certificate: tampered,
      expectedDistributedId: c1.ceremony.distributedId,
      rollup
    });
    expect(red.lockState).toBe("red");

    // Non-equivocation freeze on conflicting sequence number
    const eqRes = rollup.submitOperation({
      opType: "ROTATE",
      distributedId: c1.ceremony.distributedId,
      icFingerprintHex: c1.ceremony.icFingerprintHex,
      blindedOwnerHandleHex: c1.ceremony.blindedOwnerHandleHex,
      sequence: 1,
      payloadDigestHex: "f".repeat(64),
      submittedAt: Date.now()
    });
    expect(eqRes.accepted).toBe(false);
    expect(eqRes.reason).toContain("EQUIVOCATION_FREEZE");
    expect(rollup.isFrozen(c1.ceremony.icFingerprintHex)).toBe(true);

    const frozenPadlock = verifyHighLevelZkTlsCert({
      certificate: zkTls.certificate,
      expectedDistributedId: c1.ceremony.distributedId,
      rollup
    });
    expect(frozenPadlock.lockState).toBe("red");
  });

  it("parses canonical distributed addresses across schemes as pure distributed network IDs", () => {
    const parsed = parseDistributedAddress("gopher://johnsmith.9kP3mX7qR2vT8a:70/1/docs");
    expect(parsed.scheme).toBe("gopher");
    expect(parsed.label).toBe("johnsmith");
    expect(parsed.nodeIdB58).toBe("9kP3mX7qR2vT8a");
    expect(parsed.canonical).toBe("johnsmith.9kP3mX7qR2vT8a");
  });
});
