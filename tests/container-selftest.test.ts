import { describe, expect, it } from "vitest";
import { validateTierSelection } from "../src/container/tiers.js";
import { createBrowserHandshakeCert } from "../src/crypto/identity-ceremony.js";
import { runContainerAutoBuild } from "../src/container/autobuild.js";
import { runThreeStepSelfTest } from "../src/container/self-test.js";
import { DnisVirtualBridge } from "../src/bridge/virtual-bridge.js";
import { EpochRollupEngine } from "../src/crypto/rollup.js";

describe("150/250/500 MB Tiers, One-Click Auto-Build, and 3-Step Zero-Leak Gate", () => {
  it("enforces exact 150 / 250 / 500 MB tier ceilings across all 5 Linux flavors", () => {
    expect(
      validateTierSelection({ tierMb: 150, flavor: "alpine", webStack: "nginx", mailStack: "none" }).valid
    ).toBe(true);
    expect(
      validateTierSelection({ tierMb: 150, flavor: "debian-slim", webStack: "nginx", mailStack: "none" }).valid
    ).toBe(false);
    expect(
      validateTierSelection({ tierMb: 250, flavor: "debian-slim", webStack: "nginx", mailStack: "light-mail" }).valid
    ).toBe(true);
    expect(
      validateTierSelection({ tierMb: 250, flavor: "debian-slim", webStack: "apache", mailStack: "full-mail" }).valid
    ).toBe(false);
    expect(
      validateTierSelection({ tierMb: 500, flavor: "debian-slim", webStack: "apache", mailStack: "full-mail" }).valid
    ).toBe(true);
  });

  it("completes full Phase 0 -> Phase 3 Auto-Build with Green Padlock and Green Self-Test Badge", () => {
    const bhcBundle = createBrowserHandshakeCert();
    const rollup = new EpochRollupEngine();
    const res = runContainerAutoBuild(
      {
        label: "elysiumsite",
        tierMb: 250,
        flavor: "debian-slim",
        webStack: "nginx",
        mailStack: "light-mail",
        bhcBundle,
        powDifficultyBits: 8,
        onlinePeerCount: 4
      },
      { rollup }
    );

    expect(res.ok).toBe(true);
    expect(res.phases).toHaveLength(5);
    expect(res.padlockVerification.lockState).toBe("green");
    expect(res.selfTest.badge).toBe("green");
    expect(res.selfTest.step1LocalLeak.checks).toHaveLength(17);
    expect(res.selfTest.step3RemoteLoopback.negativeTests).toHaveLength(6);
    expect(res.selfTest.step3RemoteLoopback.negativeTests.every((t) => t.passed)).toBe(true);
  });

  it("flags Yellow on insufficient peer quorum and Red on firewall drift or outer-wire magic leak", () => {
    const bhcBundle = createBrowserHandshakeCert();
    const rollup = new EpochRollupEngine();
    const build = runContainerAutoBuild(
      {
        label: "checknode",
        tierMb: 150,
        flavor: "alpine",
        webStack: "nginx",
        mailStack: "none",
        bhcBundle,
        powDifficultyBits: 8,
        onlinePeerCount: 1
      },
      { rollup }
    );
    expect(build.selfTest.badge).toBe("yellow");

    const bridge = new DnisVirtualBridge("ctr-leak-test");
    const redFw = runThreeStepSelfTest({
      bridge,
      distributedId: build.distributedId,
      icFingerprintHex: build.icFingerprintHex,
      zkProof: build.zkProof,
      rollup,
      firewallSnapshotBefore: "iptables-v1",
      firewallSnapshotAfter: "iptables-tampered"
    });
    expect(redFw.badge).toBe("red");
    expect(redFw.step1LocalLeak.firewallUnmodified).toBe(false);

    const redOuter = runThreeStepSelfTest({
      bridge,
      distributedId: build.distributedId,
      icFingerprintHex: build.icFingerprintHex,
      zkProof: build.zkProof,
      rollup,
      outerWireSample: Buffer.concat([
        Buffer.from("prefix"),
        Buffer.from(build.ceremony.pchGlobalHex, "hex"),
        Buffer.from("suffix")
      ])
    });
    expect(redOuter.badge).toBe("red");
    expect(redOuter.step1LocalLeak.outerWireMagicClean).toBe(false);
  });
});
