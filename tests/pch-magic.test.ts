import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import {
  buildDualMatchFrame,
  computeDualMatchBundle,
  computePchGlobal,
  computePchLiteral,
  computePchName,
  NAMESPACE_CODES,
  PUBLIC_SWARM_CONFIG,
  verifyDualMatchFrame,
  type DnisNamespace,
  type SwarmConfig
} from "../src/crypto/pch-magic.js";
import { sha512Squared } from "../src/crypto/primitives.js";

function flipBit(buf: Buffer, idx = 0, mask = 0x01): Buffer {
  const out = Buffer.from(buf);
  out[idx] = out[idx]! ^ mask;
  return out;
}

describe("Dual-Matched 8x32-bit PCHMessageStart (M1-M7)", () => {
  const distId = "johnsmith.9kP3mX7qR2vT8a";
  const ic = sha512Squared("test-container-ic-1");

  it("derives distinct 32-byte PCH_GLOBAL across all 9 namespaces and Private Swarm Mode", () => {
    const seen = new Set<string>();
    for (const ns of Object.keys(NAMESPACE_CODES) as DnisNamespace[]) {
      const magic = computePchGlobal(PUBLIC_SWARM_CONFIG, ns);
      expect(magic.length).toBe(32);
      seen.add(magic.toString("hex"));
    }
    expect(seen.size).toBe(9);

    const privateSwarm: SwarmConfig = {
      mode: "private",
      networkName: "org-alpha-swarm",
      admissionKey: "secret-admission-pin-99"
    };
    const pubWeb = computePchGlobal(PUBLIC_SWARM_CONFIG, "dnis-web");
    const privWeb = computePchGlobal(privateSwarm, "dnis-web");
    expect(pubWeb.equals(privWeb)).toBe(false);
  });

  it("computes deterministic SHA512² PCH_NAME sensitive to a single character", () => {
    const a = computePchName("johnsmith.9kP3mX7qR2vT8a");
    const b = computePchName("johnsmith.9kP3mX7qR2vT8b");
    expect(a.length).toBe(32);
    expect(a.equals(b)).toBe(false);
  });

  it("encodes PCH_LITERAL directly for <=31B IDs and uses 0xFF hash fallback for >31B IDs", () => {
    const shortLit = computePchLiteral("alice.9kP3mX7qR2vT8a"); // 20 bytes
    expect(shortLit.length).toBe(32);
    expect(shortLit[31]).toBe(20);
    expect(shortLit.subarray(0, 20).toString("ascii")).toBe("alice.9kP3mX7qR2vT8a");

    const longLit = computePchLiteral("very-long-distributed-label-1.9kP3mX7qR2vT8a"); // 44 bytes
    expect(longLit.length).toBe(32);
    expect(longLit[0]).toBe(0xff);
  });

  it("verifies valid M1-M7 frame and fails closed on every single-bit flip or downgrade", () => {
    const bundle = computeDualMatchBundle(PUBLIC_SWARM_CONFIG, "dnis-web", distId, ic);
    expect(bundle.pchGlobalWords).toHaveLength(8);
    expect(bundle.pchNameWords).toHaveLength(8);

    const frame = buildDualMatchFrame({
      swarm: PUBLIC_SWARM_CONFIG,
      namespace: "dnis-web",
      distributedId: distId,
      icFingerprint: ic,
      nonce: randomBytes(16),
      senderHint: randomBytes(16),
      payload: Buffer.from("hello-dnis", "utf8")
    });

    const expected = {
      swarm: PUBLIC_SWARM_CONFIG,
      namespace: "dnis-web" as const,
      distributedId: distId,
      icFingerprint: ic
    };

    const okRes = verifyDualMatchFrame(frame, expected);
    expect(okRes.ok).toBe(true);
    expect(okRes.code).toBe("OK");

    expect(verifyDualMatchFrame({ ...frame, pchGlobal: flipBit(frame.pchGlobal) }, expected).code).toBe("NET_MAGIC_MISMATCH");
    expect(verifyDualMatchFrame({ ...frame, pchName: flipBit(frame.pchName) }, expected).code).toBe("NAME_MAGIC_MISMATCH");
    expect(
      verifyDualMatchFrame(
        { ...frame, pchGlobal: flipBit(frame.pchGlobal), pchName: flipBit(frame.pchName) },
        expected
      ).code
    ).toBe("BOTH_MAGIC_MISMATCH");
    expect(verifyDualMatchFrame({ ...frame, pchLiteral: flipBit(frame.pchLiteral) }, expected).code).toBe("LITERAL_MAGIC_MISMATCH");
    expect(verifyDualMatchFrame({ ...frame, icFingerprint: flipBit(frame.icFingerprint) }, expected).code).toBe("IDENTITY_PIN_MISMATCH");
    expect(verifyDualMatchFrame({ ...frame, dualBind: flipBit(frame.dualBind) }, expected).code).toBe("DUAL_BIND_MISMATCH");
    expect(verifyDualMatchFrame({ ...frame, suiteId: "0x0000-downgrade" }, expected).code).toBe("CONFIG_DRIFT");
    expect(verifyDualMatchFrame({ ...frame, frameCommitment: flipBit(frame.frameCommitment) }, expected).code).toBe("FRAME_COMMITMENT_MISMATCH");
  });
});
