import { describe, expect, it } from "vitest";
import {
  buildEncryptedLeaseSet,
  bundleAndEncryptGarlic,
  createGarlicHopIdentity,
  decryptLeaseSet,
  GARLIC_CELL_SIZE,
  GarlicResumableStream,
  LEASE_COUNT,
  peelAndDecryptGarlic,
  splitIntoCells
} from "../src/transport/garlic.js";
import { GossipMeshNode, GOSSIP_MESH_DEGREE } from "../src/transport/gossip.js";
import { DnisZkGopherRelay } from "../src/transport/gopher-relay.js";
import {
  createBrowserHandshakeCert,
  createOwnerDelegation,
  runBusyBoxPowCeremony
} from "../src/crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../src/crypto/rollup.js";

describe("Garlic Transport, Gossip IRC/Mail, and 100%-DNIS Gopher Relay", () => {
  it("encrypts and peels 2+2 and 3+3 garlic paths with padded records, cells, and encrypted LeaseSets", () => {
    const hops4 = Array.from({ length: 4 }, (_, i) => createGarlicHopIdentity(`hop-${i}`));
    const packet4 = bundleAndEncryptGarlic({
      hopProfile: "2+2",
      hops: hops4,
      cloves: [
        {
          cloveId: "clove-1",
          namespace: "dnis-web",
          destinationId: "alice.9kP3mX7qR2vT8a",
          streamId: "stream-1",
          payload: Buffer.from("GET / HTTP/1.1", "utf8")
        }
      ]
    });
    const peeled4 = peelAndDecryptGarlic(packet4, hops4);
    expect(peeled4).toHaveLength(1);
    expect(peeled4[0]!.payload.toString("utf8")).toBe("GET / HTTP/1.1");

    const hops6 = Array.from({ length: 6 }, (_, i) => createGarlicHopIdentity(`hop6-${i}`));
    const packet6 = bundleAndEncryptGarlic({
      hopProfile: "3+3",
      hops: hops6,
      cloves: [
        {
          cloveId: "clove-2",
          namespace: "dnis-gopher",
          destinationId: "bob.7kP9mQx2Rz4W5c",
          streamId: "stream-2",
          payload: Buffer.from("/menu\r\n", "utf8")
        }
      ]
    });
    expect(peelAndDecryptGarlic(packet6, hops6)[0]!.cloveId).toBe("clove-2");

    const cells = splitIntoCells(packet4.paddedCiphertext);
    expect(cells.every((c) => c.length === GARLIC_CELL_SIZE)).toBe(true);

    const icHex = "a".repeat(128);
    const leaseSet = buildEncryptedLeaseSet({
      distributedId: "alice.9kP3mX7qR2vT8a",
      icFingerprintHex: icHex,
      gatewayHopIds: ["hop-0", "hop-1", "hop-2"]
    });
    expect(leaseSet.leaseCount).toBe(LEASE_COUNT);
    const leases = decryptLeaseSet(leaseSet, icHex);
    expect(leases).toHaveLength(LEASE_COUNT);
  });

  it("resumes intermittent garlic transfers via HTTP Range / If-Range across hop drops", () => {
    const full = Buffer.from("0123456789abcdef".repeat(10), "utf8");
    const stream = new GarlicResumableStream("stream-apt-1", '"etag-v1"', full.length);

    expect(stream.nextRangeHeaders(64)["Range"]).toBe("bytes=0-63");
    expect(stream.appendChunk(full.subarray(0, 64), '"etag-v1"')).toBe(true);
    stream.recordHopDropAndRebuild();
    expect(stream.nextRangeHeaders(64)["Range"]).toBe("bytes=64-127");
    expect(stream.appendChunk(full.subarray(64), '"etag-v1"')).toBe(true);
    expect(stream.isComplete()).toBe(true);
    expect(stream.assemble().equals(full)).toBe(true);
    expect(stream.getStats().tunnelRebuilds).toBe(1);
  });

  it("enforces 6-peer gossip mesh, IRC anti-entropy ring buffer, and 3-of-5 bonded mail quorum", () => {
    const node = new GossipMeshNode("node-self");
    for (let i = 0; i < 8; i++) node.addPeer(`peer-${i}`);
    expect(node.getPeers()).toHaveLength(GOSSIP_MESH_DEGREE);

    const chan = node.getOrCreateChannel("elysium-irc://general");
    const m1 = chan.publish("alice.9kP3mX7qR2vT8a", "Welcome to ElysiumX2");
    const dup = chan.publish("alice.9kP3mX7qR2vT8a", "Welcome to ElysiumX2", m1.message!.timestampMs);
    expect(m1.accepted).toBe(true);
    expect(dup.accepted).toBe(false);
    expect(chan.diffMissingForPeer(new Set())).toHaveLength(1);

    const relays = ["r1", "r2", "r3", "r4", "r5"];
    const failQuorum = node.enqueueSealedMail({
      senderDistributedId: "alice.9kP3mX7qR2vT8a",
      recipientDistributedId: "bob.7kP9mQx2Rz4W5c",
      ciphertextBase64: "c2VhbGVk",
      bondedRelays: relays,
      acknowledgingRelays: ["r1", "r2"]
    });
    expect(failQuorum.quorumMet).toBe(false);

    const passQuorum = node.enqueueSealedMail({
      senderDistributedId: "alice.9kP3mX7qR2vT8a",
      recipientDistributedId: "bob.7kP9mQx2Rz4W5c",
      ciphertextBase64: "c2VhbGVk",
      bondedRelays: relays,
      acknowledgingRelays: ["r1", "r3", "r5"]
    });
    expect(passQuorum.quorumMet).toBe(true);
    expect(node.drainMailFor("bob.7kP9mQx2Rz4W5c")).toHaveLength(1);
  });

  it("enforces 100%-DNIS zero-IP addressing on the ZK gopher:// relay", () => {
    const bhc = createBrowserHandshakeCert();
    const cer = runBusyBoxPowCeremony({ label: "gophernode", bhc: bhc.certificate, powDifficultyBits: 8 });
    const del = createOwnerDelegation({
      bhcBundle: bhc,
      ceremony: cer.ceremony,
      ownerBlindingFactorHex: cer.ownerBlindingFactorHex
    });
    const rollup = new EpochRollupEngine();
    const { zkProof } = rollup.registerAndSettle({ ceremony: cer.ceremony, delegation: del, bhc: bhc.certificate });

    const gopher = new DnisZkGopherRelay(rollup);
    const badIp = gopher.publishEntry({
      itemType: "1",
      displayTitle: "Bad Clearnet IP",
      selector: "/",
      distributedHost: "198.51.100.10",
      zkProof
    });
    expect(badIp.accepted).toBe(false);
    expect(badIp.reason).toContain("IP-relational gopher host rejected");

    const ok = gopher.publishEntry({
      itemType: "1",
      displayTitle: "Elysium Library",
      selector: "/library",
      distributedHost: cer.ceremony.distributedId,
      zkProof
    });
    expect(ok.accepted).toBe(true);
    expect(gopher.query("library")).toHaveLength(1);
    expect(gopher.renderGopherMenu()).toContain(cer.ceremony.distributedId);
  });
});
