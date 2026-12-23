import { describe, expect, it } from "vitest";
import { DnisVirtualBridge, SYNTHETIC_RESOLVER_IPV4 } from "../src/bridge/virtual-bridge.js";
import { DnisRepoCascade } from "../src/bridge/repo-cascade.js";
import { LocalhostSshMultiplexer } from "../src/bridge/localhost-ssh.js";
import { sha3_256, sha512Squared } from "../src/crypto/primitives.js";

describe("Bidirectional Virtual Bridge, 3-Tier Repo Cascade, and Localhost SSH", () => {
  it("maps synthetic IPs, pins 512-bit ICs, drops raw public/LAN IPs, and enforces DNIS-only ingress", () => {
    const bridge = new DnisVirtualBridge("ctr-1");
    expect(bridge.hostFirewallModified).toBe(false);

    const icHex = sha512Squared("container-ic-bridge").toString("hex");
    const mapped = bridge.resolveAndPin("alice.9kP3mX7qR2vT8a", icHex);
    expect(mapped.syntheticIpv4.startsWith("100.64.")).toBe(true);
    expect(mapped.syntheticIpv6.startsWith("fd00:dnis::")).toBe(true);

    expect(bridge.routeOutbound(SYNTHETIC_RESOLVER_IPV4).allowed).toBe(true);
    expect(bridge.routeOutbound(mapped.syntheticIpv4).allowed).toBe(true);
    expect(bridge.routeOutbound("8.8.8.8").allowed).toBe(false);
    expect(bridge.routeOutbound("192.168.1.50").allowed).toBe(false);
    expect(bridge.routeOutbound("100.64.99.99").allowed).toBe(false);

    expect(
      bridge.routeInbound({
        targetDistributedId: "alice.9kP3mX7qR2vT8a",
        presentedIcHex: icHex,
        expectedContainerDistributedId: "alice.9kP3mX7qR2vT8a",
        expectedContainerIcHex: icHex
      }).allowed
    ).toBe(true);

    expect(
      bridge.routeInbound({
        targetDistributedId: "203.0.113.1",
        presentedIcHex: icHex,
        expectedContainerDistributedId: "alice.9kP3mX7qR2vT8a",
        expectedContainerIcHex: icHex
      }).allowed
    ).toBe(false);
  });

  it("cascades Tier 3 Solo Bootstrap -> Seed Mirror #1 -> Tier 2 Gateway -> Tier 1 Swarm Mirror", () => {
    const cascade = new DnisRepoCascade();
    expect(cascade.getStatus().activeMode).toBe("solo-bootstrap");
    expect(cascade.getStatus().soloBootstrapBanner).toContain("SOLO BOOTSTRAP MODE");

    const pkgBytes = Buffer.from("signed-alpine-apk-bytes", "utf8");
    const soloRes = cascade.fetchPackage({
      flavor: "alpine",
      packagePath: "v3.21/main/nginx.apk",
      upstreamFetcher: (entry, path) => ({
        flavor: entry.flavor,
        packagePath: path,
        content: pkgBytes,
        sha3Hex: sha3_256(pkgBytes).toString("hex"),
        tufEpoch: 5,
        upstreamSignatureValid: true
      })
    });
    expect(soloRes.ok).toBe(true);
    expect(soloRes.tierUsed).toBe("tier3-solo-bootstrap");
    expect(soloRes.soloBootstrapFlagged).toBe(true);
    expect(soloRes.cachedAsSeedMirror1).toBe(true);

    // Peers join -> auto-switches to Swarm Mirror
    cascade.registerSwarmMirror("mirror-peer-1");
    expect(cascade.getStatus().activeMode).toBe("swarm-mirror");
    expect(cascade.getStatus().soloBootstrapBanner).toBeNull();

    const mirrorRes = cascade.fetchPackage({
      flavor: "alpine",
      packagePath: "v3.21/main/nginx.apk"
    });
    expect(mirrorRes.ok).toBe(true);
    expect(mirrorRes.tierUsed).toBe("tier1-swarm-mirror");
    expect(mirrorRes.soloBootstrapFlagged).toBe(false);
  });

  it("allocates incrementing localhost-only SSH ports and generates key-only configs & Termux commands", () => {
    const mux = new LocalhostSshMultiplexer();
    const b1 = mux.allocateBinding({ handle: "web1", distributedId: "web1.9kP3mX7qR2vT8a" });
    const b2 = mux.allocateBinding({ handle: "web2", distributedId: "web2.7kP9mQx2Rz4W5c" });
    expect(b1.bindHost).toBe("127.0.0.1");
    expect(b1.port).toBe(2222);
    expect(b2.port).toBe(2223);
    expect(b1.passwordAuthDisabled).toBe(true);

    const card = mux.generateNameCard({
      binding: b1,
      icFingerprintHex: "b".repeat(128),
      tierMb: 250,
      flavor: "debian-slim"
    });
    expect(card.sshConfigSnippet).toContain("PasswordAuthentication no");
    expect(card.termuxCommand).toContain("ProxyCommand=");
  });
});
