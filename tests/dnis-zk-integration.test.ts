import { request as httpRequest } from "node:http";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  DnisSiteDaemon,
  normalizePeerEndpoint,
  parsePeerCardUri,
  buildPeerCardUri,
  verifySignedPeerLeaseRecord,
  parseServeCliArgs
} from "../src/transport/site-daemon.js";
import { createZkLivenessProof, verifyZkLivenessProof, currentZkEpoch } from "../src/transport/zk-liveness.js";
import {
  generateMlKem768KeyPair,
  mlKem768Encapsulate,
  mlKem768Decapsulate,
  isMlKem768Available,
  isRealMlKem768PublicKey
} from "../src/transport/hybrid-kem.js";
import { createSiteDaemonIdentity, createCeremonyDelegation } from "../src/transport/site-daemon.js";
import { createGarlicHopIdentity, bundleAndEncryptGarlic, peelAndDecryptGarlic } from "../src/transport/garlic.js";
import { generateHybridSigningKeyPair } from "../src/crypto/primitives.js";
import { runBusyBoxPowCeremony, createBrowserHandshakeCert } from "../src/crypto/identity-ceremony.js";

interface R { statusCode: number; headers: Record<string, string | string[] | undefined>; body: string }
function call(url: string, o: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<R> {
  return new Promise((res, rej) => {
    const u = new URL(url);
    const b = o.body !== undefined ? Buffer.from(o.body) : undefined;
    const req = httpRequest({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: o.method ?? "GET", headers: { ...(o.headers ?? {}), ...(b ? { "content-length": String(b.length) } : {}) } }, (r) => {
      const c: Buffer[] = [];
      r.on("data", (x: Buffer) => c.push(x));
      r.on("end", () => res({ statusCode: r.statusCode ?? 0, headers: r.headers, body: Buffer.concat(c).toString("utf8") }));
    });
    req.on("error", rej);
    if (b) req.write(b);
    req.end();
  });
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});
function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  cleanups.push(() => rmSync(d, { recursive: true, force: true }));
  return d;
}
async function node(opts: ConstructorParameters<typeof DnisSiteDaemon>[0]): Promise<DnisSiteDaemon> {
  const d = new DnisSiteDaemon({ gatewayPort: 0, peerPort: 0, peerBind: "127.0.0.1", gossipIntervalMs: 0, ...opts });
  cleanups.push(() => d.stop());
  await d.start();
  return d;
}

describe("DNIS ZK gossip, containerization verification & default network page", () => {
  it("(a) unified wizard ceremony identity from container-params.json is served and fetched by a second node", async () => {
    const dirA = tmp("dnis-wiz-a-");
    const identA = createSiteDaemonIdentity("wizardnode");
    const daemonKeysA = {
      identity: identA,
      classicalPublicKeyPem: identA.signingKeys.classicalPublicKeyPem,
      pqcPublicKeyHex: identA.signingKeys.pqcPublicKeyHex
    };
    const bhc = createBrowserHandshakeCert();
    const ceremony = runBusyBoxPowCeremony({ bhc: bhc.certificate, label: "wizardnode", powDifficultyBits: 4, kdfCost: 64 });
    const canonical = ceremony.ceremony.distributedId;
    writeFileSync(join(dirA, "container-params.json"), JSON.stringify({ label: "wizardnode", distributedId: canonical }));
    // Real ceremony-signed delegation authorizing node A's own daemon key for the canonical ceremony address.
    const delegation = createCeremonyDelegation({
      ceremony: ceremony.ceremony,
      ceremonyKeyPair: ceremony.containerKeyPair,
      daemonClassicalPublicKeyPem: daemonKeysA.classicalPublicKeyPem,
      daemonPqcPublicKeyHex: daemonKeysA.pqcPublicKeyHex,
      kdfCost: 64
    });
    writeFileSync(join(dirA, "ceremony-delegation.json"), JSON.stringify(delegation));
    mkdirSync(join(dirA, "www"), { recursive: true });
    writeFileSync(join(dirA, "www", "index.html"), `<html><body><h1>Wizard site ${canonical}</h1><a href="/about.html">about</a></body></html>`);
    writeFileSync(join(dirA, "www", "about.html"), "<html><body>About page</body></html>");

    const a = await node({ stateDir: dirA, siteDir: join(dirA, "www"), identity: daemonKeysA.identity });
    expect(a.localAddress).toBe(canonical);
    const selfA = await call(`${a.gatewayBaseUrl}/dnis/${canonical}/`);
    expect(selfA.statusCode).toBe(200);

    const dirB = tmp("dnis-wiz-b-");
    const b = await node({ label: "seconddevice", stateDir: dirB, peers: [a.peerEndpointUrl] });
    expect(b.getKnownPeers()).toContain(canonical);
    const remote = await call(`${b.gatewayBaseUrl}/dnis/${canonical}/`);
    expect(remote.statusCode).toBe(200);
    expect(remote.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(remote.headers["x-elysium-dnis-mode"]).toBe("garlic-peer");
    expect(remote.body).toContain(`Wizard site ${canonical}`);
    const about = await call(`${b.gatewayBaseUrl}/dnis/${canonical}/about.html`);
    expect(about.statusCode).toBe(200);
    expect(about.body).toContain("About page");

    // Lease carries a verifiable ceremony binding for the canonical address
    const lease = a.buildSignedLeaseRecord();
    expect(lease.nodeInfo.identitySource).toBe("ceremony-delegation");
    expect(verifySignedPeerLeaseRecord(lease)).toBe(true);
  });

  it("(a2) ceremony keypair file makes the daemon sign as the ceremony identity", async () => {
    const dir = tmp("dnis-cer-");
    const bhc = createBrowserHandshakeCert();
    const ceremony = runBusyBoxPowCeremony({ bhc: bhc.certificate, label: "cerkey", powDifficultyBits: 4, kdfCost: 64 });
    writeFileSync(join(dir, "ceremony-keypair.json"), JSON.stringify(ceremony.containerKeyPair));
    writeFileSync(join(dir, "ceremony-evidence.json"), JSON.stringify({ ceremony: ceremony.ceremony, kdfCost: 64 }));
    writeFileSync(join(dir, "container-params.json"), JSON.stringify({ distributedId: ceremony.ceremony.distributedId }));
    const a = await node({ stateDir: dir });
    expect(a.localAddress).toBe(ceremony.ceremony.distributedId);
    expect(a.identity.signingKeys.classicalPublicKeyPem).toBe(ceremony.containerKeyPair.classicalPublicKeyPem);
    const lease = a.buildSignedLeaseRecord();
    expect(lease.nodeInfo.identitySource).toBe("ceremony-keypair");
    expect(verifySignedPeerLeaseRecord(lease)).toBe(true);
  });

  it("(b) bidirectional reverse gossip works and never poisons endpoints with 'http://'", async () => {
    expect(normalizePeerEndpoint("")).toBe("");
    expect(normalizePeerEndpoint("http://")).toBe("");
    expect(normalizePeerEndpoint("ftp://127.0.0.1:1")).toBe("");
    expect(normalizePeerEndpoint("127.0.0.1")).toBe("");
    expect(normalizePeerEndpoint("127.0.0.1:17778")).toBe("http://127.0.0.1:17778");

    const a = await node({ label: "reva" });
    // B knows A; A does NOT know B initially
    const b = await node({ label: "revb", peers: [a.peerEndpointUrl] });
    expect(b.getKnownPeers()).toContain(a.localAddress);
    // Reverse: A learned B from B's advertised endpoint in the gossip B pushed
    expect(a.getKnownPeers()).toContain(b.localAddress);
    const reverse = await call(`${a.gatewayBaseUrl}/dnis/${b.localAddress}/`);
    expect(reverse.statusCode).toBe(200);
    expect(reverse.headers["x-elysium-dnis-verified"]).toBe("true");
    const forward = await call(`${b.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(forward.statusCode).toBe(200);

    // Third node C joins via B and learns A through PEX with A's advertised endpoint
    const c = await node({ label: "revc", peers: [b.peerEndpointUrl] });
    await c.syncPeers();
    expect(c.getKnownPeers()).toContain(a.localAddress);
    const viaC = await call(`${c.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(viaC.statusCode).toBe(200);
    const table = c.getIpReplacementTable();
    expect(table.some((e) => e.canonicalAddress === a.localAddress && e.service === "site" && e.zkOnline)).toBe(true);
    for (const e of table) expect(e.endpoint).not.toBe("http://");

    const card = a.buildSignedPeerCard();
    expect(parsePeerCardUri(card)).toMatchObject({ endpoint: a.peerEndpointUrl, address: a.localAddress, signed: true });
    // Unsigned legacy cards are rejected.
    expect(parsePeerCardUri(buildPeerCardUri(a.peerEndpointUrl, a.localAddress))).toBeNull();
  }, 60000);

  it("(c) ZK liveness proof verification and zkDiscoverable=false suppression", async () => {
    const k = generateHybridSigningKeyPair();
    const other = generateHybridSigningKeyPair();
    const proof = createZkLivenessProof({ ...k, canonicalAddress: "zk.12345678901234" });
    expect(verifyZkLivenessProof(proof, k.classicalPublicKeyPem, k.pqcPublicKeyHex, "zk.12345678901234")).toBe(true);
    expect(verifyZkLivenessProof(proof, other.classicalPublicKeyPem, other.pqcPublicKeyHex, "zk.12345678901234")).toBe(false);
    expect(verifyZkLivenessProof(proof, k.classicalPublicKeyPem, k.pqcPublicKeyHex, "other.12345678901234")).toBe(false);
    expect(verifyZkLivenessProof({ ...proof, epoch: proof.epoch - 5 }, k.classicalPublicKeyPem, k.pqcPublicKeyHex, "zk.12345678901234")).toBe(false);
    expect(verifyZkLivenessProof({ ...proof, sHex: "00".repeat(32) }, k.classicalPublicKeyPem, k.pqcPublicKeyHex, "zk.12345678901234")).toBe(false);
    expect(proof.epoch).toBe(currentZkEpoch());

    const hidden = await node({ label: "hidden", zkDiscoverable: false });
    const lease = hidden.buildSignedLeaseRecord();
    expect(lease.nodeInfo.zkDiscoverable).toBe(false);
    expect(lease.nodeInfo.zkLiveness).toBeDefined();

    // A relay that learned the hidden node directly must not propagate it network-wide
    // Direct explicit invite: the hidden node hands out a signed invite card carrying its invite token.
    const relay = await node({ label: "relay", peers: [hidden.buildSignedPeerCard()] });
    expect(relay.getKnownPeers()).toContain(hidden.localAddress);
    const relayDir = relay.buildLeaseDirectory();
    expect(relayDir.knownPeers.map((p) => p.record.nodeInfo.distributedId)).not.toContain(hidden.localAddress);

    const observer = await node({ label: "observer", peers: [relay.peerEndpointUrl] });
    await observer.syncPeers();
    expect(observer.getKnownPeers()).toContain(relay.localAddress);
    expect(observer.getKnownPeers()).not.toContain(hidden.localAddress);

    // Runtime toggle via API
    const t = await call(`${hidden.gatewayBaseUrl}/api/discoverability`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ approved: true })
    });
    expect(JSON.parse(t.body).zkDiscoverable).toBe(true);
    expect(hidden.buildSignedLeaseRecord().nodeInfo.zkDiscoverable).toBe(true);
    expect(parseServeCliArgs(["--zk-discoverable", "0"]).zkDiscoverable).toBe(false);
  });

  it("(d) internal DNIS gossip ping and registration verification", async () => {
    const a = await node({ label: "pinga" });
    const b = await node({ label: "pingb", peers: [a.peerEndpointUrl] });
    const reg = JSON.parse((await call(`${a.gatewayBaseUrl}/api/verify-registration`)).body);
    expect(reg.registered).toBe(true);
    expect(reg.handshakeMode).toBe("ML-KEM-768+X25519+Ed25519");
    expect(reg.canonicalAddress).toBe(a.localAddress);
    expect(reg.registrationTokenFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(reg.subProtocols).toEqual({ site: true, irc: false, gopher: false });
    expect(reg.zkDiscoverable).toBe(true);
    expect(reg.zkLivenessVerified).toBe(true);

    const health = JSON.parse((await call(`${b.gatewayBaseUrl}/health`)).body);
    expect(health.registered).toBe(true);
    expect(health.canonicalAddress).toBe(b.localAddress);

    const ping = await call(`${b.gatewayBaseUrl}/api/gossip-ping?address=${a.localAddress}`);
    expect(ping.statusCode).toBe(200);
    const pj = JSON.parse(ping.body);
    expect(pj.ok).toBe(true);
    expect(pj.zkLivenessVerified).toBe(true);
    expect(pj.registrationVerified).toBe(true);
    expect(pj.reachableInIpReplacementTable).toBe(true);
    expect(pj.mode).toBe("peer");

    // Direct peer-port ping
    const direct = await call(`${a.peerEndpointUrl}/dnis-peer/ping`, { method: "POST", body: JSON.stringify({ address: a.localAddress, nonce: "abc" }) });
    const dj = JSON.parse(direct.body);
    expect(dj.nonce).toBe("abc");
    expect(verifySignedPeerLeaseRecord(dj.record)).toBe(true);

    // Register local IRC slot -> propagated in lease + registration
    const irc = await call(`${a.gatewayBaseUrl}/api/register-service`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ service: "irc", endpoint: "http://127.0.0.1:17780" })
    });
    expect(JSON.parse(irc.body).subProtocols.irc).toBe(true);
    expect(a.buildSignedLeaseRecord().nodeInfo.subProtocols?.irc).toBe(true);
  });

  it("(e) Apache-style view-only default page vs custom site with root-relative link rewriting", async () => {
    const dir = tmp("dnis-default-");
    const www = join(dir, "www");
    const a = await node({ label: "defaults", stateDir: dir, siteDir: www });
    const page = await call(`${a.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain(`dnis://${a.localAddress}`);
    expect(page.body).toContain("ONLINE &middot; ZK-Verified");
    expect(page.body).toContain("ML-KEM-768+X25519+Ed25519");
    expect(page.body).toContain("awaiting a front-facing site");
    expect(page.body).not.toMatch(/<form/i);
    expect(page.body).not.toMatch(/<script/i);
    expect(String(page.headers["content-security-policy"])).toContain("default-src 'none'");
    expect(page.headers["x-elysium-dnis-view-only"]).toBe("true");
    const post = await call(`${a.gatewayBaseUrl}/dnis/${a.localAddress}/submit`, { method: "POST", body: "x=1" });
    expect(post.statusCode).toBe(405);

    // Remote node sees the same view-only page through garlic
    const b = await node({ label: "viewer", peers: [a.peerEndpointUrl] });
    const remote = await call(`${b.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(remote.statusCode).toBe(200);
    expect(remote.body).toContain("ZK-Verified");

    // Custom site with root-relative links
    writeFileSync(join(www, "index.html"), `<html><head><link href="/style.css" rel="stylesheet"></head><body><a href="/about.html">About</a><a href="//cdn.example/x">ext</a><img src='/logo.png'><form action="/submit"></form></body></html>`);
    writeFileSync(join(www, "about.html"), "<html><body>About custom</body></html>");
    const custom = await call(`${a.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(custom.body).toContain(`href="/dnis/${a.localAddress}/about.html"`);
    expect(custom.body).toContain(`href="/dnis/${a.localAddress}/style.css"`);
    expect(custom.body).toContain(`src='/dnis/${a.localAddress}/logo.png'`);
    expect(custom.body).toContain(`action="/dnis/${a.localAddress}/submit"`);
    expect(custom.body).toContain(`href="//cdn.example/x"`);
    const remoteCustom = await call(`${b.gatewayBaseUrl}/dnis/${a.localAddress}/about.html`);
    expect(remoteCustom.body).toContain("About custom");
  });

  it("(f) expired cached lease auto-refreshes via gossip sync", async () => {
    const a = await node({ label: "leasea" });
    const b = await node({ label: "leaseb", peers: [a.peerEndpointUrl] });
    const entry = (b as unknown as { knownPeersByAddress: Map<string, { record: { nodeInfo: { expiresAt: number } } }> }).knownPeersByAddress.get(
      a.localAddress.toLowerCase()
    );
    expect(entry).toBeDefined();
    entry!.record.nodeInfo.expiresAt = Date.now() - 3_600_000;
    const res = await call(`${b.gatewayBaseUrl}/dnis/${a.localAddress}/`);
    expect(res.statusCode).toBe(200);
    expect(res.headers["x-elysium-dnis-verified"]).toBe("true");
  });

  it("(g) real ML-KEM-768 + X25519 hybrid handshake", async () => {
    expect(isMlKem768Available()).toBe(true);
    const kp = generateMlKem768KeyPair();
    expect(isRealMlKem768PublicKey(kp.mlKem768PublicKeyHex)).toBe(true);
    expect(isRealMlKem768PublicKey("ab".repeat(32))).toBe(false);
    const enc = mlKem768Encapsulate(kp.mlKem768PublicKeyHex);
    expect(mlKem768Decapsulate(kp.mlKem768PrivateKeyHex, enc.ciphertextHex).equals(enc.sharedKey)).toBe(true);
    const hop = createGarlicHopIdentity("real-hop");
    expect(isRealMlKem768PublicKey(hop.mlKem768PublicKeyHex)).toBe(true);
    expect(hop.mlKem768PrivateKeyHex).toBeDefined();
    const hops = Array.from({ length: 4 }, (_, i) => createGarlicHopIdentity(`h${i}`));
    const packet = bundleAndEncryptGarlic({
      cloves: [{ cloveId: "c1", namespace: "dnis-web" as never, destinationId: "d", streamId: "s", payload: Buffer.from("hello") }],
      hops
    });
    expect(packet.mlKemCiphertextsHex?.length).toBe(4);
    expect(peelAndDecryptGarlic(packet, hops)[0]!.cloveId).toBe("c1");
    // Tampered ML-KEM ciphertext fails closed
    const bad = { ...packet, mlKemCiphertextsHex: packet.mlKemCiphertextsHex!.map((h, i) => (i === 2 ? "00" + h.slice(2) : h)) };
    expect(() => peelAndDecryptGarlic(bad, hops)).toThrow();
    const a = await node({ label: "kem" });
    expect(isRealMlKem768PublicKey(a.identity.garlicHop.mlKem768PublicKeyHex)).toBe(true);
  });

  it("(h) dnis-termux proxy is a real stdio <-> localhost TCP bridge", async () => {
    const received: Buffer[] = [];
    const srv = createServer((sock) => {
      sock.on("data", (d) => {
        received.push(d);
        sock.write(Buffer.concat([Buffer.from("echo:"), d]));
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const port = (srv.address() as { port: number }).port;
    cleanups.push(() => new Promise<void>((r) => srv.close(() => r())));
    const out = await new Promise<string>((resolvePromise, reject) => {
      const child = spawn(process.execPath, ["dist/cli/dnis-termux.js", "proxy", "--port", String(port)], { cwd: process.cwd() });
      let buf = "";
      child.stdout.on("data", (d: Buffer) => {
        buf += d.toString();
        child.stdin.end();
      });
      child.on("error", reject);
      child.on("close", () => resolvePromise(buf));
      child.stdin.write("SSH-2.0-test\r\n");
    });
    expect(out).toBe("echo:SSH-2.0-test\r\n");
  });
});
