import { request as httpRequest, createServer, type Server } from "node:http";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  DnisSiteDaemon,
  normalizePeerEndpoint,
  classifyIpLiteral,
  parsePeerCardUri,
  verifySignedPeerLeaseRecord,
  verifyLeaseIdentityBinding,
  createCeremonyDelegation,
  createSiteDaemonIdentity,
  CeremonyIdentityError
} from "../src/transport/site-daemon.js";
import { generateHybridSigningKeyPair, signHybrid, verifyHybrid } from "../src/crypto/primitives.js";
import { createBrowserHandshakeCert, runBusyBoxPowCeremony } from "../src/crypto/identity-ceremony.js";
import { isStrongEd25519PublicKey } from "../src/transport/zk-liveness.js";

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
function ceremony(label: string) {
  const bhc = createBrowserHandshakeCert();
  return runBusyBoxPowCeremony({ bhc: bhc.certificate, label, powDifficultyBits: 4, kdfCost: 64 });
}
type KP = { knownPeersByAddress: Map<string, { endpoint: string; record: { nodeInfo: Record<string, unknown> & { issuedAt: number; zkDiscoverable?: boolean } }; lastSyncedAt: number }> };

describe("Wave 1.5B hardening", () => {
  it("real ML-DSA-65 hybrid signatures verify and fail closed on tamper / legacy public-hash tags", () => {
    const kp = generateHybridSigningKeyPair();
    expect(kp.pqcPublicKeyHex.length).toBe(1974 * 2);
    const sig = signHybrid("hello", kp);
    expect(sig.pqcSignatureHex.length).toBe(3309 * 2);
    expect(verifyHybrid("hello", sig, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);
    expect(verifyHybrid("hellp", sig, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(false);
    const flipped = sig.pqcSignatureHex.slice(0, 10) + (sig.pqcSignatureHex[10] === "0" ? "1" : "0") + sig.pqcSignatureHex.slice(11);
    expect(verifyHybrid("hello", sig && { ...sig, pqcSignatureHex: flipped }, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(false);
    // Legacy envelope carrying a public-hash transcript tag is rejected.
    const legacy = { suiteId: sig.suiteId, classicalSigBase64: sig.classicalSigBase64, pqcTranscriptTagHex: "ab".repeat(32), pqcPublicKeyHex: kp.pqcPublicKeyHex } as never;
    expect(verifyHybrid("hello", legacy, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(false);
    // Legacy keypair whose pqc fields are hash commitments cannot sign.
    expect(() => signHybrid("x", { ...kp, pqcSecretSeedHex: "cd".repeat(48) })).toThrow();
    const other = generateHybridSigningKeyPair();
    expect(verifyHybrid("hello", sig, other.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(false);
  });

  it("rejects address impersonation: arbitrary --distributed-id without ceremony evidence fails closed", async () => {
    const victim = ceremony("victim");
    const canonical = victim.ceremony.distributedId;
    expect(() => new DnisSiteDaemon({ label: "attacker", distributedId: canonical })).toThrow(CeremonyIdentityError);

    // Self-signed "delegation" by the attacker's own daemon key is rejected by verifiers.
    const attacker = createSiteDaemonIdentity("attacker");
    const forged = {
      kind: "ceremony-delegation" as const,
      canonicalAddress: canonical,
      ceremonyClassicalPublicKeyPem: attacker.signingKeys.classicalPublicKeyPem,
      ceremonyPqcPublicKeyHex: attacker.signingKeys.pqcPublicKeyHex,
      signature: signHybrid("whatever", attacker.signingKeys)
    };
    expect(() => new DnisSiteDaemon({ label: "attacker", distributedId: canonical, identity: attacker, ceremonyDelegation: forged })).toThrow(CeremonyIdentityError);

    // A real ceremony keypair WITHOUT evidence cannot claim the ceremony address either.
    expect(() => new DnisSiteDaemon({ distributedId: canonical, ceremonyKeyPair: victim.containerKeyPair })).toThrow(CeremonyIdentityError);
    // Evidence from a different ceremony does not authorize.
    const otherCer = ceremony("victim");
    expect(
      () => new DnisSiteDaemon({ distributedId: canonical, ceremonyKeyPair: victim.containerKeyPair, ceremonyEvidence: otherCer.ceremony, ceremonyKdfCost: 64 })
    ).toThrow(CeremonyIdentityError);

    // Real ceremony keypair + matching evidence works.
    const ok = new DnisSiteDaemon({ distributedId: canonical, ceremonyKeyPair: victim.containerKeyPair, ceremonyEvidence: victim.ceremony, ceremonyKdfCost: 64 });
    expect(ok.localAddress).toBe(canonical);
    expect(verifySignedPeerLeaseRecord(ok.buildSignedLeaseRecord())).toBe(true);

    // Real delegation to attacker's daemon key works; tampered evidence fails.
    const del = createCeremonyDelegation({
      ceremony: victim.ceremony,
      ceremonyKeyPair: victim.containerKeyPair,
      daemonClassicalPublicKeyPem: attacker.signingKeys.classicalPublicKeyPem,
      daemonPqcPublicKeyHex: attacker.signingKeys.pqcPublicKeyHex,
      kdfCost: 64
    });
    const delegated = new DnisSiteDaemon({ distributedId: canonical, identity: attacker, ceremonyDelegation: del });
    const lease = delegated.buildSignedLeaseRecord();
    expect(lease.nodeInfo.identitySource).toBe("ceremony-delegation");
    expect(verifySignedPeerLeaseRecord(lease)).toBe(true);
    const tampered = structuredClone(lease);
    tampered.nodeInfo.identityBinding!.ceremonyEvidence!.powNonce += 1;
    expect(verifyLeaseIdentityBinding(tampered.nodeInfo)).toBe(false);
    const noEvidence = structuredClone(lease);
    delete noEvidence.nodeInfo.identityBinding!.ceremonyEvidence;
    expect(verifyLeaseIdentityBinding(noEvidence.nodeInfo)).toBe(false);
    // Lease signed by attacker claiming victim address with the binding stripped is rejected.
    const stripped = structuredClone(lease);
    delete stripped.nodeInfo.identityBinding;
    expect(verifyLeaseIdentityBinding(stripped.nodeInfo)).toBe(false);
  });

  it("SSRF policy blocks loopback / private / link-local / metadata / non-http endpoints by default", () => {
    const strict = { allowLoopback: false, allowLan: false };
    for (const ep of [
      "http://127.0.0.1:17778",
      "127.0.0.1:17778",
      "http://localhost:17778",
      "http://[::1]:17778",
      "http://10.0.0.5:80",
      "http://192.168.1.10:17778",
      "http://172.16.0.1:17778",
      "http://169.254.169.254:80",
      "http://[fe80::1]:17778",
      "http://0.0.0.0:80",
      "http://[::ffff:127.0.0.1]:80",
      "ftp://example.com:21",
      "file://127.0.0.1:1"
    ]) {
      expect(normalizePeerEndpoint(ep, strict), ep).toBe("");
    }
    expect(normalizePeerEndpoint("http://127.0.0.1:17778", { allowLoopback: true })).toBe("http://127.0.0.1:17778");
    expect(normalizePeerEndpoint("http://192.168.1.10:17778", { allowLan: true })).toBe("http://192.168.1.10:17778");
    expect(normalizePeerEndpoint("http://169.254.169.254:80", { allowLoopback: true, allowLan: true })).toBe("");
    expect(normalizePeerEndpoint("https://peer.example.org:8443", strict)).toBe("https://peer.example.org:8443");
    expect(normalizePeerEndpoint("http://8.8.8.8:17778", strict)).toBe("http://8.8.8.8:17778");
    expect(classifyIpLiteral("169.254.169.254")).toBe("blocked");
    expect(classifyIpLiteral("8.8.8.8")).toBe("public");
  });

  it("leases without zkLiveness are rejected; identity/small-order Ed25519 keys are rejected", async () => {
    const a = await node({ label: "zreq" });
    const lease = a.buildSignedLeaseRecord();
    expect(verifySignedPeerLeaseRecord(lease)).toBe(true);
    const missing = structuredClone(lease);
    delete missing.nodeInfo.zkLiveness;
    expect(verifySignedPeerLeaseRecord(missing)).toBe(false);

    const rawKey = (fill: number, last?: number) => {
      const raw = Buffer.alloc(32, fill);
      if (last !== undefined) raw[31] = last;
      // SPKI prefix for Ed25519
      const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
      return `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----\n`;
    };
    expect(isStrongEd25519PublicKey(rawKey(0, 0x00))).toBe(false); // identity? y=0 -> small order
    expect(isStrongEd25519PublicKey(rawKey(0, 0x80))).toBe(false);
    expect(isStrongEd25519PublicKey(rawKey(0xff, 0x7f))).toBe(false); // y = p-1 => order 2
    const good = generateHybridSigningKeyPair();
    expect(isStrongEd25519PublicKey(good.classicalPublicKeyPem)).toBe(true);
  });

  it("gossip merge enforces monotonic issuedAt so replay cannot roll back zkDiscoverable=false", async () => {
    const a = await node({ label: "rolla" });
    const b = await node({ label: "rollb", peers: [a.peerEndpointUrl] });
    const key = a.localAddress.toLowerCase();
    const oldDiscoverable = structuredClone(a.buildSignedLeaseRecord());
    expect(oldDiscoverable.nodeInfo.zkDiscoverable).toBe(true);
    await new Promise((r) => setTimeout(r, 5));
    a.setZkDiscoverable(false);
    await b.syncPeers();
    // b reached a directly; hidden a requires invite, so push newer lease via direct sync may not update.
    const map = (b as unknown as KP).knownPeersByAddress;
    const newer = structuredClone(a.buildSignedLeaseRecord());
    expect(newer.nodeInfo.zkDiscoverable).toBe(false);
    // Install the newer (opt-out) lease as current state.
    map.set(key, { endpoint: a.peerEndpointUrl, record: newer as never, lastSyncedAt: Date.now() });
    // Replay the older discoverable lease through merge.
    (b as unknown as { mergePeerDirectory(e: string, d: unknown): number }).mergePeerDirectory(a.peerEndpointUrl, {
      self: oldDiscoverable,
      knownPeers: [{ endpoint: a.peerEndpointUrl, record: oldDiscoverable }]
    });
    expect(map.get(key)!.record.nodeInfo.zkDiscoverable).toBe(false);
    expect(map.get(key)!.record.nodeInfo.issuedAt).toBe(newer.nodeInfo.issuedAt);
  });

  it("zk-discoverability.json persists across restart and hidden nodes do not serve leases publicly", async () => {
    const dir = tmp("dnis-persist-");
    const first = new DnisSiteDaemon({ label: "persist", stateDir: dir, gatewayPort: 0, peerPort: 0, peerBind: "127.0.0.1", gossipIntervalMs: 0 });
    await first.start();
    first.setZkDiscoverable(false);
    await first.stop();
    expect(JSON.parse(readFileSync(join(dir, "zk-discoverability.json"), "utf8"))).toEqual({ approved: false });
    const second = await node({ label: "persist", stateDir: dir });
    expect(second.isZkDiscoverable).toBe(false);

    const pub = await call(`${second.peerEndpointUrl}/dnis-peer/lease`);
    expect(pub.statusCode).toBe(403);
    expect(pub.body).not.toContain("nodeInfo");
    const g = await call(`${second.peerEndpointUrl}/dnis-peer/gossip`, { method: "POST", body: JSON.stringify({ self: null, knownPeers: [] }) });
    expect(JSON.parse(g.body).self).toBeNull();
    const p = await call(`${second.peerEndpointUrl}/dnis-peer/ping`, { method: "POST", body: JSON.stringify({ nonce: "abc" }) });
    expect(p.statusCode).toBe(403);

    const card = second.buildSignedPeerCard();
    const parsed = parsePeerCardUri(card)!;
    expect(parsed.invite).toBeTruthy();
    const invited = await call(`${second.peerEndpointUrl}/dnis-peer/lease?invite=${encodeURIComponent(parsed.invite!)}`);
    expect(invited.statusCode).toBe(200);
    expect(JSON.parse(invited.body).self.nodeInfo.distributedId).toBe(second.localAddress);

    // Invited peer learns the hidden node through the signed invite card.
    const guest = await node({ label: "guest", peers: [card] });
    expect(guest.getKnownPeers()).toContain(second.localAddress);
  });

  it("registration tokens carry expiresAt + ping-nonce binding; gateway control endpoints reject foreign Host/Origin", async () => {
    const a = await node({ label: "toka" });
    const ping = JSON.parse((await call(`${a.peerEndpointUrl}/dnis-peer/ping`, { method: "POST", body: JSON.stringify({ nonce: "n-123" }) })).body);
    expect(ping.registrationToken.pingNonce).toBe("n-123");
    expect(ping.registrationToken.expiresAt - ping.registrationToken.issuedAt).toBe(5 * 60_000);
    const rec = ping.record;
    expect(a.verifyPeerRegistrationToken(ping.registrationToken, rec, a.localAddress, "n-123")).toBe(true);
    expect(a.verifyPeerRegistrationToken(ping.registrationToken, rec, a.localAddress, "other")).toBe(false);
    expect(a.verifyPeerRegistrationToken(ping.registrationToken, rec, a.localAddress, "n-123", Date.now() + 6 * 60_000)).toBe(false);
    const noNonce = await call(`${a.peerEndpointUrl}/dnis-peer/ping`, { method: "POST", body: JSON.stringify({}) });
    expect(noNonce.statusCode).toBe(400);

    const port = a.gatewayPort;
    expect((await call(`${a.gatewayBaseUrl}/api/discoverability`)).statusCode).toBe(200);
    const rebind = await call(`${a.gatewayBaseUrl}/api/discoverability`, { headers: { host: `evil.example:${port}` } });
    expect(rebind.statusCode).toBe(403);
    const cross = await call(`${a.gatewayBaseUrl}/api/discoverability`, {
      method: "POST",
      headers: { origin: "http://evil.example", "content-type": "application/json" },
      body: JSON.stringify({ approved: false })
    });
    expect(cross.statusCode).toBe(403);
    expect(a.isZkDiscoverable).toBe(true);
    const sfs = await call(`${a.gatewayBaseUrl}/health`, { headers: { "sec-fetch-site": "cross-site" } });
    expect(sfs.statusCode).toBe(403);
  });

  it("signed invite cards are verified on ingest; tampered cards are rejected", async () => {
    const a = await node({ label: "carda" });
    const card = a.buildSignedPeerCard();
    expect(parsePeerCardUri(card)?.address).toBe(a.localAddress);
    const json = JSON.parse(Buffer.from(card.slice("dnis-peer://".length), "base64url").toString("utf8"));
    json.endpoint = "http://8.8.8.8:17778";
    const tampered = `dnis-peer://${Buffer.from(JSON.stringify(json)).toString("base64url")}`;
    expect(parsePeerCardUri(tampered)).toBeNull();
    const b = await node({ label: "cardb" });
    expect(b.addPeer(tampered)).toBe(false);
    expect(b.addPeer(card)).toBe(true);
  });

  it("remote /dnis-irc/<id>/ routes through the peer garlic irc slot; local IRC matches standalone elysium-irc:// ID", async () => {
    const hits: string[] = [];
    const irc: Server = createServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ irc: true, url: req.url }));
    });
    await new Promise<void>((r) => irc.listen(0, "127.0.0.1", () => r()));
    cleanups.push(() => new Promise<void>((r) => irc.close(() => r())));
    const ircPort = (irc.address() as { port: number }).port;

    const a = await node({ label: "irca" });
    const ircId = "chathost.abcdefghij1234".replace(/[^1-9A-HJ-NP-Za-km-z]/g, "a");
    void ircId;
    const standalone = `chatroom.${a.localAddress.split(".")[1]}`;
    const reg = await call(`${a.gatewayBaseUrl}/api/register-service`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ service: "irc", endpoint: `http://127.0.0.1:${ircPort}`, hostAddress: `elysium-irc://${standalone}` })
    });
    expect(JSON.parse(reg.body).ok).toBe(true);
    expect(a.buildSignedLeaseRecord().nodeInfo.ircNetworkId).toBe(standalone);

    const local1 = await call(`${a.gatewayBaseUrl}/dnis-irc/${a.localAddress}/rooms`);
    expect(local1.statusCode).toBe(200);
    const local2 = await call(`${a.gatewayBaseUrl}/dnis-irc/${encodeURIComponent(`elysium-irc://${standalone}`)}/rooms`);
    expect(local2.statusCode).toBe(200);
    expect(JSON.parse(local2.body).irc).toBe(true);

    const b = await node({ label: "ircb", peers: [a.peerEndpointUrl] });
    await b.syncPeers();
    const remote = await call(`${b.gatewayBaseUrl}/dnis-irc/${a.localAddress}/rooms?x=1`);
    expect(remote.statusCode).toBe(200);
    expect(remote.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(JSON.parse(remote.body).url).toBe("/rooms?x=1");
    const remoteStandalone = await call(`${b.gatewayBaseUrl}/dnis-irc/${standalone}/lobby`);
    expect(remoteStandalone.statusCode).toBe(200);
    expect(JSON.parse(remoteStandalone.body).url).toBe("/lobby");
    expect(hits.length).toBeGreaterThanOrEqual(4);
  });
});
