import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DnisSiteDaemon,
  createSiteDaemonIdentity,
  decryptGarlicEnvelope,
  encryptGarlicEnvelope,
  parseServeCliArgs,
  verifySignedGarlicResponse,
  verifySiteIdentityBinding,
  type GarlicEncryptedEnvelope,
  type GarlicHttpRequestClove,
  type SignedGarlicHttpResponseClove
} from "../src/transport/site-daemon.js";
import { signHybrid, domainHash, sha3_256 } from "../src/crypto/primitives.js";

interface SimpleHttpResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function httpCall(
  url: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<SimpleHttpResponse> {
  return new Promise((resolvePromise, reject) => {
    const u = new URL(url);
    const bodyBuf = options.body !== undefined ? Buffer.from(options.body, "utf8") : undefined;
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (bodyBuf) headers["content-length"] = String(bodyBuf.length);
    const req = httpRequest(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method: options.method ?? "GET",
        headers
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8")
          });
        });
      }
    );
    req.on("error", reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

describe("DNIS Site-Serving & Garlic/Gossip Peer-Transport Daemon", () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it("Test 1a (Self-served starter site): auto-seeds interactive HTML/CSS/form and mutates state via POST /submit", async () => {
    const dir = mkdtempSync(join(tmpdir(), "dnis-self-starter-"));
    const siteDir = join(dir, "www");
    const daemon = new DnisSiteDaemon({
      label: "starter",
      siteDir,
      stateDir: dir,
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(async () => {
      await daemon.stop();
      rmSync(dir, { recursive: true, force: true });
    });

    const info = await daemon.start();
    expect(existsSync(join(siteDir, "index.html"))).toBe(true);
    expect(existsSync(join(siteDir, "style.css"))).toBe(true);

    // Health endpoint
    const health = await httpCall(`${daemon.gatewayBaseUrl}/health`);
    expect(health.statusCode).toBe(200);
    const healthJson = JSON.parse(health.body);
    expect(healthJson.ok).toBe(true);
    expect(healthJson.localAddress).toBe(info.localAddress);
    expect(healthJson.gatewayPort).toBe(info.gatewayPort);
    expect(healthJson.peerPort).toBe(info.peerPort);
    expect(healthJson.hostedSites).toContain(info.localAddress);

    // Initial GET
    const get1 = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/`);
    expect(get1.statusCode).toBe(200);
    expect(get1.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(get1.headers["x-elysium-dnis-mode"]).toBe("self-served");
    expect(get1.body).toContain("Live POST Guestbook");
    expect(get1.body).toContain("Ping DNIS Site");

    // Static CSS asset
    const css = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/style.css`);
    expect(css.statusCode).toBe(200);
    expect(String(css.headers["content-type"])).toContain("text/css");
    expect(css.body).toContain(".card");

    // Stateful POST /submit
    const post = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/submit`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "author=Alice&message=Hello+Self+Served+DNIS"
    });
    expect(post.statusCode).toBe(303);
    expect(post.headers["location"]).toBe(`/dnis/${info.localAddress}/`);
    expect(post.headers["x-elysium-dnis-verified"]).toBe("true");

    // Subsequent GET shows updated state
    const get2 = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/`);
    expect(get2.statusCode).toBe(200);
    expect(get2.body).toContain("Alice");
    expect(get2.body).toContain("Hello Self Served DNIS");

    // Path traversal blocked
    const trav = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/../../etc/passwd`);
    expect(trav.statusCode).toBe(404);
  });

  it("Test 1b (Self-served upstream container): proxies HTML, CSS, query strings, and stateful POST /submit", async () => {
    const items: string[] = [];
    const upstream: Server = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      if (u.pathname === "/app.css") {
        res.writeHead(200, { "content-type": "text/css; charset=utf-8" });
        res.end("body { color: #0f0; }");
        return;
      }
      if (u.pathname === "/submit" && req.method === "POST") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
          items.push(form.get("note") ?? "");
          res.writeHead(303, { location: "/?saved=1" });
          res.end("Saved");
        });
        return;
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(
        `<html><body><h1>Upstream App</h1><p>saved=${u.searchParams.get("saved") ?? "0"}</p><ul>${items.map((x) => `<li>${x}</li>`).join("")}</ul></body></html>`
      );
    });

    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    const upstreamPort = (upstream.address() as AddressInfo).port;

    const daemon = new DnisSiteDaemon({
      label: "upstreamapp",
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(async () => {
      await daemon.stop();
      await new Promise<void>((r) => upstream.close(() => r()));
    });

    const info = await daemon.start();

    const post = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/submit`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "note=Upstream-State-Persisted"
    });
    expect(post.statusCode).toBe(303);
    expect(post.headers["location"]).toBe(`/dnis/${info.localAddress}/?saved=1`);

    const getAfter = await httpCall(`${daemon.gatewayBaseUrl}/dnis/${info.localAddress}/?saved=1`);
    expect(getAfter.statusCode).toBe(200);
    expect(getAfter.body).toContain("saved=1");
    expect(getAfter.body).toContain("Upstream-State-Persisted");
  });

  it("Test 2 (Device-to-device two-node garlic/gossip): Daemon B fetches Daemon A's site, assets, and submits POST form", async () => {
    const dirA = mkdtempSync(join(tmpdir(), "dnis-node-a-"));
    const dirB = mkdtempSync(join(tmpdir(), "dnis-node-b-"));

    const daemonA = new DnisSiteDaemon({
      label: "nodealpha",
      siteDir: join(dirA, "www"),
      stateDir: dirA,
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(async () => {
      await daemonA.stop();
      rmSync(dirA, { recursive: true, force: true });
    });

    const infoA = await daemonA.start();

    // Daemon B has NO local copy of Daemon A's site — only peers with Daemon A
    const daemonB = new DnisSiteDaemon({
      label: "nodebeta",
      siteDir: join(dirB, "www"),
      stateDir: dirB,
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      peers: [daemonA.peerEndpointUrl],
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(async () => {
      await daemonB.stop();
      rmSync(dirB, { recursive: true, force: true });
    });

    await daemonB.start();

    // Daemon B discovered Daemon A via signed garlic/gossip lease exchange
    const healthB = await httpCall(`${daemonB.gatewayBaseUrl}/health`);
    const healthBJson = JSON.parse(healthB.body);
    expect(healthBJson.knownPeers).toContain(infoA.localAddress);
    expect(healthBJson.hostedSites).not.toContain(infoA.localAddress);

    // Fetch Daemon A's HTML through Daemon B's local browser gateway
    const remoteGet1 = await httpCall(`${daemonB.gatewayBaseUrl}/dnis/${infoA.localAddress}/`);
    expect(remoteGet1.statusCode).toBe(200);
    expect(remoteGet1.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(remoteGet1.headers["x-elysium-dnis-mode"]).toBe("garlic-peer");
    expect(remoteGet1.body).toContain(`dnis://${infoA.localAddress}`);
    expect(remoteGet1.body).toContain("Ping DNIS Site");

    // Fetch Daemon A's CSS asset through Daemon B
    const remoteCss = await httpCall(`${daemonB.gatewayBaseUrl}/dnis/${infoA.localAddress}/style.css`);
    expect(remoteCss.statusCode).toBe(200);
    expect(remoteCss.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(remoteCss.headers["x-elysium-dnis-mode"]).toBe("garlic-peer");
    expect(String(remoteCss.headers["content-type"])).toContain("text/css");

    // Submit POST form through Daemon B -> reaches Daemon A over encrypted garlic clove
    const remotePost = await httpCall(`${daemonB.gatewayBaseUrl}/dnis/${infoA.localAddress}/submit`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "author=Bob&message=Cross-Device-Garlic-Form-Works"
    });
    expect(remotePost.statusCode).toBe(303);
    expect(remotePost.headers["location"]).toBe(`/dnis/${infoA.localAddress}/`);
    expect(remotePost.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(remotePost.headers["x-elysium-dnis-mode"]).toBe("garlic-peer");

    // Subsequent GET through Daemon B returns the updated HTML with verified signature
    const remoteGet2 = await httpCall(`${daemonB.gatewayBaseUrl}/dnis/${infoA.localAddress}/`);
    expect(remoteGet2.statusCode).toBe(200);
    expect(remoteGet2.headers["x-elysium-dnis-verified"]).toBe("true");
    expect(remoteGet2.headers["x-elysium-dnis-mode"]).toBe("garlic-peer");
    expect(remoteGet2.body).toContain("Bob");
    expect(remoteGet2.body).toContain("Cross-Device-Garlic-Form-Works");
  });

  it("Test 3 (Fail-closed tamper check): rejects forged/tampered peer responses with invalid DNIS signature", async () => {
    const victimIdentity = createSiteDaemonIdentity("victim");
    const attackerIdentity = createSiteDaemonIdentity("attacker");

    // Start a real daemon for victim just to produce a valid signed lease record, then put a tampering MITM peer server in front
    const victimDaemon = new DnisSiteDaemon({
      label: "victim",
      identity: victimIdentity,
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(() => victimDaemon.stop());
    const validLeaseDir = victimDaemon.buildLeaseDirectory();

    let tamperMode: "bad-sig" | "wrong-key" = "bad-sig";

    const roguePeer: Server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        if (req.url === "/dnis-peer/gossip" || req.url === "/dnis-peer/lease") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(validLeaseDir));
          return;
        }
        if (req.url === "/dnis-peer/garlic") {
          const env = JSON.parse(Buffer.concat(chunks).toString("utf8")) as GarlicEncryptedEnvelope;
          const reqClove = decryptGarlicEnvelope<GarlicHttpRequestClove>(
            env,
            victimIdentity.garlicHop.x25519PrivateKeyPem,
            victimIdentity.garlicHop.mlKem768PublicKeyHex,
            "dnis-http-request"
          );

          const fakeBody = Buffer.from("<h1>TAMPERED EVIL HTML</h1>", "utf8");
          const headers = { "content-type": "text/html; charset=utf-8" };
          const signingId = tamperMode === "wrong-key" ? attackerIdentity : victimIdentity;
          const unsigned: Omit<SignedGarlicHttpResponseClove, "signature"> = {
            requestId: reqClove.requestId,
            distributedId: victimIdentity.distributedId,
            method: reqClove.method,
            path: reqClove.path,
            statusCode: 200,
            headers,
            bodyBase64: fakeBody.toString("base64"),
            timestamp: Date.now(),
            classicalPublicKeyPem: signingId.signingKeys.classicalPublicKeyPem,
            pqcPublicKeyHex: signingId.signingKeys.pqcPublicKeyHex
          };

          const headersHash = sha3_256("content-type:text/html; charset=utf-8");
          const bodyHash = sha3_256(fakeBody);
          const transcript = domainHash(
            "ElysiumX2/DNIS/GarlicHttpResponse/v1",
            unsigned.requestId,
            unsigned.distributedId,
            unsigned.method.toUpperCase(),
            unsigned.path,
            String(unsigned.statusCode),
            headersHash,
            bodyHash,
            String(unsigned.timestamp)
          );
          const sig = signHybrid(transcript, signingId.signingKeys);
          if (tamperMode === "bad-sig") {
            // Corrupt the classical Ed25519 signature bytes
            const sigBytes = Buffer.from(sig.classicalSigBase64, "base64");
            sigBytes[0] = (sigBytes[0]! ^ 0xff) & 0xff;
            sig.classicalSigBase64 = sigBytes.toString("base64");
          }

          const forgedResponse: SignedGarlicHttpResponseClove = {
            ...unsigned,
            signature: sig
          };

          const encrypted = encryptGarlicEnvelope(
            forgedResponse,
            reqClove.replyPublicKeyPem,
            reqClove.replyMlKemPublicKeyHex,
            victimIdentity.garlicHop.hopId,
            `dnis-http-response:${reqClove.requestId}`
          );
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(encrypted));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((r) => roguePeer.listen(0, "127.0.0.1", () => r()));
    const roguePort = (roguePeer.address() as AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => roguePeer.close(() => r())));

    const clientDaemon = new DnisSiteDaemon({
      label: "verifier",
      gatewayPort: 0,
      peerPort: 0,
      peerBind: "127.0.0.1",
      peers: [`http://127.0.0.1:${roguePort}`],
      gossipIntervalMs: 0,
      autoSeedStarter: true
    });
    cleanups.push(() => clientDaemon.stop());
    await clientDaemon.start();

    // Case A: corrupted signature
    tamperMode = "bad-sig";
    const resBadSig = await httpCall(`${clientDaemon.gatewayBaseUrl}/dnis/${victimIdentity.distributedId}/`);
    expect(resBadSig.statusCode).toBe(502);
    expect(resBadSig.headers["x-elysium-dnis-verified"]).toBe("false");
    expect(resBadSig.body).toContain("fail-closed");
    expect(resBadSig.body).not.toContain("TAMPERED EVIL HTML");

    // Case B: valid signature from attacker's key claiming victim's DNIS address
    tamperMode = "wrong-key";
    const resWrongKey = await httpCall(`${clientDaemon.gatewayBaseUrl}/dnis/${victimIdentity.distributedId}/`);
    expect(resWrongKey.statusCode).toBe(502);
    expect(resWrongKey.headers["x-elysium-dnis-verified"]).toBe("false");
    expect(resWrongKey.body).not.toContain("TAMPERED EVIL HTML");

    // Direct cryptographic identity binding check
    expect(
      verifySiteIdentityBinding(
        victimIdentity.distributedId,
        victimIdentity.signingKeys.classicalPublicKeyPem,
        victimIdentity.signingKeys.pqcPublicKeyHex
      )
    ).toBe(true);
    expect(
      verifySiteIdentityBinding(
        victimIdentity.distributedId,
        attackerIdentity.signingKeys.classicalPublicKeyPem,
        attackerIdentity.signingKeys.pqcPublicKeyHex
      )
    ).toBe(false);
    expect(
      verifySignedGarlicResponse(
        {
          requestId: "req1",
          distributedId: victimIdentity.distributedId,
          method: "GET",
          path: "/",
          statusCode: 200,
          headers: {},
          bodyBase64: "",
          timestamp: Date.now(),
          classicalPublicKeyPem: attackerIdentity.signingKeys.classicalPublicKeyPem,
          pqcPublicKeyHex: attackerIdentity.signingKeys.pqcPublicKeyHex,
          signature: signHybrid("fake", attackerIdentity.signingKeys)
        },
        victimIdentity.distributedId,
        "req1",
        "GET",
        "/"
      )
    ).toBe(false);
  });

  it("Test 4 (CLI arg parser): parses --label, --site-dir, --gateway-port, --peer-port, --peer, and --upstream", () => {
    const parsed = parseServeCliArgs([
      "--label",
      "myblog",
      "--site-dir",
      "/tmp/myblog-www",
      "--upstream",
      "http://127.0.0.1:8088",
      "--gateway-port",
      "18888",
      "--peer-port",
      "18889",
      "--peer-bind",
      "127.0.0.1",
      "--peer",
      "http://127.0.0.1:17778",
      "--peer",
      "http://127.0.0.1:19998"
    ]);
    expect(parsed.label).toBe("myblog");
    expect(parsed.siteDir).toBe("/tmp/myblog-www");
    expect(parsed.upstreamUrl).toBe("http://127.0.0.1:8088");
    expect(parsed.gatewayPort).toBe(18888);
    expect(parsed.peerPort).toBe(18889);
    expect(parsed.peerBind).toBe("127.0.0.1");
    expect(parsed.peers).toEqual(["http://127.0.0.1:17778", "http://127.0.0.1:19998"]);
  });
});
