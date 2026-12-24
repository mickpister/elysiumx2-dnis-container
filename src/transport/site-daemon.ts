import {
  createCipheriv,
  createDecipheriv,
  diffieHellman,
  generateKeyPairSync,
  randomBytes
} from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync
} from "node:fs";
import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse
} from "node:http";
import type { AddressInfo } from "node:net";
import { homedir } from "node:os";
import { extname, join, normalize, resolve } from "node:path";
import {
  domainHash,
  generateHybridSigningKeyPair,
  hkdfSha3_256,
  sha3_256,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair
} from "../crypto/primitives.js";
import { derive14CharBase58NodeId } from "../crypto/identity-ceremony.js";
import {
  buildEncryptedLeaseSet,
  createGarlicHopIdentity,
  padToFixedRecord,
  unpadFixedRecord,
  type GarlicHopIdentity
} from "./garlic.js";

export const DEFAULT_GATEWAY_PORT = 17777;
export const DEFAULT_PEER_PORT = 17778;
export const MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024; // 16 MiB
export const MAX_GARLIC_FRAME_BYTES = 20 * 1024 * 1024; // 20 MiB

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "x-forwarded-for",
  "x-real-ip",
  "forwarded"
]);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".pdf": "application/pdf",
  ".wasm": "application/wasm"
};

export interface SiteDaemonIdentity {
  label: string;
  nodeId: string;
  distributedId: string;
  signingKeys: HybridSigningKeyPair;
  garlicHop: GarlicHopIdentity;
}

export interface LocalHostedSite {
  distributedId: string;
  label: string;
  siteDir?: string;
  upstreamUrl?: string;
  identity: SiteDaemonIdentity;
}

export interface PeerPublicNodeInfo {
  distributedId: string;
  label: string;
  nodeId: string;
  classicalPublicKeyPem: string;
  pqcPublicKeyHex: string;
  garlicHop: {
    hopId: string;
    x25519PublicKeyPem: string;
    mlKem768PublicKeyHex: string;
  };
  leaseSetHashHex: string;
  leaseCount: number;
  hostedAddresses: string[];
  issuedAt: number;
  expiresAt: number;
}

export interface SignedPeerLeaseRecord {
  nodeInfo: PeerPublicNodeInfo;
  signature: HybridSignatureEnvelope;
}

export interface PeerLeaseDirectory {
  self: SignedPeerLeaseRecord;
  knownPeers: Array<{
    endpoint: string;
    record: SignedPeerLeaseRecord;
  }>;
}

export interface GarlicEncryptedEnvelope {
  ephemeralPublicKeyPem: string;
  hopId: string;
  nonceHex: string;
  authTagHex: string;
  paddedCiphertextBase64: string;
}

export interface GarlicHttpRequestClove {
  requestId: string;
  targetAddress: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  bodyBase64: string;
  replyPublicKeyPem: string;
  replyMlKemPublicKeyHex: string;
  timestamp: number;
}

export interface SignedGarlicHttpResponseClove {
  requestId: string;
  distributedId: string;
  method: string;
  path: string;
  statusCode: number;
  headers: Record<string, string>;
  bodyBase64: string;
  timestamp: number;
  classicalPublicKeyPem: string;
  pqcPublicKeyHex: string;
  signature: HybridSignatureEnvelope;
}

export interface DnisSiteDaemonOptions {
  label?: string;
  /** Optional explicit distributedId alias (e.g. from wizard onboarding). */
  distributedId?: string;
  /** Directory containing site files (auto-seeded if empty/missing index.html). */
  siteDir?: string;
  /** Optional local upstream HTTP server (e.g. http://127.0.0.1:8080). */
  upstreamUrl?: string;
  /** Directory for persistent site identity keys. If omitted, identity is ephemeral in memory. */
  stateDir?: string;
  /** Local browser gateway port on 127.0.0.1 (default 17777; 0 for ephemeral). */
  gatewayPort?: number;
  /** Peer garlic/gossip listener bind address (default 0.0.0.0). */
  peerBind?: string;
  /** Peer garlic/gossip listener port (default 17778; 0 for ephemeral). */
  peerPort?: number;
  /** Initial bootstrap peer transport endpoints (e.g. http://127.0.0.1:17778). */
  peers?: string[];
  /** Optional pre-generated identity. */
  identity?: SiteDaemonIdentity;
  /** Periodic gossip sync interval in ms (default 15000; 0 disables timer). */
  gossipIntervalMs?: number;
  /** Peer request timeout in ms (default 10000). */
  peerTimeoutMs?: number;
  /** Whether to auto-seed starter index.html if siteDir has none (default true). */
  autoSeedStarter?: boolean;
}

export interface GuestbookEntry {
  id: string;
  author: string;
  message: string;
  createdAt: string;
}

export function sanitizeSiteLabel(label: string): string {
  const cleaned = label.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.length > 0 ? cleaned.slice(0, 32) : "dnis-site";
}

/**
 * Cryptographically derive the deterministic 14-character Base58 DNIS Node ID
 * from the node's Ed25519 + ML-DSA-65 hybrid signing public keys.
 */
export function deriveSiteNodeId(classicalPublicKeyPem: string, pqcPublicKeyHex: string): string {
  const fp = domainHash("ElysiumX2/DNIS/SiteIdentity/v1", classicalPublicKeyPem, pqcPublicKeyHex);
  return derive14CharBase58NodeId(fp);
}

/**
 * Verify that a DNIS address (`label.<14charBase58>`) is cryptographically bound
 * to the supplied hybrid signing public keys.
 */
export function verifySiteIdentityBinding(
  distributedId: string,
  classicalPublicKeyPem: string,
  pqcPublicKeyHex: string
): boolean {
  const parsed = parseDnisAddress(distributedId);
  if (!parsed) return false;
  const expectedNodeId = deriveSiteNodeId(classicalPublicKeyPem, pqcPublicKeyHex);
  return parsed.nodeId === expectedNodeId;
}

export function parseDnisAddress(raw: string): { label: string; nodeId: string; canonical: string } | null {
  const cleaned = raw.trim().replace(/^dnis:\/\//i, "").split("/")[0]?.split("?")[0]?.split("#")[0] ?? "";
  const dot = cleaned.lastIndexOf(".");
  if (dot <= 0 || dot >= cleaned.length - 1) return null;
  const label = cleaned.slice(0, dot).toLowerCase();
  const nodeId = cleaned.slice(dot + 1);
  if (!/^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$/.test(label)) return null;
  if (!/^[1-9A-HJ-NP-Za-km-z]{14}$/.test(nodeId)) return null;
  return { label, nodeId, canonical: `${label}.${nodeId}` };
}

export function createSiteDaemonIdentity(label = "dnis-site"): SiteDaemonIdentity {
  const cleanLabel = sanitizeSiteLabel(label);
  const signingKeys = generateHybridSigningKeyPair("0x0001-ed25519-mldsa65");
  const nodeId = deriveSiteNodeId(signingKeys.classicalPublicKeyPem, signingKeys.pqcPublicKeyHex);
  const distributedId = `${cleanLabel}.${nodeId}`;
  const garlicHop = createGarlicHopIdentity(`site-hop-${nodeId}`);
  return {
    label: cleanLabel,
    nodeId,
    distributedId,
    signingKeys,
    garlicHop
  };
}

function loadOrCreateIdentity(label: string, stateDir?: string): SiteDaemonIdentity {
  if (!stateDir) {
    return createSiteDaemonIdentity(label);
  }
  mkdirSync(stateDir, { recursive: true });
  const idFile = join(stateDir, "site-identity.json");
  if (existsSync(idFile)) {
    try {
      const parsed = JSON.parse(readFileSync(idFile, "utf8")) as SiteDaemonIdentity;
      if (
        parsed?.signingKeys?.classicalPublicKeyPem &&
        parsed?.signingKeys?.classicalPrivateKeyPem &&
        parsed?.signingKeys?.pqcPublicKeyHex &&
        parsed?.garlicHop?.x25519PrivateKeyPem
      ) {
        const cleanLabel = sanitizeSiteLabel(label || parsed.label);
        const nodeId = deriveSiteNodeId(
          parsed.signingKeys.classicalPublicKeyPem,
          parsed.signingKeys.pqcPublicKeyHex
        );
        return {
          ...parsed,
          label: cleanLabel,
          nodeId,
          distributedId: `${cleanLabel}.${nodeId}`
        };
      }
    } catch {
      // Fall through and regenerate if corrupt
    }
  }
  const identity = createSiteDaemonIdentity(label);
  writeFileSync(idFile, JSON.stringify(identity, null, 2), { mode: 0o600 });
  return identity;
}

function canonicalLeaseTranscript(nodeInfo: PeerPublicNodeInfo): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/PeerLease/v1",
    nodeInfo.distributedId,
    nodeInfo.label,
    nodeInfo.nodeId,
    nodeInfo.classicalPublicKeyPem,
    nodeInfo.pqcPublicKeyHex,
    nodeInfo.garlicHop.hopId,
    nodeInfo.garlicHop.x25519PublicKeyPem,
    nodeInfo.garlicHop.mlKem768PublicKeyHex,
    nodeInfo.leaseSetHashHex,
    String(nodeInfo.leaseCount),
    nodeInfo.hostedAddresses.join(","),
    String(nodeInfo.issuedAt),
    String(nodeInfo.expiresAt)
  );
}

export function verifySignedPeerLeaseRecord(record: SignedPeerLeaseRecord, now = Date.now()): boolean {
  if (!record?.nodeInfo || !record?.signature) return false;
  const info = record.nodeInfo;
  if (info.expiresAt < now - 30_000) return false;
  if (!verifySiteIdentityBinding(info.distributedId, info.classicalPublicKeyPem, info.pqcPublicKeyHex)) {
    return false;
  }
  const transcript = canonicalLeaseTranscript(info);
  try {
    return verifyHybrid(transcript, record.signature, info.classicalPublicKeyPem, info.pqcPublicKeyHex);
  } catch {
    return false;
  }
}

function canonicalHeadersString(headers: Record<string, string>): string {
  return Object.keys(headers)
    .sort()
    .map((k) => `${k.toLowerCase()}:${headers[k] ?? ""}`)
    .join("\n");
}

function canonicalResponseTranscript(clove: Omit<SignedGarlicHttpResponseClove, "signature">): Buffer {
  const bodyBuf = Buffer.from(clove.bodyBase64, "base64");
  const headersHash = sha3_256(canonicalHeadersString(clove.headers));
  const bodyHash = sha3_256(bodyBuf);
  return domainHash(
    "ElysiumX2/DNIS/GarlicHttpResponse/v1",
    clove.requestId,
    clove.distributedId,
    clove.method.toUpperCase(),
    clove.path,
    String(clove.statusCode),
    headersHash,
    bodyHash,
    String(clove.timestamp)
  );
}

/**
 * Cryptographically verify a signed garlic HTTP response clove against the expected
 * DNIS address and request ID. Fails closed on any mismatch or tampered field.
 */
export function verifySignedGarlicResponse(
  clove: SignedGarlicHttpResponseClove,
  expectedDistributedId: string,
  expectedRequestId: string,
  expectedMethod: string,
  expectedPath: string
): boolean {
  if (!clove || !clove.signature) return false;
  if (clove.requestId !== expectedRequestId) return false;
  if (clove.distributedId.toLowerCase() !== expectedDistributedId.toLowerCase()) return false;
  if (clove.method.toUpperCase() !== expectedMethod.toUpperCase()) return false;
  if (clove.path !== expectedPath) return false;
  if (
    !verifySiteIdentityBinding(
      clove.distributedId,
      clove.classicalPublicKeyPem,
      clove.pqcPublicKeyHex
    )
  ) {
    return false;
  }
  const transcript = canonicalResponseTranscript(clove);
  try {
    return verifyHybrid(
      transcript,
      clove.signature,
      clove.classicalPublicKeyPem,
      clove.pqcPublicKeyHex
    );
  } catch {
    return false;
  }
}

function deriveGarlicCloveKey(
  localPrivateKeyPem: string,
  remotePublicKeyPem: string,
  mlKemPublicKeyHex: string,
  context: string
): Buffer {
  const shared = diffieHellman({
    privateKey: localPrivateKeyPem as never,
    publicKey: remotePublicKeyPem as never
  });
  return hkdfSha3_256(
    shared,
    "ElysiumX2/DNIS/GarlicCloveKey/v1",
    `${mlKemPublicKeyHex}:${context}`,
    32
  );
}

export function encryptGarlicEnvelope(
  payload: unknown,
  recipientPublicKeyPem: string,
  recipientMlKemPublicKeyHex: string,
  hopId: string,
  aadContext: string
): GarlicEncryptedEnvelope {
  const eph = generateKeyPairSync("x25519");
  const ephPubPem = eph.publicKey.export({ type: "spki", format: "pem" }).toString();
  const ephPrivPem = eph.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const key = deriveGarlicCloveKey(ephPrivPem, recipientPublicKeyPem, recipientMlKemPublicKeyHex, aadContext);
  const nonce = randomBytes(12);
  const plaintext = padToFixedRecord(Buffer.from(JSON.stringify(payload), "utf8"));
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(`elysiumx2-dnis-clove:${hopId}:${aadContext}`, "utf8"), {
    plaintextLength: plaintext.length
  });
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ephemeralPublicKeyPem: ephPubPem,
    hopId,
    nonceHex: nonce.toString("hex"),
    authTagHex: tag.toString("hex"),
    paddedCiphertextBase64: ct.toString("base64")
  };
}

export function decryptGarlicEnvelope<T>(
  envelope: GarlicEncryptedEnvelope,
  recipientPrivateKeyPem: string,
  recipientMlKemPublicKeyHex: string,
  aadContext: string
): T {
  const key = deriveGarlicCloveKey(
    recipientPrivateKeyPem,
    envelope.ephemeralPublicKeyPem,
    recipientMlKemPublicKeyHex,
    aadContext
  );
  const nonce = Buffer.from(envelope.nonceHex, "hex");
  const tag = Buffer.from(envelope.authTagHex, "hex");
  const ct = Buffer.from(envelope.paddedCiphertextBase64, "base64");
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(`elysiumx2-dnis-clove:${envelope.hopId}:${aadContext}`, "utf8"), {
    plaintextLength: ct.length
  });
  decipher.setAuthTag(tag);
  const padded = Buffer.concat([decipher.update(ct), decipher.final()]);
  const raw = unpadFixedRecord(padded);
  return JSON.parse(raw.toString("utf8")) as T;
}

function readStreamBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolvePromise, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      total += buf.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeds limit of ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => resolvePromise(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sanitizeIncomingHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, val] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    if (val === undefined) continue;
    out[lower] = Array.isArray(val) ? val.join(", ") : val;
  }
  return out;
}

function rewriteRedirectLocation(location: string, distributedId: string): string {
  if (location.startsWith("/") && !location.startsWith(`/dnis/${distributedId}`)) {
    return `/dnis/${distributedId}${location}`;
  }
  return location;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderStarterHtml(distributedId: string, entries: GuestbookEntry[]): string {
  const rows =
    entries.length === 0
      ? '<li class="empty">No messages yet. Post one below to test live DNIS POST forms.</li>'
      : entries
          .map(
            (e) =>
              `<li><strong>${escapeHtml(e.author)}</strong> <span class="ts">${escapeHtml(e.createdAt)}</span><p>${escapeHtml(e.message)}</p></li>`
          )
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>dnis://${escapeHtml(distributedId)} — ElysiumX² DNIS Site</title>
  <link rel="stylesheet" href="style.css" />
</head>
<body>
  <main class="card">
    <div class="badge">ElysiumX² DNIS Verified Site</div>
    <h1>dnis://${escapeHtml(distributedId)}</h1>
    <p>This live DNIS website is served directly by your ElysiumX² DNIS Site Daemon over localhost gateway and encrypted garlic/gossip peer transport.</p>
    <div class="actions">
      <button type="button" id="pingBtn" onclick="pingSite()">Ping DNIS Site</button>
      <span id="pingStatus" class="status">Ready</span>
    </div>
    <section class="guestbook">
      <h2>Live POST Guestbook / Echo Form</h2>
      <form method="POST" action="submit">
        <label>Name <input type="text" name="author" required placeholder="Alice" /></label>
        <label>Message <textarea name="message" required rows="3" placeholder="Hello over DNIS garlic transport!"></textarea></label>
        <button type="submit">Post Message</button>
      </form>
      <ul id="entries">${rows}</ul>
    </section>
  </main>
  <script>
    async function pingSite() {
      const el = document.getElementById('pingStatus');
      el.textContent = 'Pinging...';
      try {
        const res = await fetch('api/guestbook');
        const data = await res.json();
        el.textContent = 'Live (' + data.entries.length + ' entries)';
      } catch (err) {
        el.textContent = 'Error: ' + err.message;
      }
    }
  </script>
</body>
</html>`;
}

const STARTER_CSS = `* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e8eefc; margin: 0; padding: 2rem 1rem; }
.card { max-width: 720px; margin: 0 auto; background: #141c33; border: 1px solid #2a3966; border-radius: 12px; padding: 1.5rem; }
.badge { display: inline-block; background: #14532d; color: #bbf7d0; padding: 0.25rem 0.6rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
h1 { word-break: break-all; font-size: 1.4rem; margin: 0.75rem 0; }
.actions { display: flex; gap: 0.75rem; align-items: center; margin: 1rem 0; }
button { background: #3b82f6; color: #fff; border: 0; border-radius: 8px; padding: 0.55rem 1rem; font-weight: 600; cursor: pointer; }
button:hover { background: #2563eb; }
.status { color: #93c5fd; font-size: 0.9rem; }
form { display: grid; gap: 0.75rem; margin-bottom: 1rem; }
label { display: grid; gap: 0.25rem; font-size: 0.9rem; }
input, textarea { background: #0b1020; color: #e8eefc; border: 1px solid #334155; border-radius: 6px; padding: 0.5rem; font: inherit; }
ul { list-style: none; padding: 0; display: grid; gap: 0.6rem; }
li { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 0.75rem; }
.ts { color: #94a3b8; font-size: 0.75rem; margin-left: 0.5rem; }
.empty { color: #94a3b8; font-style: italic; }
`;

interface InternalHttpResult {
  statusCode: number;
  headers: Record<string, string>;
  body: Buffer;
}

interface KnownPeerEntry {
  endpoint: string;
  record: SignedPeerLeaseRecord;
  lastSyncedAt: number;
}

function normalizePeerEndpoint(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `http://${trimmed}`;
}

function httpRequestJson(
  url: string,
  options: {
    method: "GET" | "POST";
    body?: string;
    timeoutMs: number;
  }
): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolvePromise, reject) => {
    const parsed = new URL(url);
    const payload = options.body !== undefined ? Buffer.from(options.body, "utf8") : undefined;
    const req = http.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: options.method,
        timeout: options.timeoutMs,
        headers: payload
          ? {
              "content-type": "application/json",
              "content-length": String(payload.length)
            }
          : undefined
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer | string) => {
          const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
          total += buf.length;
          if (total > MAX_GARLIC_FRAME_BYTES) {
            req.destroy(new Error("Peer response exceeds garlic frame limit"));
            return;
          }
          chunks.push(buf);
        });
        res.on("end", () => {
          resolvePromise({
            statusCode: res.statusCode ?? 502,
            body: Buffer.concat(chunks).toString("utf8")
          });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error(`Peer request timed out after ${options.timeoutMs}ms`)));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function proxyToUpstream(
  upstreamUrl: string,
  method: string,
  pathWithQuery: string,
  headers: Record<string, string>,
  body: Buffer,
  timeoutMs: number
): Promise<InternalHttpResult> {
  return new Promise((resolvePromise, reject) => {
    const base = new URL(upstreamUrl);
    const targetPath =
      base.pathname.replace(/\/+$/, "") + (pathWithQuery.startsWith("/") ? pathWithQuery : `/${pathWithQuery}`);
    const reqHeaders: Record<string, string> = { ...headers };
    if (body.length > 0) {
      reqHeaders["content-length"] = String(body.length);
    }
    const req = http.request(
      {
        protocol: base.protocol,
        hostname: base.hostname,
        port: base.port || 80,
        path: targetPath,
        method,
        headers: reqHeaders,
        timeout: timeoutMs
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer | string) => {
          const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
          total += buf.length;
          if (total > MAX_REQUEST_BODY_BYTES) {
            req.destroy(new Error("Upstream response too large"));
            return;
          }
          chunks.push(buf);
        });
        res.on("end", () => {
          const outHeaders = sanitizeIncomingHeaders(res.headers);
          resolvePromise({
            statusCode: res.statusCode ?? 200,
            headers: outHeaders,
            body: Buffer.concat(chunks)
          });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("Upstream request timed out")));
    req.on("error", reject);
    if (body.length > 0 && method !== "GET" && method !== "HEAD") {
      req.write(body);
    }
    req.end();
  });
}

export class DnisSiteDaemon {
  public readonly identity: SiteDaemonIdentity;
  private readonly primaryDistributedId: string;
  private readonly localSites = new Map<string, LocalHostedSite>();
  private readonly knownPeersByAddress = new Map<string, KnownPeerEntry>();
  private readonly bootstrapPeers = new Set<string>();
  private readonly guestbookBySite = new Map<string, GuestbookEntry[]>();
  private readonly seededStarterSites = new Set<string>();

  private gatewayServer: Server | null = null;
  private peerServer: Server | null = null;
  private gossipTimer: ReturnType<typeof setInterval> | null = null;

  private readonly requestedGatewayPort: number;
  private readonly peerBind: string;
  private readonly requestedPeerPort: number;
  private readonly gossipIntervalMs: number;
  private readonly peerTimeoutMs: number;
  private readonly autoSeedStarter: boolean;

  private boundGatewayPort = 0;
  private boundPeerPort = 0;

  constructor(options: DnisSiteDaemonOptions = {}) {
    const label = sanitizeSiteLabel(options.label ?? "dnis-site");
    this.identity = options.identity ?? loadOrCreateIdentity(label, options.stateDir);
    this.primaryDistributedId = this.identity.distributedId;
    this.requestedGatewayPort = options.gatewayPort ?? DEFAULT_GATEWAY_PORT;
    this.peerBind = options.peerBind ?? "0.0.0.0";
    this.requestedPeerPort = options.peerPort ?? DEFAULT_PEER_PORT;
    this.gossipIntervalMs = options.gossipIntervalMs ?? 15_000;
    this.peerTimeoutMs = options.peerTimeoutMs ?? 10_000;
    this.autoSeedStarter = options.autoSeedStarter ?? true;

    const primarySite: LocalHostedSite = {
      distributedId: this.identity.distributedId,
      label: this.identity.label,
      siteDir: options.siteDir ? resolve(options.siteDir) : undefined,
      upstreamUrl: options.upstreamUrl,
      identity: this.identity
    };
    this.registerLocalSite(primarySite);

    // If caller also provided a wizard-prepared distributedId alias, map it locally for self-served mode.
    if (options.distributedId) {
      const parsedAlias = parseDnisAddress(options.distributedId);
      if (parsedAlias && parsedAlias.canonical.toLowerCase() !== this.identity.distributedId.toLowerCase()) {
        this.localSites.set(parsedAlias.canonical.toLowerCase(), {
          ...primarySite,
          distributedId: parsedAlias.canonical,
          label: parsedAlias.label
        });
      }
    }

    if (options.peers) {
      for (const peer of options.peers) {
        if (peer.trim()) this.bootstrapPeers.add(normalizePeerEndpoint(peer));
      }
    }
  }

  public get localAddress(): string {
    return this.primaryDistributedId;
  }

  public get gatewayPort(): number {
    return this.boundGatewayPort;
  }

  public get peerPort(): number {
    return this.boundPeerPort;
  }

  public get gatewayBaseUrl(): string {
    return `http://127.0.0.1:${this.boundGatewayPort}`;
  }

  public get peerEndpointUrl(): string {
    const host = this.peerBind === "0.0.0.0" || this.peerBind === "::" ? "127.0.0.1" : this.peerBind;
    return `http://${host}:${this.boundPeerPort}`;
  }

  public registerLocalSite(site: LocalHostedSite): void {
    if (site.siteDir) {
      mkdirSync(site.siteDir, { recursive: true });
      if (this.autoSeedStarter && !site.upstreamUrl) {
        this.ensureStarterSite(site.siteDir, site.distributedId);
      }
    }
    this.localSites.set(site.distributedId.toLowerCase(), site);
    if (!this.guestbookBySite.has(site.distributedId.toLowerCase())) {
      this.guestbookBySite.set(site.distributedId.toLowerCase(), []);
    }
  }

  public addPeer(endpoint: string): void {
    const norm = normalizePeerEndpoint(endpoint);
    if (norm) this.bootstrapPeers.add(norm);
  }

  public getHostedSites(): string[] {
    return Array.from(this.localSites.values()).map((s) => s.distributedId);
  }

  public getKnownPeers(): string[] {
    return Array.from(this.knownPeersByAddress.values()).map((p) => p.record.nodeInfo.distributedId);
  }

  private ensureStarterSite(siteDir: string, distributedId: string): void {
    const indexPath = join(siteDir, "index.html");
    const cssPath = join(siteDir, "style.css");
    if (!existsSync(indexPath)) {
      writeFileSync(indexPath, renderStarterHtml(distributedId, []), "utf8");
      this.seededStarterSites.add(distributedId.toLowerCase());
    }
    if (!existsSync(cssPath)) {
      writeFileSync(cssPath, STARTER_CSS, "utf8");
    }
  }

  public buildSignedLeaseRecord(): SignedPeerLeaseRecord {
    const now = Date.now();
    const icFingerprintHex = domainHash(
      "ElysiumX2/DNIS/SiteIdentity/v1",
      this.identity.signingKeys.classicalPublicKeyPem,
      this.identity.signingKeys.pqcPublicKeyHex
    ).toString("hex");
    const leaseSet = buildEncryptedLeaseSet({
      distributedId: this.identity.distributedId,
      icFingerprintHex,
      gatewayHopIds: [this.identity.garlicHop.hopId],
      nowMs: now
    });
    const leaseSetHashHex = sha3_256(leaseSet.encryptedLeases).toString("hex");
    const nodeInfo: PeerPublicNodeInfo = {
      distributedId: this.identity.distributedId,
      label: this.identity.label,
      nodeId: this.identity.nodeId,
      classicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
      pqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
      garlicHop: {
        hopId: this.identity.garlicHop.hopId,
        x25519PublicKeyPem: this.identity.garlicHop.x25519PublicKeyPem,
        mlKem768PublicKeyHex: this.identity.garlicHop.mlKem768PublicKeyHex
      },
      leaseSetHashHex,
      leaseCount: leaseSet.leaseCount,
      hostedAddresses: [this.identity.distributedId],
      issuedAt: leaseSet.issuedAt,
      expiresAt: leaseSet.expiresAt
    };
    const signature = signHybrid(canonicalLeaseTranscript(nodeInfo), this.identity.signingKeys);
    return { nodeInfo, signature };
  }

  public buildLeaseDirectory(): PeerLeaseDirectory {
    return {
      self: this.buildSignedLeaseRecord(),
      knownPeers: Array.from(this.knownPeersByAddress.values()).map((entry) => ({
        endpoint: entry.endpoint,
        record: entry.record
      }))
    };
  }

  private mergePeerDirectory(endpoint: string, directory: PeerLeaseDirectory): number {
    let added = 0;
    const normEndpoint = normalizePeerEndpoint(endpoint);
    if (
      normEndpoint &&
      directory?.self &&
      directory.self.nodeInfo.distributedId.toLowerCase() !== this.identity.distributedId.toLowerCase() &&
      verifySignedPeerLeaseRecord(directory.self)
    ) {
      const key = directory.self.nodeInfo.distributedId.toLowerCase();
      this.knownPeersByAddress.set(key, {
        endpoint: normEndpoint,
        record: directory.self,
        lastSyncedAt: Date.now()
      });
      added++;
    }

    if (Array.isArray(directory?.knownPeers)) {
      for (const peer of directory.knownPeers) {
        if (!peer?.endpoint || !peer?.record) continue;
        const addr = peer.record.nodeInfo.distributedId.toLowerCase();
        if (addr === this.identity.distributedId.toLowerCase()) continue;
        if (!verifySignedPeerLeaseRecord(peer.record)) continue;
        const peerEp = normalizePeerEndpoint(peer.endpoint);
        this.knownPeersByAddress.set(addr, {
          endpoint: peerEp,
          record: peer.record,
          lastSyncedAt: Date.now()
        });
        this.bootstrapPeers.add(peerEp);
        added++;
      }
    }
    return added;
  }

  public async syncPeers(): Promise<number> {
    const endpoints = new Set<string>(this.bootstrapPeers);
    for (const entry of this.knownPeersByAddress.values()) {
      endpoints.add(entry.endpoint);
    }
    const myDir = JSON.stringify(this.buildLeaseDirectory());
    let synced = 0;
    await Promise.all(
      Array.from(endpoints).map(async (endpoint) => {
        try {
          const res = await httpRequestJson(`${endpoint}/dnis-peer/gossip`, {
            method: "POST",
            body: myDir,
            timeoutMs: Math.min(this.peerTimeoutMs, 5000)
          });
          if (res.statusCode >= 200 && res.statusCode < 300) {
            const parsed = JSON.parse(res.body) as PeerLeaseDirectory;
            synced += this.mergePeerDirectory(endpoint, parsed);
          }
        } catch {
          // Intermittent peer offline — will retry on next sync or on-demand fetch.
        }
      })
    );
    return synced;
  }

  public async start(): Promise<{ gatewayPort: number; peerPort: number; localAddress: string }> {
    if (this.gatewayServer || this.peerServer) {
      return {
        gatewayPort: this.boundGatewayPort,
        peerPort: this.boundPeerPort,
        localAddress: this.localAddress
      };
    }

    this.gatewayServer = http.createServer((req, res) => {
      void this.handleGatewayRequest(req, res);
    });
    this.peerServer = http.createServer((req, res) => {
      void this.handlePeerRequest(req, res);
    });

    await new Promise<void>((resolvePromise, reject) => {
      this.gatewayServer!.once("error", reject);
      this.gatewayServer!.listen(this.requestedGatewayPort, "127.0.0.1", () => {
        const addr = this.gatewayServer!.address() as AddressInfo;
        this.boundGatewayPort = addr.port;
        resolvePromise();
      });
    });

    await new Promise<void>((resolvePromise, reject) => {
      this.peerServer!.once("error", reject);
      this.peerServer!.listen(this.requestedPeerPort, this.peerBind, () => {
        const addr = this.peerServer!.address() as AddressInfo;
        this.boundPeerPort = addr.port;
        resolvePromise();
      });
    });

    if (this.bootstrapPeers.size > 0) {
      await this.syncPeers();
    }

    if (this.gossipIntervalMs > 0) {
      this.gossipTimer = setInterval(() => {
        void this.syncPeers();
      }, this.gossipIntervalMs);
      this.gossipTimer.unref();
    }

    return {
      gatewayPort: this.boundGatewayPort,
      peerPort: this.boundPeerPort,
      localAddress: this.localAddress
    };
  }

  public async stop(): Promise<void> {
    if (this.gossipTimer) {
      clearInterval(this.gossipTimer);
      this.gossipTimer = null;
    }
    const closers: Promise<void>[] = [];
    if (this.gatewayServer) {
      const s = this.gatewayServer;
      this.gatewayServer = null;
      closers.push(new Promise((res) => s.close(() => res())));
    }
    if (this.peerServer) {
      const s = this.peerServer;
      this.peerServer = null;
      closers.push(new Promise((res) => s.close(() => res())));
    }
    await Promise.all(closers);
  }

  private async handleGatewayRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const rawUrl = req.url ?? "/";
      const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (pathname === "/health" && (req.method === "GET" || req.method === "HEAD")) {
        const payload = JSON.stringify({
          ok: true,
          localAddress: this.localAddress,
          gatewayPort: this.boundGatewayPort,
          peerPort: this.boundPeerPort,
          knownPeers: this.getKnownPeers(),
          hostedSites: this.getHostedSites()
        });
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        });
        res.end(req.method === "HEAD" ? undefined : payload);
        return;
      }

      const dnisMatch = /^\/dnis\/([^/]+)(\/.*)?$/.exec(pathname);
      if (!dnisMatch) {
        res.writeHead(404, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "Use /health or /dnis/<label.id>/<path>" }));
        return;
      }

      const rawAddress = decodeURIComponent(dnisMatch[1]!);
      const parsedAddr = parseDnisAddress(rawAddress);
      if (!parsedAddr) {
        res.writeHead(400, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: `Invalid DNIS address: ${rawAddress}` }));
        return;
      }

      const innerPath = (dnisMatch[2] ?? "/") + parsedUrl.search;
      const method = (req.method ?? "GET").toUpperCase();
      const safeHeaders = sanitizeIncomingHeaders(req.headers);
      const body = method === "GET" || method === "HEAD" ? Buffer.alloc(0) : await readStreamBody(req, MAX_REQUEST_BODY_BYTES);

      const localSite = this.localSites.get(parsedAddr.canonical.toLowerCase());
      if (localSite) {
        const result = await this.serveLocalSite(localSite, method, innerPath, safeHeaders, body);
        const outHeaders: Record<string, string> = {
          ...result.headers,
          "x-elysium-dnis-verified": "true",
          "x-elysium-dnis-mode": "self-served",
          "x-elysium-dnis-address": localSite.distributedId
        };
        if (outHeaders["location"]) {
          outHeaders["location"] = rewriteRedirectLocation(outHeaders["location"], localSite.distributedId);
        }
        res.writeHead(result.statusCode, outHeaders);
        res.end(method === "HEAD" ? undefined : result.body);
        return;
      }

      // Remote device-to-device garlic/gossip fetch
      const remoteResult = await this.fetchFromRemotePeer(parsedAddr.canonical, method, innerPath, safeHeaders, body);
      res.writeHead(remoteResult.statusCode, remoteResult.headers);
      res.end(method === "HEAD" ? undefined : remoteResult.body);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.writeHead(500, {
        "content-type": "application/json; charset=utf-8",
        "x-elysium-dnis-verified": "false"
      });
      res.end(JSON.stringify({ ok: false, error: msg }));
    }
  }

  private async serveLocalSite(
    site: LocalHostedSite,
    method: string,
    pathWithQuery: string,
    headers: Record<string, string>,
    body: Buffer
  ): Promise<InternalHttpResult> {
    if (site.upstreamUrl) {
      return proxyToUpstream(site.upstreamUrl, method, pathWithQuery, headers, body, this.peerTimeoutMs);
    }

    const parsed = new URL(pathWithQuery, "http://dnis.local");
    const pathname = parsed.pathname;
    const siteKey = site.distributedId.toLowerCase();

    // Built-in interactive guestbook/echo endpoints for starter site (when no custom upstream is set)
    if (pathname === "/api/guestbook" && method === "GET") {
      const entries = this.guestbookBySite.get(siteKey) ?? [];
      return {
        statusCode: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        },
        body: Buffer.from(JSON.stringify({ ok: true, address: site.distributedId, entries }), "utf8")
      };
    }

    if ((pathname === "/submit" || pathname === "/api/guestbook") && method === "POST") {
      const contentType = (headers["content-type"] ?? "").toLowerCase();
      let author = "Anonymous";
      let message = "";

      if (contentType.includes("application/json")) {
        const parsedJson = JSON.parse(body.toString("utf8") || "{}") as Record<string, unknown>;
        author = String(parsedJson["author"] ?? "Anonymous").trim() || "Anonymous";
        message = String(parsedJson["message"] ?? "").trim();
      } else {
        const form = new URLSearchParams(body.toString("utf8"));
        author = (form.get("author") ?? "Anonymous").trim() || "Anonymous";
        message = (form.get("message") ?? "").trim();
      }

      const entries = this.guestbookBySite.get(siteKey) ?? [];
      const entry: GuestbookEntry = {
        id: randomBytes(6).toString("hex"),
        author: author.slice(0, 80),
        message: message.slice(0, 2000),
        createdAt: new Date().toISOString()
      };
      entries.push(entry);
      this.guestbookBySite.set(siteKey, entries);

      if (pathname === "/api/guestbook" || contentType.includes("application/json")) {
        return {
          statusCode: 201,
          headers: { "content-type": "application/json; charset=utf-8" },
          body: Buffer.from(JSON.stringify({ ok: true, entry, count: entries.length }), "utf8")
        };
      }

      // Standard HTML form submission: 303 See Other back to /
      return {
        statusCode: 303,
        headers: {
          location: "/",
          "content-type": "text/plain; charset=utf-8"
        },
        body: Buffer.from("Redirecting to /", "utf8")
      };
    }

    if (!site.siteDir) {
      return {
        statusCode: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        body: Buffer.from(renderStarterHtml(site.distributedId, this.guestbookBySite.get(siteKey) ?? []), "utf8")
      };
    }

    // If this is the auto-seeded starter index, render dynamically with live guestbook entries
    if ((pathname === "/" || pathname === "/index.html") && this.seededStarterSites.has(siteKey)) {
      const entries = this.guestbookBySite.get(siteKey) ?? [];
      return {
        statusCode: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store"
        },
        body: Buffer.from(renderStarterHtml(site.distributedId, entries), "utf8")
      };
    }

    // Static file serving with strict path traversal protection
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      return {
        statusCode: 400,
        headers: { "content-type": "text/plain; charset=utf-8" },
        body: Buffer.from("Malformed URL path", "utf8")
      };
    }
    if (decodedPath.includes("\0")) {
      return {
        statusCode: 400,
        headers: { "content-type": "text/plain; charset=utf-8" },
        body: Buffer.from("Invalid path", "utf8")
      };
    }

    const rel = normalize(decodedPath).replace(/^(\.\.(\/|\\|$))+/, "").replace(/^[/\\]+/, "");
    const rootReal = realpathSync(site.siteDir);
    let candidate = resolve(rootReal, rel || "index.html");

    if (existsSync(candidate) && statSync(candidate).isDirectory()) {
      candidate = join(candidate, "index.html");
    }

    if (!existsSync(candidate)) {
      return {
        statusCode: 404,
        headers: { "content-type": "text/plain; charset=utf-8" },
        body: Buffer.from("Not Found", "utf8")
      };
    }

    const candidateReal = realpathSync(candidate);
    if (candidateReal !== rootReal && !candidateReal.startsWith(rootReal + "/") && !candidateReal.startsWith(rootReal + "\\")) {
      return {
        statusCode: 403,
        headers: { "content-type": "text/plain; charset=utf-8" },
        body: Buffer.from("Forbidden", "utf8")
      };
    }

    const ext = extname(candidateReal).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    const fileBuf = readFileSync(candidateReal);
    return {
      statusCode: 200,
      headers: { "content-type": contentType },
      body: fileBuf
    };
  }

  private async fetchFromRemotePeer(
    targetAddress: string,
    method: string,
    pathWithQuery: string,
    headers: Record<string, string>,
    body: Buffer
  ): Promise<InternalHttpResult> {
    const key = targetAddress.toLowerCase();
    let peerEntry = this.knownPeersByAddress.get(key);

    if (!peerEntry) {
      await this.syncPeers();
      peerEntry = this.knownPeersByAddress.get(key);
    }

    if (!peerEntry) {
      return {
        statusCode: 404,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-elysium-dnis-verified": "false"
        },
        body: Buffer.from(
          JSON.stringify({
            ok: false,
            error: "DNIS address not found in local sites or known garlic peers",
            address: targetAddress
          }),
          "utf8"
        )
      };
    }

    // Re-verify cached lease record before sending
    if (!verifySignedPeerLeaseRecord(peerEntry.record)) {
      this.knownPeersByAddress.delete(key);
      return {
        statusCode: 502,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-elysium-dnis-verified": "false"
        },
        body: Buffer.from(
          JSON.stringify({
            ok: false,
            error: "Peer lease record failed cryptographic verification (fail-closed)"
          }),
          "utf8"
        )
      };
    }

    const requestId = randomBytes(16).toString("hex");
    const replyKeyPair = generateKeyPairSync("x25519");
    const replyPubPem = replyKeyPair.publicKey.export({ type: "spki", format: "pem" }).toString();
    const replyPrivPem = replyKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const replyMlKemHex = domainHash("ElysiumX2/DNIS/ReplyMLKEM/v1", requestId, replyPubPem).toString("hex");

    const requestClove: GarlicHttpRequestClove = {
      requestId,
      targetAddress,
      method,
      path: pathWithQuery,
      headers,
      bodyBase64: body.toString("base64"),
      replyPublicKeyPem: replyPubPem,
      replyMlKemPublicKeyHex: replyMlKemHex,
      timestamp: Date.now()
    };

    const peerHop = peerEntry.record.nodeInfo.garlicHop;
    const encryptedRequest = encryptGarlicEnvelope(
      requestClove,
      peerHop.x25519PublicKeyPem,
      peerHop.mlKem768PublicKeyHex,
      peerHop.hopId,
      "dnis-http-request"
    );

    let peerRes: { statusCode: number; body: string };
    try {
      peerRes = await httpRequestJson(`${peerEntry.endpoint}/dnis-peer/garlic`, {
        method: "POST",
        body: JSON.stringify(encryptedRequest),
        timeoutMs: this.peerTimeoutMs
      });
    } catch (err) {
      // Automatic reconnect attempt via gossip sync once
      await this.syncPeers();
      const refreshed = this.knownPeersByAddress.get(key);
      if (!refreshed) {
        return {
          statusCode: 502,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-elysium-dnis-verified": "false"
          },
          body: Buffer.from(
            JSON.stringify({
              ok: false,
              error: `Failed to reach garlic peer: ${err instanceof Error ? err.message : String(err)}`
            }),
            "utf8"
          )
        };
      }
      peerRes = await httpRequestJson(`${refreshed.endpoint}/dnis-peer/garlic`, {
        method: "POST",
        body: JSON.stringify(encryptedRequest),
        timeoutMs: this.peerTimeoutMs
      });
    }

    if (peerRes.statusCode < 200 || peerRes.statusCode >= 300) {
      return {
        statusCode: 502,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-elysium-dnis-verified": "false"
        },
        body: Buffer.from(
          JSON.stringify({
            ok: false,
            error: `Garlic peer returned HTTP ${peerRes.statusCode}`
          }),
          "utf8"
        )
      };
    }

    let responseClove: SignedGarlicHttpResponseClove;
    try {
      const encryptedResponse = JSON.parse(peerRes.body) as GarlicEncryptedEnvelope;
      responseClove = decryptGarlicEnvelope<SignedGarlicHttpResponseClove>(
        encryptedResponse,
        replyPrivPem,
        replyMlKemHex,
        `dnis-http-response:${requestId}`
      );
    } catch {
      return {
        statusCode: 502,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-elysium-dnis-verified": "false"
        },
        body: Buffer.from(
          JSON.stringify({
            ok: false,
            error: "Failed to decrypt garlic response clove (fail-closed)"
          }),
          "utf8"
        )
      };
    }

    // Fail-closed cryptographic verification of DNIS address ownership + hybrid signature
    const verified = verifySignedGarlicResponse(
      responseClove,
      targetAddress,
      requestId,
      method,
      pathWithQuery
    );
    if (!verified) {
      return {
        statusCode: 502,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-elysium-dnis-verified": "false"
        },
        body: Buffer.from(
          JSON.stringify({
            ok: false,
            error: "DNIS peer response signature or address binding invalid (fail-closed)"
          }),
          "utf8"
        )
      };
    }

    const outHeaders: Record<string, string> = {
      ...responseClove.headers,
      "x-elysium-dnis-verified": "true",
      "x-elysium-dnis-mode": "garlic-peer",
      "x-elysium-dnis-address": responseClove.distributedId
    };
    if (outHeaders["location"]) {
      outHeaders["location"] = rewriteRedirectLocation(outHeaders["location"], responseClove.distributedId);
    }

    return {
      statusCode: responseClove.statusCode,
      headers: outHeaders,
      body: Buffer.from(responseClove.bodyBase64, "base64")
    };
  }

  private async handlePeerRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (pathname === "/dnis-peer/lease" && req.method === "GET") {
        const dir = this.buildLeaseDirectory();
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(dir));
        return;
      }

      if (pathname === "/dnis-peer/gossip" && req.method === "POST") {
        const body = await readStreamBody(req, 1024 * 1024);
        const incoming = JSON.parse(body.toString("utf8")) as PeerLeaseDirectory;
        // We don't infer/leak remote IP from socket; only gossiped explicit peer endpoints are merged.
        if (Array.isArray(incoming?.knownPeers)) {
          this.mergePeerDirectory("", { self: incoming.self, knownPeers: incoming.knownPeers });
        }
        const dir = this.buildLeaseDirectory();
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(dir));
        return;
      }

      if (pathname === "/dnis-peer/garlic" && req.method === "POST") {
        const body = await readStreamBody(req, MAX_GARLIC_FRAME_BYTES);
        const envelope = JSON.parse(body.toString("utf8")) as GarlicEncryptedEnvelope;
        const reqClove = decryptGarlicEnvelope<GarlicHttpRequestClove>(
          envelope,
          this.identity.garlicHop.x25519PrivateKeyPem,
          this.identity.garlicHop.mlKem768PublicKeyHex,
          "dnis-http-request"
        );

        const localSite = this.localSites.get(reqClove.targetAddress.toLowerCase());
        let httpResult: InternalHttpResult;
        if (!localSite) {
          httpResult = {
            statusCode: 404,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: Buffer.from("DNIS site not hosted on this node", "utf8")
          };
        } else {
          const reqBody = Buffer.from(reqClove.bodyBase64, "base64");
          httpResult = await this.serveLocalSite(
            localSite,
            reqClove.method,
            reqClove.path,
            reqClove.headers,
            reqBody
          );
        }

        const unsignedResponse: Omit<SignedGarlicHttpResponseClove, "signature"> = {
          requestId: reqClove.requestId,
          distributedId: localSite ? localSite.distributedId : this.identity.distributedId,
          method: reqClove.method.toUpperCase(),
          path: reqClove.path,
          statusCode: httpResult.statusCode,
          headers: httpResult.headers,
          bodyBase64: httpResult.body.toString("base64"),
          timestamp: Date.now(),
          classicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
          pqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex
        };

        const signature = signHybrid(
          canonicalResponseTranscript(unsignedResponse),
          this.identity.signingKeys
        );
        const signedResponse: SignedGarlicHttpResponseClove = {
          ...unsignedResponse,
          signature
        };

        const encryptedResponse = encryptGarlicEnvelope(
          signedResponse,
          reqClove.replyPublicKeyPem,
          reqClove.replyMlKemPublicKeyHex,
          this.identity.garlicHop.hopId,
          `dnis-http-response:${reqClove.requestId}`
        );

        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(encryptedResponse));
        return;
      }

      res.writeHead(404, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "Unknown peer endpoint" }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.writeHead(400, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: msg }));
    }
  }
}

export function parseServeCliArgs(argv: string[]): DnisSiteDaemonOptions {
  const peers: string[] = [];
  if (process.env["DNIS_PEERS"]) {
    for (const p of process.env["DNIS_PEERS"].split(",")) {
      if (p.trim()) peers.push(p.trim());
    }
  }

  let label = process.env["DNIS_LABEL"] ?? "dnis-site";
  let distributedId = process.env["DNIS_DISTRIBUTED_ID"];
  let siteDir = process.env["DNIS_SITE_DIR"];
  let upstreamUrl = process.env["DNIS_UPSTREAM"];
  let stateDir = process.env["DNIS_STATE_DIR"];
  let gatewayPort = process.env["DNIS_GATEWAY_PORT"]
    ? Number.parseInt(process.env["DNIS_GATEWAY_PORT"], 10)
    : DEFAULT_GATEWAY_PORT;
  let peerPort = process.env["DNIS_PEER_PORT"]
    ? Number.parseInt(process.env["DNIS_PEER_PORT"], 10)
    : DEFAULT_PEER_PORT;
  let peerBind = process.env["DNIS_PEER_BIND"] ?? "0.0.0.0";

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === "--label" && next) {
      label = next;
      i++;
    } else if (arg === "--distributed-id" && next) {
      distributedId = next;
      i++;
    } else if (arg === "--site-dir" && next) {
      siteDir = next;
      i++;
    } else if (arg === "--upstream" && next) {
      upstreamUrl = next;
      i++;
    } else if (arg === "--state-dir" && next) {
      stateDir = next;
      i++;
    } else if (arg === "--gateway-port" && next) {
      gatewayPort = Number.parseInt(next, 10);
      i++;
    } else if (arg === "--peer-port" && next) {
      peerPort = Number.parseInt(next, 10);
      i++;
    } else if (arg === "--peer-bind" && next) {
      peerBind = next;
      i++;
    } else if (arg === "--peer" && next) {
      peers.push(next);
      i++;
    }
  }

  const cleanLabel = sanitizeSiteLabel(label);
  const resolvedStateDir = stateDir ?? join(homedir(), ".elysiumx2-dnis", cleanLabel);
  const resolvedSiteDir = siteDir ?? join(resolvedStateDir, "www");

  return {
    label: cleanLabel,
    distributedId,
    siteDir: resolvedSiteDir,
    upstreamUrl,
    stateDir: resolvedStateDir,
    gatewayPort: Number.isFinite(gatewayPort) ? gatewayPort : DEFAULT_GATEWAY_PORT,
    peerPort: Number.isFinite(peerPort) ? peerPort : DEFAULT_PEER_PORT,
    peerBind,
    peers
  };
}

export async function runServeCli(argv: string[]): Promise<DnisSiteDaemon> {
  const options = parseServeCliArgs(argv);
  const daemon = new DnisSiteDaemon(options);
  const info = await daemon.start();
  console.log(`[ElysiumX² DNIS Site Daemon] READY`);
  console.log(`  Local DNIS Address : dnis://${info.localAddress}`);
  console.log(`  Browser Gateway    : http://127.0.0.1:${info.gatewayPort}/dnis/${info.localAddress}/`);
  console.log(`  Health Endpoint    : http://127.0.0.1:${info.gatewayPort}/health`);
  console.log(`  Garlic Peer Port   : ${options.peerBind ?? "0.0.0.0"}:${info.peerPort}`);
  if (options.siteDir) {
    console.log(`  Site Directory     : ${options.siteDir}`);
  }
  if (options.upstreamUrl) {
    console.log(`  Upstream Container : ${options.upstreamUrl}`);
  }
  const shutdown = () => {
    void daemon.stop().finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  return daemon;
}
