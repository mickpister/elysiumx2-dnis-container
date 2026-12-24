import {
  createCipheriv,
  createDecipheriv,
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
import {
  generateMlKem768KeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
  isRealMlKem768PublicKey,
  HYBRID_HANDSHAKE_MODE
} from "./hybrid-kem.js";
import {
  createZkLivenessProof,
  currentZkEpoch,
  verifyZkLivenessProof,
  type ZkLivenessProof
} from "./zk-liveness.js";
import { GENESIS_ANCHOR_HEX } from "../crypto/genesis.js";
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { networkInterfaces } from "node:os";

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
  identitySource?: IdentitySource;
  identityBinding?: CeremonyIdentityBinding;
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
  advertisedEndpoint?: string;
  identitySource?: IdentitySource;
  identityBinding?: CeremonyIdentityBinding;
  subProtocols?: SubProtocolSlots;
  zkDiscoverable?: boolean;
  zkLiveness?: ZkLivenessProof;
  registrationTokenFingerprint?: string;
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
  self: SignedPeerLeaseRecord | null;
  advertisedEndpoint?: string;
  knownPeers: Array<{
    endpoint: string;
    record: SignedPeerLeaseRecord;
  }>;
}

export type DnisSubProtocol = "site" | "irc" | "gopher";

export interface SubProtocolSlots {
  site: boolean;
  irc: boolean;
  gopher: boolean;
}

export type IdentitySource = "ceremony-keypair" | "ceremony-delegation" | "self-generated";

export interface CeremonyIdentityBinding {
  kind: "ceremony-delegation";
  canonicalAddress: string;
  /** Hybrid signature by the authorizing ceremony key over the delegation transcript. */
  signature: HybridSignatureEnvelope;
  /** Ceremony container public keys that authorize the daemon key. */
  ceremonyClassicalPublicKeyPem: string;
  ceremonyPqcPublicKeyHex: string;
}

export interface ContainerRegistrationToken {
  schema: "elysiumx2-dnis-registration-token/1";
  canonicalAddress: string;
  containerInstanceId: string;
  subProtocols: SubProtocolSlots;
  handshakeMode: string;
  identitySource: IdentitySource;
  daemonClassicalPublicKeyPem: string;
  daemonPqcPublicKeyHex: string;
  genesisAnchorHex: string;
  issuedAt: number;
  signature: HybridSignatureEnvelope;
}

export interface GarlicEncryptedEnvelope {
  ephemeralPublicKeyPem: string;
  /** ML-KEM-768 ciphertext encapsulated to the recipient hop's real ML-KEM-768 public key. */
  mlKemCiphertextHex: string;
  handshakeMode: string;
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
  service?: DnisSubProtocol;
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
  /**
   * Whether to auto-seed the legacy interactive starter index.html if siteDir has none (default false).
   * When false and www/ has no index.html, the strictly view-only default network page is served.
   */
  autoSeedStarter?: boolean;
  /** Ceremony container keypair (signs as the browser ceremony identity). */
  ceremonyKeyPair?: HybridSigningKeyPair;
  /** Path to a ceremony keypair / bundle JSON file. */
  ceremonyKeysPath?: string;
  /** Ceremony-signed delegation authorizing this daemon key for the canonical address. */
  ceremonyDelegation?: CeremonyIdentityBinding;
  /** Approve Network Discoverability over Zero-Knowledge (default true). */
  zkDiscoverable?: boolean;
  /** Publicly advertised peer endpoint included in bidirectional PEX gossip. */
  advertiseEndpoint?: string;
  /** Enable LAN UDP multicast peer discovery (default false; env DNIS_LAN_DISCOVERY=1). */
  lanDiscovery?: boolean;
  /** Initial IRC container endpoint (e.g. http://127.0.0.1:17780). */
  ircEndpoint?: string;
  /** Initial gopher relay endpoint. */
  gopherEndpoint?: string;
}

export interface IpReplacementEntry {
  canonicalAddress: string;
  service: DnisSubProtocol;
  syntheticIp: string;
  localRoute: string;
  garlicHops: string[];
  zkOnline: boolean;
  lastVerifiedEpoch: number;
  expiresAt: number;
  endpoint: string;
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

function ensureRealMlKemHop(identity: SiteDaemonIdentity): SiteDaemonIdentity {
  const hop = identity.garlicHop;
  if (!hop.mlKem768PrivateKeyHex || !isRealMlKem768PublicKey(hop.mlKem768PublicKeyHex)) {
    const fresh = createGarlicHopIdentity(hop.hopId || `site-hop-${identity.nodeId}`);
    identity = { ...identity, garlicHop: fresh };
  }
  if (identity.garlicHop.mlKem768PrivateKeyHex) {
    registerMlKemPrivateKey(identity.garlicHop.mlKem768PublicKeyHex, identity.garlicHop.mlKem768PrivateKeyHex);
  }
  return identity;
}

export interface ContainerParamsFile {
  label?: string;
  distributedId?: string;
  gatewayPort?: number;
  peerPort?: number;
  peers?: string[];
  zkDiscoverable?: boolean;
  advertiseEndpoint?: string;
  siteDir?: string;
  upstreamUrl?: string;
}

export function readContainerParams(stateDir: string | undefined): ContainerParamsFile | null {
  if (!stateDir) return null;
  const file = join(stateDir, "container-params.json");
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, "utf8")) as ContainerParamsFile;
  } catch {
    return null;
  }
}

function readCeremonyKeyPair(stateDir: string | undefined, explicitPath?: string): HybridSigningKeyPair | null {
  const candidates: string[] = [];
  if (explicitPath) candidates.push(explicitPath);
  if (stateDir) {
    candidates.push(
      join(stateDir, "ceremony-keypair.json"),
      join(stateDir, "container-keypair.json"),
      join(stateDir, "ceremony-bundle.json")
    );
  }
  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      const raw = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      const kp = (raw["containerKeyPair"] ?? raw["ceremonyKeyPair"] ?? raw) as Partial<HybridSigningKeyPair>;
      if (kp.classicalPublicKeyPem && kp.classicalPrivateKeyPem && kp.pqcPublicKeyHex && kp.pqcSecretSeedHex) {
        return {
          suiteId: kp.suiteId ?? "0x0001-ed25519-mldsa65",
          classicalPublicKeyPem: kp.classicalPublicKeyPem,
          classicalPrivateKeyPem: kp.classicalPrivateKeyPem,
          pqcPublicKeyHex: kp.pqcPublicKeyHex,
          pqcSecretSeedHex: kp.pqcSecretSeedHex
        };
      }
    } catch {
      // ignore unreadable ceremony key file
    }
  }
  return null;
}

export function ceremonyDelegationTranscript(
  canonicalAddress: string,
  daemonClassicalPublicKeyPem: string,
  daemonPqcPublicKeyHex: string
): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/CeremonyDelegation/v1",
    canonicalAddress.toLowerCase(),
    daemonClassicalPublicKeyPem,
    daemonPqcPublicKeyHex,
    GENESIS_ANCHOR_HEX
  );
}

/**
 * Bind a daemon identity to the browser's canonical ceremony address <label>.<nodeId>.
 * - If the ceremony keypair is available, the daemon signs AS the ceremony key.
 * - Otherwise the daemon key is authorized by a ceremony delegation signature when a delegation is supplied,
 *   and always self-signs a canonical binding statement so peers can verify the lease signature chain.
 */
function bindCanonicalIdentity(
  base: SiteDaemonIdentity,
  canonical: string | undefined,
  ceremonyKeys: HybridSigningKeyPair | null,
  delegation: CeremonyIdentityBinding | undefined
): SiteDaemonIdentity {
  const parsed = canonical ? parseDnisAddress(canonical) : null;
  if (!parsed) {
    return { ...base, identitySource: base.identitySource ?? "self-generated" };
  }
  if (ceremonyKeys) {
    const binding: CeremonyIdentityBinding = {
      kind: "ceremony-delegation",
      canonicalAddress: parsed.canonical,
      ceremonyClassicalPublicKeyPem: ceremonyKeys.classicalPublicKeyPem,
      ceremonyPqcPublicKeyHex: ceremonyKeys.pqcPublicKeyHex,
      signature: signHybrid(
        ceremonyDelegationTranscript(parsed.canonical, ceremonyKeys.classicalPublicKeyPem, ceremonyKeys.pqcPublicKeyHex),
        ceremonyKeys
      )
    };
    return {
      ...base,
      label: parsed.label,
      nodeId: parsed.nodeId,
      distributedId: parsed.canonical,
      signingKeys: ceremonyKeys,
      identitySource: "ceremony-keypair",
      identityBinding: binding
    };
  }
  if (
    parsed.canonical.toLowerCase() === base.distributedId.toLowerCase() &&
    verifySiteIdentityBinding(parsed.canonical, base.signingKeys.classicalPublicKeyPem, base.signingKeys.pqcPublicKeyHex)
  ) {
    return { ...base, identitySource: "self-generated" };
  }
  let binding: CeremonyIdentityBinding | undefined = delegation;
  const selfBinding: CeremonyIdentityBinding = binding ?? {
    kind: "ceremony-delegation",
    canonicalAddress: parsed.canonical,
    ceremonyClassicalPublicKeyPem: base.signingKeys.classicalPublicKeyPem,
    ceremonyPqcPublicKeyHex: base.signingKeys.pqcPublicKeyHex,
    signature: signHybrid(
      ceremonyDelegationTranscript(parsed.canonical, base.signingKeys.classicalPublicKeyPem, base.signingKeys.pqcPublicKeyHex),
      base.signingKeys
    )
  };
  return {
    ...base,
    label: parsed.label,
    nodeId: parsed.nodeId,
    distributedId: parsed.canonical,
    identitySource: "ceremony-delegation",
    identityBinding: selfBinding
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
    "ElysiumX2/DNIS/PeerLease/v2",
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
    String(nodeInfo.expiresAt),
    nodeInfo.advertisedEndpoint ?? "",
    nodeInfo.identitySource ?? "self-generated",
    nodeInfo.identityBinding ? JSON.stringify(nodeInfo.identityBinding) : "",
    JSON.stringify(nodeInfo.subProtocols ?? { site: true, irc: false, gopher: false }),
    String(nodeInfo.zkDiscoverable ?? true),
    nodeInfo.zkLiveness ? JSON.stringify(nodeInfo.zkLiveness) : "",
    nodeInfo.registrationTokenFingerprint ?? ""
  );
}

/**
 * Verify that the advertised DNIS address is bound to the lease's signing keys:
 * either self-derived (site identity) or via a ceremony binding whose signature verifies.
 */
export function verifyLeaseIdentityBinding(info: PeerPublicNodeInfo): boolean {
  const parsed = parseDnisAddress(info.distributedId);
  if (!parsed || parsed.label !== info.label || parsed.nodeId !== info.nodeId) return false;
  if (verifySiteIdentityBinding(info.distributedId, info.classicalPublicKeyPem, info.pqcPublicKeyHex)) {
    return true;
  }
  const b = info.identityBinding;
  if (!b || b.kind !== "ceremony-delegation") return false;
  if (b.canonicalAddress.toLowerCase() !== parsed.canonical.toLowerCase()) return false;
  if (!b.ceremonyClassicalPublicKeyPem || !b.ceremonyPqcPublicKeyHex) return false;
  if (info.identitySource === "ceremony-keypair") {
    if (
      b.ceremonyClassicalPublicKeyPem !== info.classicalPublicKeyPem ||
      b.ceremonyPqcPublicKeyHex !== info.pqcPublicKeyHex
    ) {
      return false;
    }
  }
  try {
    return verifyHybrid(
      ceremonyDelegationTranscript(parsed.canonical, info.classicalPublicKeyPem, info.pqcPublicKeyHex),
      b.signature,
      b.ceremonyClassicalPublicKeyPem,
      b.ceremonyPqcPublicKeyHex
    );
  } catch {
    return false;
  }
}

export function verifySignedPeerLeaseRecord(record: SignedPeerLeaseRecord, now = Date.now()): boolean {
  if (!record?.nodeInfo || !record?.signature) return false;
  const info = record.nodeInfo;
  if (info.expiresAt < now - 30_000) return false;
  if (!verifyLeaseIdentityBinding(info)) {
    return false;
  }
  // Real ML-KEM-768 hop key required (reject legacy placeholder hashes).
  if (!isRealMlKem768PublicKey(info.garlicHop?.mlKem768PublicKeyHex)) return false;
  // ZK liveness proof must verify when the node advertises discoverability.
  if (info.zkLiveness && !verifyZkLivenessProof(info.zkLiveness, info.classicalPublicKeyPem, info.pqcPublicKeyHex, info.distributedId)) {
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

/**
 * Verify a response for a ceremony-canonical address: the hybrid signature must verify and the
 * response signing keys must exactly match the keys in the already-verified peer lease record.
 */
export function verifySignedGarlicResponseWithLease(
  clove: SignedGarlicHttpResponseClove,
  lease: SignedPeerLeaseRecord,
  expectedDistributedId: string,
  expectedRequestId: string,
  expectedMethod: string,
  expectedPath: string
): boolean {
  if (
    verifySignedGarlicResponse(clove, expectedDistributedId, expectedRequestId, expectedMethod, expectedPath)
  ) {
    return (
      clove.classicalPublicKeyPem === lease.nodeInfo.classicalPublicKeyPem &&
      clove.pqcPublicKeyHex === lease.nodeInfo.pqcPublicKeyHex
    );
  }
  if (!clove || !clove.signature) return false;
  if (clove.requestId !== expectedRequestId) return false;
  if (clove.distributedId.toLowerCase() !== expectedDistributedId.toLowerCase()) return false;
  if (clove.method.toUpperCase() !== expectedMethod.toUpperCase()) return false;
  if (clove.path !== expectedPath) return false;
  if (!verifySignedPeerLeaseRecord(lease)) return false;
  if (lease.nodeInfo.distributedId.toLowerCase() !== expectedDistributedId.toLowerCase()) return false;
  if (
    clove.classicalPublicKeyPem !== lease.nodeInfo.classicalPublicKeyPem ||
    clove.pqcPublicKeyHex !== lease.nodeInfo.pqcPublicKeyHex
  ) {
    return false;
  }
  try {
    return verifyHybrid(
      canonicalResponseTranscript(clove),
      clove.signature,
      clove.classicalPublicKeyPem,
      clove.pqcPublicKeyHex
    );
  } catch {
    return false;
  }
}

export function encryptGarlicEnvelope(
  payload: unknown,
  recipientPublicKeyPem: string,
  recipientMlKemPublicKeyHex: string,
  hopId: string,
  aadContext: string
): GarlicEncryptedEnvelope {
  if (!isRealMlKem768PublicKey(recipientMlKemPublicKeyHex)) {
    throw new Error("Recipient garlic hop does not publish a real ML-KEM-768 public key (fail-closed)");
  }
  const eph = generateKeyPairSync("x25519");
  const ephPubPem = eph.publicKey.export({ type: "spki", format: "pem" }).toString();
  const ephPrivPem = eph.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const enc = hybridEncapsulate({
    ephemeralPrivateKeyPem: ephPrivPem,
    recipientX25519PublicKeyPem: recipientPublicKeyPem,
    recipientMlKem768PublicKeyHex: recipientMlKemPublicKeyHex,
    context: `dnis-clove:${hopId}:${aadContext}`
  });
  const key = enc.key;
  const nonce = randomBytes(12);
  const plaintext = padToFixedRecord(Buffer.from(JSON.stringify(payload), "utf8"));
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(`elysiumx2-dnis-clove:${hopId}:${aadContext}:${enc.mlKemCiphertextHex}`, "utf8"), {
    plaintextLength: plaintext.length
  });
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ephemeralPublicKeyPem: ephPubPem,
    mlKemCiphertextHex: enc.mlKemCiphertextHex,
    handshakeMode: HYBRID_HANDSHAKE_MODE,
    hopId,
    nonceHex: nonce.toString("hex"),
    authTagHex: tag.toString("hex"),
    paddedCiphertextBase64: ct.toString("base64")
  };
}

/** Registry of ML-KEM-768 decapsulation keys by public key, so legacy call sites keep working. */
const mlKemPrivateByPublic = new Map<string, string>();

export function registerMlKemPrivateKey(publicKeyHex: string, privateKeyHex: string): void {
  mlKemPrivateByPublic.set(publicKeyHex.toLowerCase(), privateKeyHex);
}

export function decryptGarlicEnvelope<T>(
  envelope: GarlicEncryptedEnvelope,
  recipientPrivateKeyPem: string,
  recipientMlKemPublicKeyHex: string,
  aadContext: string,
  recipientMlKemPrivateKeyHex?: string
): T {
  const priv = recipientMlKemPrivateKeyHex ?? mlKemPrivateByPublic.get(recipientMlKemPublicKeyHex.toLowerCase());
  if (!priv || !envelope.mlKemCiphertextHex) {
    throw new Error("Missing ML-KEM-768 decapsulation key or ciphertext (fail-closed)");
  }
  const key = hybridDecapsulate({
    recipientX25519PrivateKeyPem: recipientPrivateKeyPem,
    ephemeralX25519PublicKeyPem: envelope.ephemeralPublicKeyPem,
    recipientMlKem768PrivateKeyHex: priv,
    mlKemCiphertextHex: envelope.mlKemCiphertextHex,
    context: `dnis-clove:${envelope.hopId}:${aadContext}`
  });
  const nonce = Buffer.from(envelope.nonceHex, "hex");
  const tag = Buffer.from(envelope.authTagHex, "hex");
  const ct = Buffer.from(envelope.paddedCiphertextBase64, "base64");
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  decipher.setAAD(
    Buffer.from(`elysiumx2-dnis-clove:${envelope.hopId}:${aadContext}:${envelope.mlKemCiphertextHex}`, "utf8"),
    { plaintextLength: ct.length }
  );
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

const VIEW_ONLY_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

export function rewriteRootRelativeLinks(html: string, distributedId: string): string {
  const prefix = `/dnis/${distributedId}`;
  return html.replace(
    /\b(href|src|action|poster|data-src)\s*=\s*("|')\/(?!\/)([^"']*)\2/gi,
    (match, attr: string, quote: string, rest: string) => {
      if (rest.startsWith("dnis/" + distributedId + "/") || rest === "dnis/" + distributedId) return match;
      return `${attr}=${quote}${prefix}/${rest}${quote}`;
    }
  );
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

export function normalizePeerEndpoint(raw: string | undefined | null): string {
  if (raw === undefined || raw === null) return "";
  const trimmed = String(raw).trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  if (/^https?:\/?$/i.test(trimmed)) return "";
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return "";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "";
  if (!u.hostname || !u.port) return "";
  if (u.username || u.password) return "";
  if (u.pathname !== "/" && u.pathname !== "") return "";
  const port = Number.parseInt(u.port, 10);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return "";
  return `${u.protocol}//${u.host}`;
}

/**
 * Parse a signed Peer-Card / invite URI:
 *   dnis-peer://<host:port>/?address=<label.nodeId>
 * or dnis-peer://<base64url-json>.
 */
export function parsePeerCardUri(uri: string): { endpoint: string; address?: string } | null {
  const raw = uri.trim();
  if (!/^dnis-peer:\/\//i.test(raw)) return null;
  const rest = raw.slice("dnis-peer://".length);
  try {
    const u = new URL(`http://${rest}`);
    if (u.hostname && u.port) {
      const ep = normalizePeerEndpoint(`http://${u.host}`);
      if (!ep) return null;
      const address = u.searchParams.get("address") ?? undefined;
      return { endpoint: ep, address };
    }
  } catch {
    // fall through to base64 form
  }
  try {
    const decoded = JSON.parse(Buffer.from(rest.replace(/\/$/, ""), "base64url").toString("utf8")) as {
      endpoint?: string;
      address?: string;
    };
    const ep = normalizePeerEndpoint(decoded.endpoint ?? "");
    if (!ep) return null;
    return { endpoint: ep, address: decoded.address };
  } catch {
    return null;
  }
}

export function buildPeerCardUri(endpoint: string, address: string): string {
  const norm = normalizePeerEndpoint(endpoint);
  if (!norm) throw new Error(`Invalid peer endpoint: ${endpoint}`);
  const u = new URL(norm);
  return `dnis-peer://${u.host}/?address=${encodeURIComponent(address)}`;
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
  private readonly stateDir?: string;
  private zkDiscoverable: boolean;
  private readonly advertiseEndpointOption?: string;
  private readonly lanDiscovery: boolean;
  private lanSocket: UdpSocket | null = null;
  private readonly containerInstanceId = randomBytes(16).toString("hex");
  private registrationToken: ContainerRegistrationToken | null = null;
  private readonly ipReplacementTable = new Map<string, IpReplacementEntry>();
  private readonly serviceEndpoints = new Map<DnisSubProtocol, string>();
  private readonly identitySource: IdentitySource;

  private boundGatewayPort = 0;
  private boundPeerPort = 0;

  constructor(options: DnisSiteDaemonOptions = {}) {
    this.stateDir = options.stateDir;
    const params = readContainerParams(options.stateDir);
    // Precedence: explicit options > container-params.json > defaults.
    const label = sanitizeSiteLabel(options.label ?? params?.label ?? "dnis-site");
    const canonical = options.distributedId ?? params?.distributedId;
    const ceremonyKeys = options.ceremonyKeyPair ?? readCeremonyKeyPair(options.stateDir, options.ceremonyKeysPath);
    const base = options.identity ?? loadOrCreateIdentity(label, options.stateDir);
    this.identity = ensureRealMlKemHop(bindCanonicalIdentity(base, canonical, ceremonyKeys, options.ceremonyDelegation));
    this.identitySource = this.identity.identitySource ?? "self-generated";
    if (options.stateDir && !options.identity) {
      try {
        writeFileSync(join(options.stateDir, "site-identity.json"), JSON.stringify(this.identity, null, 2), { mode: 0o600 });
      } catch {
        // non-fatal
      }
    }
    this.zkDiscoverable = options.zkDiscoverable ?? params?.zkDiscoverable ?? true;
    this.advertiseEndpointOption = options.advertiseEndpoint ?? params?.advertiseEndpoint;
    this.lanDiscovery = options.lanDiscovery ?? process.env["DNIS_LAN_DISCOVERY"] === "1";
    if (options.ircEndpoint) this.serviceEndpoints.set("irc", options.ircEndpoint);
    else if (process.env["DNIS_IRC_ENDPOINT"]) this.serviceEndpoints.set("irc", process.env["DNIS_IRC_ENDPOINT"]!);
    if (options.gopherEndpoint) this.serviceEndpoints.set("gopher", options.gopherEndpoint);
    this.primaryDistributedId = this.identity.distributedId;
    this.requestedGatewayPort = options.gatewayPort ?? DEFAULT_GATEWAY_PORT;
    this.peerBind = options.peerBind ?? "0.0.0.0";
    this.requestedPeerPort = options.peerPort ?? DEFAULT_PEER_PORT;
    this.gossipIntervalMs = options.gossipIntervalMs ?? 15_000;
    this.peerTimeoutMs = options.peerTimeoutMs ?? 10_000;
    this.autoSeedStarter = options.autoSeedStarter ?? false;

    const primarySite: LocalHostedSite = {
      distributedId: this.identity.distributedId,
      label: this.identity.label,
      siteDir: options.siteDir ? resolve(options.siteDir) : undefined,
      upstreamUrl: options.upstreamUrl,
      identity: this.identity
    };
    this.registerLocalSite(primarySite);

    const peers = options.peers ?? params?.peers ?? [];
    if (peers.length > 0) {
      for (const peer of peers) {
        this.addPeer(peer);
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
    const card = parsePeerCardUri(endpoint);
    const norm = card ? card.endpoint : normalizePeerEndpoint(endpoint);
    if (norm) this.bootstrapPeers.add(norm);
  }

  public get advertisedEndpoint(): string {
    if (this.advertiseEndpointOption) {
      const n = normalizePeerEndpoint(this.advertiseEndpointOption);
      if (n) return n;
    }
    return this.peerEndpointUrl;
  }

  public get isZkDiscoverable(): boolean {
    return this.zkDiscoverable;
  }

  public setZkDiscoverable(approved: boolean): void {
    this.zkDiscoverable = approved;
    this.registrationToken = null;
    if (this.stateDir) {
      try {
        writeFileSync(join(this.stateDir, "zk-discoverability.json"), JSON.stringify({ approved }), { mode: 0o600 });
      } catch {
        // ignore
      }
    }
  }

  public getSubProtocolSlots(): SubProtocolSlots {
    return {
      site: true,
      irc: this.serviceEndpoints.has("irc"),
      gopher: this.serviceEndpoints.has("gopher")
    };
  }

  public registerService(service: DnisSubProtocol, endpoint: string): boolean {
    if (service === "site") return false;
    const norm = normalizePeerEndpoint(endpoint);
    if (!norm) return false;
    try {
      const host = new URL(norm).hostname;
      if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") return false;
    } catch {
      return false;
    }
    this.serviceEndpoints.set(service, norm);
    this.registrationToken = null;
    return true;
  }

  public getIpReplacementTable(): IpReplacementEntry[] {
    const now = Date.now();
    const out: IpReplacementEntry[] = [];
    for (const [k, e] of this.ipReplacementTable) {
      if (e.expiresAt < now) {
        this.ipReplacementTable.delete(k);
        continue;
      }
      out.push({ ...e });
    }
    return out;
  }

  private syntheticIpFor(address: string, service: DnisSubProtocol): string {
    const h = sha3_256(`ElysiumX2/DNIS/SyntheticIp/${service}/${address.toLowerCase()}`);
    return `100.${64 + (h[0]! % 64)}.${h[1]!}.${(h[2]! % 254) + 1}`;
  }

  /** Update the IP Replacement Table ONLY after lease signature + identity binding + ZK liveness verification succeed. */
  private updateIpReplacementTable(record: SignedPeerLeaseRecord, endpoint: string): boolean {
    const info = record.nodeInfo;
    if (!verifySignedPeerLeaseRecord(record)) return false;
    if (!info.zkLiveness) return false;
    if (!verifyZkLivenessProof(info.zkLiveness, info.classicalPublicKeyPem, info.pqcPublicKeyHex, info.distributedId)) return false;
    const slots = info.subProtocols ?? { site: true, irc: false, gopher: false };
    for (const service of ["site", "irc", "gopher"] as DnisSubProtocol[]) {
      if (!slots[service]) continue;
      const key = `${info.distributedId.toLowerCase()}|${service}`;
      this.ipReplacementTable.set(key, {
        canonicalAddress: info.distributedId,
        service,
        syntheticIp: this.syntheticIpFor(info.distributedId, service),
        localRoute: service === "site"
          ? `/dnis/${info.distributedId}/`
          : service === "irc"
            ? `/dnis-irc/${info.distributedId}/`
            : `/dnis-gopher/${info.distributedId}/`,
        garlicHops: [info.garlicHop.hopId],
        zkOnline: true,
        lastVerifiedEpoch: info.zkLiveness.epoch,
        expiresAt: Math.min(info.expiresAt, info.zkLiveness.expiresAt),
        endpoint
      });
    }
    return true;
  }

  private registrationTranscript(t: Omit<ContainerRegistrationToken, "signature">): Buffer {
    return domainHash(
      "ElysiumX2/DNIS/ContainerRegistrationToken/v1",
      t.canonicalAddress,
      t.containerInstanceId,
      JSON.stringify(t.subProtocols),
      t.handshakeMode,
      t.identitySource,
      t.daemonClassicalPublicKeyPem,
      t.daemonPqcPublicKeyHex,
      t.genesisAnchorHex,
      String(t.issuedAt)
    );
  }

  public getRegistrationToken(): ContainerRegistrationToken {
    if (!this.registrationToken) {
      const unsigned: Omit<ContainerRegistrationToken, "signature"> = {
        schema: "elysiumx2-dnis-registration-token/1",
        canonicalAddress: this.identity.distributedId,
        containerInstanceId: this.containerInstanceId,
        subProtocols: this.getSubProtocolSlots(),
        handshakeMode: HYBRID_HANDSHAKE_MODE,
        identitySource: this.identitySource,
        daemonClassicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
        daemonPqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
        genesisAnchorHex: GENESIS_ANCHOR_HEX,
        issuedAt: Date.now()
      };
      this.registrationToken = {
        ...unsigned,
        signature: signHybrid(this.registrationTranscript(unsigned), this.identity.signingKeys)
      };
    }
    return this.registrationToken;
  }

  public getRegistrationTokenFingerprint(): string {
    return sha3_256(JSON.stringify(this.getRegistrationToken())).toString("hex");
  }

  public verifyRegistration(): {
    registered: boolean;
    handshakeMode: string;
    canonicalAddress: string;
    registrationTokenFingerprint: string;
    subProtocols: SubProtocolSlots;
    zkDiscoverable: boolean;
    zkLivenessVerified: boolean;
    identitySource: IdentitySource;
    identityBindingVerified: boolean;
    registrationToken: ContainerRegistrationToken;
  } {
    const token = this.getRegistrationToken();
    const { signature, ...unsigned } = token;
    let sigOk = false;
    try {
      sigOk = verifyHybrid(this.registrationTranscript(unsigned), signature, token.daemonClassicalPublicKeyPem, token.daemonPqcPublicKeyHex);
    } catch {
      sigOk = false;
    }
    const proof = this.buildZkLivenessProof();
    const zkOk = verifyZkLivenessProof(
      proof,
      this.identity.signingKeys.classicalPublicKeyPem,
      this.identity.signingKeys.pqcPublicKeyHex,
      this.identity.distributedId
    );
    const lease = this.buildSignedLeaseRecord();
    const bindingOk = verifyLeaseIdentityBinding(lease.nodeInfo);
    return {
      registered: sigOk && bindingOk && isRealMlKem768PublicKey(this.identity.garlicHop.mlKem768PublicKeyHex),
      handshakeMode: HYBRID_HANDSHAKE_MODE,
      canonicalAddress: this.identity.distributedId,
      registrationTokenFingerprint: this.getRegistrationTokenFingerprint(),
      subProtocols: this.getSubProtocolSlots(),
      zkDiscoverable: this.zkDiscoverable,
      zkLivenessVerified: zkOk,
      identitySource: this.identitySource,
      identityBindingVerified: bindingOk,
      registrationToken: token
    };
  }

  public buildZkLivenessProof(): ZkLivenessProof {
    return createZkLivenessProof({
      classicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
      classicalPrivateKeyPem: this.identity.signingKeys.classicalPrivateKeyPem,
      pqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
      canonicalAddress: this.identity.distributedId
    });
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
      expiresAt: leaseSet.expiresAt,
      advertisedEndpoint: this.boundPeerPort ? this.advertisedEndpoint : undefined,
      identitySource: this.identitySource,
      identityBinding: this.identity.identityBinding,
      subProtocols: this.getSubProtocolSlots(),
      zkDiscoverable: this.zkDiscoverable,
      // The epoch-bound ZK liveness proof is carried inside the signed LeaseSet.
      zkLiveness: this.buildZkLivenessProof(),
      registrationTokenFingerprint: this.getRegistrationTokenFingerprint()
    };
    if (!this.identity.identityBinding) delete nodeInfo.identityBinding;
    const signature = signHybrid(canonicalLeaseTranscript(nodeInfo), this.identity.signingKeys);
    return { nodeInfo, signature };
  }

  public buildLeaseDirectory(): PeerLeaseDirectory {
    return {
      self: this.buildSignedLeaseRecord(),
      advertisedEndpoint: this.boundPeerPort ? this.advertisedEndpoint : undefined,
      // Do not propagate peers that opted out of network-wide ZK discoverability.
      knownPeers: Array.from(this.knownPeersByAddress.values()).filter((entry) => entry.record.nodeInfo.zkDiscoverable !== false).map((entry) => ({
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
      const advertised = normalizePeerEndpoint(directory.self.nodeInfo.advertisedEndpoint ?? "");
      this.knownPeersByAddress.set(key, {
        endpoint: advertised || normEndpoint,
        record: directory.self,
        lastSyncedAt: Date.now()
      });
      this.updateIpReplacementTable(directory.self, advertised || normEndpoint);
      added++;
    }

    if (Array.isArray(directory?.knownPeers)) {
      for (const peer of directory.knownPeers) {
        if (!peer?.endpoint || !peer?.record) continue;
        const addr = peer.record.nodeInfo.distributedId.toLowerCase();
        if (addr === this.identity.distributedId.toLowerCase()) continue;
        if (!verifySignedPeerLeaseRecord(peer.record)) continue;
        const peerEp =
          normalizePeerEndpoint(peer.record.nodeInfo.advertisedEndpoint ?? "") || normalizePeerEndpoint(peer.endpoint);
        if (!peerEp) continue;
        this.knownPeersByAddress.set(addr, {
          endpoint: peerEp,
          record: peer.record,
          lastSyncedAt: Date.now()
        });
        if (peer.record.nodeInfo.zkDiscoverable !== false) this.bootstrapPeers.add(peerEp);
        this.updateIpReplacementTable(peer.record, peerEp);
        added++;
      }
    }
    return added;
  }

  public async syncPeers(): Promise<number> {
    const endpoints = new Set<string>(Array.from(this.bootstrapPeers).filter((e) => normalizePeerEndpoint(e)));
    for (const entry of this.knownPeersByAddress.values()) {
      if (normalizePeerEndpoint(entry.endpoint)) endpoints.add(entry.endpoint);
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

    if (this.lanDiscovery) this.startLanDiscovery();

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
    if (this.lanSocket) {
      try {
        this.lanSocket.close();
      } catch {
        // ignore
      }
      this.lanSocket = null;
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

  private jsonResponse(res: ServerResponse, status: number, payload: unknown): void {
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    res.end(JSON.stringify(payload));
  }

  private async handleGatewayApi(
    req: IncomingMessage,
    res: ServerResponse,
    pathname: string,
    parsedUrl: URL
  ): Promise<boolean> {
    const method = (req.method ?? "GET").toUpperCase();
    if (pathname === "/api/verify-registration" && (method === "GET" || method === "HEAD")) {
      this.jsonResponse(res, 200, { ok: true, ...this.verifyRegistration() });
      return true;
    }
    if (pathname === "/api/gossip-ping" && method === "GET") {
      const address = parsedUrl.searchParams.get("address") ?? this.localAddress;
      const result = await this.internalGossipPing(address);
      this.jsonResponse(res, result.ok ? 200 : result.statusCode, result);
      return true;
    }
    if (pathname === "/api/discoverability" && method === "POST") {
      const body = await readStreamBody(req, 64 * 1024);
      const parsed = JSON.parse(body.toString("utf8") || "{}") as { approved?: unknown };
      if (typeof parsed.approved !== "boolean") {
        this.jsonResponse(res, 400, { ok: false, error: "Body must be { approved: true|false }" });
        return true;
      }
      this.setZkDiscoverable(parsed.approved);
      this.jsonResponse(res, 200, {
        ok: true,
        zkDiscoverable: this.zkDiscoverable,
        message: parsed.approved
          ? "Approved Network Discoverability over Zero-Knowledge: broadcasting ZK-verified liveness and Network ID gossip."
          : "Network Discoverability over Zero-Knowledge not approved: local / direct-invite only."
      });
      return true;
    }
    if (pathname === "/api/discoverability" && method === "GET") {
      this.jsonResponse(res, 200, { ok: true, zkDiscoverable: this.zkDiscoverable });
      return true;
    }
    if (pathname === "/api/register-service" && method === "POST") {
      const body = await readStreamBody(req, 64 * 1024);
      const parsed = JSON.parse(body.toString("utf8") || "{}") as { service?: string; endpoint?: string };
      if ((parsed.service !== "irc" && parsed.service !== "gopher") || !parsed.endpoint) {
        this.jsonResponse(res, 400, { ok: false, error: "Body must be { service: 'irc'|'gopher', endpoint: 'http://127.0.0.1:<port>' }" });
        return true;
      }
      const ok = this.registerService(parsed.service, parsed.endpoint);
      this.jsonResponse(res, ok ? 200 : 400, { ok, subProtocols: this.getSubProtocolSlots() });
      return true;
    }
    if (pathname === "/api/ip-replacement-table" && method === "GET") {
      this.jsonResponse(res, 200, { ok: true, entries: this.getIpReplacementTable() });
      return true;
    }
    if (pathname === "/api/peer-card" && method === "POST") {
      const body = await readStreamBody(req, 64 * 1024);
      const parsed = JSON.parse(body.toString("utf8") || "{}") as { uri?: string };
      const card = parsed.uri ? parsePeerCardUri(parsed.uri) : null;
      if (!card) {
        this.jsonResponse(res, 400, { ok: false, error: "Invalid dnis-peer:// invite URI" });
        return true;
      }
      this.addPeer(card.endpoint);
      await this.syncPeers();
      this.jsonResponse(res, 200, { ok: true, endpoint: card.endpoint, address: card.address, knownPeers: this.getKnownPeers() });
      return true;
    }
    return false;
  }

  /** Internal DNIS gossip ping: verifies registration token binding, ZK liveness and IP Replacement Table reachability. */
  public async internalGossipPing(address: string): Promise<{
    ok: boolean;
    statusCode: number;
    address: string;
    online: boolean;
    zkLivenessVerified: boolean;
    registrationVerified: boolean;
    registrationTokenFingerprint?: string;
    reachableInIpReplacementTable: boolean;
    epoch: number;
    subProtocols?: SubProtocolSlots;
    mode: "local" | "peer" | "unreachable";
    error?: string;
  }> {
    const parsed = parseDnisAddress(address);
    const epoch = currentZkEpoch();
    if (!parsed) {
      return {
        ok: false, statusCode: 400, address, online: false, zkLivenessVerified: false,
        registrationVerified: false, reachableInIpReplacementTable: false, epoch, mode: "unreachable",
        error: "Invalid DNIS address"
      };
    }
    const canonical = parsed.canonical;
    if (this.localSites.has(canonical.toLowerCase())) {
      const reg = this.verifyRegistration();
      return {
        ok: reg.registered && reg.zkLivenessVerified,
        statusCode: 200,
        address: canonical,
        online: reg.zkLivenessVerified,
        zkLivenessVerified: reg.zkLivenessVerified,
        registrationVerified: reg.registered,
        registrationTokenFingerprint: reg.registrationTokenFingerprint,
        reachableInIpReplacementTable: true,
        epoch,
        subProtocols: reg.subProtocols,
        mode: "local"
      };
    }
    let entry = this.knownPeersByAddress.get(canonical.toLowerCase());
    if (!entry || !verifySignedPeerLeaseRecord(entry.record)) {
      await this.syncPeers();
      entry = this.knownPeersByAddress.get(canonical.toLowerCase());
    }
    if (!entry) {
      return {
        ok: false, statusCode: 404, address: canonical, online: false, zkLivenessVerified: false,
        registrationVerified: false, reachableInIpReplacementTable: false, epoch, mode: "unreachable",
        error: "DNIS address not known to local gossip mesh"
      };
    }
    try {
      const nonce = randomBytes(16).toString("hex");
      const pingRes = await httpRequestJson(`${entry.endpoint}/dnis-peer/ping`, {
        method: "POST",
        body: JSON.stringify({ address: canonical, nonce, epoch }),
        timeoutMs: this.peerTimeoutMs
      });
      const reply = JSON.parse(pingRes.body) as {
        nonce?: string;
        record?: SignedPeerLeaseRecord;
        registrationToken?: ContainerRegistrationToken;
      };
      const record = reply.record;
      const leaseOk = !!record && reply.nonce === nonce && verifySignedPeerLeaseRecord(record) &&
        record.nodeInfo.distributedId.toLowerCase() === canonical.toLowerCase();
      const zkOk = !!record && !!record.nodeInfo.zkLiveness && verifyZkLivenessProof(
        record.nodeInfo.zkLiveness,
        record.nodeInfo.classicalPublicKeyPem,
        record.nodeInfo.pqcPublicKeyHex,
        canonical
      );
      let regOk = false;
      const token = reply.registrationToken;
      if (token && record) {
        const { signature, ...unsigned } = token;
        try {
          regOk =
            token.canonicalAddress.toLowerCase() === canonical.toLowerCase() &&
            token.daemonClassicalPublicKeyPem === record.nodeInfo.classicalPublicKeyPem &&
            token.daemonPqcPublicKeyHex === record.nodeInfo.pqcPublicKeyHex &&
            token.genesisAnchorHex === GENESIS_ANCHOR_HEX &&
            verifyHybrid(
              this.registrationTranscript(unsigned),
              signature,
              token.daemonClassicalPublicKeyPem,
              token.daemonPqcPublicKeyHex
            ) &&
            (!record.nodeInfo.registrationTokenFingerprint ||
              record.nodeInfo.registrationTokenFingerprint === sha3_256(JSON.stringify(token)).toString("hex"));
        } catch {
          regOk = false;
        }
      }
      if (leaseOk && zkOk && record) {
        this.knownPeersByAddress.set(canonical.toLowerCase(), { endpoint: entry.endpoint, record, lastSyncedAt: Date.now() });
        this.updateIpReplacementTable(record, entry.endpoint);
      }
      const table = this.getIpReplacementTable().some(
        (e) => e.canonicalAddress.toLowerCase() === canonical.toLowerCase() && e.zkOnline
      );
      const ok = leaseOk && zkOk && regOk;
      return {
        ok,
        statusCode: ok ? 200 : 502,
        address: canonical,
        online: leaseOk && zkOk,
        zkLivenessVerified: zkOk,
        registrationVerified: regOk,
        registrationTokenFingerprint: record?.nodeInfo.registrationTokenFingerprint,
        reachableInIpReplacementTable: table,
        epoch,
        subProtocols: record?.nodeInfo.subProtocols,
        mode: "peer",
        error: ok ? undefined : "Internal DNIS gossip ping verification failed (fail-closed)"
      };
    } catch (err) {
      return {
        ok: false, statusCode: 502, address: canonical, online: false, zkLivenessVerified: false,
        registrationVerified: false, reachableInIpReplacementTable: false, epoch, mode: "unreachable",
        error: err instanceof Error ? err.message : String(err)
      };
    }
  }

  private async routeIrc(
    canonical: string,
    method: string,
    innerPath: string,
    headers: Record<string, string>,
    body: Buffer
  ): Promise<InternalHttpResult> {
    if (canonical.toLowerCase() === this.identity.distributedId.toLowerCase()) {
      const ep = this.serviceEndpoints.get("irc");
      if (!ep) {
        return {
          statusCode: 404,
          headers: { "content-type": "application/json; charset=utf-8" },
          body: Buffer.from(JSON.stringify({ ok: false, error: "No local IRC container registered" }), "utf8")
        };
      }
      return proxyToUpstream(ep, method, innerPath, headers, body, this.peerTimeoutMs);
    }
    return {
      statusCode: 501,
      headers: { "content-type": "application/json; charset=utf-8" },
      body: Buffer.from(
        JSON.stringify({ ok: false, error: "Remote IRC sub-protocol routing requires the peer IRC slot; not reachable from this gateway" }),
        "utf8"
      )
    };
  }

  private startLanDiscovery(): void {
    const group = "239.255.77.77";
    const port = 17779;
    try {
      const sock = createSocket({ type: "udp4", reuseAddr: true });
      this.lanSocket = sock;
      sock.on("message", (msg) => {
        try {
          const parsed = JSON.parse(msg.toString("utf8")) as { proto?: string; endpoint?: string; address?: string };
          if (parsed.proto !== "elysiumx2-dnis-lan-v1" || !parsed.endpoint) return;
          const ep = normalizePeerEndpoint(parsed.endpoint);
          if (!ep || ep === this.advertisedEndpoint) return;
          if (parsed.address && parsed.address.toLowerCase() === this.identity.distributedId.toLowerCase()) return;
          if (!this.bootstrapPeers.has(ep)) {
            this.bootstrapPeers.add(ep);
            void this.syncPeers();
          }
        } catch {
          // ignore malformed announcements
        }
      });
      sock.on("error", () => {
        try {
          sock.close();
        } catch {
          // ignore
        }
        this.lanSocket = null;
      });
      sock.bind(port, () => {
        try {
          sock.addMembership(group);
          sock.setMulticastTTL(1);
        } catch {
          // multicast unavailable
        }
        const announce = () => {
          if (!this.zkDiscoverable || !this.boundPeerPort) return;
          const payload = Buffer.from(
            JSON.stringify({
              proto: "elysiumx2-dnis-lan-v1",
              endpoint: this.lanAdvertisedEndpoint(),
              address: this.identity.distributedId
            }),
            "utf8"
          );
          try {
            sock.send(payload, port, group);
          } catch {
            // ignore
          }
        };
        announce();
        const t = setInterval(announce, 10_000);
        t.unref();
      });
      sock.unref();
    } catch {
      this.lanSocket = null;
    }
  }

  private lanAdvertisedEndpoint(): string {
    if (this.advertiseEndpointOption) return this.advertisedEndpoint;
    for (const list of Object.values(networkInterfaces())) {
      for (const ni of list ?? []) {
        if (ni.family === "IPv4" && !ni.internal) return `http://${ni.address}:${this.boundPeerPort}`;
      }
    }
    return this.advertisedEndpoint;
  }

  private async handleGatewayRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const rawUrl = req.url ?? "/";
      const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (pathname === "/health" && (req.method === "GET" || req.method === "HEAD")) {
        const reg = this.verifyRegistration();
        const payload = JSON.stringify({
          ok: true,
          localAddress: this.localAddress,
          gatewayPort: this.boundGatewayPort,
          peerPort: this.boundPeerPort,
          knownPeers: this.getKnownPeers(),
          hostedSites: this.getHostedSites(),
          registered: reg.registered,
          handshakeMode: reg.handshakeMode,
          canonicalAddress: reg.canonicalAddress,
          registrationTokenFingerprint: reg.registrationTokenFingerprint,
          subProtocols: reg.subProtocols,
          zkDiscoverable: reg.zkDiscoverable,
          zkLivenessVerified: reg.zkLivenessVerified,
          identitySource: reg.identitySource,
          advertisedEndpoint: this.advertisedEndpoint,
          peerCard: buildPeerCardUri(this.advertisedEndpoint, this.localAddress),
          ipReplacementTable: this.getIpReplacementTable()
        });
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        });
        res.end(req.method === "HEAD" ? undefined : payload);
        return;
      }

      if (await this.handleGatewayApi(req, res, pathname, parsedUrl)) return;

      const ircMatch = /^\/dnis-irc\/([^/]+)(\/.*)?$/.exec(pathname);
      const dnisMatch = ircMatch ?? /^\/dnis\/([^/]+)(\/.*)?$/.exec(pathname);
      const requestedService: DnisSubProtocol = ircMatch ? "irc" : "site";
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

      if (requestedService === "irc") {
        const ircResult = await this.routeIrc(parsedAddr.canonical, method, innerPath, safeHeaders, body);
        res.writeHead(ircResult.statusCode, ircResult.headers);
        res.end(method === "HEAD" ? undefined : ircResult.body);
        return;
      }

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
      const proxied = await proxyToUpstream(site.upstreamUrl, method, pathWithQuery, headers, body, this.peerTimeoutMs);
      return this.maybeRewriteHtml(proxied, site.distributedId);
    }

    const parsed = new URL(pathWithQuery, "http://dnis.local");
    const pathname = parsed.pathname;
    const siteKey = site.distributedId.toLowerCase();
    const hasCustomIndex = !!site.siteDir && existsSync(join(site.siteDir, "index.html")) && !this.seededStarterSites.has(siteKey);
    const viewOnlyDefault = !hasCustomIndex && !this.seededStarterSites.has(siteKey);

    if (viewOnlyDefault) {
      // Strictly view-only Apache-style default network page: no writes, no forms, no admin.
      if (method !== "GET" && method !== "HEAD") {
        return {
          statusCode: 405,
          headers: {
            "content-type": "text/plain; charset=utf-8",
            allow: "GET, HEAD",
            "content-security-policy": VIEW_ONLY_CSP
          },
          body: Buffer.from("Method Not Allowed: this DNIS default network page is view-only", "utf8")
        };
      }
      if (pathname === "/" || pathname === "/index.html") {
        return {
          statusCode: 200,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "content-security-policy": VIEW_ONLY_CSP,
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "x-elysium-dnis-view-only": "true"
          },
          body: Buffer.from(this.renderDefaultNetworkPage(site.distributedId), "utf8")
        };
      }
      if (pathname === "/style.css" && site.siteDir && existsSync(join(site.siteDir, "style.css"))) {
        // fall through to static serving
      } else {
        return {
          statusCode: 404,
          headers: { "content-type": "text/plain; charset=utf-8", "content-security-policy": VIEW_ONLY_CSP },
          body: Buffer.from("Not Found", "utf8")
        };
      }
    }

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
        statusCode: 404,
        headers: { "content-type": "text/plain; charset=utf-8" },
        body: Buffer.from("Not Found", "utf8")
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
    return this.maybeRewriteHtml(
      {
        statusCode: 200,
        headers: { "content-type": contentType },
        body: fileBuf
      },
      site.distributedId
    );
  }

  private maybeRewriteHtml(result: InternalHttpResult, distributedId: string): InternalHttpResult {
    const ct = (result.headers["content-type"] ?? "").toLowerCase();
    if (!ct.includes("text/html")) return result;
    const rewritten = rewriteRootRelativeLinks(result.body.toString("utf8"), distributedId);
    return { ...result, body: Buffer.from(rewritten, "utf8") };
  }

  private renderDefaultNetworkPage(distributedId: string): string {
    const reg = this.verifyRegistration();
    const proof = this.buildZkLivenessProof();
    const online = reg.zkLivenessVerified;
    const peers = this.knownPeersByAddress.size;
    const slots = reg.subProtocols;
    const active = (Object.keys(slots) as DnisSubProtocol[]).filter((k) => slots[k]);
    const status = online ? `ONLINE &middot; ZK-Verified (epoch ${proof.epoch})` : "OFFLINE";
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex" />
  <title>dnis://${escapeHtml(distributedId)} — DNIS Network Node</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f4f6f8; color: #1f2933; margin: 0; padding: 2rem 1rem; }
    main { max-width: 760px; margin: 0 auto; background: #fff; border: 1px solid #d9e2ec; border-radius: 10px; padding: 1.5rem 2rem; }
    h1 { font-size: 1.5rem; margin: 0 0 0.5rem; word-break: break-all; }
    .ok { color: #0b6b2e; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
    th, td { text-align: left; padding: 0.5rem; border-bottom: 1px solid #e4e7eb; vertical-align: top; }
    th { width: 42%; color: #52606d; font-weight: 600; }
    code { word-break: break-all; }
    .note { margin-top: 1.25rem; padding: 0.75rem 1rem; background: #eef4ff; border-left: 4px solid #3b82f6; }
    footer { margin-top: 1rem; color: #7b8794; font-size: 0.85rem; }
  </style>
</head>
<body>
  <main>
    <h1>It works! DNIS network node is active</h1>
    <p>View-only network verification page (no login, no write access, no administration).</p>
    <table>
      <tr><th>Verified DNIS Network ID</th><td><code>dnis://${escapeHtml(distributedId)}</code></td></tr>
      <tr><th>ZK Liveness</th><td class="ok">${status}</td></tr>
      <tr><th>ZK Discoverability approved</th><td>${reg.zkDiscoverable ? "Yes" : "No (direct-invite / local only)"}</td></tr>
      <tr><th>Container Registration</th><td>${reg.registered ? "Registered &amp; verified" : "Not verified"}</td></tr>
      <tr><th>Registration Token Fingerprint</th><td><code>${escapeHtml(reg.registrationTokenFingerprint)}</code></td></tr>
      <tr><th>Hybrid Handshake</th><td>${escapeHtml(reg.handshakeMode)}</td></tr>
      <tr><th>Identity Source</th><td>${escapeHtml(reg.identitySource)}</td></tr>
      <tr><th>Active Sub-Protocol Services</th><td>${escapeHtml(active.join(", "))}</td></tr>
      <tr><th>Gossip Peer Count</th><td>${peers}</td></tr>
    </table>
    <p class="note">This node is active on the DNIS network and is awaiting a front-facing site. Place an <code>index.html</code> in the container <code>www/</code> directory to publish a website at this address.</p>
    <footer>ElysiumX&sup2; DNIS Site Daemon &middot; read-only</footer>
  </main>
</body>
</html>`;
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

    // Re-verify cached lease record before sending; refresh expired leases once via gossip.
    if (!verifySignedPeerLeaseRecord(peerEntry.record)) {
      await this.syncPeers();
      const refreshedLease = this.knownPeersByAddress.get(key);
      if (refreshedLease && verifySignedPeerLeaseRecord(refreshedLease.record)) {
        peerEntry = refreshedLease;
      }
    }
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
    const replyKem = generateMlKem768KeyPair();
    const replyMlKemHex = replyKem.mlKem768PublicKeyHex;
    registerMlKemPrivateKey(replyMlKemHex, replyKem.mlKem768PrivateKeyHex);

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
    const verified = verifySignedGarlicResponseWithLease(
      responseClove,
      peerEntry.record,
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
        if (incoming && Array.isArray(incoming.knownPeers)) {
          const senderEndpoint =
            normalizePeerEndpoint(incoming.self?.nodeInfo?.advertisedEndpoint ?? "") ||
            normalizePeerEndpoint(incoming.advertisedEndpoint ?? "");
          this.mergePeerDirectory(senderEndpoint, {
            self: incoming.self ?? null,
            advertisedEndpoint: incoming.advertisedEndpoint,
            knownPeers: incoming.knownPeers
          });
        }
        const dir = this.buildLeaseDirectory();
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(dir));
        return;
      }

      if (pathname === "/dnis-peer/ping" && req.method === "POST") {
        const body = await readStreamBody(req, 64 * 1024);
        const ping = JSON.parse(body.toString("utf8") || "{}") as { address?: string; nonce?: string };
        const target = (ping.address ?? "").toLowerCase();
        if (target && !this.localSites.has(target)) {
          this.jsonResponse(res, 404, { ok: false, error: "DNIS address not hosted on this node" });
          return;
        }
        this.jsonResponse(res, 200, {
          ok: true,
          nonce: ping.nonce,
          record: this.buildSignedLeaseRecord(),
          registrationToken: this.getRegistrationToken(),
          advertisedEndpoint: this.advertisedEndpoint
        });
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

function params0Label(stateDir: string | undefined): string {
  // Best-effort label discovery: if DNIS_STATE_DIR points at ~/.elysiumx2-dnis/<label>, use its basename.
  if (!stateDir) return "dnis-site";
  const base = stateDir.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? "dnis-site";
  return base || "dnis-site";
}

export function parseServeCliArgs(argv: string[]): DnisSiteDaemonOptions {
  const peers: string[] = [];
  if (process.env["DNIS_PEERS"]) {
    for (const p of process.env["DNIS_PEERS"].split(",")) {
      if (p.trim()) peers.push(p.trim());
    }
  }

  let label: string | undefined = process.env["DNIS_LABEL"];
  let ceremonyKeysPath = process.env["DNIS_CEREMONY_KEYS"];
  let advertiseEndpoint = process.env["DNIS_ADVERTISE_ENDPOINT"];
  let zkDiscoverable: boolean | undefined =
    process.env["DNIS_ZK_DISCOVERABLE"] === undefined ? undefined : process.env["DNIS_ZK_DISCOVERABLE"] !== "0";
  let lanDiscovery: boolean | undefined = process.env["DNIS_LAN_DISCOVERY"] === undefined ? undefined : process.env["DNIS_LAN_DISCOVERY"] === "1";
  let ircEndpoint = process.env["DNIS_IRC_ENDPOINT"];
  const gatewayPortExplicit = !!process.env["DNIS_GATEWAY_PORT"];
  const peerPortExplicit = !!process.env["DNIS_PEER_PORT"];
  let gatewayPortSet = gatewayPortExplicit;
  let peerPortSet = peerPortExplicit;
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
    } else if (arg === "--zk-discoverable" && next) {
      zkDiscoverable = !(next === "0" || next.toLowerCase() === "false" || next.toLowerCase() === "no");
      i++;
    } else if (arg === "--ceremony-keys" && next) {
      ceremonyKeysPath = next;
      i++;
    } else if (arg === "--advertise-endpoint" && next) {
      advertiseEndpoint = next;
      i++;
    } else if (arg === "--lan-discovery") {
      lanDiscovery = true;
    } else if (arg === "--irc-endpoint" && next) {
      ircEndpoint = next;
      i++;
    } else if (arg === "--peer-card" && next) {
      peers.push(next);
      i++;
    }
    if (arg === "--gateway-port") gatewayPortSet = true;
    if (arg === "--peer-port") peerPortSet = true;
  }

  const cleanLabel = label !== undefined ? sanitizeSiteLabel(label) : undefined;
  const paramsPreview = readContainerParams(stateDir ?? join(homedir(), ".elysiumx2-dnis", cleanLabel ?? sanitizeSiteLabel(params0Label(stateDir))));
  const effectiveLabel = cleanLabel ?? sanitizeSiteLabel(paramsPreview?.label ?? "dnis-site");
  const resolvedStateDir = stateDir ?? join(homedir(), ".elysiumx2-dnis", effectiveLabel);
  const params = readContainerParams(resolvedStateDir);
  const resolvedSiteDir = siteDir ?? params?.siteDir ?? join(resolvedStateDir, "www");
  if (!gatewayPortSet && params?.gatewayPort) gatewayPort = params.gatewayPort;
  if (!peerPortSet && params?.peerPort) peerPort = params.peerPort;
  if (peers.length === 0 && params?.peers) peers.push(...params.peers);
  if (zkDiscoverable === undefined && params?.zkDiscoverable !== undefined) zkDiscoverable = params.zkDiscoverable;

  return {
    label: cleanLabel ?? (params?.label ? sanitizeSiteLabel(params.label) : undefined),
    ceremonyKeysPath,
    advertiseEndpoint,
    zkDiscoverable,
    lanDiscovery,
    ircEndpoint,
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
