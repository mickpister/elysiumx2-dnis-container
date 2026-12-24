import {
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual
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
import { isIP } from "node:net";
import { lookup as dnsLookup } from "node:dns/promises";
import { extname, join, normalize, resolve } from "node:path";
import {
  domainHash,
  generateHybridSigningKeyPair,
  hkdfSha3_256,
  sha3_256,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair,
  isRealMlDsa65KeyPair,
  isRealMlDsa65PublicKey
} from "../crypto/primitives.js";
import {
  derive14CharBase58NodeId,
  verifyBusyBoxPowCeremony,
  type BusyBoxCeremonyResult
} from "../crypto/identity-ceremony.js";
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
  /** Standalone elysium-irc:// Network Integration ID of the registered IRC container, if any. */
  ircNetworkId?: string;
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
  /**
   * Public BusyBox ceremony evidence proving that the ceremony key really derives canonicalAddress
   * (PoW witness + IC_container + 14-char Base58 node ID + CSR hybrid signature). Required.
   */
  ceremonyEvidence?: BusyBoxCeremonyResult;
  /** scrypt cost used by the ceremony KDF (default 1024). */
  ceremonyKdfCost?: number;
}

export interface ContainerRegistrationToken {
  schema: "elysiumx2-dnis-registration-token/1" | "elysiumx2-dnis-registration-token/2";
  canonicalAddress: string;
  containerInstanceId: string;
  subProtocols: SubProtocolSlots;
  handshakeMode: string;
  identitySource: IdentitySource;
  daemonClassicalPublicKeyPem: string;
  daemonPqcPublicKeyHex: string;
  genesisAnchorHex: string;
  issuedAt: number;
  /** Hard expiry (issuedAt + REGISTRATION_TOKEN_TTL_MS). */
  expiresAt: number;
  /** Ping nonce this token is bound to (empty string for non-ping tokens). */
  pingNonce: string;
  signature: HybridSignatureEnvelope;
}

export const REGISTRATION_TOKEN_TTL_MS = 5 * 60_000;
export const MAX_KNOWN_PEERS = 512;
export const MAX_BOOTSTRAP_PEERS = 512;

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
  /** Public ceremony evidence (BusyBoxCeremonyResult) proving the ceremony key derives the canonical address. */
  ceremonyEvidence?: BusyBoxCeremonyResult;
  /** scrypt cost used by the ceremony (default 1024). */
  ceremonyKdfCost?: number;
  /** Allow loopback peer endpoints (local multi-node tests only; env DNIS_ALLOW_LOOPBACK_PEERS=1). */
  allowLoopbackPeers?: boolean;
  /** Allow RFC1918 / unique-local LAN peer endpoints (env DNIS_ALLOW_LAN_PEERS=1; implied by LAN discovery). */
  allowLanPeers?: boolean;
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

/** Parse a standalone IRC Network Integration ID: elysium-irc://<label>.<nodeId> or <label>.<nodeId>. */
export function parseIrcNetworkId(raw: string): string | null {
  const cleaned = raw.trim();
  if (!cleaned) return null;
  const body = cleaned.replace(/^elysium-irc:\/\//i, "").replace(/^dnis:\/\//i, "");
  const parsed = parseDnisAddress(body);
  return parsed ? parsed.canonical : null;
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

function readPersistedZkDiscoverability(stateDir: string | undefined): boolean | undefined {
  if (!stateDir) return undefined;
  const file = join(stateDir, "zk-discoverability.json");
  if (!existsSync(file)) return undefined;
  try {
    const raw = JSON.parse(readFileSync(file, "utf8")) as { approved?: unknown };
    return typeof raw.approved === "boolean" ? raw.approved : undefined;
  } catch {
    return undefined;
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
      if (
        kp.classicalPublicKeyPem &&
        kp.classicalPrivateKeyPem &&
        kp.pqcPublicKeyHex &&
        kp.pqcSecretSeedHex &&
        isRealMlDsa65KeyPair(kp as HybridSigningKeyPair)
      ) {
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

export interface CeremonyEvidenceFile {
  ceremony?: BusyBoxCeremonyResult;
  kdfCost?: number;
}

/** Load the public ceremony evidence (ceremony-evidence.json or ceremony-bundle.json) from the state dir. */
function readCeremonyEvidence(
  stateDir: string | undefined,
  explicit?: BusyBoxCeremonyResult,
  explicitKdfCost?: number
): { evidence: BusyBoxCeremonyResult; kdfCost: number } | null {
  if (explicit) return { evidence: explicit, kdfCost: explicitKdfCost ?? 1024 };
  if (!stateDir) return null;
  for (const name of ["ceremony-evidence.json", "ceremony-bundle.json", "ceremony-delegation.json"]) {
    const file = join(stateDir, name);
    if (!existsSync(file)) continue;
    try {
      const raw = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      const ev = (raw["ceremony"] ?? raw["ceremonyEvidence"] ?? (raw["distributedId"] ? raw : undefined)) as
        | BusyBoxCeremonyResult
        | undefined;
      if (ev && typeof ev.distributedId === "string" && typeof ev.icFingerprintHex === "string") {
        const cost = typeof raw["kdfCost"] === "number" ? (raw["kdfCost"] as number) : typeof raw["ceremonyKdfCost"] === "number" ? (raw["ceremonyKdfCost"] as number) : 1024;
        return { evidence: ev, kdfCost: explicitKdfCost ?? cost };
      }
    } catch {
      // ignore unreadable evidence
    }
  }
  return null;
}

/** Load a ceremony-signed delegation (ceremony-delegation.json) from the state dir. */
function readCeremonyDelegation(stateDir: string | undefined, explicit?: CeremonyIdentityBinding): CeremonyIdentityBinding | undefined {
  if (explicit) return explicit;
  if (!stateDir) return undefined;
  const file = join(stateDir, "ceremony-delegation.json");
  if (!existsSync(file)) return undefined;
  try {
    const raw = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
    const b = (raw["binding"] ?? raw["delegation"] ?? raw) as CeremonyIdentityBinding;
    if (b && b.kind === "ceremony-delegation" && b.signature) return b;
  } catch {
    // ignore
  }
  return undefined;
}

/**
 * Verify that public ceremony evidence proves the ceremony public keys derive the canonical address.
 */
/**
 * Create a ceremony-signed delegation authorizing a daemon key for the ceremony's canonical address.
 * Must be produced by the holder of the ceremony private key (e.g. the wizard / browser ceremony).
 */
export function createCeremonyDelegation(params: {
  ceremony: BusyBoxCeremonyResult;
  ceremonyKeyPair: HybridSigningKeyPair;
  daemonClassicalPublicKeyPem: string;
  daemonPqcPublicKeyHex: string;
  kdfCost?: number;
}): CeremonyIdentityBinding {
  const kdfCost = params.kdfCost ?? 1024;
  if (
    params.ceremony.containerPublicKeyPem !== params.ceremonyKeyPair.classicalPublicKeyPem ||
    params.ceremony.containerPqcPublicKeyHex !== params.ceremonyKeyPair.pqcPublicKeyHex
  ) {
    throw new CeremonyIdentityError("Ceremony keypair does not match the ceremony evidence public keys");
  }
  if (
    !verifyCeremonyEvidenceForAddress(
      params.ceremony,
      params.ceremony.distributedId,
      params.ceremonyKeyPair.classicalPublicKeyPem,
      params.ceremonyKeyPair.pqcPublicKeyHex,
      kdfCost
    )
  ) {
    throw new CeremonyIdentityError("Ceremony evidence failed verification");
  }
  return {
    kind: "ceremony-delegation",
    canonicalAddress: params.ceremony.distributedId,
    ceremonyClassicalPublicKeyPem: params.ceremonyKeyPair.classicalPublicKeyPem,
    ceremonyPqcPublicKeyHex: params.ceremonyKeyPair.pqcPublicKeyHex,
    ceremonyEvidence: params.ceremony,
    ceremonyKdfCost: kdfCost,
    signature: signHybrid(
      ceremonyDelegationTranscript(
        params.ceremony.distributedId,
        params.daemonClassicalPublicKeyPem,
        params.daemonPqcPublicKeyHex
      ),
      params.ceremonyKeyPair
    )
  };
}

export function verifyCeremonyEvidenceForAddress(
  evidence: BusyBoxCeremonyResult | undefined,
  canonicalAddress: string,
  ceremonyClassicalPublicKeyPem: string,
  ceremonyPqcPublicKeyHex: string,
  kdfCost = 1024
): boolean {
  try {
    if (!evidence) return false;
    const parsed = parseDnisAddress(canonicalAddress);
    if (!parsed) return false;
    if (evidence.distributedId !== parsed.canonical) return false;
    if (evidence.label !== parsed.label || evidence.nodeIdB58 !== parsed.nodeId) return false;
    if (evidence.containerPublicKeyPem !== ceremonyClassicalPublicKeyPem) return false;
    if (evidence.containerPqcPublicKeyHex !== ceremonyPqcPublicKeyHex) return false;
    if (!Number.isInteger(kdfCost) || kdfCost < 2 || kdfCost > 1_048_576 || (kdfCost & (kdfCost - 1)) !== 0) return false;
    return verifyBusyBoxPowCeremony(evidence, undefined, kdfCost).valid;
  } catch {
    return false;
  }
}

export class CeremonyIdentityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyIdentityError";
  }
}

/**
 * Bind a daemon identity to the browser's canonical ceremony address <label>.<nodeId>.
 * - If the canonical address is directly derived from the daemon's own signing keys, use it as-is.
 * - If the ceremony keypair is available AND public ceremony evidence proves that key derives the
 *   canonical address, the daemon signs AS the ceremony key.
 * - Otherwise a ceremony-signed delegation authorizing this daemon key is required, and it is only
 *   accepted when it verifies against the ceremony key AND the ceremony evidence proves that key
 *   derives the canonical address.
 * - Any unverifiable claim to a foreign canonical address fails closed (throws); there is no
 *   self-signed delegation fallback.
 */
function bindCanonicalIdentity(
  base: SiteDaemonIdentity,
  canonical: string | undefined,
  ceremonyKeys: HybridSigningKeyPair | null,
  delegation: CeremonyIdentityBinding | undefined,
  evidenceInfo: { evidence: BusyBoxCeremonyResult; kdfCost: number } | null
): SiteDaemonIdentity {
  const parsed = canonical ? parseDnisAddress(canonical) : null;
  if (canonical && !parsed) {
    throw new CeremonyIdentityError(`Invalid canonical DNIS address: ${canonical}`);
  }
  if (!parsed) {
    return { ...base, identitySource: "self-generated", identityBinding: undefined };
  }
  if (
    parsed.canonical === base.distributedId &&
    verifySiteIdentityBinding(parsed.canonical, base.signingKeys.classicalPublicKeyPem, base.signingKeys.pqcPublicKeyHex)
  ) {
    return { ...base, identitySource: "self-generated", identityBinding: undefined };
  }
  if (ceremonyKeys) {
    const evidence = evidenceInfo?.evidence;
    const kdfCost = evidenceInfo?.kdfCost ?? 1024;
    if (
      !verifyCeremonyEvidenceForAddress(
        evidence,
        parsed.canonical,
        ceremonyKeys.classicalPublicKeyPem,
        ceremonyKeys.pqcPublicKeyHex,
        kdfCost
      )
    ) {
      throw new CeremonyIdentityError(
        `Ceremony keypair is not proven to derive ${parsed.canonical}: missing or invalid ceremony evidence (ceremony-evidence.json / ceremony-bundle.json)`
      );
    }
    const binding: CeremonyIdentityBinding = {
      kind: "ceremony-delegation",
      canonicalAddress: parsed.canonical,
      ceremonyClassicalPublicKeyPem: ceremonyKeys.classicalPublicKeyPem,
      ceremonyPqcPublicKeyHex: ceremonyKeys.pqcPublicKeyHex,
      ceremonyEvidence: evidence,
      ceremonyKdfCost: kdfCost,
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
  if (delegation) {
    const evidence = delegation.ceremonyEvidence ?? evidenceInfo?.evidence;
    const kdfCost = delegation.ceremonyKdfCost ?? evidenceInfo?.kdfCost ?? 1024;
    const candidate: CeremonyIdentityBinding = { ...delegation, ceremonyEvidence: evidence, ceremonyKdfCost: kdfCost };
    const info = {
      distributedId: parsed.canonical,
      label: parsed.label,
      nodeId: parsed.nodeId,
      classicalPublicKeyPem: base.signingKeys.classicalPublicKeyPem,
      pqcPublicKeyHex: base.signingKeys.pqcPublicKeyHex,
      identitySource: "ceremony-delegation" as IdentitySource,
      identityBinding: candidate
    } as PeerPublicNodeInfo;
    if (verifyLeaseIdentityBinding(info)) {
      return {
        ...base,
        label: parsed.label,
        nodeId: parsed.nodeId,
        distributedId: parsed.canonical,
        identitySource: "ceremony-delegation",
        identityBinding: candidate
      };
    }
    throw new CeremonyIdentityError(
      `Ceremony delegation for ${parsed.canonical} failed verification (fail-closed)`
    );
  }
  throw new CeremonyIdentityError(
    `Refusing to claim ${parsed.canonical}: the address is not derived from this daemon's keys and no ceremony keypair or ceremony-signed delegation with valid ceremony evidence was provided (fail-closed)`
  );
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
        parsed?.garlicHop?.x25519PrivateKeyPem &&
        isRealMlDsa65KeyPair(parsed.signingKeys)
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
    nodeInfo.registrationTokenFingerprint ?? "",
    nodeInfo.ircNetworkId ?? ""
  );
}

/**
 * Verify that the advertised DNIS address is bound to the lease's signing keys:
 * either directly derived from the lease signing keys, or authorized by a ceremony binding that
 * (1) carries public ceremony evidence proving the ceremony key derives the claimed address,
 * (2) for ceremony-keypair identities, is signed by the lease key itself, and
 * (3) for delegated identities, carries a valid ceremony-key signature over this daemon key.
 */
export function verifyLeaseIdentityBinding(info: PeerPublicNodeInfo): boolean {
  const parsed = parseDnisAddress(info.distributedId);
  if (!parsed || parsed.label !== info.label || parsed.nodeId !== info.nodeId) return false;
  if (verifySiteIdentityBinding(info.distributedId, info.classicalPublicKeyPem, info.pqcPublicKeyHex)) {
    return true;
  }
  const b = info.identityBinding;
  if (!b || b.kind !== "ceremony-delegation") return false;
  if (info.identitySource !== "ceremony-keypair" && info.identitySource !== "ceremony-delegation") return false;
  if (typeof b.canonicalAddress !== "string" || b.canonicalAddress.toLowerCase() !== parsed.canonical.toLowerCase()) return false;
  if (!b.ceremonyClassicalPublicKeyPem || !b.ceremonyPqcPublicKeyHex) return false;
  if (
    !verifyCeremonyEvidenceForAddress(
      b.ceremonyEvidence,
      parsed.canonical,
      b.ceremonyClassicalPublicKeyPem,
      b.ceremonyPqcPublicKeyHex,
      b.ceremonyKdfCost ?? 1024
    )
  ) {
    return false;
  }
  if (info.identitySource === "ceremony-keypair") {
    if (
      b.ceremonyClassicalPublicKeyPem !== info.classicalPublicKeyPem ||
      b.ceremonyPqcPublicKeyHex !== info.pqcPublicKeyHex
    ) {
      return false;
    }
  } else if (
    b.ceremonyClassicalPublicKeyPem === info.classicalPublicKeyPem &&
    b.ceremonyPqcPublicKeyHex === info.pqcPublicKeyHex
  ) {
    // A "delegation" from the daemon key to itself is not a ceremony authorization.
    return false;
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
  // Real ML-DSA-65 key required.
  if (!isRealMlDsa65PublicKey(info.pqcPublicKeyHex)) return false;
  // A valid epoch-bound ZK liveness proof is mandatory on every accepted lease.
  if (!info.zkLiveness) return false;
  if (!verifyZkLivenessProof(info.zkLiveness, info.classicalPublicKeyPem, info.pqcPublicKeyHex, info.distributedId)) {
    return false;
  }
  if (typeof info.issuedAt !== "number" || !Number.isFinite(info.issuedAt)) return false;
  if (info.issuedAt > now + 5 * 60_000) return false;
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
  if (
    lease.nodeInfo.distributedId.toLowerCase() !== expectedDistributedId.toLowerCase() &&
    (lease.nodeInfo.ircNetworkId ?? "").toLowerCase() !== expectedDistributedId.toLowerCase()
  ) {
    return false;
  }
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

export interface PeerEndpointPolicy {
  /** Allow loopback peers (127.0.0.0/8, ::1, localhost). Default: DNIS_ALLOW_LOOPBACK_PEERS=1. */
  allowLoopback?: boolean;
  /** Allow RFC1918 / CGNAT / unique-local LAN peers. Default: DNIS_ALLOW_LAN_PEERS=1 or LAN discovery. */
  allowLan?: boolean;
}

export function defaultPeerEndpointPolicy(): PeerEndpointPolicy {
  return {
    allowLoopback: process.env["DNIS_ALLOW_LOOPBACK_PEERS"] === "1",
    allowLan: process.env["DNIS_ALLOW_LAN_PEERS"] === "1" || process.env["DNIS_LAN_DISCOVERY"] === "1"
  };
}

function parseIpv4(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const o = m.slice(1).map((x) => Number.parseInt(x, 10));
  return o.every((x) => x >= 0 && x <= 255) ? o : null;
}

function expandIpv6(host: string): number[] | null {
  let h = host.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  const zone = h.indexOf("%");
  if (zone >= 0) h = h.slice(0, zone);
  if (isIP(h) !== 6) return null;
  // Convert embedded IPv4 tail.
  const v4 = /:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
  if (v4) {
    const o = parseIpv4(v4[1]!);
    if (!o) return null;
    h = h.slice(0, v4.index) + ":" + ((o[0]! << 8) | o[1]!).toString(16) + ":" + ((o[2]! << 8) | o[3]!).toString(16);
  }
  const parts = h.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const fill = 8 - head.length - tail.length;
  if (parts.length === 1 && head.length !== 8) return null;
  if (fill < 0) return null;
  const groups = [...head, ...Array(parts.length === 2 ? fill : 0).fill("0"), ...tail].map((g) => Number.parseInt(g || "0", 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

type IpClass = "public" | "loopback" | "lan" | "blocked";

/** Classify an IP literal for outbound peer SSRF protection. */
export function classifyIpLiteral(host: string): IpClass | null {
  const h = host.replace(/^\[|\]$/g, "");
  const v4 = parseIpv4(h);
  if (v4) {
    const [a, b] = v4 as [number, number, number, number];
    if (a === 127) return "loopback";
    if (a === 0 || a >= 224) return "blocked"; // unspecified, multicast, reserved, broadcast
    if (a === 169 && b === 254) return "blocked"; // link-local / cloud metadata
    if (a === 10) return "lan";
    if (a === 172 && b >= 16 && b <= 31) return "lan";
    if (a === 192 && b === 168) return "lan";
    if (a === 100 && b >= 64 && b <= 127) return "lan"; // CGNAT
    if (a === 192 && b === 0 && v4[2] === 0) return "blocked";
    if (a === 198 && (b === 18 || b === 19)) return "blocked";
    return "public";
  }
  const g = expandIpv6(h);
  if (g) {
    if (g.every((x, i) => (i < 7 ? x === 0 : x === 1))) return "loopback";
    if (g.every((x) => x === 0)) return "blocked";
    // IPv4-mapped / IPv4-compatible
    if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) {
      const mapped = `${g[6]! >> 8}.${g[6]! & 0xff}.${g[7]! >> 8}.${g[7]! & 0xff}`;
      return classifyIpLiteral(mapped);
    }
    if ((g[0]! & 0xffc0) === 0xfe80) return "blocked"; // fe80::/10 link-local
    if ((g[0]! & 0xff00) === 0xff00) return "blocked"; // multicast
    if ((g[0]! & 0xfe00) === 0xfc00) return "lan"; // fc00::/7 unique local
    return "public";
  }
  return null;
}

function hostAllowedByPolicy(host: string, policy: PeerEndpointPolicy): boolean {
  const lower = host.toLowerCase().replace(/\.$/, "");
  let cls = classifyIpLiteral(lower);
  if (cls === null) {
    if (lower === "localhost" || lower.endsWith(".localhost")) cls = "loopback";
    else cls = "public"; // DNS name: resolved & checked again before connecting
  }
  if (cls === "blocked") return false;
  if (cls === "loopback") return policy.allowLoopback === true;
  if (cls === "lan") return policy.allowLan === true;
  return true;
}

/**
 * Strict syntax normalization of a peer endpoint (scheme/host/port only; no SSRF policy).
 */
export function normalizePeerEndpointSyntax(raw: string | undefined | null): string {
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
 * Normalize a peer endpoint and apply outbound SSRF policy: only http(s), and by default reject
 * loopback, RFC1918/CGNAT/ULA private ranges, link-local / cloud metadata, multicast and reserved
 * addresses. Returns "" when rejected.
 */
export function normalizePeerEndpoint(raw: string | undefined | null, policy: PeerEndpointPolicy = defaultPeerEndpointPolicy()): string {
  const norm = normalizePeerEndpointSyntax(raw);
  if (!norm) return "";
  try {
    const host = new URL(norm).hostname;
    return hostAllowedByPolicy(host, policy) ? norm : "";
  } catch {
    return "";
  }
}

/** Resolve DNS names and verify every resolved address satisfies the SSRF policy (DNS rebinding guard). */
export async function peerEndpointResolvesSafely(endpoint: string, policy: PeerEndpointPolicy): Promise<boolean> {
  try {
    const host = new URL(endpoint).hostname.replace(/^\[|\]$/g, "");
    if (isIP(host) || classifyIpLiteral(host) !== null) return hostAllowedByPolicy(host, policy);
    if (host.toLowerCase() === "localhost" || host.toLowerCase().endsWith(".localhost")) return policy.allowLoopback === true;
    const addrs = await dnsLookup(host, { all: true });
    if (addrs.length === 0) return false;
    return addrs.every((a) => hostAllowedByPolicy(a.address, policy));
  } catch {
    return false;
  }
}

export interface SignedLanAnnouncement {
  proto: "elysiumx2-dnis-lan-v2";
  endpoint: string;
  address: string;
  classicalPublicKeyPem: string;
  pqcPublicKeyHex: string;
  issuedAt: number;
  identitySource?: IdentitySource;
  identityBinding?: CeremonyIdentityBinding;
  signature: HybridSignatureEnvelope;
}

function lanAnnouncementTranscript(a: Omit<SignedLanAnnouncement, "signature">): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/SignedLanAnnouncement/v2",
    a.proto,
    a.endpoint,
    a.address.toLowerCase(),
    a.classicalPublicKeyPem,
    a.pqcPublicKeyHex,
    String(a.issuedAt),
    a.identitySource ?? "self-generated",
    a.identityBinding ? JSON.stringify(a.identityBinding) : ""
  );
}

/** Verify a LAN multicast announcement: fresh, hybrid-signed, and address bound to the signing key. */
export function verifySignedLanAnnouncement(a: SignedLanAnnouncement, now = Date.now()): boolean {
  try {
    if (!a || a.proto !== "elysiumx2-dnis-lan-v2" || !a.signature) return false;
    if (typeof a.endpoint !== "string" || typeof a.address !== "string") return false;
    if (!normalizePeerEndpointSyntax(a.endpoint)) return false;
    if (typeof a.issuedAt !== "number" || Math.abs(now - a.issuedAt) > 5 * 60_000) return false;
    const parsed = parseDnisAddress(a.address);
    if (!parsed) return false;
    const info = {
      distributedId: parsed.canonical,
      label: parsed.label,
      nodeId: parsed.nodeId,
      classicalPublicKeyPem: a.classicalPublicKeyPem,
      pqcPublicKeyHex: a.pqcPublicKeyHex,
      identitySource: a.identitySource,
      identityBinding: a.identityBinding
    } as PeerPublicNodeInfo;
    if (!verifyLeaseIdentityBinding(info)) return false;
    const { signature, ...unsigned } = a;
    return verifyHybrid(lanAnnouncementTranscript(unsigned), signature, a.classicalPublicKeyPem, a.pqcPublicKeyHex);
  } catch {
    return false;
  }
}

export interface SignedPeerCard {
  v: 1;
  endpoint: string;
  address: string;
  classicalPublicKeyPem: string;
  pqcPublicKeyHex: string;
  issuedAt: number;
  expiresAt: number;
  /** Present only on direct-invite cards issued by a node that opted out of discoverability. */
  invite?: string;
  identitySource?: IdentitySource;
  identityBinding?: CeremonyIdentityBinding;
  signature: HybridSignatureEnvelope;
}

export const PEER_CARD_TTL_MS = 7 * 24 * 60 * 60_000;

function peerCardTranscript(card: Omit<SignedPeerCard, "signature">): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/SignedPeerCard/v1",
    String(card.v),
    card.endpoint,
    card.address.toLowerCase(),
    card.classicalPublicKeyPem,
    card.pqcPublicKeyHex,
    String(card.issuedAt),
    String(card.expiresAt),
    card.invite ?? "",
    card.identitySource ?? "self-generated",
    card.identityBinding ? JSON.stringify(card.identityBinding) : ""
  );
}

/**
 * Verify a signed peer card: hybrid signature by the card's key, address bound to that key
 * (directly or via verified ceremony evidence/delegation), and not expired.
 */
export function verifySignedPeerCard(card: SignedPeerCard, now = Date.now()): boolean {
  try {
    if (!card || card.v !== 1 || !card.signature) return false;
    if (typeof card.endpoint !== "string" || typeof card.address !== "string") return false;
    if (!normalizePeerEndpointSyntax(card.endpoint)) return false;
    if (typeof card.expiresAt !== "number" || card.expiresAt < now) return false;
    if (typeof card.issuedAt !== "number" || card.issuedAt > now + 5 * 60_000) return false;
    const parsed = parseDnisAddress(card.address);
    if (!parsed) return false;
    const info = {
      distributedId: parsed.canonical,
      label: parsed.label,
      nodeId: parsed.nodeId,
      classicalPublicKeyPem: card.classicalPublicKeyPem,
      pqcPublicKeyHex: card.pqcPublicKeyHex,
      identitySource: card.identitySource,
      identityBinding: card.identityBinding
    } as PeerPublicNodeInfo;
    if (!verifyLeaseIdentityBinding(info)) return false;
    const { signature, ...unsigned } = card;
    return verifyHybrid(peerCardTranscript(unsigned), signature, card.classicalPublicKeyPem, card.pqcPublicKeyHex);
  } catch {
    return false;
  }
}

export interface ParsedPeerCard {
  endpoint: string;
  address?: string;
  invite?: string;
  signed: true;
  card: SignedPeerCard;
}

/**
 * Parse a SIGNED Peer-Card / invite URI: dnis-peer://<base64url-json SignedPeerCard>.
 * Unsigned cards are rejected (returns null).
 */
export function parsePeerCardUri(uri: string, policy: PeerEndpointPolicy = defaultPeerEndpointPolicy()): ParsedPeerCard | null {
  const raw = uri.trim();
  if (!/^dnis-peer:\/\//i.test(raw)) return null;
  const rest = raw.slice("dnis-peer://".length).replace(/\/$/, "");
  try {
    const card = JSON.parse(Buffer.from(rest, "base64url").toString("utf8")) as SignedPeerCard;
    if (!verifySignedPeerCard(card)) return null;
    const ep = normalizePeerEndpoint(card.endpoint, policy);
    if (!ep) return null;
    return { endpoint: ep, address: card.address, invite: card.invite, signed: true, card };
  } catch {
    return null;
  }
}

export function encodePeerCardUri(card: SignedPeerCard): string {
  return `dnis-peer://${Buffer.from(JSON.stringify(card), "utf8").toString("base64url")}`;
}

/** Unsigned legacy helper kept for syntax checks only; cards produced by daemons are signed. */
export function buildPeerCardUri(endpoint: string, address: string): string {
  const norm = normalizePeerEndpointSyntax(endpoint);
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
  private readonly allowLoopbackPeers: boolean;
  private readonly allowLanPeers: boolean;
  private ircNetworkId: string | undefined;
  private readonly invitedEndpoints = new Set<string>();
  private readonly inviteToken = randomBytes(24).toString("base64url");
  private readonly inviteTokensByEndpoint = new Map<string, string>();
  private readonly peerRateBuckets = new Map<string, { windowStart: number; count: number }>();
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
    const delegation = readCeremonyDelegation(options.stateDir, options.ceremonyDelegation);
    const evidenceInfo = readCeremonyEvidence(options.stateDir, options.ceremonyEvidence, options.ceremonyKdfCost);
    this.identity = ensureRealMlKemHop(bindCanonicalIdentity(base, canonical, ceremonyKeys, delegation, evidenceInfo));
    this.identitySource = this.identity.identitySource ?? "self-generated";
    if (options.stateDir && !options.identity) {
      try {
        writeFileSync(join(options.stateDir, "site-identity.json"), JSON.stringify(this.identity, null, 2), { mode: 0o600 });
      } catch {
        // non-fatal
      }
    }
    // Precedence: explicit option / env / CLI > persisted zk-discoverability.json > container-params.json > default true.
    this.zkDiscoverable = options.zkDiscoverable ?? readPersistedZkDiscoverability(options.stateDir) ?? params?.zkDiscoverable ?? true;
    this.allowLoopbackPeers = options.allowLoopbackPeers ?? process.env["DNIS_ALLOW_LOOPBACK_PEERS"] === "1";
    this.allowLanPeers =
      options.allowLanPeers ??
      (process.env["DNIS_ALLOW_LAN_PEERS"] === "1" || (options.lanDiscovery ?? process.env["DNIS_LAN_DISCOVERY"] === "1"));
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

  public peerPolicy(): PeerEndpointPolicy {
    return { allowLoopback: this.allowLoopbackPeers, allowLan: this.allowLanPeers };
  }

  private normalizeOutboundPeer(endpoint: string | undefined | null): string {
    return normalizePeerEndpoint(endpoint, this.peerPolicy());
  }

  private addBootstrapPeer(norm: string): void {
    if (!norm || this.bootstrapPeers.has(norm)) return;
    if (this.bootstrapPeers.size >= MAX_BOOTSTRAP_PEERS) {
      const oldest = this.bootstrapPeers.values().next().value as string | undefined;
      if (oldest) this.bootstrapPeers.delete(oldest);
    }
    this.bootstrapPeers.add(norm);
  }

  /** Add a bootstrap peer endpoint, or a SIGNED dnis-peer:// invite card (unsigned cards are rejected). */
  public addPeer(endpoint: string): boolean {
    if (/^dnis-peer:\/\//i.test(endpoint.trim())) {
      const card = parsePeerCardUri(endpoint, this.peerPolicy());
      if (!card) return false;
      this.addBootstrapPeer(card.endpoint);
      this.invitedEndpoints.add(card.endpoint);
      this.inviteTokensByEndpoint.set(card.endpoint, card.invite ?? "");
      return true;
    }
    const norm = this.normalizeOutboundPeer(endpoint);
    if (!norm) return false;
    this.addBootstrapPeer(norm);
    return true;
  }

  public get advertisedEndpoint(): string {
    if (this.advertiseEndpointOption) {
      const n = normalizePeerEndpointSyntax(this.advertiseEndpointOption);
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

  public registerService(service: DnisSubProtocol, endpoint: string, hostAddress?: string): boolean {
    if (service === "site") return false;
    const norm = normalizePeerEndpointSyntax(endpoint);
    if (!norm) return false;
    try {
      const host = new URL(norm).hostname;
      if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") return false;
    } catch {
      return false;
    }
    if (service === "irc" && hostAddress !== undefined && hostAddress !== null && String(hostAddress).trim() !== "") {
      const parsed = parseIrcNetworkId(String(hostAddress));
      if (!parsed) return false;
      this.ircNetworkId = parsed;
    }
    this.serviceEndpoints.set(service, norm);
    this.registrationToken = null;
    return true;
  }

  public getIrcNetworkId(): string | undefined {
    return this.ircNetworkId;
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
      String(t.issuedAt),
      String(t.expiresAt),
      t.pingNonce ?? ""
    );
  }

  private issueRegistrationToken(pingNonce = ""): ContainerRegistrationToken {
    const now = Date.now();
    const unsigned: Omit<ContainerRegistrationToken, "signature"> = {
      schema: "elysiumx2-dnis-registration-token/2",
      canonicalAddress: this.identity.distributedId,
      containerInstanceId: this.containerInstanceId,
      subProtocols: this.getSubProtocolSlots(),
      handshakeMode: HYBRID_HANDSHAKE_MODE,
      identitySource: this.identitySource,
      daemonClassicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
      daemonPqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
      genesisAnchorHex: GENESIS_ANCHOR_HEX,
      issuedAt: now,
      expiresAt: now + REGISTRATION_TOKEN_TTL_MS,
      pingNonce
    };
    return {
      ...unsigned,
      signature: signHybrid(this.registrationTranscript(unsigned), this.identity.signingKeys)
    };
  }

  public getRegistrationToken(): ContainerRegistrationToken {
    if (this.registrationToken && this.registrationToken.expiresAt <= Date.now()) this.registrationToken = null;
    if (!this.registrationToken) {
      this.registrationToken = this.issueRegistrationToken("");
    }
    return this.registrationToken;
  }

  /** Stable registration fingerprint: hash of the registration identity fields (independent of token TTL / nonce). */
  public getRegistrationTokenFingerprint(): string {
    return domainHash(
      "ElysiumX2/DNIS/RegistrationFingerprint/v2",
      this.identity.distributedId,
      this.containerInstanceId,
      JSON.stringify(this.getSubProtocolSlots()),
      this.identity.signingKeys.classicalPublicKeyPem,
      this.identity.signingKeys.pqcPublicKeyHex,
      GENESIS_ANCHOR_HEX
    ).toString("hex");
  }

  /** Verify a registration token presented by a peer during an internal gossip ping. */
  public verifyPeerRegistrationToken(
    token: ContainerRegistrationToken | undefined,
    record: SignedPeerLeaseRecord,
    canonical: string,
    expectedNonce: string,
    now = Date.now()
  ): boolean {
    if (!token || !token.signature) return false;
    try {
      const { signature, ...unsigned } = token;
      if (token.schema !== "elysiumx2-dnis-registration-token/2") return false;
      if (typeof token.expiresAt !== "number" || typeof token.issuedAt !== "number") return false;
      if (token.expiresAt <= now) return false;
      if (token.issuedAt > now + 60_000) return false;
      if (token.expiresAt - token.issuedAt > REGISTRATION_TOKEN_TTL_MS + 1000) return false;
      if (!expectedNonce || token.pingNonce !== expectedNonce) return false;
      if (token.canonicalAddress.toLowerCase() !== canonical.toLowerCase()) return false;
      if (token.daemonClassicalPublicKeyPem !== record.nodeInfo.classicalPublicKeyPem) return false;
      if (token.daemonPqcPublicKeyHex !== record.nodeInfo.pqcPublicKeyHex) return false;
      if (token.genesisAnchorHex !== GENESIS_ANCHOR_HEX) return false;
      if (
        record.nodeInfo.registrationTokenFingerprint &&
        record.nodeInfo.registrationTokenFingerprint !==
          domainHash(
            "ElysiumX2/DNIS/RegistrationFingerprint/v2",
            token.canonicalAddress,
            token.containerInstanceId,
            JSON.stringify(token.subProtocols),
            token.daemonClassicalPublicKeyPem,
            token.daemonPqcPublicKeyHex,
            GENESIS_ANCHOR_HEX
          ).toString("hex")
      ) {
        return false;
      }
      return verifyHybrid(this.registrationTranscript(unsigned), signature, token.daemonClassicalPublicKeyPem, token.daemonPqcPublicKeyHex);
    } catch {
      return false;
    }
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
      registrationTokenFingerprint: this.getRegistrationTokenFingerprint(),
      ircNetworkId: this.ircNetworkId
    };
    if (!nodeInfo.ircNetworkId) delete nodeInfo.ircNetworkId;
    if (!this.identity.identityBinding) delete nodeInfo.identityBinding;
    const signature = signHybrid(canonicalLeaseTranscript(nodeInfo), this.identity.signingKeys);
    return { nodeInfo, signature };
  }

  /** Build a signed dnis-peer:// invite card for this node (includes the invite token when undiscoverable). */
  public buildSignedPeerCard(endpoint = this.advertisedEndpoint): string {
    const now = Date.now();
    const unsigned: Omit<SignedPeerCard, "signature"> = {
      v: 1,
      endpoint: normalizePeerEndpointSyntax(endpoint),
      address: this.identity.distributedId,
      classicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
      pqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
      issuedAt: now,
      expiresAt: now + PEER_CARD_TTL_MS,
      identitySource: this.identitySource
    };
    if (!unsigned.endpoint) throw new Error(`Invalid peer endpoint: ${endpoint}`);
    if (!this.zkDiscoverable) unsigned.invite = this.inviteToken;
    if (this.identity.identityBinding) unsigned.identityBinding = this.identity.identityBinding;
    return encodePeerCardUri({ ...unsigned, signature: signHybrid(peerCardTranscript(unsigned), this.identity.signingKeys) });
  }

  public buildLeaseDirectory(options: { includeSelf?: boolean } = {}): PeerLeaseDirectory {
    const includeSelf = options.includeSelf ?? this.zkDiscoverable;
    return {
      self: includeSelf ? this.buildSignedLeaseRecord() : null,
      advertisedEndpoint: this.boundPeerPort ? this.advertisedEndpoint : undefined,
      // Do not propagate peers that opted out of network-wide ZK discoverability.
      knownPeers: Array.from(this.knownPeersByAddress.values()).filter((entry) => entry.record.nodeInfo.zkDiscoverable !== false).map((entry) => ({
        endpoint: entry.endpoint,
        record: entry.record
      }))
    };
  }

  /**
   * Store a verified peer lease with strictly monotonic issuedAt: a replayed / stale lease
   * (incoming.issuedAt <= existing.issuedAt) is rejected, so an old lease can never roll back
   * a newer state such as zkDiscoverable=false.
   */
  private storeKnownPeer(record: SignedPeerLeaseRecord, endpoint: string): boolean {
    const key = record.nodeInfo.distributedId.toLowerCase();
    const existing = this.knownPeersByAddress.get(key);
    if (existing && record.nodeInfo.issuedAt <= existing.record.nodeInfo.issuedAt) {
      // Same or older lease: never replace. Allow endpoint refresh only for the identical lease.
      return false;
    }
    if (!existing && this.knownPeersByAddress.size >= MAX_KNOWN_PEERS) {
      let oldestKey: string | undefined;
      let oldestSync = Number.POSITIVE_INFINITY;
      for (const [k, e] of this.knownPeersByAddress) {
        if (e.lastSyncedAt < oldestSync) {
          oldestSync = e.lastSyncedAt;
          oldestKey = k;
        }
      }
      if (oldestKey) {
        this.knownPeersByAddress.delete(oldestKey);
        for (const svc of ["site", "irc", "gopher"]) this.ipReplacementTable.delete(`${oldestKey}|${svc}`);
      }
    }
    // Re-insert to keep Map insertion order roughly LRU.
    this.knownPeersByAddress.delete(key);
    this.knownPeersByAddress.set(key, { endpoint, record, lastSyncedAt: Date.now() });
    this.updateIpReplacementTable(record, endpoint);
    return true;
  }

  private mergePeerDirectory(endpoint: string, directory: PeerLeaseDirectory): number {
    let added = 0;
    const normEndpoint = this.normalizeOutboundPeer(endpoint);
    if (
      normEndpoint &&
      directory?.self &&
      directory.self.nodeInfo?.distributedId &&
      directory.self.nodeInfo.distributedId.toLowerCase() !== this.identity.distributedId.toLowerCase() &&
      verifySignedPeerLeaseRecord(directory.self)
    ) {
      // Only the SIGNED advertised endpoint may override the endpoint we actually talked to.
      const advertised = this.normalizeOutboundPeer(directory.self.nodeInfo.advertisedEndpoint ?? "");
      const chosen = directory.self.nodeInfo.advertisedEndpoint ? advertised : normEndpoint;
      if (chosen && this.storeKnownPeer(directory.self, chosen)) added++;
    }

    if (Array.isArray(directory?.knownPeers)) {
      for (const peer of directory.knownPeers.slice(0, MAX_KNOWN_PEERS)) {
        if (!peer?.record?.nodeInfo?.distributedId) continue;
        const addr = peer.record.nodeInfo.distributedId.toLowerCase();
        if (addr === this.identity.distributedId.toLowerCase()) continue;
        if (!verifySignedPeerLeaseRecord(peer.record)) continue;
        // Never fall back to an unsigned endpoint: only the lease-signed advertisedEndpoint is trusted.
        if (!peer.record.nodeInfo.advertisedEndpoint) continue;
        const peerEp = this.normalizeOutboundPeer(peer.record.nodeInfo.advertisedEndpoint);
        if (!peerEp) continue;
        const stored = this.storeKnownPeer(peer.record, peerEp);
        if (peer.record.nodeInfo.zkDiscoverable !== false) this.addBootstrapPeer(peerEp);
        if (stored) added++;
      }
    }
    return added;
  }

  public async syncPeers(): Promise<number> {
    const endpoints = new Set<string>(Array.from(this.bootstrapPeers).filter((e) => this.normalizeOutboundPeer(e)));
    for (const entry of this.knownPeersByAddress.values()) {
      if (this.normalizeOutboundPeer(entry.endpoint)) endpoints.add(entry.endpoint);
    }
    let synced = 0;
    await Promise.all(
      Array.from(endpoints).map(async (endpoint) => {
        try {
          if (!(await peerEndpointResolvesSafely(endpoint, this.peerPolicy()))) return;
          const invite = this.inviteTokensByEndpoint.get(endpoint);
          const res = await httpRequestJson(`${endpoint}/dnis-peer/gossip${invite ? `?invite=${encodeURIComponent(invite)}` : ""}`, {
            method: "POST",
            body: JSON.stringify(this.buildLeaseDirectory({ includeSelf: true })),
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
      const parsed = JSON.parse(body.toString("utf8") || "{}") as { service?: string; endpoint?: string; hostAddress?: string };
      if ((parsed.service !== "irc" && parsed.service !== "gopher") || !parsed.endpoint) {
        this.jsonResponse(res, 400, { ok: false, error: "Body must be { service: 'irc'|'gopher', endpoint: 'http://127.0.0.1:<port>', hostAddress?: 'elysium-irc://<label>.<id>' }" });
        return true;
      }
      const ok = this.registerService(parsed.service, parsed.endpoint, parsed.service === "irc" ? parsed.hostAddress : undefined);
      this.jsonResponse(res, ok ? 200 : 400, { ok, subProtocols: this.getSubProtocolSlots(), ircNetworkId: this.ircNetworkId });
      return true;
    }
    if (pathname === "/api/ip-replacement-table" && method === "GET") {
      this.jsonResponse(res, 200, { ok: true, entries: this.getIpReplacementTable() });
      return true;
    }
    if (pathname === "/api/peer-card" && method === "POST") {
      const body = await readStreamBody(req, 64 * 1024);
      const parsed = JSON.parse(body.toString("utf8") || "{}") as { uri?: string };
      const card = parsed.uri ? parsePeerCardUri(parsed.uri, this.peerPolicy()) : null;
      if (!card || !parsed.uri || !this.addPeer(parsed.uri)) {
        this.jsonResponse(res, 400, { ok: false, error: "Invalid or unsigned dnis-peer:// invite URI, or endpoint rejected by SSRF policy" });
        return true;
      }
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
      if (!(await peerEndpointResolvesSafely(entry.endpoint, this.peerPolicy()))) {
        throw new Error("Peer endpoint rejected by outbound SSRF policy");
      }
      const pingInvite = this.inviteTokensByEndpoint.get(entry.endpoint);
      const pingRes = await httpRequestJson(`${entry.endpoint}/dnis-peer/ping${pingInvite ? `?invite=${encodeURIComponent(pingInvite)}` : ""}`, {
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
      const regOk = !!record && this.verifyPeerRegistrationToken(reply.registrationToken, record, canonical, nonce);
      if (leaseOk && zkOk && record) {
        this.storeKnownPeer(record, entry.endpoint);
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

  private isLocalIrcAddress(canonical: string): boolean {
    const c = canonical.toLowerCase();
    return c === this.identity.distributedId.toLowerCase() || (!!this.ircNetworkId && c === this.ircNetworkId.toLowerCase());
  }

  private findPeerForIrcAddress(canonical: string): { key: string; entry: KnownPeerEntry } | undefined {
    const c = canonical.toLowerCase();
    const direct = this.knownPeersByAddress.get(c);
    if (direct) return { key: c, entry: direct };
    for (const [key, entry] of this.knownPeersByAddress) {
      if ((entry.record.nodeInfo.ircNetworkId ?? "").toLowerCase() === c && entry.record.nodeInfo.subProtocols?.irc) {
        return { key, entry };
      }
    }
    return undefined;
  }

  private async routeIrc(
    canonical: string,
    method: string,
    innerPath: string,
    headers: Record<string, string>,
    body: Buffer
  ): Promise<InternalHttpResult> {
    if (this.isLocalIrcAddress(canonical)) {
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
    // Remote IRC: route through the peer garlic transport using the "irc" service slot.
    let found = this.findPeerForIrcAddress(canonical);
    if (!found) {
      await this.syncPeers();
      found = this.findPeerForIrcAddress(canonical);
    }
    if (!found) {
      return {
        statusCode: 404,
        headers: { "content-type": "application/json; charset=utf-8", "x-elysium-dnis-verified": "false" },
        body: Buffer.from(JSON.stringify({ ok: false, error: "Remote IRC Network Integration ID not known to local gossip mesh", address: canonical }), "utf8")
      };
    }
    if (found.entry.record.nodeInfo.subProtocols?.irc !== true) {
      return {
        statusCode: 404,
        headers: { "content-type": "application/json; charset=utf-8", "x-elysium-dnis-verified": "false" },
        body: Buffer.from(JSON.stringify({ ok: false, error: "Remote node does not advertise an IRC sub-protocol slot" }), "utf8")
      };
    }
    return this.fetchFromRemotePeer(found.entry.record.nodeInfo.distributedId, method, innerPath, headers, body, "irc", canonical);
  }

  private startLanDiscovery(): void {
    const group = "239.255.77.77";
    const port = 17779;
    try {
      const sock = createSocket({ type: "udp4", reuseAddr: true });
      this.lanSocket = sock;
      sock.on("message", (msg) => {
        try {
          if (msg.length > 16 * 1024) return;
          const parsed = JSON.parse(msg.toString("utf8")) as SignedLanAnnouncement;
          if (!verifySignedLanAnnouncement(parsed)) return;
          const ep = this.normalizeOutboundPeer(parsed.endpoint);
          if (!ep || ep === this.advertisedEndpoint) return;
          if (parsed.address.toLowerCase() === this.identity.distributedId.toLowerCase()) return;
          if (!this.bootstrapPeers.has(ep)) {
            this.addBootstrapPeer(ep);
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
          const payload = Buffer.from(JSON.stringify(this.buildSignedLanAnnouncement()), "utf8");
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

  private buildSignedLanAnnouncement(): SignedLanAnnouncement {
    const unsigned: Omit<SignedLanAnnouncement, "signature"> = {
      proto: "elysiumx2-dnis-lan-v2",
      endpoint: normalizePeerEndpointSyntax(this.lanAdvertisedEndpoint()),
      address: this.identity.distributedId,
      classicalPublicKeyPem: this.identity.signingKeys.classicalPublicKeyPem,
      pqcPublicKeyHex: this.identity.signingKeys.pqcPublicKeyHex,
      issuedAt: Date.now(),
      identitySource: this.identitySource
    };
    if (this.identity.identityBinding) unsigned.identityBinding = this.identity.identityBinding;
    return { ...unsigned, signature: signHybrid(lanAnnouncementTranscript(unsigned), this.identity.signingKeys) };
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

  /**
   * Strict loopback Host / Origin / Sec-Fetch-Site checks for gateway control endpoints.
   * Blocks cross-origin browser calls and DNS-rebinding attacks against 127.0.0.1.
   */
  private gatewayControlRequestAllowed(req: IncomingMessage): boolean {
    const port = this.boundGatewayPort;
    const host = String(req.headers.host ?? "").toLowerCase();
    const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]);
    if (!allowedHosts.has(host)) return false;
    const origin = req.headers.origin;
    if (origin !== undefined) {
      const o = String(origin).toLowerCase();
      const allowedOrigins = new Set([
        `http://127.0.0.1:${port}`,
        `http://localhost:${port}`,
        `http://[::1]:${port}`
      ]);
      if (!allowedOrigins.has(o)) return false;
    }
    const sfs = req.headers["sec-fetch-site"];
    if (sfs !== undefined && !["same-origin", "none"].includes(String(sfs).toLowerCase())) return false;
    const remote = req.socket.remoteAddress ?? "";
    if (!(remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1")) return false;
    return true;
  }

  private async handleGatewayRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const rawUrl = req.url ?? "/";
      const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if ((pathname === "/api" || pathname.startsWith("/api/") || pathname === "/health") && !this.gatewayControlRequestAllowed(req)) {
        this.jsonResponse(res, 403, { ok: false, error: "Forbidden: gateway control endpoints accept only local loopback Host/Origin" });
        return;
      }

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
          peerCard: this.buildSignedPeerCard(),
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

      let rawAddress = decodeURIComponent(dnisMatch[1]!);
      if (requestedService === "irc") {
        const ircId = parseIrcNetworkId(rawAddress);
        if (ircId) rawAddress = ircId;
      }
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
    body: Buffer,
    service: DnisSubProtocol = "site",
    responseAddress?: string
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
      targetAddress: service === "irc" && responseAddress ? responseAddress : targetAddress,
      method,
      path: pathWithQuery,
      headers,
      bodyBase64: body.toString("base64"),
      service,
      replyPublicKeyPem: replyPubPem,
      replyMlKemPublicKeyHex: replyMlKemHex,
      timestamp: Date.now()
    };

    if (
      !this.normalizeOutboundPeer(peerEntry.endpoint) ||
      !(await peerEndpointResolvesSafely(peerEntry.endpoint, this.peerPolicy()))
    ) {
      return {
        statusCode: 502,
        headers: { "content-type": "application/json; charset=utf-8", "x-elysium-dnis-verified": "false" },
        body: Buffer.from(JSON.stringify({ ok: false, error: "Peer endpoint rejected by outbound SSRF policy" }), "utf8")
      };
    }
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
      service === "irc" && responseAddress ? responseAddress : targetAddress,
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

  /** Per-source-IP rate limit for the peer port (token bucket window: 120 requests / 10 s). */
  private peerRateLimitOk(req: IncomingMessage): boolean {
    const ip = req.socket.remoteAddress ?? "unknown";
    const now = Date.now();
    let bucket = this.peerRateBuckets.get(ip);
    if (!bucket || now - bucket.windowStart >= 10_000) {
      bucket = { windowStart: now, count: 0 };
      this.peerRateBuckets.set(ip, bucket);
    }
    bucket.count++;
    if (this.peerRateBuckets.size > 4096) {
      for (const [k, b] of this.peerRateBuckets) if (now - b.windowStart >= 10_000) this.peerRateBuckets.delete(k);
    }
    return bucket.count <= 120;
  }

  /** When undiscoverable, discovery endpoints only answer callers presenting the direct-invite token. */
  private discoveryAllowed(parsedUrl: URL, body?: { invite?: string }): boolean {
    if (this.zkDiscoverable) return true;
    const presented = parsedUrl.searchParams.get("invite") ?? body?.invite ?? "";
    if (!presented) return false;
    const a = Buffer.from(presented, "utf8");
    const b = Buffer.from(this.inviteToken, "utf8");
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private async handlePeerRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (!this.peerRateLimitOk(req)) {
        this.jsonResponse(res, 429, { ok: false, error: "Too many peer requests" });
        return;
      }

      if (pathname === "/dnis-peer/lease" && req.method === "GET") {
        if (!this.discoveryAllowed(parsedUrl)) {
          this.jsonResponse(res, 403, { ok: false, error: "Network discoverability not approved: direct-invite peer card required" });
          return;
        }
        const dir = this.buildLeaseDirectory({ includeSelf: true });
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(dir));
        return;
      }

      if (pathname === "/dnis-peer/gossip" && req.method === "POST") {
        const body = await readStreamBody(req, 1024 * 1024);
        const incoming = JSON.parse(body.toString("utf8")) as PeerLeaseDirectory;
        // We don't infer/leak remote IP from socket; only the SIGNED advertised endpoint is merged.
        if (incoming && Array.isArray(incoming.knownPeers)) {
          const senderEndpoint = this.normalizeOutboundPeer(incoming.self?.nodeInfo?.advertisedEndpoint ?? "");
          this.mergePeerDirectory(senderEndpoint, {
            self: incoming.self ?? null,
            advertisedEndpoint: undefined,
            knownPeers: incoming.knownPeers
          });
        }
        const allowed = this.discoveryAllowed(parsedUrl);
        const dir = allowed
          ? this.buildLeaseDirectory({ includeSelf: true })
          : { self: null, knownPeers: [] };
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(dir));
        return;
      }

      if (pathname === "/dnis-peer/ping" && req.method === "POST") {
        const body = await readStreamBody(req, 64 * 1024);
        const ping = JSON.parse(body.toString("utf8") || "{}") as { address?: string; nonce?: string; invite?: string };
        if (!this.discoveryAllowed(parsedUrl, ping)) {
          this.jsonResponse(res, 403, { ok: false, error: "Network discoverability not approved: direct-invite peer card required" });
          return;
        }
        const nonce = typeof ping.nonce === "string" ? ping.nonce : "";
        if (!/^[A-Za-z0-9_-]{1,128}$/.test(nonce)) {
          this.jsonResponse(res, 400, { ok: false, error: "Ping nonce required (1-128 chars)" });
          return;
        }
        const target = (ping.address ?? "").toLowerCase();
        if (target && !this.localSites.has(target)) {
          this.jsonResponse(res, 404, { ok: false, error: "DNIS address not hosted on this node" });
          return;
        }
        this.jsonResponse(res, 200, {
          ok: true,
          nonce,
          record: this.buildSignedLeaseRecord(),
          // Fresh token bound to this ping nonce with a 5 minute TTL.
          registrationToken: this.issueRegistrationToken(nonce),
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

        const reqTarget = reqClove.targetAddress.toLowerCase();
        const ircTarget =
          reqClove.service === "irc" &&
          (this.localSites.has(reqTarget) || (!!this.ircNetworkId && this.ircNetworkId.toLowerCase() === reqTarget));
        const localSite = this.localSites.get(reqTarget) ?? (ircTarget ? this.localSites.get(this.identity.distributedId.toLowerCase()) : undefined);
        let httpResult: InternalHttpResult;
        if (ircTarget && localSite) {
          const ircEp = this.serviceEndpoints.get("irc");
          httpResult = ircEp
            ? await proxyToUpstream(ircEp, reqClove.method, reqClove.path, reqClove.headers, Buffer.from(reqClove.bodyBase64, "base64"), this.peerTimeoutMs)
            : {
                statusCode: 404,
                headers: { "content-type": "application/json; charset=utf-8" },
                body: Buffer.from(JSON.stringify({ ok: false, error: "No local IRC container registered" }), "utf8")
              };
        } else if (!localSite) {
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
          distributedId: ircTarget ? reqClove.targetAddress : localSite ? localSite.distributedId : this.identity.distributedId,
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
