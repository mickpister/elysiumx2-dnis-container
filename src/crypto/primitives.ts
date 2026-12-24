import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject
} from "node:crypto";

export const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i]!, i);
}

export function sha3_256(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha3-256").update(data).digest();
}

export function sha512(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha512").update(data).digest();
}

/** Double SHA-512: SHA-512(SHA-512(x)), 64 bytes (512 bits). */
export function sha512Squared(data: Buffer | Uint8Array | string): Buffer {
  return sha512(sha512(data));
}

export function blake2b256(data: Buffer | Uint8Array | string): Buffer {
  return createHash("blake2s256").update(data).digest();
}

/** 2-byte big-endian length-prefixed framing for unambiguous domain separation. */
export function lp16(input: Buffer | Uint8Array | string): Buffer {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  if (buf.length > 0xffff) {
    throw new RangeError(`lp16 input exceeds 65535 bytes: ${buf.length}`);
  }
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

/** Domain-separated SHA3-256: SHA3-256(lp16(tag) || lp16(p1) || ...). */
export function domainHash(tag: string, ...parts: Array<Buffer | Uint8Array | string>): Buffer {
  const chunks = [lp16(tag), ...parts.map((p) => lp16(p))];
  return sha3_256(Buffer.concat(chunks));
}

/** HKDF-SHA3-256 (RFC 5869 Extract + Expand using HMAC-SHA3-256). */
export function hkdfSha3_256(
  ikm: Buffer | Uint8Array,
  tag: string,
  context: Buffer | Uint8Array | string,
  length: number
): Buffer {
  const salt = sha3_256(Buffer.from(`ElysiumX2/HKDF-Salt/${tag}`, "utf8"));
  const prk = createHmac("sha3-256", salt).update(ikm).digest();
  const info = Buffer.concat([
    lp16(tag),
    typeof context === "string" ? Buffer.from(context, "utf8") : Buffer.from(context)
  ]);

  const blocks: Buffer[] = [];
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(blocks).length < length) {
    if (counter > 255) {
      throw new RangeError("HKDF-SHA3-256 output length exceeded");
    }
    prev = createHmac("sha3-256", prk)
      .update(Buffer.concat([prev, info, Buffer.from([counter])]))
      .digest();
    blocks.push(prev);
    counter++;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

/** Constant-time equality across Buffers or Uint8Arrays. */
export function constantTimeEqual(a: Buffer | Uint8Array, b: Buffer | Uint8Array): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    // Still perform a dummy timingSafeEqual on equal-sized buffers to avoid early timing leaks.
    timingSafeEqual(sha3_256(bufA), sha3_256(bufB));
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function base58Encode(bytes: Buffer | Uint8Array): string {
  const buf = Buffer.from(bytes);
  if (buf.length === 0) return "";
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) {
    zeros++;
  }
  let value = BigInt("0x" + buf.toString("hex"));
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    value /= 58n;
    encoded = BASE58_ALPHABET[rem]! + encoded;
  }
  return "1".repeat(zeros) + encoded;
}

export function base58Decode(str: string): Buffer {
  if (str.length === 0) return Buffer.alloc(0);
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") {
    zeros++;
  }
  let value = 0n;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]!;
    const digit = BASE58_MAP.get(ch);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character '${ch}' at position ${i}`);
    }
    value = value * 58n + BigInt(digit);
  }
  let hex = value === 0n ? "" : value.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const decoded = hex.length > 0 ? Buffer.from(hex, "hex") : Buffer.alloc(0);
  return Buffer.concat([Buffer.alloc(zeros, 0), decoded]);
}

/** Memory-hard KDF backed by Node scrypt (Argon2-compatible parameter profile). */
export function memoryHardKdf(
  input: Buffer | Uint8Array | string,
  salt: Buffer | Uint8Array | string,
  keylen = 32,
  cost = 1024
): Buffer {
  return scryptSync(input, salt, keylen, { N: cost, r: 8, p: 1 });
}

/**
 * Structured Post-Quantum Hybrid Envelope (Ed25519 + real FIPS 204 ML-DSA-65).
 * The classical Ed25519 signature and a real ML-DSA-65 signature are computed over the same
 * domain-separated transcript; verification requires BOTH signatures to verify (fail-closed).
 *
 * Key encoding (kept in the existing field names for on-disk compatibility):
 *  - pqcPublicKeyHex:    hex of the ML-DSA-65 public key SPKI DER (1974 bytes)
 *  - pqcSecretSeedHex:   hex of the ML-DSA-65 private key PKCS#8 DER (54 bytes)
 * Legacy identities whose pqc fields are public hash commitments (not real ML-DSA-65 keys)
 * cannot sign or verify and are rejected fail-closed.
 */
export interface HybridSigningKeyPair {
  suiteId: "0x0001-ed25519-mldsa65" | "0x0002-mldsa65-slhdsa";
  classicalPublicKeyPem: string;
  classicalPrivateKeyPem: string;
  pqcPublicKeyHex: string;
  pqcSecretSeedHex: string;
}

export interface HybridSignatureEnvelope {
  suiteId: HybridSigningKeyPair["suiteId"];
  classicalSigBase64: string;
  /** Real ML-DSA-65 signature (3309 bytes) over the hybrid transcript, hex encoded. */
  pqcSignatureHex: string;
  pqcPublicKeyHex: string;
}

export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_PUBLIC_KEY_SPKI_BYTES = 1974;

const mlDsaPublicKeyCache = new Map<string, KeyObject | null>();
const mlDsaPrivateKeyCache = new Map<string, KeyObject | null>();

function isHexString(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && s.length % 2 === 0 && /^[0-9a-f]+$/i.test(s);
}

/** Parse a real ML-DSA-65 public key from SPKI DER hex; returns null for anything else. */
export function mlDsa65PublicKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex) || hex.length !== ML_DSA_65_PUBLIC_KEY_SPKI_BYTES * 2) return null;
  const key = hex.toLowerCase();
  if (mlDsaPublicKeyCache.has(key)) return mlDsaPublicKeyCache.get(key) ?? null;
  let parsed: KeyObject | null = null;
  try {
    const k = createPublicKey({ key: Buffer.from(key, "hex"), format: "der", type: "spki" });
    if ((k.asymmetricKeyType as string | undefined) === "ml-dsa-65") parsed = k;
  } catch {
    parsed = null;
  }
  if (mlDsaPublicKeyCache.size > 4096) mlDsaPublicKeyCache.clear();
  mlDsaPublicKeyCache.set(key, parsed);
  return parsed;
}

function mlDsa65PrivateKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex)) return null;
  const key = hex.toLowerCase();
  if (mlDsaPrivateKeyCache.has(key)) return mlDsaPrivateKeyCache.get(key) ?? null;
  let parsed: KeyObject | null = null;
  try {
    const k = createPrivateKey({ key: Buffer.from(key, "hex"), format: "der", type: "pkcs8" });
    if ((k.asymmetricKeyType as string | undefined) === "ml-dsa-65") parsed = k;
  } catch {
    parsed = null;
  }
  if (mlDsaPrivateKeyCache.size > 1024) mlDsaPrivateKeyCache.clear();
  mlDsaPrivateKeyCache.set(key, parsed);
  return parsed;
}

export function isRealMlDsa65PublicKey(hex: string | undefined): boolean {
  return !!hex && mlDsa65PublicKeyFromHex(hex) !== null;
}

export function isRealMlDsa65KeyPair(
  kp: Pick<HybridSigningKeyPair, "pqcPublicKeyHex" | "pqcSecretSeedHex"> | undefined
): boolean {
  if (!kp || !isRealMlDsa65PublicKey(kp.pqcPublicKeyHex)) return false;
  const priv = mlDsa65PrivateKeyFromHex(kp.pqcSecretSeedHex);
  if (!priv) return false;
  try {
    // Confirm the private key matches the declared public key.
    const derived = createPublicKey(priv).export({ type: "spki", format: "der" }).toString("hex");
    return constantTimeEqual(Buffer.from(derived, "hex"), Buffer.from(kp.pqcPublicKeyHex, "hex"));
  } catch {
    return false;
  }
}

export function generateHybridSigningKeyPair(
  suiteId: HybridSigningKeyPair["suiteId"] = "0x0001-ed25519-mldsa65"
): HybridSigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const classicalPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const classicalPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const pqc = (generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject })("ml-dsa-65");
  return {
    suiteId,
    classicalPublicKeyPem,
    classicalPrivateKeyPem,
    pqcPublicKeyHex: pqc.publicKey.export({ type: "spki", format: "der" }).toString("hex"),
    pqcSecretSeedHex: pqc.privateKey.export({ type: "pkcs8", format: "der" }).toString("hex")
  };
}

function hybridTranscript(suiteId: string, pqcPublicKeyHex: string, msgBuf: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/v1", suiteId, pqcPublicKeyHex.toLowerCase(), msgBuf);
}

function pqcSignedMessage(transcript: Buffer, classicalSig: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
}

export function signHybrid(
  message: Buffer | Uint8Array | string,
  keyPair: HybridSigningKeyPair
): HybridSignatureEnvelope {
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const pqcPrivate = mlDsa65PrivateKeyFromHex(keyPair.pqcSecretSeedHex);
  if (!pqcPrivate || !isRealMlDsa65KeyPair(keyPair)) {
    throw new Error("Hybrid signing key does not contain a real ML-DSA-65 private key (fail-closed)");
  }
  const transcript = hybridTranscript(keyPair.suiteId, keyPair.pqcPublicKeyHex, msgBuf);
  const classicalSig = sign(null, transcript, keyPair.classicalPrivateKeyPem);
  const pqcSig = sign(null, pqcSignedMessage(transcript, classicalSig), pqcPrivate);
  return {
    suiteId: keyPair.suiteId,
    classicalSigBase64: classicalSig.toString("base64"),
    pqcSignatureHex: pqcSig.toString("hex"),
    pqcPublicKeyHex: keyPair.pqcPublicKeyHex
  };
}

export function verifyHybrid(
  message: Buffer | Uint8Array | string,
  envelope: HybridSignatureEnvelope,
  classicalPublicKeyPem: string | KeyObject,
  expectedPqcPublicKeyHex: string
): boolean {
  try {
    if (!envelope || typeof envelope !== "object") return false;
    if (typeof envelope.pqcPublicKeyHex !== "string" || typeof envelope.pqcSignatureHex !== "string") return false;
    if (typeof envelope.classicalSigBase64 !== "string") return false;
    if (!isHexString(envelope.pqcPublicKeyHex) || !isHexString(expectedPqcPublicKeyHex)) return false;
    if (!constantTimeEqual(Buffer.from(envelope.pqcPublicKeyHex, "hex"), Buffer.from(expectedPqcPublicKeyHex, "hex"))) {
      return false;
    }
    const pqcPublic = mlDsa65PublicKeyFromHex(expectedPqcPublicKeyHex);
    if (!pqcPublic) return false;
    if (!isHexString(envelope.pqcSignatureHex) || envelope.pqcSignatureHex.length !== ML_DSA_65_SIGNATURE_BYTES * 2) return false;
    const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    const transcript = hybridTranscript(envelope.suiteId, expectedPqcPublicKeyHex, msgBuf);
    const classicalSig = Buffer.from(envelope.classicalSigBase64, "base64");
    if (classicalSig.length !== 64) return false;
    if (!verify(null, transcript, classicalPublicKeyPem, classicalSig)) return false;
    return verify(null, pqcSignedMessage(transcript, classicalSig), pqcPublic, Buffer.from(envelope.pqcSignatureHex, "hex"));
  } catch {
    return false;
  }
}
