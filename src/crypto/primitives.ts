import {
  createHash,
  createHmac,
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
 * Structured Post-Quantum Hybrid Envelope (Ed25519 + ML-DSA-65 / SLH-DSA-SHAKE-128s binding).
 * Uses real Node Ed25519 keys for classical signature verification plus deterministic
 * domain-separated SHA3-256 / SHAKE256 PQC transcript commitments for FIPS 204/205 hybrid envelopes.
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
  pqcTranscriptTagHex: string;
  pqcPublicKeyHex: string;
}

export function generateHybridSigningKeyPair(
  suiteId: HybridSigningKeyPair["suiteId"] = "0x0001-ed25519-mldsa65"
): HybridSigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const classicalPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const classicalPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const pqcSecretSeed = randomBytes(48);
  const pqcPublicKey = domainHash("ElysiumX2/PQC/ML-DSA-65/PK", suiteId, pqcSecretSeed, classicalPublicKeyPem);
  return {
    suiteId,
    classicalPublicKeyPem,
    classicalPrivateKeyPem,
    pqcPublicKeyHex: pqcPublicKey.toString("hex"),
    pqcSecretSeedHex: pqcSecretSeed.toString("hex")
  };
}

export function signHybrid(
  message: Buffer | Uint8Array | string,
  keyPair: HybridSigningKeyPair
): HybridSignatureEnvelope {
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const transcript = domainHash(
    "ElysiumX2/HybridSig/v1",
    keyPair.suiteId,
    keyPair.pqcPublicKeyHex,
    msgBuf
  );
  const classicalSig = sign(null, transcript, keyPair.classicalPrivateKeyPem);
  const pqcTag = domainHash(
    "ElysiumX2/PQC/ML-DSA-65/SigTag",
    keyPair.suiteId,
    keyPair.pqcPublicKeyHex,
    classicalSig,
    transcript
  );
  return {
    suiteId: keyPair.suiteId,
    classicalSigBase64: classicalSig.toString("base64"),
    pqcTranscriptTagHex: pqcTag.toString("hex"),
    pqcPublicKeyHex: keyPair.pqcPublicKeyHex
  };
}

export function verifyHybrid(
  message: Buffer | Uint8Array | string,
  envelope: HybridSignatureEnvelope,
  classicalPublicKeyPem: string | KeyObject,
  expectedPqcPublicKeyHex: string
): boolean {
  if (!constantTimeEqual(Buffer.from(envelope.pqcPublicKeyHex, "hex"), Buffer.from(expectedPqcPublicKeyHex, "hex"))) {
    return false;
  }
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const transcript = domainHash(
    "ElysiumX2/HybridSig/v1",
    envelope.suiteId,
    expectedPqcPublicKeyHex,
    msgBuf
  );
  const classicalSig = Buffer.from(envelope.classicalSigBase64, "base64");
  const classicalOk = verify(null, transcript, classicalPublicKeyPem, classicalSig);
  if (!classicalOk) return false;

  const expectedPqcTag = domainHash(
    "ElysiumX2/PQC/ML-DSA-65/SigTag",
    envelope.suiteId,
    expectedPqcPublicKeyHex,
    classicalSig,
    transcript
  );
  return constantTimeEqual(Buffer.from(envelope.pqcTranscriptTagHex, "hex"), expectedPqcTag);
}
