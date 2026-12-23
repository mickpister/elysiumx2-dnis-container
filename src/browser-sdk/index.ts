import {
  normalizeDistributedId,
  PUBLIC_SWARM_CONFIG,
  type SwarmConfig
} from "../crypto/pch-magic.js";
import {
  createBrowserHandshakeCert,
  verifyBrowserHandshakeCert,
  type BrowserHandshakeBundle,
  type BrowserHandshakeCertificate
} from "../crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../crypto/rollup.js";
import {
  verifyHighLevelZkTlsCert,
  type HighLevelZkTlsCertificate,
  type PadlockVerificationResult
} from "../crypto/zk-tls.js";
import {
  runContainerAutoBuild,
  type AutoBuildRequest,
  type AutoBuildResult
} from "../container/autobuild.js";

/**
 * ElysiumX² Browser Connector SDK (Phase 2 Integration Contract).
 * Designed for synchronized integration across macOS, Windows, Android, and iOS browsers.
 * Additive alongside existing PQC overlay and ElysiumX² Certbot lock tiers.
 */
export interface ParsedDistributedAddress {
  raw: string;
  canonical: string;
  label: string;
  nodeIdB58: string;
  scheme: "https" | "gopher" | "elysium-irc" | "dnis";
}

export function parseDistributedAddress(input: string): ParsedDistributedAddress {
  const trimmed = input.trim();
  let scheme: ParsedDistributedAddress["scheme"] = "dnis";
  let hostPart = trimmed;

  if (trimmed.startsWith("https://")) {
    scheme = "https";
    hostPart = trimmed.slice("https://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("gopher://")) {
    scheme = "gopher";
    hostPart = trimmed.slice("gopher://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("elysium-irc://")) {
    scheme = "elysium-irc";
    hostPart = trimmed.slice("elysium-irc://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("dnis://")) {
    scheme = "dnis";
    hostPart = trimmed.slice("dnis://".length).split("/")[0] ?? "";
  }

  // Strip optional port
  const hostOnly = hostPart.split(":")[0] ?? "";
  const canonical = normalizeDistributedId(hostOnly);
  const dotIdx = canonical.indexOf(".");

  return {
    raw: input,
    canonical,
    label: canonical.slice(0, dotIdx),
    nodeIdB58: canonical.slice(dotIdx + 1),
    scheme
  };
}

export function mintBrowserHandshake(params?: {
  swarm?: SwarmConfig;
  ttlDays?: number;
}): BrowserHandshakeBundle {
  return createBrowserHandshakeCert(params);
}

export function verifyBrowserHandshake(
  cert: BrowserHandshakeCertificate,
  swarm: SwarmConfig = PUBLIC_SWARM_CONFIG
): { valid: boolean; reason: string } {
  return verifyBrowserHandshakeCert(cert, swarm);
}

export function verifyDistributedPadlock(params: {
  address: string;
  certificate: HighLevelZkTlsCertificate;
  rollup?: EpochRollupEngine;
  swarm?: SwarmConfig;
}): PadlockVerificationResult {
  const parsed = parseDistributedAddress(params.address);
  return verifyHighLevelZkTlsCert({
    certificate: params.certificate,
    expectedDistributedId: parsed.canonical,
    rollup: params.rollup,
    swarm: params.swarm
  });
}

export function launchAutoBuildTerminal(
  request: AutoBuildRequest,
  rollup?: EpochRollupEngine
): AutoBuildResult {
  return runContainerAutoBuild(request, { rollup });
}

export {
  EpochRollupEngine,
  PUBLIC_SWARM_CONFIG,
  type AutoBuildRequest,
  type AutoBuildResult,
  type BrowserHandshakeBundle,
  type BrowserHandshakeCertificate,
  type HighLevelZkTlsCertificate,
  type PadlockVerificationResult,
  type SwarmConfig
};
