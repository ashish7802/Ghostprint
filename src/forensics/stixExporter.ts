import { computeBayesianFusion } from './bayesian';
import type { ForensicCase } from './types';

/**
 * Pure FIPS 180-4 SHA-256 implementation (zero external runtime dependency)
 * so chain-of-custody sealing and dossier hashing are 100% deterministic
 * across both browser and Node.js unit test environments.
 */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Hex(message: string): string {
  const utf8 = new TextEncoder().encode(message);
  const bitLen = utf8.length * 8;
  const paddedLen = Math.ceil((utf8.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(utf8);
  padded[utf8.length] = 0x80;

  const view = new DataView(padded.buffer);
  // Write 64-bit big-endian bit length
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

function deterministicUuid(seed: string): string {
  const h = sha256Hex(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

export interface Stix21Bundle {
  type: 'bundle';
  id: string;
  spec_version: '2.1';
  created: string;
  x_ghostprint_bundle_sha256: string;
  objects: Array<Record<string, unknown>>;
}

/**
 * Generates a standardized STIX 2.1 JSON package directly interoperable with
 * OpenCTI and MISP (dossier_exporter/stix_opencti/ & misp_connector/).
 */
export function buildStix21Bundle(
  forensicCase: ForensicCase,
  targetPlatform: 'OpenCTI' | 'MISP' = 'OpenCTI'
): Stix21Bundle {
  const fusion = computeBayesianFusion(forensicCase.signalScores);
  const nowUtc = forensicCase.createdUtc;
  const producerIdentityId = `identity--${deterministicUuid('ghostprint-v2-passive-osint-engine')}`;
  const threatActorId = `threat-actor--${deterministicUuid(`actor-${forensicCase.id}`)}`;

  const objects: Array<Record<string, unknown>> = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: producerIdentityId,
      created: nowUtc,
      modified: nowUtc,
      name: 'GhostPrint v2 Passive OSINT Forensic Engine',
      identity_class: 'system',
      description: '100% passive, legal multi-signal dark web attribution platform (Human-in-the-Loop).',
    },
    {
      type: 'threat-actor',
      spec_version: '2.1',
      id: threatActorId,
      created: nowUtc,
      modified: nowUtc,
      created_by_ref: producerIdentityId,
      name: forensicCase.primaryAlias,
      aliases: [forensicCase.primaryAlias, ...forensicCase.migratedAliases],
      description: forensicCase.summary,
      threat_actor_types: ['crime-syndicate', 'criminal'],
      confidence: Math.round(fusion.bayesianPosterior),
      labels: [
        'ghostprint-v2',
        'passive-osint',
        `target:${targetPlatform.toLowerCase()}`,
        fusion.corroborationStatus.toLowerCase(),
      ],
      x_ghostprint_case_code: forensicCase.code,
      x_ghostprint_bayesian_posterior: fusion.bayesianPosterior,
      x_ghostprint_corroborating_categories: fusion.corroboratingCategories,
      x_ghostprint_signals: forensicCase.signalScores,
    },
  ];

  // Add wallets, PGP keys, and hardware sensors as STIX 2.1 indicators linked to the Threat Actor
  for (const node of forensicCase.nodes) {
    if (node.type === 'Wallet' || node.type === 'PGPKey' || node.type === 'DeviceSensor') {
      const indicatorId = `indicator--${deterministicUuid(`ind-${forensicCase.id}-${node.id}`)}`;
      const pattern =
        node.type === 'Wallet'
          ? `[x-crypto-wallet:address = '${node.label}']`
          : node.type === 'PGPKey'
            ? `[x-pgp-key:fingerprint = '${node.label}']`
            : `[x-prnu-sensor:template_id = '${node.label}']`;

      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indicatorId,
        created: node.firstSeenUtc,
        modified: node.lastSeenUtc,
        created_by_ref: producerIdentityId,
        name: `${node.type}: ${node.label}`,
        pattern_type: 'stix',
        pattern,
        valid_from: node.firstSeenUtc,
        x_ghostprint_source_sha256: node.sourceSha256,
        x_ghostprint_platform: node.platform,
      });

      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${deterministicUuid(`rel-${threatActorId}-${indicatorId}`)}`,
        created: node.firstSeenUtc,
        modified: node.lastSeenUtc,
        relationship_type: 'indicates',
        source_ref: indicatorId,
        target_ref: threatActorId,
        description: `Passive multi-signal linkage backed by SHA-256 ${node.sourceSha256.slice(0, 16)}...`,
      });
    }
  }

  // Add chain-of-custody note object
  objects.push({
    type: 'note',
    spec_version: '2.1',
    id: `note--${deterministicUuid(`custody-${forensicCase.id}`)}`,
    created: nowUtc,
    modified: nowUtc,
    created_by_ref: producerIdentityId,
    abstract: 'Immutable Chain-of-Custody & Legal Guardrail Attestation',
    content: `Passive OSINT collection only. ${forensicCase.auditLog.filter((r) => r.disposition === 'PASSED_SEALED').length} sealed artifacts verified with SHA-256; ${forensicCase.auditLog.filter((r) => r.disposition === 'DROPPED_IN_RAM').length} media artifacts dropped in volatile RAM with 0 bytes written to disk. Human-in-the-loop review required prior to legal action.`,
    object_refs: [threatActorId],
  });

  const bundleId = `bundle--${deterministicUuid(`bundle-${forensicCase.id}-${targetPlatform}`)}`;
  const canonicalForHash = JSON.stringify({ bundleId, targetPlatform, objects });
  const x_ghostprint_bundle_sha256 = sha256Hex(canonicalForHash);

  return {
    type: 'bundle',
    id: bundleId,
    spec_version: '2.1',
    created: nowUtc,
    x_ghostprint_bundle_sha256,
    objects,
  };
}
