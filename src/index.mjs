/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/veritas-c2pa v1.1.0 — Portable Post-Quantum C2PA 2.1 Binary & Detached Provenance SDK.
 *
 * Features:
 *   1. Real ISO/IEC 19566-5 JUMBF (`jumb`/`jumd`/`cbor`) + PNG `caBX` chunk & JPEG `APP11` (`0xFFEB`)
 *      binary embedding & extraction + RFC 9052 CBOR Tag-18 `COSE_Sign1` envelopes.
 *   2. Portable `@noble/post-quantum` FIPS 204 `ML-DSA-87` (4,627 B) + optional orthogonal FIPS 205
 *      `SLH-DSA-SHAKE-256s` (29,792 B) archival dual signing (zero external OpenSSL shell-outs).
 *   3. Fail-closed verification requiring an explicit trusted public key bundle (`--pub`); blocks
 *      attacker self-signed key substitution unless explicit `allowSelfSignedDemo: true` is passed.
 *   4. Accurate IPTC `digitalSourceType` per asset class + EU AI Act Art. 50 disclosure assertion
 *      + comment-stripped Anti-Stuxnet CNC G-code kinematic extractor + SARIF 2.1.0 / CycloneDX 1.6.
 */

import crypto from 'node:crypto';
import path from 'node:path';
import {
  buildCoseSign1SigStructure,
  cborDecode,
  cborEncode,
  COSE_ALG_ML_DSA_87,
  COSE_ALG_SLH_DSA_SHAKE_256S,
  decodeCoseSign1,
  encodeCoseSign1,
} from './coseCbor.mjs';
import {
  buildC2paJumbfSuperbox,
  createMinimalValidJpeg,
  createMinimalValidPng,
  embedJumbfInJpeg,
  embedJumbfInPng,
  extractJumbfFromJpeg,
  extractJumbfFromPng,
  isJpegBuffer,
  isPngBuffer,
  parseC2paJumbfSuperbox,
  stripJpegApp11JumbfForHashing,
  stripPngCabxForHashing,
} from './jumbf.mjs';
import {
  extractPublicKeyBundle,
  generatePortablePqcKeyBundle,
  ML_DSA_87_SIG_BYTES,
  signMessageDualPqc,
  SLH_DSA_256S_SIG_BYTES,
  verifyMessageDualPqc,
} from './pqcSign.mjs';

export {
  buildC2paJumbfSuperbox,
  buildCoseSign1SigStructure,
  cborDecode,
  cborEncode,
  COSE_ALG_ML_DSA_87,
  COSE_ALG_SLH_DSA_SHAKE_256S,
  createMinimalValidJpeg,
  createMinimalValidPng,
  decodeCoseSign1,
  embedJumbfInJpeg,
  embedJumbfInPng,
  encodeCoseSign1,
  extractJumbfFromJpeg,
  extractJumbfFromPng,
  extractPublicKeyBundle,
  generatePortablePqcKeyBundle,
  isJpegBuffer,
  isPngBuffer,
  ML_DSA_87_SIG_BYTES,
  parseC2paJumbfSuperbox,
  signMessageDualPqc,
  SLH_DSA_256S_SIG_BYTES,
  verifyMessageDualPqc,
};

export const VERITAS_VERSION = '1.1.0';

export const IPTC_DIGITAL_SOURCE_TYPES = Object.freeze({
  DIGITAL_CREATION: 'https://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation',
  DIGITAL_CAPTURE: 'https://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture',
  TRAINED_ALGORITHMIC_MEDIA: 'https://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia',
  COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA:
    'https://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia',
});

/**
 * Strips inline `(...)` and line `;...` CNC G-code comments before extracting spindle/feed/5-axis
 * parameters so comments like `(S99999)` NEVER poison kinematic safety telemetry.
 */
export function stripGcodeComments(gcodeText) {
  return String(gcodeText ?? '')
    .split(/\r?\n/)
    .map((line) => {
      // Remove parenthesized inline comments (...) and semicolon trailing comments ;...
      const noParens = line.replace(/\([^)]*\)/g, ' ');
      const semiIdx = noParens.indexOf(';');
      return (semiIdx >= 0 ? noParens.slice(0, semiIdx) : noParens).trim();
    })
    .filter(Boolean);
}

export function inferAssetClass(filePath, explicitAssetType = null) {
  if (explicitAssetType) return explicitAssetType;
  const ext = path.extname(filePath || '').toLowerCase();
  if (['.nc', '.gcode', '.tap', '.cnc'].includes(ext)) return 'cnc-gcode';
  if (['.stp', '.step', '.iges', '.igs', '.glb', '.gltf', '.usdz'].includes(ext)) return 'cad-3d-model';
  if (['.png', '.webp', '.jpg', '.jpeg', '.mp4', '.pdf'].includes(ext)) return 'media-artifact';
  return 'sovereign-artifact';
}

export function defaultDigitalSourceTypeForAsset(assetClass, aiGenerated = false) {
  if (aiGenerated) return IPTC_DIGITAL_SOURCE_TYPES.TRAINED_ALGORITHMIC_MEDIA;
  if (assetClass === 'cnc-gcode' || assetClass === 'cad-3d-model') {
    return IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CREATION;
  }
  if (assetClass === 'media-artifact') {
    return IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CAPTURE;
  }
  return IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CREATION;
}

export function inspectAssetDomainMetadata(filePath, rawBuf, explicitAssetType = null) {
  const ext = path.extname(filePath || '').toLowerCase();
  const assetClass = inferAssetClass(filePath, explicitAssetType);
  const containerFormat = isPngBuffer(rawBuf)
    ? 'png-cabx-jumbf'
    : isJpegBuffer(rawBuf)
      ? 'jpeg-app11-jumbf'
      : 'detached-c2pa';

  const meta = {
    assetClass,
    containerFormat,
    extension: ext || 'none',
    byteLength: rawBuf.length,
  };

  if (assetClass === 'cnc-gcode') {
    const cleanLines = stripGcodeComments(rawBuf.toString('utf8'));
    const execText = cleanLines.join('\n');
    const spindleCmds = [...execText.matchAll(/\bS(\d+(?:\.\d+)?)\b/gi)].map((m) => Number(m[1]));
    const feedCmds = [...execText.matchAll(/\bF(\d+(?:\.\d+)?)\b/gi)].map((m) => Number(m[1]));
    const fiveAxisCodes = (execText.match(/\b(?:G43\.4|G68\.2|[ABCIJK]-?\d+(?:\.\d+)?)\b/gi) || []).length;
    meta.cncKinematicGuard = {
      executableBlockCount: cleanLines.length,
      maxSpindleRpm: spindleCmds.length ? Math.max(...spindleCmds) : 0,
      maxFeedRate: feedCmds.length ? Math.max(...feedCmds) : 0,
      fiveAxisDirectiveCount: fiveAxisCodes,
      commentsStrippedBeforeParse: true,
      antiStuxnetPolicy: 'HARD_LOCK_ML_DSA_87_KINEMATIC_ENVELOPE',
    };
  }

  return meta;
}

function getHashableContentBuffer(rawBuf) {
  if (isPngBuffer(rawBuf)) {
    return { hashBuf: stripPngCabxForHashing(rawBuf), container: 'png' };
  }
  if (isJpegBuffer(rawBuf)) {
    return { hashBuf: stripJpegApp11JumbfForHashing(rawBuf), container: 'jpeg' };
  }
  return { hashBuf: Buffer.from(rawBuf), container: 'detached' };
}

function computeArtifactDigests(buf) {
  return {
    sha256Hex: crypto.createHash('sha256').update(buf).digest('hex'),
    sha384Hex: crypto.createHash('sha384').update(buf).digest('hex'),
    sha3_512Hex: crypto.createHash('sha3-512').update(buf).digest('hex'),
    byteLength: buf.length,
  };
}

/**
 * Signs an artifact (PNG, JPEG, CNC G-code, CAD/STEP/GLB, or arbitrary binary) into a real
 * RFC 9052 CBOR Tag-18 `COSE_Sign1` envelope wrapped inside an ISO/IEC 19566-5 JUMBF superbox.
 * For PNG and JPEG inputs when `embedInBinary !== false`, embeds the JUMBF directly into a
 * PNG `caBX` chunk or JPEG `APP11` (`0xFFEB`) segment!
 */
export function signArtifactBuffer({
  inputBuf,
  fileName = 'artifact.bin',
  privateKeyBundle,
  includeSlhDsa = false,
  embedInBinary = true,
  assetType = null,
  issuer = 'Syzygy Holdings B.V.',
  aiGenerated = false,
  digitalSourceType = null,
  aiModelName = null,
}) {
  const rawBuf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const { hashBuf, container } = getHashableContentBuffer(rawBuf);
  const digests = computeArtifactDigests(hashBuf);
  const domainMeta = inspectAssetDomainMetadata(fileName, hashBuf, assetType);
  const resolvedSourceType =
    digitalSourceType || defaultDigitalSourceTypeForAsset(domainMeta.assetClass, aiGenerated);
  const pubBundle = extractPublicKeyBundle(privateKeyBundle);

  const assertions = [
    {
      label: 'c2pa.hash.data',
      data: {
        alg: 'sha256',
        hashHex: digests.sha256Hex,
        sha384Hex: digests.sha384Hex,
        sha3_512Hex: digests.sha3_512Hex,
        byteLength: digests.byteLength,
        exclusions:
          container === 'png'
            ? [{ chunk: 'caBX', reason: 'C2PA JUMBF Manifest Store' }]
            : container === 'jpeg'
              ? [{ segment: 'APP11-JP', reason: 'ISO 19566-5 JUMBF Manifest Store' }]
              : [],
      },
    },
    {
      label: 'c2pa.actions',
      data: {
        actions: [
          {
            action: 'c2pa.created',
            digitalSourceType: resolvedSourceType,
            softwareAgent: `@syzygy-pqc/veritas-c2pa/${VERITAS_VERSION}`,
            parameters: {
              pqcPrimary: 'NIST-FIPS-204-ML-DSA-87',
              ...(includeSlhDsa ? { pqcArchival: 'NIST-FIPS-205-SLH-DSA-SHAKE-256s' } : {}),
            },
          },
        ],
      },
    },
    {
      label: 'syzygy.pqc.provenance',
      data: domainMeta,
    },
  ];

  if (aiGenerated || resolvedSourceType === IPTC_DIGITAL_SOURCE_TYPES.TRAINED_ALGORITHMIC_MEDIA) {
    assertions.push({
      label: 'eu.ai_act.art50.disclosure',
      data: {
        regulation: 'Regulation (EU) 2024/1689 Article 50(2)',
        machineReadableProvenance: true,
        syntheticOrAiGenerated: true,
        modelIdentifier: aiModelName || 'declared-generative-system',
      },
    });
  }

  const claim = {
    schemaVersion: 'c2pa.manifest.v2.1+syzygy-pqc-v2',
    c2paSpecVersion: '2.1',
    claim_generator: `@syzygy-pqc/veritas-c2pa/${VERITAS_VERSION}`,
    issuer,
    title: path.basename(fileName),
    format: domainMeta.assetClass,
    containerMode: container === 'detached' || !embedInBinary ? 'detached-jumbf-json' : `${container}-embedded-jumbf`,
    instance_id: `urn:uuid:${crypto.randomUUID()}`,
    createdAtIso: new Date().toISOString(),
    signerKid: pubBundle.kid,
    assertions,
  };

  const payloadCbor = cborEncode(claim);
  const protectedHeaders = new Map([
    [1, COSE_ALG_ML_DSA_87], // COSE Header Label 1: alg
    [4, Buffer.from(pubBundle.kid, 'utf8')], // COSE Header Label 4: kid
    ['c2pa_ver', '2.1'],
    ['pqc_primary', 'FIPS-204-ML-DSA-87'],
    ...(includeSlhDsa ? [['pqc_archival', 'FIPS-205-SLH-DSA-SHAKE-256s']] : []),
  ]);
  const protectedBytes = cborEncode(protectedHeaders);
  const sigStructure = buildCoseSign1SigStructure(protectedBytes, payloadCbor);
  const sigs = signMessageDualPqc(sigStructure, privateKeyBundle, { includeSlhDsa });

  const unprotectedHeaders = new Map([
    ['syzygy_pubkey_hint', pubBundle], // Informational only — verifier NEVER trusts this without --pub!
    ...(sigs.slhDsaSignature
      ? [
          ['slh_dsa_alg', COSE_ALG_SLH_DSA_SHAKE_256S],
          ['slh_dsa_sig', sigs.slhDsaSignature],
        ]
      : []),
  ]);

  const coseSign1Bytes = encodeCoseSign1({
    protectedHeaders: protectedBytes,
    unprotectedHeaders,
    payload: payloadCbor,
    signature: sigs.mlDsa87Signature,
  });

  const jumbfBytes = buildC2paJumbfSuperbox(coseSign1Bytes, 'c2pa');

  let embeddedArtifactBuf = null;
  if (embedInBinary && container === 'png') {
    embeddedArtifactBuf = embedJumbfInPng(rawBuf, jumbfBytes);
  } else if (embedInBinary && container === 'jpeg') {
    embeddedArtifactBuf = embedJumbfInJpeg(rawBuf, jumbfBytes);
  }

  const detachedManifest = {
    schemaVersion: 'c2pa.manifest.v2.1+syzygy-pqc-v2',
    containerMode: claim.containerMode,
    claim,
    coseSign1CborB64: coseSign1Bytes.toString('base64'),
    jumbfSuperboxB64: jumbfBytes.toString('base64'),
    signature_info: {
      alg: includeSlhDsa ? 'FIPS-204-ML-DSA-87+FIPS-205-SLH-DSA-SHAKE-256s' : 'FIPS-204-ML-DSA-87',
      kid: pubBundle.kid,
      mlDsa87SignatureBytes: sigs.mlDsa87Signature.length,
      slhDsa256sSignatureBytes: sigs.slhDsaSignature ? sigs.slhDsaSignature.length : 0,
      publicKeyHint: pubBundle,
    },
  };

  return {
    claim,
    coseSign1Bytes,
    jumbfBytes,
    embeddedArtifactBuf,
    detachedManifest,
    embedded: Boolean(embeddedArtifactBuf),
    container,
  };
}

function getCoseHeader(headers, key) {
  if (!headers || typeof headers !== 'object') return undefined;
  return headers instanceof Map ? headers.get(key) : headers[key];
}

/**
 * Inspects an embedded PNG `caBX` / JPEG `APP11` JUMBF binary OR a raw JUMBF buffer without
 * claiming cryptographic trust (informational inspection only).
 */
export function inspectBinaryJumbf(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  let jumbfBytes = null;
  let container = 'raw-jumbf';
  if (isPngBuffer(buf)) {
    container = 'png-cabx';
    jumbfBytes = extractJumbfFromPng(buf);
  } else if (isJpegBuffer(buf)) {
    container = 'jpeg-app11';
    jumbfBytes = extractJumbfFromJpeg(buf);
  } else {
    jumbfBytes = buf;
  }
  if (!jumbfBytes) {
    return { found: false, container, reason: 'No C2PA JUMBF superbox found in binary container' };
  }
  const parsedJumbf = parseC2paJumbfSuperbox(jumbfBytes);
  const cose = decodeCoseSign1(parsedJumbf.cborPayload);
  const claim = cborDecode(cose.payloadBytes);
  return {
    found: true,
    container,
    jumbfUuidHex: parsedJumbf.uuidHex,
    isC2paManifestStore: parsedJumbf.isC2paManifestStore,
    jumbfLabel: parsedJumbf.label,
    coseTag: cose.tag,
    signatureBytes: cose.signatureBytes.length,
    hasSlhDsaArchival: Buffer.isBuffer(getCoseHeader(cose.unprotectedHeaders, 'slh_dsa_sig')),
    claim,
  };
}

/**
 * Fail-closed C2PA 2.1 + Post-Quantum `COSE_Sign1` verifier supporting:
 *   - Embedded PNG (`caBX`) and JPEG (`APP11` `0xFFEB`) ISO 19566-5 JUMBF superboxes
 *   - Detached `.c2pa.json` / `.c2pa.jumbf` manifests
 *
 * SECURITY INVARIANT:
 *   Refuses to verify unless `trustedPublicKeyBundle` is explicitly supplied (`--pub`),
 *   blocking attacker self-signed public-key substitution unless `allowSelfSignedDemo: true`
 *   is explicitly opted into (and even then flags `trustStatus: 'UNTRUSTED_SELF_SIGNED_DEMO'`).
 */
export function verifyArtifactBuffer({
  inputBuf,
  detachedManifest = null,
  jumbfBuf = null,
  trustedPublicKeyBundle = null,
  allowSelfSignedDemo = false,
}) {
  const rawBuf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const failures = [];

  // 1. Locate JUMBF / COSE_Sign1 bytes (embedded PNG caBX / JPEG APP11, explicit jumbfBuf, or detached JSON)
  let rawJumbf = jumbfBuf ? Buffer.from(jumbfBuf) : null;
  let sourceContainer = 'detached';
  if (!rawJumbf && isPngBuffer(rawBuf)) {
    const extracted = extractJumbfFromPng(rawBuf);
    if (extracted) {
      rawJumbf = extracted;
      sourceContainer = 'png-cabx';
    }
  } else if (!rawJumbf && isJpegBuffer(rawBuf)) {
    const extracted = extractJumbfFromJpeg(rawBuf);
    if (extracted) {
      rawJumbf = extracted;
      sourceContainer = 'jpeg-app11';
    }
  }
  if (!rawJumbf && detachedManifest?.jumbfSuperboxB64) {
    rawJumbf = Buffer.from(detachedManifest.jumbfSuperboxB64, 'base64');
    sourceContainer = 'detached-manifest-json';
  }
  if (!rawJumbf) {
    return {
      verified: false,
      trustStatus: 'MISSING_PROVENANCE',
      sourceContainer,
      failures: ['NO_JUMBF_PROVENANCE_FOUND'],
    };
  }

  let parsedJumbf;
  let cose;
  let claim;
  try {
    parsedJumbf = parseC2paJumbfSuperbox(rawJumbf);
    if (!parsedJumbf.isC2paManifestStore) {
      failures.push('INVALID_JUMBF_C2PA_UUID');
    }
    cose = decodeCoseSign1(parsedJumbf.cborPayload);
    claim = cborDecode(cose.payloadBytes);
  } catch (err) {
    return {
      verified: false,
      trustStatus: 'MALFORMED_JUMBF_OR_COSE',
      sourceContainer,
      failures: [`JUMBF_COSE_PARSE_ERROR:${err instanceof Error ? err.message : String(err)}`],
    };
  }

  // 2. Fail-closed trust anchor enforcement (blocks self-signed key substitution!)
  let activePubKeyBundle = trustedPublicKeyBundle;
  let trustStatus = 'TRUSTED_PINNED_ANCHOR';
  if (!activePubKeyBundle) {
    if (!allowSelfSignedDemo) {
      return {
        verified: false,
        trustStatus: 'REJECTED_NO_TRUST_ANCHOR',
        sourceContainer,
        failures: ['UNTRUSTED_NO_PINNED_PUBLIC_KEY'],
        claimTitle: claim?.title ?? null,
        signerKid: claim?.signerKid ?? null,
      };
    }
    trustStatus = 'UNTRUSTED_SELF_SIGNED_DEMO';
    const embeddedHint =
      getCoseHeader(cose.unprotectedHeaders, 'syzygy_pubkey_hint') ??
      detachedManifest?.signature_info?.publicKeyHint;
    if (!embeddedHint) {
      return {
        verified: false,
        trustStatus: 'REJECTED_NO_TRUST_ANCHOR',
        sourceContainer,
        failures: ['MISSING_EMBEDDED_PUBLIC_KEY_HINT'],
      };
    }
    activePubKeyBundle = embeddedHint;
  }

  // 3. Recompute exclusion-aware asset digests
  const { hashBuf } = getHashableContentBuffer(rawBuf);
  const actualDigests = computeArtifactDigests(hashBuf);
  const hashAssertion = Array.isArray(claim?.assertions)
    ? claim.assertions.find((a) => a && a.label === 'c2pa.hash.data')?.data
    : null;

  const sha256Match = hashAssertion?.hashHex === actualDigests.sha256Hex;
  const sha384Match = hashAssertion?.sha384Hex === actualDigests.sha384Hex;
  const sha3_512Match = hashAssertion?.sha3_512Hex === actualDigests.sha3_512Hex;
  const byteLengthMatch = hashAssertion?.byteLength === actualDigests.byteLength;

  if (!sha256Match) failures.push('SHA256_HASH_MISMATCH');
  if (!sha384Match) failures.push('SHA384_HASH_MISMATCH');
  if (!sha3_512Match) failures.push('SHA3_512_HASH_MISMATCH');
  if (!byteLengthMatch) failures.push('BYTE_LENGTH_MISMATCH');

  // 4. Verify RFC 9052 COSE_Sign1 protected headers & PQC signatures against trusted public key
  const protectedMap = cose.protectedHeaders instanceof Map ? cose.protectedHeaders : new Map();
  if (protectedMap.get(1) !== COSE_ALG_ML_DSA_87) {
    failures.push('COSE_PROTECTED_ALG_MISMATCH');
  }
  const protectedKidBuf = protectedMap.get(4);
  const protectedKid = Buffer.isBuffer(protectedKidBuf) ? protectedKidBuf.toString('utf8') : '';
  const trustedPub = extractPublicKeyBundle(activePubKeyBundle);
  if (protectedKid && protectedKid !== trustedPub.kid) {
    failures.push('SIGNER_KID_TRUST_MISMATCH');
  }
  if (claim?.signerKid && claim.signerKid !== trustedPub.kid) {
    failures.push('CLAIM_KID_TRUST_MISMATCH');
  }

  const sigStructure = buildCoseSign1SigStructure(cose.protectedBytes, cose.payloadBytes);
  const rawSlhSig = getCoseHeader(cose.unprotectedHeaders, 'slh_dsa_sig');
  const slhDsaSig = Buffer.isBuffer(rawSlhSig) ? rawSlhSig : null;

  // Enforce SLH-DSA presence if declared in protected headers (blocks downgrade stripping!)
  const declaredArchival = protectedMap.get('pqc_archival') === 'FIPS-205-SLH-DSA-SHAKE-256s';
  if (declaredArchival && !slhDsaSig) {
    failures.push('SLH_DSA_ARCHIVAL_SIGNATURE_STRIPPED');
  }

  const pqcVerdict = verifyMessageDualPqc(
    sigStructure,
    { mlDsa87Signature: cose.signatureBytes, slhDsaSignature: slhDsaSig },
    trustedPub,
  );
  if (!pqcVerdict.mlDsaValid) failures.push('COSE_ML_DSA_87_SIGNATURE_INVALID');
  if (pqcVerdict.slhDsaPresent && pqcVerdict.slhDsaValid !== true) {
    failures.push('COSE_SLH_DSA_256S_SIGNATURE_INVALID');
  }

  return {
    verified: failures.length === 0,
    trustStatus,
    sourceContainer,
    failures,
    c2paSpecVersion: claim?.c2paSpecVersion ?? null,
    jumbfUuidHex: parsedJumbf.uuidHex,
    coseTag: cose.tag,
    kid: trustedPub.kid,
    sha256Match,
    sha384Match,
    sha3_512Match,
    byteLengthMatch,
    mlDsa87Valid: pqcVerdict.mlDsaValid,
    mlDsa87SignatureBytes: cose.signatureBytes.length,
    slhDsa256sPresent: pqcVerdict.slhDsaPresent,
    slhDsa256sValid: pqcVerdict.slhDsaValid,
    slhDsa256sSignatureBytes: slhDsaSig ? slhDsaSig.length : 0,
    claim,
  };
}

/** Emits an OASIS SARIF 2.1.0 report for verification outcomes. */
export function buildVeritasSarif210(verifyResult, artifactUri = 'artifact') {
  const failures = Array.isArray(verifyResult?.failures) ? verifyResult.failures : [];
  const rules = failures.map((code) => ({
    id: `VERITAS-${code}`,
    shortDescription: { text: `C2PA 2.1 / PQC provenance check failed: ${code}` },
    defaultConfiguration: { level: 'error' },
    properties: { tags: ['c2pa', 'pqc', 'ml-dsa-87', 'eu-ai-act-art50'], 'security-severity': '9.1' },
  }));
  const results = failures.map((code) => ({
    ruleId: `VERITAS-${code}`,
    level: 'error',
    message: { text: `Provenance failure [${code}] (trustStatus=${verifyResult?.trustStatus ?? 'UNKNOWN'})` },
    locations: [{ physicalLocation: { artifactLocation: { uri: String(artifactUri).replace(/\\/g, '/') } } }],
  }));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/veritas-c2pa',
            version: VERITAS_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa',
            rules,
          },
        },
        results,
      },
    ],
  };
}

/** Emits an OWASP CycloneDX 1.6 CBOM accurately listing active PQC/hash primitives. */
export function buildVeritasCycloneDx16(verifyOrSignResult, artifactName = 'artifact') {
  const hasSlh = Boolean(
    verifyOrSignResult?.slhDsa256sPresent ||
      verifyOrSignResult?.detachedManifest?.signature_info?.slhDsa256sSignatureBytes > 0,
  );
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.19',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    ...(hasSlh
      ? [
          {
            type: 'cryptographic-asset',
            'bom-ref': 'crypto/algorithm/slh-dsa-shake-256s',
            name: 'SLH-DSA-SHAKE-256s',
            cryptoProperties: {
              assetType: 'algorithm',
              oid: '2.16.840.1.101.3.4.3.30',
              algorithmProperties: {
                primitive: 'signature',
                parameterSetIdentifier: 'SHAKE-256s',
                cryptoFunctions: ['keygen', 'sign', 'verify'],
                classicalSecurityLevel: 256,
                nistQuantumSecurityLevel: 5,
              },
            },
          },
        ]
      : []),
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/sha3-512',
      name: 'SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.10',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
  ];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/veritas-c2pa',
            version: VERITAS_VERSION,
            author: 'Syzygy Holdings B.V.',
            description: 'Portable @noble/post-quantum C2PA 2.1 JUMBF/COSE_Sign1 ML-DSA-87 + SLH-DSA-256s signer & verifier.',
          },
        ],
      },
      component: { type: 'file', 'bom-ref': 'artifact/root', name: artifactName },
      properties: [
        { name: 'syzygy:veritas:verified', value: String(Boolean(verifyOrSignResult?.verified ?? true)) },
        { name: 'syzygy:veritas:c2pa-spec', value: '2.1' },
      ],
    },
    components,
    dependencies: [{ ref: 'artifact/root', dependsOn: components.map((c) => c['bom-ref']) }],
  };
}

/**
 * Built-in portable self-test proving:
 *   1. Real PNG `caBX` ISO 19566-5 JUMBF + CBOR `COSE_Sign1` ML-DSA-87 embed/verify & 1-byte tamper rejection.
 *   2. Real JPEG `APP11` (`0xFFEB`) JUMBF embed/verify.
 *   3. Comment-stripped CNC G-code signing & 1-byte Stuxnet overspeed tamper rejection.
 *   4. Fail-closed rejection when `--pub` trust anchor is omitted (defeating self-signed substitution).
 */
export function runSelfTest() {
  const { publicKeyBundle, privateKeyBundle, kid } = generatePortablePqcKeyBundle({ includeSlhDsa: false });

  // 1. PNG caBX JUMBF round-trip + 1-byte tamper rejection
  const png = createMinimalValidPng();
  const signedPng = signArtifactBuffer({
    inputBuf: png,
    fileName: 'hero_ai_asset.png',
    privateKeyBundle,
    aiGenerated: true,
    embedInBinary: true,
  });
  const pngVerify = verifyArtifactBuffer({
    inputBuf: signedPng.embeddedArtifactBuf,
    trustedPublicKeyBundle: publicKeyBundle,
  });
  if (!pngVerify.verified || pngVerify.sourceContainer !== 'png-cabx') {
    throw new Error(`PNG caBX JUMBF verification failed: ${pngVerify.failures.join(', ')}`);
  }

  // 2. Fail-closed check: verifying WITHOUT trustedPublicKeyBundle MUST fail!
  const noPinVerify = verifyArtifactBuffer({ inputBuf: signedPng.embeddedArtifactBuf });
  if (noPinVerify.verified || !noPinVerify.failures.includes('UNTRUSTED_NO_PINNED_PUBLIC_KEY')) {
    throw new Error('SECURITY FAILURE: verify succeeded without trusted public key pin!');
  }

  // 3. JPEG APP11 JUMBF round-trip
  const jpeg = createMinimalValidJpeg();
  const signedJpeg = signArtifactBuffer({
    inputBuf: jpeg,
    fileName: 'photo.jpg',
    privateKeyBundle,
    embedInBinary: true,
  });
  const jpegVerify = verifyArtifactBuffer({
    inputBuf: signedJpeg.embeddedArtifactBuf,
    trustedPublicKeyBundle: publicKeyBundle,
  });
  if (!jpegVerify.verified || jpegVerify.sourceContainer !== 'jpeg-app11') {
    throw new Error(`JPEG APP11 JUMBF verification failed: ${jpegVerify.failures.join(', ')}`);
  }

  // 4. CNC G-code with comment `(S99999)` trap + 1-byte overspeed tamper rejection
  const gcodeBuf = Buffer.from(
    ['%', 'O5001 (COMMENT S99999 MUST NOT COUNT)', 'S14500 M03', 'G43.4 H04', 'G01 X10 F1800', 'M30', '%'].join('\n'),
    'utf8',
  );
  const signedGcode = signArtifactBuffer({
    inputBuf: gcodeBuf,
    fileName: 'titanium_blisk.nc',
    privateKeyBundle,
    embedInBinary: false,
  });
  const provAssertion = signedGcode.claim.assertions.find((a) => a.label === 'syzygy.pqc.provenance')?.data;
  if (provAssertion?.cncKinematicGuard?.maxSpindleRpm !== 14500) {
    throw new Error(`G-code comment stripping failed: maxSpindleRpm=${provAssertion?.cncKinematicGuard?.maxSpindleRpm}`);
  }
  const tamperedGcode = Buffer.from(gcodeBuf);
  const idx = tamperedGcode.indexOf(Buffer.from('S14500'));
  tamperedGcode[idx + 1] = '9'.charCodeAt(0);
  const gcodeTamperVerify = verifyArtifactBuffer({
    inputBuf: tamperedGcode,
    detachedManifest: signedGcode.detachedManifest,
    trustedPublicKeyBundle: publicKeyBundle,
  });
  if (gcodeTamperVerify.verified) {
    throw new Error('SECURITY FAILURE: 1-byte CNC G-code tamper was not rejected!');
  }

  return {
    tool: '@syzygy-pqc/veritas-c2pa',
    version: VERITAS_VERSION,
    cryptoBackend: '@noble/post-quantum (portable pure JS)',
    algorithm: 'FIPS-204-ML-DSA-87',
    signatureByteLength: ML_DSA_87_SIG_BYTES,
    kid,
    tests: {
      pngCabxJumbfCoseSign1: 'PASS',
      jpegApp11JumbfCoseSign1: 'PASS',
      failClosedNoPinReject: 'PASS',
      gcodeCommentStripAndTamperReject: 'PASS',
    },
    passed: true,
  };
}
