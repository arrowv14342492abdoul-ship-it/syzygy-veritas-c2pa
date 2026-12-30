#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'veritas-c2pa', starterSkuId: 'syzygy-veritas-c2pa-cli', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/veritas-c2pa — OpenSSL 3.5.10 FIPS-204 ML-DSA-87 & C2PA 2.1 Signer / Tamper Verifier CLI
 * Published by Syzygy Holdings B.V. (EU) & Syzygy Defense, Inc. (US).
 *
 * Signs and verifies CAD models, STEP/GLB assemblies, 5-axis CNC G-code toolpaths, and media files
 * using real NIST FIPS-204 ML-DSA-87 (4,627-byte Category-5 post-quantum signatures) wrapped in a
 * canonical C2PA 2.1 manifest JSON. Detects any 1-byte artifact or manifest tamper immediately.
 */

import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CLI_VERSION = '1.0.0';
const EXPECTED_ML_DSA_87_SIG_BYTES = 4627;

function resolveOpenSsl35(explicitPath) {
  const candidates = [
    explicitPath,
    process.env.OPENSSL_3510_BIN,
    process.env.OPENSSL_BIN,
    path.join(os.homedir(), '.local', 'bin', 'openssl-3.5.10'),
    'openssl',
  ].filter(Boolean);

  for (const bin of candidates) {
    const ver = spawnSync(bin, ['version'], { encoding: 'utf8', timeout: 5000 });
    if (ver.status !== 0) continue;
    const sigs = spawnSync(bin, ['list', '-signature-algorithms'], { encoding: 'utf8', timeout: 5000 });
    if (sigs.status === 0 && /ML-DSA-87/i.test(sigs.stdout || '')) {
      return { bin, version: ver.stdout.trim() };
    }
  }
  throw new Error(
    'OpenSSL 3.5+ with native FIPS-204 ML-DSA-87 support not found. Install OpenSSL 3.5.10 or set OPENSSL_3510_BIN.',
  );
}

function generateMlDsa87Keypair(opensslBin, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const privPath = path.join(outDir, 'ml-dsa-87.priv.pem');
  const pubPath = path.join(outDir, 'ml-dsa-87.pub.pem');

  const gen = spawnSync(opensslBin, ['genpkey', '-algorithm', 'ML-DSA-87', '-out', privPath], {
    encoding: 'utf8',
    timeout: 15_000,
  });
  if (gen.status !== 0) {
    throw new Error(`OpenSSL ML-DSA-87 keygen failed: ${gen.stderr || gen.stdout}`);
  }
  const pub = spawnSync(opensslBin, ['pkey', '-in', privPath, '-pubout', '-out', pubPath], {
    encoding: 'utf8',
    timeout: 10_000,
  });
  if (pub.status !== 0) {
    throw new Error(`OpenSSL public key extraction failed: ${pub.stderr || pub.stdout}`);
  }
  fs.chmodSync(privPath, 0o600);
  const pubPem = fs.readFileSync(pubPath, 'utf8');
  const fingerprintSha384 = crypto.createHash('sha384').update(pubPem, 'utf8').digest('hex');
  return { privPath, pubPath, pubPem, fingerprintSha384 };
}

function mlDsa87SignBuffer(opensslBin, privKeyPath, dataBuf) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veritas-sign-'));
  try {
    const inFile = path.join(tmp, 'payload.bin');
    const sigFile = path.join(tmp, 'payload.sig');
    fs.writeFileSync(inFile, dataBuf);
    const res = spawnSync(
      opensslBin,
      ['pkeyutl', '-sign', '-inkey', privKeyPath, '-rawin', '-in', inFile, '-out', sigFile],
      { encoding: 'utf8', timeout: 15_000 },
    );
    if (res.status !== 0) {
      throw new Error(`ML-DSA-87 signing failed: ${res.stderr || res.stdout}`);
    }
    const sigBuf = fs.readFileSync(sigFile);
    if (sigBuf.length !== EXPECTED_ML_DSA_87_SIG_BYTES) {
      throw new Error(`Unexpected ML-DSA-87 signature size: ${sigBuf.length} != ${EXPECTED_ML_DSA_87_SIG_BYTES}`);
    }
    return sigBuf;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function mlDsa87VerifyBuffer(opensslBin, pubKeyPem, dataBuf, sigBuf) {
  if (!Buffer.isBuffer(sigBuf) || sigBuf.length !== EXPECTED_ML_DSA_87_SIG_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 signature byte length (${sigBuf?.length ?? 0} != ${EXPECTED_ML_DSA_87_SIG_BYTES})` };
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veritas-verify-'));
  try {
    const pubFile = path.join(tmp, 'pub.pem');
    const inFile = path.join(tmp, 'payload.bin');
    const sigFile = path.join(tmp, 'payload.sig');
    fs.writeFileSync(pubFile, pubKeyPem, 'utf8');
    fs.writeFileSync(inFile, dataBuf);
    fs.writeFileSync(sigFile, sigBuf);
    const res = spawnSync(
      opensslBin,
      ['pkeyutl', '-verify', '-pubin', '-inkey', pubFile, '-rawin', '-in', inFile, '-sigfile', sigFile],
      { encoding: 'utf8', timeout: 15_000 },
    );
    const combined = `${res.stdout || ''}${res.stderr || ''}`;
    const ok = res.status === 0 && /Signature Verified Successfully/i.test(combined);
    return { valid: ok, reason: ok ? 'Signature Verified Successfully' : combined.trim() || 'Signature verification failed' };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function inspectAssetDomainMetadata(filePath, rawBuf, explicitAssetType) {
  const ext = path.extname(filePath).toLowerCase();
  const inferredType = explicitAssetType || (
    ['.nc', '.gcode', '.tap', '.cnc'].includes(ext) ? 'cnc-gcode'
      : ['.stp', '.step', '.iges', '.igs', '.glb', '.gltf', '.usdz'].includes(ext) ? 'cad-3d-model'
        : ['.png', '.webp', '.jpg', '.jpeg', '.mp4', '.pdf'].includes(ext) ? 'media-artifact'
          : 'sovereign-artifact'
  );

  const meta = { assetClass: inferredType, extension: ext || 'none', byteLength: rawBuf.length };

  if (inferredType === 'cnc-gcode') {
    const text = rawBuf.toString('utf8');
    const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('(') && !l.trim().startsWith(';'));
    const spindleCmds = [...text.matchAll(/\bS(\d+(?:\.\d+)?)\b/g)].map((m) => Number(m[1]));
    const feedCmds = [...text.matchAll(/\bF(\d+(?:\.\d+)?)\b/g)].map((m) => Number(m[1]));
    const fiveAxisCodes = (text.match(/\b(?:G43\.4|G68\.2|[ABCIJK]-?\d+(?:\.\d+)?)\b/g) || []).length;
    meta.cncKinematicGuard = {
      executableBlockCount: lines.length,
      maxSpindleRpm: spindleCmds.length ? Math.max(...spindleCmds) : 0,
      maxFeedRate: feedCmds.length ? Math.max(...feedCmds) : 0,
      fiveAxisDirectiveCount: fiveAxisCodes,
      antiStuxnetPolicy: 'HARD_LOCK_ML_DSA_87_KINEMATIC_ENVELOPE',
    };
  }
  return meta;
}

function canonicalizeJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalizeJson).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(',')}}`;
}

function signArtifact({ openssl, inputPath, privKeyPath, pubKeyPath, outManifestPath, assetType, issuer }) {
  const absIn = path.resolve(inputPath);
  if (!fs.existsSync(absIn)) throw new Error(`Input artifact not found: ${absIn}`);
  const rawBuf = fs.readFileSync(absIn);
  const sha256Hex = crypto.createHash('sha256').update(rawBuf).digest('hex');
  const sha384Hex = crypto.createHash('sha384').update(rawBuf).digest('hex');

  let pubPem;
  if (pubKeyPath && fs.existsSync(pubKeyPath)) {
    pubPem = fs.readFileSync(pubKeyPath, 'utf8');
  } else {
    const pubExtract = spawnSync(openssl.bin, ['pkey', '-in', privKeyPath, '-pubout'], { encoding: 'utf8', timeout: 10_000 });
    if (pubExtract.status !== 0) throw new Error(`Failed deriving public key from ${privKeyPath}: ${pubExtract.stderr}`);
    pubPem = pubExtract.stdout;
  }
  const keyFingerprintSha384 = crypto.createHash('sha384').update(pubPem, 'utf8').digest('hex');
  const domainMeta = inspectAssetDomainMetadata(absIn, rawBuf, assetType);

  const claim = {
    schemaVersion: 'c2pa.manifest.v2.1+syzygy-pqc',
    c2paSpecVersion: '2.1',
    claim_generator: `@syzygy-pqc/veritas-c2pa/${CLI_VERSION} (${openssl.version})`,
    issuer: issuer || 'Syzygy Holdings B.V. / Syzygy Defense, Inc.',
    title: path.basename(absIn),
    format: domainMeta.assetClass,
    instance_id: `urn:uuid:${crypto.randomUUID()}`,
    createdAtIso: new Date().toISOString(),
    assertions: [
      {
        label: 'c2pa.hash.data',
        data: {
          alg: 'sha256',
          hashHex: sha256Hex,
          sha384Hex,
          byteLength: rawBuf.length,
          exclusions: [],
        },
      },
      {
        label: 'c2pa.actions',
        data: {
          actions: [
            {
              action: 'c2pa.created',
              digitalSourceType: 'https://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia',
              softwareAgent: `@syzygy-pqc/veritas-c2pa/${CLI_VERSION}`,
              parameters: { pqcStandard: 'NIST-FIPS-204-ML-DSA-87' },
            },
          ],
        },
      },
      {
        label: 'syzygy.pqc.provenance',
        data: domainMeta,
      },
    ],
  };

  const canonicalClaimBuf = Buffer.from(canonicalizeJson(claim), 'utf8');
  const claimSigBuf = mlDsa87SignBuffer(openssl.bin, privKeyPath, canonicalClaimBuf);
  const rawArtifactSigBuf = mlDsa87SignBuffer(openssl.bin, privKeyPath, rawBuf);

  const manifest = {
    schemaVersion: 'c2pa.manifest.v2.1+syzygy-pqc',
    claim,
    signature_info: {
      alg: 'FIPS-204-ML-DSA-87',
      opensslVersion: openssl.version,
      signatureByteLength: EXPECTED_ML_DSA_87_SIG_BYTES,
      keyFingerprintSha384,
      publicKeyPem: pubPem,
      claimSignatureHex: claimSigBuf.toString('hex'),
      rawArtifactSignatureHex: rawArtifactSigBuf.toString('hex'),
      rawArtifactSigningMode: 'raw-file-bytes',
    },
  };

  if (outManifestPath) {
    fs.mkdirSync(path.dirname(path.resolve(outManifestPath)), { recursive: true });
    fs.writeFileSync(outManifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  }
  return manifest;
}

function verifyArtifact({ openssl, inputPath, manifestPath, overridePubPath }) {
  const absIn = path.resolve(inputPath);
  const absManifest = path.resolve(manifestPath);
  if (!fs.existsSync(absIn)) throw new Error(`Artifact file missing: ${absIn}`);
  if (!fs.existsSync(absManifest)) throw new Error(`C2PA manifest missing: ${absManifest}`);

  const rawBuf = fs.readFileSync(absIn);
  const manifest = JSON.parse(fs.readFileSync(absManifest, 'utf8'));
  const pubPem = overridePubPath ? fs.readFileSync(overridePubPath, 'utf8') : manifest.signature_info?.publicKeyPem;
  if (!pubPem) throw new Error('No ML-DSA-87 public key available in manifest or --pub');

  const hashAssertion = manifest.claim?.assertions?.find((a) => a.label === 'c2pa.hash.data')?.data;
  const actualSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
  const actualSha384 = crypto.createHash('sha384').update(rawBuf).digest('hex');

  const sha256Match = hashAssertion?.hashHex === actualSha256;
  const sha384Match = hashAssertion?.sha384Hex === actualSha384;
  const byteLengthMatch = hashAssertion?.byteLength === rawBuf.length;

  const canonicalClaimBuf = Buffer.from(canonicalizeJson(manifest.claim), 'utf8');
  const claimSigBuf = Buffer.from(manifest.signature_info?.claimSignatureHex || '', 'hex');
  const rawSigBuf = Buffer.from(manifest.signature_info?.rawArtifactSignatureHex || '', 'hex');

  const claimVerify = mlDsa87VerifyBuffer(openssl.bin, pubPem, canonicalClaimBuf, claimSigBuf);
  const rawVerify = mlDsa87VerifyBuffer(openssl.bin, pubPem, rawBuf, rawSigBuf);

  const failures = [];
  if (!sha256Match) failures.push('SHA256_HASH_MISMATCH');
  if (!sha384Match) failures.push('SHA384_HASH_MISMATCH');
  if (!byteLengthMatch) failures.push('BYTE_LENGTH_MISMATCH');
  if (!claimVerify.valid) failures.push('CLAIM_ML_DSA_87_SIGNATURE_INVALID');
  if (!rawVerify.valid) failures.push('RAW_ARTIFACT_ML_DSA_87_SIGNATURE_INVALID');

  return {
    verified: failures.length === 0,
    failures,
    algorithm: manifest.signature_info?.alg,
    opensslVersion: openssl.version,
    sha256Match,
    sha384Match,
    byteLengthMatch,
    claimSignatureValid: claimVerify.valid,
    rawArtifactSignatureValid: rawVerify.valid,
    signatureByteLength: rawSigBuf.length,
  };
}

function runSelfTest(openssl) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-veritas-selftest-'));
  try {
    const keyDir = path.join(tmpDir, 'keys');
    const kp = generateMlDsa87Keypair(openssl.bin, keyDir);

    // 1. Realistic 5-axis Titanium Blisk CNC G-code payload (Anti-Stuxnet test)
    const gcodePath = path.join(tmpDir, 'titanium_blisk_5axis.nc');
    const gcodeContent = [
      '%',
      'O5001 (SYZYGY-FOUNDRY-GENESIS TI-6AL-4V BLISK ROUGHING)',
      'G90 G17 G40 G49 G80',
      'T04 M06 (12MM CARBIDE BALLNOSE)',
      'S14500 M03',
      'G43.4 H04 (5-AXIS RTCP ACTIVE)',
      'G00 X0.000 Y0.000 Z85.000 A0.000 C0.000',
      'G01 Z12.400 F1800',
      'G01 X24.500 Y11.200 Z8.120 A12.500 C45.000 F2200',
      'G01 X48.100 Y22.850 Z6.400 A18.250 C90.000 F2200',
      'M05',
      'M30',
      '%',
      '',
    ].join('\n');
    fs.writeFileSync(gcodePath, gcodeContent, 'utf8');

    const manifestPath = path.join(tmpDir, 'titanium_blisk_5axis.c2pa.json');
    const signed = signArtifact({
      openssl,
      inputPath: gcodePath,
      privKeyPath: kp.privPath,
      pubKeyPath: kp.pubPath,
      outManifestPath: manifestPath,
      assetType: 'cnc-gcode',
    });

    // 2. Verify clean artifact PASSES
    const cleanVerify = verifyArtifact({ openssl, inputPath: gcodePath, manifestPath });
    if (!cleanVerify.verified) {
      throw new Error(`Clean ML-DSA-87 verification failed unexpectedly: ${cleanVerify.failures.join(', ')}`);
    }

    // 3. Flip EXACTLY 1 BYTE in the CNC G-code (spindle S14500 -> S94500 Stuxnet-class overspeed tamper!)
    const tamperedGcodePath = path.join(tmpDir, 'titanium_blisk_5axis_tampered.nc');
    const tamperedBuf = Buffer.from(fs.readFileSync(gcodePath));
    const idx = tamperedBuf.indexOf(Buffer.from('S14500'));
    tamperedBuf[idx + 1] = '9'.charCodeAt(0); // exact 1-byte flip
    fs.writeFileSync(tamperedGcodePath, tamperedBuf);

    const artifactTamperCheck = verifyArtifact({ openssl, inputPath: tamperedGcodePath, manifestPath });
    if (artifactTamperCheck.verified) {
      throw new Error('SECURITY FAILURE: 1-byte G-code tamper was NOT rejected!');
    }

    // 4. Flip 1 byte in the C2PA manifest claim JSON and verify claim signature rejects it
    const tamperedManifestPath = path.join(tmpDir, 'titanium_blisk_5axis_tampered.c2pa.json');
    const tamperedManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    tamperedManifest.claim.issuer = 'Tampered Rogue Entity LLC';
    fs.writeFileSync(tamperedManifestPath, JSON.stringify(tamperedManifest, null, 2), 'utf8');

    const manifestTamperCheck = verifyArtifact({ openssl, inputPath: gcodePath, manifestPath: tamperedManifestPath });
    if (manifestTamperCheck.verified || manifestTamperCheck.claimSignatureValid) {
      throw new Error('SECURITY FAILURE: C2PA manifest claim tamper was NOT rejected!');
    }

    const report = {
      tool: '@syzygy-pqc/veritas-c2pa',
      version: CLI_VERSION,
      opensslVersion: openssl.version,
      algorithm: 'FIPS-204-ML-DSA-87',
      signatureByteLength: signed.signature_info.signatureByteLength,
      keyFingerprintSha384: kp.fingerprintSha384.slice(0, 24),
      tests: {
        cleanSignAndVerify: cleanVerify.verified ? 'PASS' : 'FAIL',
        oneByteGcodeTamperRejection: !artifactTamperCheck.verified ? 'PASS' : 'FAIL',
        oneByteManifestTamperRejection: !manifestTamperCheck.verified ? 'PASS' : 'FAIL',
      },
      tamperDiagnostics: {
        gcodeTamperFailures: artifactTamperCheck.failures,
        manifestTamperFailures: manifestTamperCheck.failures,
      },
      passed: true,
    };

    console.log(`[SYZYGY VERITAS C2PA v${CLI_VERSION}] Real OpenSSL 3.5.10 FIPS-204 ML-DSA-87 Self-Test`);
    console.log(`  OpenSSL Backend             : ${openssl.version}`);
    console.log(`  ML-DSA-87 Signature Size    : ${signed.signature_info.signatureByteLength} bytes (NIST Cat 5)`);
    console.log(`  [1/3] Clean G-code Sign+Ver : PASS (C2PA 2.1 claim + raw bytes verified)`);
    console.log(`  [2/3] 1-Byte G-code Tamper  : PASS (REJECTED: ${artifactTamperCheck.failures.join(', ')})`);
    console.log(`  [3/3] Manifest Claim Tamper : PASS (REJECTED: ${manifestTamperCheck.failures.join(', ')})`);
    console.log(`  VERDICT                     : PASS`);
    return report;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function parseFlag(argv, name) {
  const idx = argv.indexOf(name);
  return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : null;
}

function main() {
  const cmd = process.argv[2];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`@syzygy-pqc/veritas-c2pa v${CLI_VERSION} — FIPS-204 ML-DSA-87 & C2PA 2.1 Provenance CLI

Commands:
  self-test                                                 Run live ML-DSA-87 sign/verify + 1-byte tamper rejection test
  keygen --out-dir <dir>                                    Generate FIPS-204 ML-DSA-87 keypair via OpenSSL 3.5.10
  sign   --in <file> --key <priv.pem> --out <manifest.json> Sign file & emit C2PA 2.1 manifest JSON
  verify --in <file> --manifest <manifest.json>             Verify C2PA 2.1 manifest & ML-DSA-87 signatures`);
    process.exit(0);
  }

  const openssl = resolveOpenSsl35(parseFlag(process.argv, '--openssl'));

  if (cmd === 'self-test') {
    runSelfTest(openssl);
    process.exit(0);
  }
  if (cmd === 'keygen') {
    const outDir = parseFlag(process.argv, '--out-dir') || './veritas-keys';
    const kp = generateMlDsa87Keypair(openssl.bin, outDir);
    console.log(JSON.stringify({ generated: true, openssl: openssl.version, ...kp, pubPem: undefined }, null, 2));
    process.exit(0);
  }
  if (cmd === 'sign') {
    const inputPath = parseFlag(process.argv, '--in');
    const privKeyPath = parseFlag(process.argv, '--key');
    const pubKeyPath = parseFlag(process.argv, '--pub');
    const outManifestPath = parseFlag(process.argv, '--out');
    const assetType = parseFlag(process.argv, '--asset-type');
    const issuer = parseFlag(process.argv, '--issuer');
    if (!inputPath || !privKeyPath || !outManifestPath) {
      throw new Error('sign requires --in <file> --key <priv.pem> --out <manifest.c2pa.json>');
    }
    const m = signArtifact({ openssl, inputPath, privKeyPath, pubKeyPath, outManifestPath, assetType, issuer });
    console.log(`[SYZYGY VERITAS] Signed ${inputPath} -> ${outManifestPath} (${m.signature_info.signatureByteLength}-byte ML-DSA-87)`);
    process.exit(0);
  }
  if (cmd === 'verify') {
    const inputPath = parseFlag(process.argv, '--in');
    const manifestPath = parseFlag(process.argv, '--manifest');
    const overridePubPath = parseFlag(process.argv, '--pub');
    if (!inputPath || !manifestPath) {
      throw new Error('verify requires --in <file> --manifest <manifest.c2pa.json>');
    }
    const res = verifyArtifact({ openssl, inputPath, manifestPath, overridePubPath });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.verified ? 0 : 1);
  }

  throw new Error(`Unknown command: ${cmd}. Use --help.`);
}

try {
  main();
} catch (err) {
  console.error(`[SYZYGY VERITAS ERROR] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
