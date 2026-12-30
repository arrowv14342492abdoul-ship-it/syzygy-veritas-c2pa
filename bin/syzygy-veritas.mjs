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
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom')) || (__syzArgv.includes('--format') && ['json', 'sarif', 'cbom'].includes((__syzArgv[__syzArgv.indexOf('--format') + 1] || '').toLowerCase()));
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
 * CLI for @syzygy-pqc/veritas-c2pa v1.1.0 — Portable Post-Quantum C2PA 2.1 JUMBF / COSE_Sign1 Signer & Verifier
 * Uses `@noble/post-quantum` FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s (zero external OpenSSL binaries).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  buildVeritasCycloneDx16,
  buildVeritasSarif210,
  generatePortablePqcKeyBundle,
  inspectBinaryJumbf,
  runSelfTest,
  signArtifactBuffer,
  VERITAS_VERSION,
  verifyArtifactBuffer,
} from '../src/index.mjs';

function parseFlag(argv, name) {
  const eq = argv.find((a) => a.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const idx = argv.indexOf(name);
  return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : null;
}

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`@syzygy-pqc/veritas-c2pa v${VERITAS_VERSION} — Portable Post-Quantum C2PA 2.1 JUMBF & COSE_Sign1 CLI

Commands:
  self-test | selftest                                        Run live PNG caBX, JPEG APP11, G-code & fail-closed self-test
  keygen  --out-dir <dir> [--no-slh-dsa]                      Generate portable ML-DSA-87 (+ SLH-DSA-256s) key bundle
  sign    --in <file> --key <priv.json> [--out <manifest.json>] [--out-binary <embedded.png|jpg>] [--dual-pqc] [--ai-generated]
  verify  --in <file> --pub <pub.json> [--manifest <manifest.json>] [--format json|sarif|cbom] [--allow-self-signed-demo]
  inspect --in <embedded.png|jpg|jumbf>                       Inspect embedded ISO 19566-5 JUMBF & COSE_Sign1 metadata`);
    process.exit(0);
  }

  if (cmd === 'self-test' || cmd === 'selftest') {
    const report = runSelfTest();
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }

  if (cmd === 'keygen') {
    const outDir = path.resolve(parseFlag(argv, '--out-dir') || './veritas-keys');
    const includeSlhDsa = !argv.includes('--no-slh-dsa');
    fs.mkdirSync(outDir, { recursive: true });
    const bundle = generatePortablePqcKeyBundle({ includeSlhDsa });
    const privPath = path.join(outDir, 'veritas-pqc.priv.json');
    const pubPath = path.join(outDir, 'veritas-pqc.pub.json');
    fs.writeFileSync(privPath, `${JSON.stringify(bundle.privateKeyBundle, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(privPath, 0o600);
    fs.writeFileSync(pubPath, `${JSON.stringify(bundle.publicKeyBundle, null, 2)}\n`, 'utf8');
    console.log(
      JSON.stringify(
        { generated: true, kid: bundle.kid, includeSlhDsa, privPath, pubPath },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (cmd === 'sign') {
    const inputPath = parseFlag(argv, '--in');
    const privKeyPath = parseFlag(argv, '--key');
    const outManifestPath = parseFlag(argv, '--out');
    const outBinaryPath = parseFlag(argv, '--out-binary');
    const assetType = parseFlag(argv, '--asset-type');
    const issuer = parseFlag(argv, '--issuer') || 'Syzygy Holdings B.V.';
    const includeSlhDsa = argv.includes('--dual-pqc');
    const aiGenerated = argv.includes('--ai-generated');
    const aiModelName = parseFlag(argv, '--ai-model');

    if (!inputPath || !privKeyPath) {
      throw new Error('sign requires --in <file> --key <priv.json>');
    }
    const inputBuf = fs.readFileSync(path.resolve(inputPath));
    const privateKeyBundle = JSON.parse(fs.readFileSync(path.resolve(privKeyPath), 'utf8'));
    const signed = signArtifactBuffer({
      inputBuf,
      fileName: path.basename(inputPath),
      privateKeyBundle,
      includeSlhDsa,
      embedInBinary: Boolean(outBinaryPath),
      assetType,
      issuer,
      aiGenerated,
      aiModelName,
    });

    if (outBinaryPath) {
      if (!signed.embeddedArtifactBuf) {
        throw new Error('--out-binary is supported for PNG (caBX) and JPEG (APP11) containers; use --out <manifest.c2pa.json> for other file types.');
      }
      const absBin = path.resolve(outBinaryPath);
      fs.mkdirSync(path.dirname(absBin), { recursive: true });
      fs.writeFileSync(absBin, signed.embeddedArtifactBuf);
    }
    if (outManifestPath || !outBinaryPath) {
      const targetOut = path.resolve(outManifestPath || `${inputPath}.c2pa.json`);
      fs.mkdirSync(path.dirname(targetOut), { recursive: true });
      fs.writeFileSync(targetOut, `${JSON.stringify(signed.detachedManifest, null, 2)}\n`, 'utf8');
    }
    console.log(
      JSON.stringify(
        {
          signed: true,
          file: path.basename(inputPath),
          containerMode: signed.claim.containerMode,
          embedded: signed.embedded,
          alg: signed.detachedManifest.signature_info.alg,
          kid: signed.detachedManifest.signature_info.kid,
          mlDsa87Bytes: signed.detachedManifest.signature_info.mlDsa87SignatureBytes,
          slhDsa256sBytes: signed.detachedManifest.signature_info.slhDsa256sSignatureBytes,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (cmd === 'verify') {
    const inputPath = parseFlag(argv, '--in');
    const manifestPath = parseFlag(argv, '--manifest');
    const pubPath = parseFlag(argv, '--pub');
    const format = String(parseFlag(argv, '--format') || (argv.includes('--sarif') ? 'sarif' : 'json')).toLowerCase();
    const allowSelfSignedDemo = argv.includes('--allow-self-signed-demo');

    if (!inputPath) {
      throw new Error('verify requires --in <file> --pub <pub.json> [--manifest <manifest.c2pa.json>]');
    }
    const inputBuf = fs.readFileSync(path.resolve(inputPath));
    const detachedManifest = manifestPath ? JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8')) : null;
    const trustedPublicKeyBundle = pubPath ? JSON.parse(fs.readFileSync(path.resolve(pubPath), 'utf8')) : null;

    const res = verifyArtifactBuffer({
      inputBuf,
      detachedManifest,
      trustedPublicKeyBundle,
      allowSelfSignedDemo,
    });

    if (format === 'sarif') {
      console.log(JSON.stringify(buildVeritasSarif210(res, inputPath), null, 2));
    } else if (format === 'cbom') {
      console.log(JSON.stringify(buildVeritasCycloneDx16(res, path.basename(inputPath)), null, 2));
    } else {
      console.log(JSON.stringify(res, null, 2));
    }
    process.exit(res.verified ? 0 : 2);
  }

  if (cmd === 'inspect') {
    const inputPath = parseFlag(argv, '--in');
    if (!inputPath) throw new Error('inspect requires --in <file>');
    const res = inspectBinaryJumbf(fs.readFileSync(path.resolve(inputPath)));
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.found ? 0 : 2);
  }

  throw new Error(`Unknown command: ${cmd}. Use --help.`);
}

try {
  main();
} catch (err) {
  console.error(`[SYZYGY VERITAS ERROR] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
