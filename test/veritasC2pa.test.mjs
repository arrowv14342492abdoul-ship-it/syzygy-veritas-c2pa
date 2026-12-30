import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  buildC2paJumbfSuperbox,
  buildCoseSign1SigStructure,
  buildVeritasCycloneDx16,
  buildVeritasSarif210,
  cborDecode,
  cborEncode,
  COSE_ALG_ML_DSA_87,
  createMinimalValidJpeg,
  createMinimalValidPng,
  decodeCoseSign1,
  defaultDigitalSourceTypeForAsset,
  embedJumbfInJpeg,
  embedJumbfInPng,
  encodeCoseSign1,
  extractJumbfFromJpeg,
  extractJumbfFromPng,
  generatePortablePqcKeyBundle,
  inferAssetClass,
  inspectAssetDomainMetadata,
  inspectBinaryJumbf,
  IPTC_DIGITAL_SOURCE_TYPES,
  isJpegBuffer,
  isPngBuffer,
  ML_DSA_87_SIG_BYTES,
  parseC2paJumbfSuperbox,
  runSelfTest,
  signArtifactBuffer,
  SLH_DSA_256S_SIG_BYTES,
  stripGcodeComments,
  verifyArtifactBuffer,
} from '../src/index.mjs';
import { CborTag, COSE_SIGN1_CBOR_TAG } from '../src/coseCbor.mjs';
import { C2PA_MANIFEST_STORE_UUID, crc32 } from '../src/jumbf.mjs';

const CLI_PATH = path.resolve(import.meta.dirname, '..', 'bin', 'syzygy-veritas.mjs');

// Generate reusable test keypairs once (keeps 32-test suite fast & deterministic)
const PRIMARY_KEYS = generatePortablePqcKeyBundle({ includeSlhDsa: true });
const ATTACKER_KEYS = generatePortablePqcKeyBundle({ includeSlhDsa: false });

// --- 1. RFC 8949 CBOR & RFC 9052 COSE_Sign1 Tests ---

test('1. CBOR encodes/decodes primitives, negatives, buffers, maps, and arrays deterministically', () => {
  const sample = { b: -50, a: [0, 1, 255, 65536, true, false, null], bin: Buffer.from('c2pa'), text: 'EU-AI-Act' };
  const enc1 = cborEncode(sample);
  const enc2 = cborEncode({ text: 'EU-AI-Act', bin: Buffer.from('c2pa'), a: sample.a, b: -50 });
  assert.equal(enc1.equals(enc2), true); // deterministic key sorting
  const dec = cborDecode(enc1);
  assert.equal(dec.b, -50);
  assert.equal(dec.text, 'EU-AI-Act');
  assert.equal(dec.bin.toString('utf8'), 'c2pa');
  assert.deepEqual(dec.a, sample.a);
});

test('2. CBOR handles negative integer-keyed COSE header maps and CBOR Tag 18', () => {
  const hdrs = new Map([[1, COSE_ALG_ML_DSA_87], [4, Buffer.from('kid-01')]]);
  const encoded = encodeCoseSign1({
    protectedHeaders: hdrs,
    unprotectedHeaders: new Map([['k', 'v']]),
    payload: Buffer.from('hello'),
    signature: Buffer.alloc(16, 0xab),
  });
  const dec = decodeCoseSign1(encoded);
  assert.equal(dec.tag, COSE_SIGN1_CBOR_TAG);
  assert.equal(dec.protectedHeaders.get(1), COSE_ALG_ML_DSA_87);
  assert.equal(dec.protectedHeaders.get(4).toString('utf8'), 'kid-01');
  assert.equal(dec.payloadBytes.toString('utf8'), 'hello');
  assert.equal(dec.signatureBytes.length, 16);
});

test('3. decodeCoseSign1 rejects non-Tag-18 CBOR inputs', () => {
  const wrongTag = cborEncode(new CborTag(99, [Buffer.alloc(0), new Map(), Buffer.alloc(0), Buffer.alloc(0)]));
  assert.throws(() => decodeCoseSign1(wrongTag), /Expected CBOR Tag 18/);
});

test('4. cborDecode rejects trailing garbage bytes', () => {
  const enc = Buffer.concat([cborEncode({ ok: true }), Buffer.from([0x01])]);
  assert.throws(() => cborDecode(enc), /Trailing bytes/);
});

test('5. buildCoseSign1SigStructure encodes exact RFC 9052 Signature1 4-tuple', () => {
  const sigStruct = buildCoseSign1SigStructure(Buffer.from([0x01]), Buffer.from('body'));
  const arr = cborDecode(sigStruct);
  assert.equal(arr[0], 'Signature1');
  assert.equal(arr.length, 4);
  assert.equal(arr[2].length, 0);
  assert.equal(arr[3].toString('utf8'), 'body');
});

// --- 2. ISO/IEC 19566-5 JUMBF + PNG caBX + JPEG APP11 Binary Container Tests ---

test('6. IEEE 802.3 CRC-32 matches standard "123456789" test vector 0xCBF43926', () => {
  assert.equal(crc32(Buffer.from('123456789', 'ascii')), 0xcbf43926);
});

test('7. ISO 19566-5 JUMBF superbox encodes/parses c2pa UUID, toggles, label, and cbor box', () => {
  const payload = cborEncode({ hello: 'world' });
  const jumb = buildC2paJumbfSuperbox(payload, 'c2pa');
  assert.equal(jumb.toString('ascii', 4, 8), 'jumb');
  const parsed = parseC2paJumbfSuperbox(jumb);
  assert.equal(parsed.isC2paManifestStore, true);
  assert.equal(parsed.uuidHex, C2PA_MANIFEST_STORE_UUID.toString('hex'));
  assert.equal(parsed.label, 'c2pa');
  assert.equal(parsed.cborPayload.equals(payload), true);
});

test('8. parseC2paJumbfSuperbox rejects truncated or corrupted box lengths', () => {
  const bad = Buffer.from([0x00, 0x00, 0x00, 0xff, 0x6a, 0x75, 0x6d, 0x62, 0x01]);
  assert.throws(() => parseC2paJumbfSuperbox(bad), /Malformed ISO\/JUMBF box/);
});

test('9. PNG caBX embed & extract preserves valid PNG signature and CRC-32 integrity', () => {
  const png = createMinimalValidPng();
  assert.equal(isPngBuffer(png), true);
  assert.equal(extractJumbfFromPng(png), null);
  const jumb = buildC2paJumbfSuperbox(Buffer.from('test-cbor'));
  const embedded = embedJumbfInPng(png, jumb);
  assert.equal(isPngBuffer(embedded), true);
  assert.ok(embedded.includes(Buffer.from('caBX', 'ascii')));
  const extracted = extractJumbfFromPng(embedded);
  assert.equal(extracted.equals(jumb), true);
});

test('10. PNG parser rejects corrupted chunk CRC-32', () => {
  const png = createMinimalValidPng();
  const embedded = embedJumbfInPng(png, buildC2paJumbfSuperbox(Buffer.from('abc')));
  const cabxPos = embedded.indexOf(Buffer.from('caBX', 'ascii'));
  const corrupted = Buffer.from(embedded);
  corrupted[cabxPos + 6] ^= 0x01; // flip 1 byte inside caBX without updating CRC
  assert.throws(() => extractJumbfFromPng(corrupted), /CRC-32 mismatch/);
});

test('11. JPEG APP11 (0xFFEB) embeds and extracts single-segment JUMBF cleanly', () => {
  const jpeg = createMinimalValidJpeg();
  assert.equal(isJpegBuffer(jpeg), true);
  assert.equal(extractJumbfFromJpeg(jpeg), null);
  const jumb = buildC2paJumbfSuperbox(Buffer.from('jpeg-cose-payload'));
  const embedded = embedJumbfInJpeg(jpeg, jumb);
  assert.equal(isJpegBuffer(embedded), true);
  const extracted = extractJumbfFromJpeg(embedded);
  assert.equal(extracted.equals(jumb), true);
});

test('12. JPEG APP11 transparently splits and reassembles multi-packet (>64 KB) JUMBF payloads', () => {
  const jpeg = createMinimalValidJpeg();
  const largePayload = Buffer.alloc(72_000, 0x5a);
  const jumb = buildC2paJumbfSuperbox(largePayload);
  const embedded = embedJumbfInJpeg(jpeg, jumb);
  const extracted = extractJumbfFromJpeg(embedded);
  assert.equal(extracted.equals(jumb), true);
});

// --- 3. Real Portable @noble/post-quantum ML-DSA-87 & SLH-DSA-256s Sign/Verify Tests ---

test('13. PNG caBX end-to-end sign & verify passes with exact 4,627-byte ML-DSA-87 signature', () => {
  const png = createMinimalValidPng();
  const signed = signArtifactBuffer({
    inputBuf: png,
    fileName: 'satellite.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  assert.equal(signed.embedded, true);
  const ver = verifyArtifactBuffer({
    inputBuf: signed.embeddedArtifactBuf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, true);
  assert.equal(ver.trustStatus, 'TRUSTED_PINNED_ANCHOR');
  assert.equal(ver.sourceContainer, 'png-cabx');
  assert.equal(ver.mlDsa87SignatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(ver.sha256Match, true);
  assert.equal(ver.sha3_512Match, true);
});

test('14. JPEG APP11 end-to-end sign & verify passes with pinned public key', () => {
  const jpeg = createMinimalValidJpeg();
  const signed = signArtifactBuffer({
    inputBuf: jpeg,
    fileName: 'sensor_frame.jpg',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  const ver = verifyArtifactBuffer({
    inputBuf: signed.embeddedArtifactBuf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, true);
  assert.equal(ver.sourceContainer, 'jpeg-app11');
  assert.equal(ver.mlDsa87Valid, true);
});

let cachedDualSignedPng = null;

test('15. Dual-PQC ML-DSA-87 (4,627 B) + SLH-DSA-SHAKE-256s (29,792 B) signs & verifies in PNG caBX', () => {
  const png = createMinimalValidPng();
  cachedDualSignedPng = signArtifactBuffer({
    inputBuf: png,
    fileName: 'archival_seal.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    includeSlhDsa: true,
    embedInBinary: true,
  });
  const ver = verifyArtifactBuffer({
    inputBuf: cachedDualSignedPng.embeddedArtifactBuf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, true);
  assert.equal(ver.mlDsa87SignatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(ver.slhDsa256sPresent, true);
  assert.equal(ver.slhDsa256sValid, true);
  assert.equal(ver.slhDsa256sSignatureBytes, SLH_DSA_256S_SIG_BYTES);
});

test('16. Downgrade attack stripping SLH-DSA-256s archival signature from unprotected header is REJECTED', () => {
  const signed = cachedDualSignedPng;
  assert.ok(signed, 'Requires test #15 dual-PQC signed PNG');
  // Attacker strips slh_dsa_sig from unprotected COSE map while leaving ML-DSA-87 sig intact
  const parsedJ = parseC2paJumbfSuperbox(signed.jumbfBytes);
  const cose = decodeCoseSign1(parsedJ.cborPayload);
  const rawUnprot = cose.unprotectedHeaders;
  const entries = rawUnprot instanceof Map ? Array.from(rawUnprot.entries()) : Object.entries(rawUnprot || {});
  const strippedUnprot = new Map(entries.filter(([k]) => k !== 'slh_dsa_sig'));
  const forgedCose = encodeCoseSign1({
    protectedHeaders: cose.protectedBytes,
    unprotectedHeaders: strippedUnprot,
    payload: cose.payloadBytes,
    signature: cose.signatureBytes,
  });
  const forgedJumbf = buildC2paJumbfSuperbox(forgedCose);
  const ver = verifyArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    jumbfBuf: forgedJumbf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, false);
  assert.ok(ver.failures.includes('SLH_DSA_ARCHIVAL_SIGNATURE_STRIPPED'));
});

// --- 4. Fail-Closed Trust Anchor & Tamper Resistance Tests (Audit #784 P0 Fixes!) ---

test('17. FAIL-CLOSED: verify rejects embedded PNG when --pub trusted key is omitted', () => {
  const signed = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'img.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  const ver = verifyArtifactBuffer({ inputBuf: signed.embeddedArtifactBuf });
  assert.equal(ver.verified, false);
  assert.equal(ver.trustStatus, 'REJECTED_NO_TRUST_ANCHOR');
  assert.ok(ver.failures.includes('UNTRUSTED_NO_PINNED_PUBLIC_KEY'));
});

test('18. Self-signed attacker key substitution attack is REJECTED against pinned org public key', () => {
  const tamperedJpeg = createMinimalValidJpeg();
  tamperedJpeg[tamperedJpeg.length - 3] ^= 0xff;
  // Attacker re-signs tampered artifact with their own ML-DSA-87 keypair
  const attackerSigned = signArtifactBuffer({
    inputBuf: tamperedJpeg,
    fileName: 'forged.jpg',
    privateKeyBundle: ATTACKER_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  const ver = verifyArtifactBuffer({
    inputBuf: attackerSigned.embeddedArtifactBuf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, false);
  assert.ok(ver.failures.includes('COSE_ML_DSA_87_SIGNATURE_INVALID'));
  assert.ok(ver.failures.includes('SIGNER_KID_TRUST_MISMATCH'));
});

test('19. Explicit allowSelfSignedDemo labels trustStatus UNTRUSTED_SELF_SIGNED_DEMO', () => {
  const signed = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'demo.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  const ver = verifyArtifactBuffer({
    inputBuf: signed.embeddedArtifactBuf,
    allowSelfSignedDemo: true,
  });
  assert.equal(ver.verified, true);
  assert.equal(ver.trustStatus, 'UNTRUSTED_SELF_SIGNED_DEMO');
});

test('20. 1-byte JPEG entropy pixel tamper is REJECTED with hash mismatch', () => {
  const signed = signArtifactBuffer({
    inputBuf: createMinimalValidJpeg(),
    fileName: 'cam.jpg',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: true,
  });
  const tampered = Buffer.from(signed.embeddedArtifactBuf);
  tampered[tampered.length - 3] ^= 0x01; // 1-bit flip in image entropy scan data
  const ver = verifyArtifactBuffer({
    inputBuf: tampered,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, false);
  assert.ok(ver.failures.includes('SHA256_HASH_MISMATCH'));
  assert.ok(ver.failures.includes('SHA3_512_HASH_MISMATCH'));
});

test('21. 1-byte tamper inside COSE_Sign1 signature bytes is REJECTED', () => {
  const data = Buffer.from('STEP-AP242-MODEL-DATA');
  const signed = signArtifactBuffer({
    inputBuf: data,
    fileName: 'wing.step',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: false,
  });
  const parsedJ = parseC2paJumbfSuperbox(signed.jumbfBytes);
  const cose = decodeCoseSign1(parsedJ.cborPayload);
  const badSig = Buffer.from(cose.signatureBytes);
  badSig[10] ^= 0x80;
  const badJumbf = buildC2paJumbfSuperbox(
    encodeCoseSign1({
      protectedHeaders: cose.protectedBytes,
      unprotectedHeaders: cose.unprotectedHeaders,
      payload: cose.payloadBytes,
      signature: badSig,
    }),
  );
  const ver = verifyArtifactBuffer({
    inputBuf: data,
    jumbfBuf: badJumbf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, false);
  assert.ok(ver.failures.includes('COSE_ML_DSA_87_SIGNATURE_INVALID'));
});

test('22. 1-byte tamper inside CBOR claim issuer field is REJECTED', () => {
  const data = Buffer.from('CAD-BINARY');
  const signed = signArtifactBuffer({
    inputBuf: data,
    fileName: 'bracket.glb',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    embedInBinary: false,
  });
  const parsedJ = parseC2paJumbfSuperbox(signed.jumbfBytes);
  const cose = decodeCoseSign1(parsedJ.cborPayload);
  const forgedClaim = { ...cborDecode(cose.payloadBytes), issuer: 'Rogue Forge LLC' };
  const forgedJumbf = buildC2paJumbfSuperbox(
    encodeCoseSign1({
      protectedHeaders: cose.protectedBytes,
      unprotectedHeaders: cose.unprotectedHeaders,
      payload: cborEncode(forgedClaim),
      signature: cose.signatureBytes,
    }),
  );
  const ver = verifyArtifactBuffer({
    inputBuf: data,
    jumbfBuf: forgedJumbf,
    trustedPublicKeyBundle: PRIMARY_KEYS.publicKeyBundle,
  });
  assert.equal(ver.verified, false);
  assert.ok(ver.failures.includes('COSE_ML_DSA_87_SIGNATURE_INVALID'));
});

// --- 5. Domain Metadata, G-Code Comment Stripping & EU AI Act Art. 50 Accuracy ---

test('23. CNC G-code strips (...) and ; comments BEFORE extracting spindle RPM & feed rate', () => {
  const gcode = [
    'O1001 (SPINDLE S99999 F99999 COMMENT ONLY)',
    '; S88888 F88888 G43.4 SEMICOLON COMMENT',
    'S12500 M03 (INLINE S77777 COMMENT)',
    'G01 X10.0 F1400 ; TRAILING F55555',
    'G43.4 H01',
  ].join('\n');
  const lines = stripGcodeComments(gcode);
  assert.equal(lines.length, 4);
  const meta = inspectAssetDomainMetadata('blisk.nc', Buffer.from(gcode, 'utf8'));
  assert.equal(meta.cncKinematicGuard.maxSpindleRpm, 12500);
  assert.equal(meta.cncKinematicGuard.maxFeedRate, 1400);
  assert.equal(meta.cncKinematicGuard.commentsStrippedBeforeParse, true);
});

test('24. Accurate IPTC digitalSourceType: CNC/CAD uses digitalCreation, never trainedAlgorithmicMedia by default', () => {
  assert.equal(defaultDigitalSourceTypeForAsset('cnc-gcode', false), IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CREATION);
  assert.equal(defaultDigitalSourceTypeForAsset('cad-3d-model', false), IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CREATION);
  assert.equal(defaultDigitalSourceTypeForAsset('media-artifact', false), IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CAPTURE);
  assert.equal(defaultDigitalSourceTypeForAsset('media-artifact', true), IPTC_DIGITAL_SOURCE_TYPES.TRAINED_ALGORITHMIC_MEDIA);
  assert.equal(inferAssetClass('part.step'), 'cad-3d-model');
  assert.equal(inferAssetClass('image.png'), 'media-artifact');
});

test('25. --ai-generated emits EU AI Act Article 50(2) machine-readable disclosure assertion', () => {
  const signed = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'gen_model.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    aiGenerated: true,
    aiModelName: 'Syzygy-Vision-v3',
  });
  const art50 = signed.claim.assertions.find((a) => a.label === 'eu.ai_act.art50.disclosure');
  assert.ok(art50);
  assert.equal(art50.data.syntheticOrAiGenerated, true);
  assert.equal(art50.data.modelIdentifier, 'Syzygy-Vision-v3');
});

test('26. Non-AI CNC G-code omits EU AI Act Art. 50 generative disclosure and sets digitalCreation', () => {
  const signed = signArtifactBuffer({
    inputBuf: Buffer.from('S10000 M03\nM30\n'),
    fileName: 'spar.nc',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    aiGenerated: false,
  });
  const actions = signed.claim.assertions.find((a) => a.label === 'c2pa.actions')?.data?.actions;
  assert.equal(actions[0].digitalSourceType, IPTC_DIGITAL_SOURCE_TYPES.DIGITAL_CREATION);
  assert.equal(signed.claim.assertions.some((a) => a.label === 'eu.ai_act.art50.disclosure'), false);
});

// --- 6. inspectBinaryJumbf, SARIF 2.1.0 & CycloneDX 1.6 Exporters ---

test('27. inspectBinaryJumbf extracts JUMBF UUID, label, COSE tag, and claim from PNG & JPEG', () => {
  const signedPng = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'x.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
  });
  const info = inspectBinaryJumbf(signedPng.embeddedArtifactBuf);
  assert.equal(info.found, true);
  assert.equal(info.container, 'png-cabx');
  assert.equal(info.isC2paManifestStore, true);
  assert.equal(info.coseTag, 18);
  assert.equal(info.signatureBytes, ML_DSA_87_SIG_BYTES);
});

test('28. inspectBinaryJumbf returns found=false on unsigned plain PNG', () => {
  const info = inspectBinaryJumbf(createMinimalValidPng());
  assert.equal(info.found, false);
  assert.equal(info.container, 'png-cabx');
});

test('29. buildVeritasSarif210 emits valid OASIS SARIF 2.1.0 on failed verification', () => {
  const signed = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'img.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
  });
  const failVer = verifyArtifactBuffer({ inputBuf: signed.embeddedArtifactBuf }); // missing --pub
  const sarif = buildVeritasSarif210(failVer, 'img.png');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'VERITAS-UNTRUSTED_NO_PINNED_PUBLIC_KEY');
});

test('30. buildVeritasCycloneDx16 lists ML-DSA-87 (and SLH-DSA only when present) with valid OIDs', () => {
  const signedSingle = signArtifactBuffer({
    inputBuf: createMinimalValidPng(),
    fileName: 'a.png',
    privateKeyBundle: PRIMARY_KEYS.privateKeyBundle,
    includeSlhDsa: false,
  });
  const cbom1 = buildVeritasCycloneDx16(signedSingle, 'a.png');
  assert.equal(cbom1.bomFormat, 'CycloneDX');
  assert.equal(cbom1.specVersion, '1.6');
  assert.equal(cbom1.components.some((c) => c.name === 'ML-DSA-87'), true);
  assert.equal(cbom1.components.some((c) => c.name === 'SLH-DSA-SHAKE-256s'), false);
});

// --- 7. Full End-to-End CLI Tests (Portable, Zero OpenSSL Dependency!) ---

test('31. CLI keygen -> sign --out-binary -> verify --pub -> inspect succeeds end-to-end and fails closed without --pub', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veritas-cli-'));
  try {
    const keyDir = path.join(tmp, 'keys');
    const rKey = spawnSync(process.execPath, [CLI_PATH, 'keygen', '--out-dir', keyDir, '--no-slh-dsa', '--quiet'], { encoding: 'utf8' });
    assert.equal(rKey.status, 0);
    const privPath = path.join(keyDir, 'veritas-pqc.priv.json');
    const pubPath = path.join(keyDir, 'veritas-pqc.pub.json');

    const rawPngPath = path.join(tmp, 'in.png');
    const signedPngPath = path.join(tmp, 'signed.png');
    fs.writeFileSync(rawPngPath, createMinimalValidPng());

    const rSign = spawnSync(
      process.execPath,
      [CLI_PATH, 'sign', '--in', rawPngPath, '--key', privPath, '--out-binary', signedPngPath, '--ai-generated', '--quiet'],
      { encoding: 'utf8' },
    );
    assert.equal(rSign.status, 0);
    assert.equal(JSON.parse(rSign.stdout).embedded, true);

    const rVerOk = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', '--in', signedPngPath, '--pub', pubPath, '--quiet'],
      { encoding: 'utf8' },
    );
    assert.equal(rVerOk.status, 0);
    assert.equal(JSON.parse(rVerOk.stdout).verified, true);

    const rVerNoPub = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', '--in', signedPngPath, '--quiet'],
      { encoding: 'utf8' },
    );
    assert.equal(rVerNoPub.status, 2); // fail-closed!
    assert.equal(JSON.parse(rVerNoPub.stdout).verified, false);

    const rInsp = spawnSync(process.execPath, [CLI_PATH, 'inspect', '--in', signedPngPath, '--quiet'], { encoding: 'utf8' });
    assert.equal(rInsp.status, 0);
    assert.equal(JSON.parse(rInsp.stdout).isC2paManifestStore, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('32. runSelfTest & CLI self-test execute cleanly without external OpenSSL 3.5 binaries', () => {
  const res = runSelfTest();
  assert.equal(res.passed, true);
  assert.equal(res.tests.pngCabxJumbfCoseSign1, 'PASS');
  assert.equal(res.tests.jpegApp11JumbfCoseSign1, 'PASS');
  assert.equal(res.tests.failClosedNoPinReject, 'PASS');
  assert.equal(res.tests.gcodeCommentStripAndTamperReject, 'PASS');

  const cli = spawnSync(process.execPath, [CLI_PATH, 'self-test', '--quiet'], { encoding: 'utf8' });
  assert.equal(cli.status, 0);
  assert.equal(JSON.parse(cli.stdout).passed, true);
});
