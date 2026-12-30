/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Portable Post-Quantum Signing & Verification Layer for `@syzygy-pqc/veritas-c2pa` v1.1.0.
 * Powered by `@noble/post-quantum` (`ML-DSA-87` FIPS 204 + `SLH-DSA-SHAKE-256s` FIPS 205) —
 * executes identically across Linux, macOS, Windows, and GitHub Actions with ZERO external
 * OpenSSL 3.5+ shell-outs or hardcoded local binary paths.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SEC_BYTES = 4896;
export const ML_DSA_87_SIG_BYTES = 4627;

export const SLH_DSA_256S_PUB_BYTES = 64;
export const SLH_DSA_256S_SEC_BYTES = 128;
export const SLH_DSA_256S_SIG_BYTES = 29792;

function toUint8(data) {
  if (data instanceof Uint8Array && !Buffer.isBuffer(data)) return data;
  if (Buffer.isBuffer(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new Uint8Array(Buffer.from(data));
}

function computeKeyFingerprintSha384(mlDsaPubBytes, slhDsaPubBytes = null) {
  const h = crypto.createHash('sha384').update('SYZYGY-VERITAS-PQC-KEY-V2\n').update(mlDsaPubBytes);
  if (slhDsaPubBytes) h.update(slhDsaPubBytes);
  return h.digest('hex');
}

/**
 * Generates a portable FIPS 204 `ML-DSA-87` keypair and optional orthogonal FIPS 205
 * `SLH-DSA-SHAKE-256s` archival keypair in JSON-serializable format.
 */
export function generatePortablePqcKeyBundle({ includeSlhDsa = true } = {}) {
  const mlDsa = ml_dsa87.keygen();
  const slhDsa = includeSlhDsa ? slh_dsa_shake_256s.keygen() : null;
  const kid = computeKeyFingerprintSha384(mlDsa.publicKey, slhDsa?.publicKey ?? null).slice(0, 32);
  const createdAtIso = new Date().toISOString();

  const publicKeyBundle = {
    schema: 'syzygy-veritas-pqc-pubkey-v2',
    kid,
    createdAtIso,
    mlDsa87: {
      algorithm: 'FIPS-204-ML-DSA-87',
      publicKeyB64: Buffer.from(mlDsa.publicKey).toString('base64'),
      publicKeyBytes: mlDsa.publicKey.length,
    },
    ...(slhDsa
      ? {
          slhDsaShake256s: {
            algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
            publicKeyB64: Buffer.from(slhDsa.publicKey).toString('base64'),
            publicKeyBytes: slhDsa.publicKey.length,
          },
        }
      : {}),
  };

  const privateKeyBundle = {
    schema: 'syzygy-veritas-pqc-privkey-v2',
    kid,
    createdAtIso,
    mlDsa87: {
      algorithm: 'FIPS-204-ML-DSA-87',
      publicKeyB64: Buffer.from(mlDsa.publicKey).toString('base64'),
      secretKeyB64: Buffer.from(mlDsa.secretKey).toString('base64'),
    },
    ...(slhDsa
      ? {
          slhDsaShake256s: {
            algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
            publicKeyB64: Buffer.from(slhDsa.publicKey).toString('base64'),
            secretKeyB64: Buffer.from(slhDsa.secretKey).toString('base64'),
          },
        }
      : {}),
  };

  return { kid, publicKeyBundle, privateKeyBundle };
}

/**
 * Extracts a shareable publicKeyBundle from either a privateKeyBundle or publicKeyBundle.
 */
export function extractPublicKeyBundle(keyBundle) {
  if (!keyBundle || typeof keyBundle !== 'object' || !keyBundle.mlDsa87?.publicKeyB64) {
    throw new Error('Invalid SYZYGY Veritas PQC key bundle (missing mlDsa87.publicKeyB64)');
  }
  const mlPub = Buffer.from(keyBundle.mlDsa87.publicKeyB64, 'base64');
  const slhPub = keyBundle.slhDsaShake256s?.publicKeyB64
    ? Buffer.from(keyBundle.slhDsaShake256s.publicKeyB64, 'base64')
    : null;
  const kid = computeKeyFingerprintSha384(mlPub, slhPub).slice(0, 32);
  return {
    schema: 'syzygy-veritas-pqc-pubkey-v2',
    kid,
    mlDsa87: {
      algorithm: 'FIPS-204-ML-DSA-87',
      publicKeyB64: mlPub.toString('base64'),
      publicKeyBytes: mlPub.length,
    },
    ...(slhPub
      ? {
          slhDsaShake256s: {
            algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
            publicKeyB64: slhPub.toString('base64'),
            publicKeyBytes: slhPub.length,
          },
        }
      : {}),
  };
}

/**
 * Signs a canonical message buffer (such as RFC 9052 `COSE_Sign1` `Sig_structure`) using
 * real `@noble/post-quantum` `ML-DSA-87` (4,627 B) and optionally `SLH-DSA-SHAKE-256s` (29,792 B).
 */
export function signMessageDualPqc(messageBuf, privateKeyBundle, { includeSlhDsa = false } = {}) {
  const msg = toUint8(messageBuf);
  const mlSk = Buffer.from(privateKeyBundle?.mlDsa87?.secretKeyB64 || '', 'base64');
  if (mlSk.length !== ML_DSA_87_SEC_BYTES) {
    throw new Error(`Invalid ML-DSA-87 secret key length: ${mlSk.length} != ${ML_DSA_87_SEC_BYTES}`);
  }
  const mlSig = Buffer.from(ml_dsa87.sign(msg, toUint8(mlSk)));
  if (mlSig.length !== ML_DSA_87_SIG_BYTES) {
    throw new Error(`Unexpected ML-DSA-87 signature byte length: ${mlSig.length}`);
  }

  let slhSig = null;
  if (includeSlhDsa) {
    const slhSk = Buffer.from(privateKeyBundle?.slhDsaShake256s?.secretKeyB64 || '', 'base64');
    if (slhSk.length !== SLH_DSA_256S_SEC_BYTES) {
      throw new Error(`Dual-PQC SLH-DSA requested but key bundle lacks valid 128-byte SLH-DSA-SHAKE-256s secret key`);
    }
    slhSig = Buffer.from(slh_dsa_shake_256s.sign(msg, toUint8(slhSk)));
    if (slhSig.length !== SLH_DSA_256S_SIG_BYTES) {
      throw new Error(`Unexpected SLH-DSA-SHAKE-256s signature byte length: ${slhSig.length}`);
    }
  }

  return {
    mlDsa87Signature: mlSig,
    slhDsaSignature: slhSig,
  };
}

/**
 * Verifies an `ML-DSA-87` signature and (when present) an orthogonal `SLH-DSA-SHAKE-256s`
 * archival signature strictly against a caller-supplied trusted public key bundle.
 */
export function verifyMessageDualPqc(messageBuf, { mlDsa87Signature, slhDsaSignature = null }, trustedPublicKeyBundle) {
  const msg = toUint8(messageBuf);
  const pubBundle = extractPublicKeyBundle(trustedPublicKeyBundle);
  const mlPub = Buffer.from(pubBundle.mlDsa87.publicKeyB64, 'base64');
  const mlSig = Buffer.isBuffer(mlDsa87Signature) ? mlDsa87Signature : Buffer.from(mlDsa87Signature || []);

  let mlDsaValid = false;
  if (mlPub.length === ML_DSA_87_PUB_BYTES && mlSig.length === ML_DSA_87_SIG_BYTES) {
    try {
      mlDsaValid = Boolean(ml_dsa87.verify(toUint8(mlSig), msg, toUint8(mlPub)));
    } catch {
      mlDsaValid = false;
    }
  }

  let slhDsaPresent = Boolean(slhDsaSignature && slhDsaSignature.length > 0);
  let slhDsaValid = null;
  if (slhDsaPresent) {
    const slhPub = Buffer.from(pubBundle.slhDsaShake256s?.publicKeyB64 || '', 'base64');
    const slhSig = Buffer.isBuffer(slhDsaSignature) ? slhDsaSignature : Buffer.from(slhDsaSignature);
    if (slhPub.length === SLH_DSA_256S_PUB_BYTES && slhSig.length === SLH_DSA_256S_SIG_BYTES) {
      try {
        slhDsaValid = Boolean(slh_dsa_shake_256s.verify(toUint8(slhSig), msg, toUint8(slhPub)));
      } catch {
        slhDsaValid = false;
      }
    } else {
      slhDsaValid = false;
    }
  }

  return {
    kid: pubBundle.kid,
    mlDsaValid,
    slhDsaPresent,
    slhDsaValid,
    allSignaturesValid: mlDsaValid && (!slhDsaPresent || slhDsaValid === true),
  };
}
