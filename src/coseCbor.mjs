/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Zero-Dependency RFC 8949 Deterministic CBOR Codec & RFC 9052 `COSE_Sign1` Envelope.
 * Used by `@syzygy-pqc/veritas-c2pa` v1.1.0 to construct and parse authentic CBOR-encoded
 * C2PA 2.1 / `COSE_Sign1` (CBOR Tag 18) signature structures.
 */

export const COSE_SIGN1_CBOR_TAG = 18;

/** Private-use / draft PQC COSE algorithm identifiers mapped transparently in protected headers. */
export const COSE_ALG_ML_DSA_87 = -50; // draft-ietf-cose-dilithium ML-DSA-87
export const COSE_ALG_SLH_DSA_SHAKE_256S = -51126; // SYZYGY orthogonal FIPS 205 archival identifier

export class CborTag {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}

function encodeMajorAndUint(major, n) {
  const mt = (major & 0x07) << 5;
  const val = typeof n === 'bigint' ? n : BigInt(n);
  if (val < 0n) throw new RangeError('CBOR uint cannot be negative');
  if (val < 24n) return Buffer.from([mt | Number(val)]);
  if (val <= 0xffn) return Buffer.from([mt | 24, Number(val)]);
  if (val <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = mt | 25;
    b.writeUInt16BE(Number(val), 1);
    return b;
  }
  if (val <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = mt | 26;
    b.writeUInt32BE(Number(val), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = mt | 27;
  b.writeBigUInt64BE(val, 1);
  return b;
}

/**
 * Deterministically encodes JS values (integers, floats, Uint8Array/Buffer, strings, arrays,
 * plain objects, Map, CborTag, booleans, null) to RFC 8949 canonical CBOR bytes.
 */
export function cborEncode(value) {
  if (value === null || value === undefined) return Buffer.from([0xf6]);
  if (value === false) return Buffer.from([0xf4]);
  if (value === true) return Buffer.from([0xf5]);

  if (typeof value === 'bigint') {
    if (value >= 0n) return encodeMajorAndUint(0, value);
    return encodeMajorAndUint(1, -1n - value);
  }

  if (typeof value === 'number') {
    if (Number.isInteger(value) && Number.isSafeInteger(value)) {
      if (value >= 0) return encodeMajorAndUint(0, value);
      return encodeMajorAndUint(1, -1 - value);
    }
    const b = Buffer.alloc(9);
    b[0] = 0xfb; // IEEE 754 float64
    b.writeDoubleBE(value, 1);
    return b;
  }

  if (typeof value === 'string') {
    const strBuf = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeMajorAndUint(3, strBuf.length), strBuf]);
  }

  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    return Buffer.concat([encodeMajorAndUint(2, bytes.length), bytes]);
  }

  if (value instanceof CborTag) {
    return Buffer.concat([encodeMajorAndUint(6, value.tag), cborEncode(value.value)]);
  }

  if (Array.isArray(value)) {
    const parts = [encodeMajorAndUint(4, value.length)];
    for (const item of value) parts.push(cborEncode(item));
    return Buffer.concat(parts);
  }

  if (value instanceof Map) {
    const encodedEntries = [];
    for (const [k, v] of value.entries()) {
      encodedEntries.push({ kb: cborEncode(k), vb: cborEncode(v) });
    }
    // RFC 8949 Section 4.2.1 deterministic key ordering
    encodedEntries.sort((a, b) => Buffer.compare(a.kb, b.kb));
    const parts = [encodeMajorAndUint(5, encodedEntries.length)];
    for (const e of encodedEntries) {
      parts.push(e.kb, e.vb);
    }
    return Buffer.concat(parts);
  }

  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined);
    const encodedEntries = keys.map((k) => ({ kb: cborEncode(k), vb: cborEncode(value[k]) }));
    encodedEntries.sort((a, b) => Buffer.compare(a.kb, b.kb));
    const parts = [encodeMajorAndUint(5, encodedEntries.length)];
    for (const e of encodedEntries) {
      parts.push(e.kb, e.vb);
    }
    return Buffer.concat(parts);
  }

  throw new TypeError(`Unsupported CBOR value type: ${typeof value}`);
}

/**
 * Decodes RFC 8949 CBOR bytes into JS values (`CborTag`, `Buffer`, `Map` for integer-keyed maps,
 * plain objects for string-keyed maps, arrays, numbers, strings, booleans, null).
 */
export function cborDecode(input) {
  const buf = Buffer.isBuffer(input)
    ? input
    : Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  let offset = 0;

  function readUint(ai) {
    if (ai < 24) return ai;
    if (ai === 24) {
      if (offset + 1 > buf.length) throw new RangeError('CBOR truncated uint8');
      return buf[offset++];
    }
    if (ai === 25) {
      if (offset + 2 > buf.length) throw new RangeError('CBOR truncated uint16');
      const v = buf.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (ai === 26) {
      if (offset + 4 > buf.length) throw new RangeError('CBOR truncated uint32');
      const v = buf.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (ai === 27) {
      if (offset + 8 > buf.length) throw new RangeError('CBOR truncated uint64');
      const v = buf.readBigUInt64BE(offset);
      offset += 8;
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
    }
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  function decodeNext() {
    if (offset >= buf.length) throw new RangeError('Unexpected end of CBOR buffer');
    const head = buf[offset++];
    const major = head >> 5;
    const ai = head & 0x1f;

    if (major === 0) return readUint(ai);
    if (major === 1) {
      const u = readUint(ai);
      return typeof u === 'bigint' ? -1n - u : -1 - u;
    }
    if (major === 2) {
      const len = Number(readUint(ai));
      if (offset + len > buf.length) throw new RangeError('CBOR truncated byte string');
      const slice = Buffer.from(buf.subarray(offset, offset + len));
      offset += len;
      return slice;
    }
    if (major === 3) {
      const len = Number(readUint(ai));
      if (offset + len > buf.length) throw new RangeError('CBOR truncated text string');
      const str = buf.toString('utf8', offset, offset + len);
      offset += len;
      return str;
    }
    if (major === 4) {
      const len = Number(readUint(ai));
      const arr = [];
      for (let i = 0; i < len; i += 1) arr.push(decodeNext());
      return arr;
    }
    if (major === 5) {
      const len = Number(readUint(ai));
      const pairs = [];
      let allStringKeys = true;
      for (let i = 0; i < len; i += 1) {
        const k = decodeNext();
        const v = decodeNext();
        if (typeof k !== 'string') allStringKeys = false;
        pairs.push([k, v]);
      }
      if (allStringKeys) {
        const obj = {};
        for (const [k, v] of pairs) obj[k] = v;
        return obj;
      }
      return new Map(pairs);
    }
    if (major === 6) {
      const tag = Number(readUint(ai));
      return new CborTag(tag, decodeNext());
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22 || ai === 23) return null;
      if (ai === 27) {
        if (offset + 8 > buf.length) throw new RangeError('CBOR truncated float64');
        const v = buf.readDoubleBE(offset);
        offset += 8;
        return v;
      }
      throw new Error(`Unsupported CBOR simple/float value ai=${ai}`);
    }
    throw new Error(`Unsupported CBOR major type ${major}`);
  }

  const value = decodeNext();
  if (offset !== buf.length) {
    throw new Error(`Trailing bytes in CBOR stream (${buf.length - offset} extra bytes)`);
  }
  return value;
}

/**
 * Builds RFC 9052 Section 4.4 `Sig_structure`:
 *   Sig_structure = [ "Signature1", body_protected, external_aad, payload ]
 */
export function buildCoseSign1SigStructure(protectedBytes, payloadBytes, externalAad = Buffer.alloc(0)) {
  return cborEncode([
    'Signature1',
    Buffer.from(protectedBytes),
    Buffer.from(externalAad),
    Buffer.from(payloadBytes),
  ]);
}

/**
 * Encodes an RFC 9052 `COSE_Sign1` structure wrapped in CBOR Tag 18:
 *   #6.18([ protected_bstr, unprotected_map, payload_bstr, signature_bstr ])
 */
export function encodeCoseSign1({ protectedHeaders, unprotectedHeaders = new Map(), payload, signature }) {
  const protectedBytes = Buffer.isBuffer(protectedHeaders)
    ? protectedHeaders
    : cborEncode(protectedHeaders);
  const payloadBytes = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const sigBytes = Buffer.isBuffer(signature) ? signature : Buffer.from(signature);
  return cborEncode(
    new CborTag(COSE_SIGN1_CBOR_TAG, [protectedBytes, unprotectedHeaders, payloadBytes, sigBytes]),
  );
}

/**
 * Decodes and validates an RFC 9052 CBOR Tag 18 `COSE_Sign1` envelope.
 */
export function decodeCoseSign1(cborBytes) {
  const decoded = cborDecode(cborBytes);
  if (!(decoded instanceof CborTag) || decoded.tag !== COSE_SIGN1_CBOR_TAG) {
    throw new Error(`Expected CBOR Tag 18 (COSE_Sign1), received ${decoded instanceof CborTag ? decoded.tag : typeof decoded}`);
  }
  const tuple = decoded.value;
  if (!Array.isArray(tuple) || tuple.length !== 4) {
    throw new Error('Invalid COSE_Sign1 array: expected exactly 4 elements');
  }
  const [protectedBytes, unprotectedHeaders, payloadBytes, signatureBytes] = tuple;
  if (!Buffer.isBuffer(protectedBytes) || !Buffer.isBuffer(payloadBytes) || !Buffer.isBuffer(signatureBytes)) {
    throw new Error('Invalid COSE_Sign1 elements: protected, payload, and signature must be CBOR byte strings');
  }
  const protectedHeaders = protectedBytes.length > 0 ? cborDecode(protectedBytes) : new Map();
  return {
    tag: COSE_SIGN1_CBOR_TAG,
    protectedBytes,
    protectedHeaders,
    unprotectedHeaders,
    payloadBytes,
    signatureBytes,
  };
}
