/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Zero-Dependency ISO/IEC 19566-5 JUMBF Box Builder/Parser +
 * C2PA 2.1 Binary Container Embedding & Extraction for PNG (`caBX` chunk) & JPEG (`APP11` `0xFFEB`).
 */

import zlib from 'node:zlib';

// Official C2PA 2.1 Manifest Store JUMBF UUID (`c2pa`: 63327061-0011-0010-8000-00aa00389b71)
export const C2PA_MANIFEST_STORE_UUID = Buffer.from('6332706100110010800000aa00389b71', 'hex');
// ISO/IEC 19566-5 CBOR Content Type UUID (`cbor`: 63626f72-0011-0010-8000-00aa00389b71)
export const JUMBF_CBOR_TYPE_UUID = Buffer.from('63626f7200110010800000aa00389b71', 'hex');

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_APP11_MAX_PAYLOAD = 64_000; // Fits safely inside 16-bit JPEG segment length (65,535 B)

// --- IEEE 802.3 CRC-32 for PNG Chunks ---
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// --- ISO/IEC 19566-5 JUMBF Box Encoding & Parsing ---

function buildIsoBox(boxType4, payloadBuf) {
  const typeBuf = Buffer.from(boxType4, 'ascii');
  if (typeBuf.length !== 4) throw new Error(`ISO box type must be 4 ASCII chars: ${boxType4}`);
  const totalLen = 8 + payloadBuf.length;
  const header = Buffer.alloc(8);
  header.writeUInt32BE(totalLen, 0);
  typeBuf.copy(header, 4);
  return Buffer.concat([header, payloadBuf]);
}

function parseIsoBoxes(buf) {
  const boxes = [];
  let offset = 0;
  while (offset + 8 <= buf.length) {
    const lbox = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const size = lbox === 0 ? buf.length - offset : lbox;
    if (size < 8 || offset + size > buf.length) {
      throw new Error(`Malformed ISO/JUMBF box "${type}" at offset ${offset} (size=${size}, rem=${buf.length - offset})`);
    }
    boxes.push({
      type,
      offset,
      size,
      payload: Buffer.from(buf.subarray(offset + 8, offset + size)),
    });
    offset += size;
  }
  if (offset !== buf.length) {
    throw new Error(`Trailing unparsed JUMBF bytes (${buf.length - offset})`);
  }
  return boxes;
}

/**
 * Builds an ISO/IEC 19566-5 JUMBF superbox (`jumb`) containing:
 *   1. `jumd` description box (16 B C2PA manifest-store UUID, toggles 0x03, label `c2pa\0`)
 *   2. `cbor` content box holding the RFC 9052 `COSE_Sign1` CBOR bytes.
 */
export function buildC2paJumbfSuperbox(coseSign1CborBuf, label = 'c2pa') {
  const labelBytes = Buffer.from(`${label}\0`, 'utf8');
  const toggles = Buffer.from([0x03]); // requestable (0x01) + label present (0x02)
  const jumdPayload = Buffer.concat([C2PA_MANIFEST_STORE_UUID, toggles, labelBytes]);
  const jumdBox = buildIsoBox('jumd', jumdPayload);
  const cborBox = buildIsoBox('cbor', Buffer.from(coseSign1CborBuf));
  return buildIsoBox('jumb', Buffer.concat([jumdBox, cborBox]));
}

/**
 * Parses an ISO/IEC 19566-5 `jumb` superbox and extracts the `jumd` UUID/label and `cbor` payload.
 */
export function parseC2paJumbfSuperbox(jumbfBuf) {
  const top = parseIsoBoxes(Buffer.from(jumbfBuf));
  const superbox = top.find((b) => b.type === 'jumb');
  if (!superbox) throw new Error('Missing ISO 19566-5 `jumb` superbox');
  const children = parseIsoBoxes(superbox.payload);
  const jumd = children.find((b) => b.type === 'jumd');
  const cborBox = children.find((b) => b.type === 'cbor');
  if (!jumd || jumd.payload.length < 17) throw new Error('Missing or truncated `jumd` description box');
  if (!cborBox) throw new Error('Missing `cbor` content box inside JUMBF superbox');

  const uuid = Buffer.from(jumd.payload.subarray(0, 16));
  const toggles = jumd.payload[16];
  let label = '';
  if ((toggles & 0x02) !== 0 && jumd.payload.length > 17) {
    const nulIdx = jumd.payload.indexOf(0, 17);
    label = jumd.payload.toString('utf8', 17, nulIdx === -1 ? jumd.payload.length : nulIdx);
  }
  return {
    boxType: 'jumb',
    uuidHex: uuid.toString('hex'),
    isC2paManifestStore: uuid.equals(C2PA_MANIFEST_STORE_UUID),
    toggles,
    label,
    cborPayload: cborBox.payload,
  };
}

// --- PNG `caBX` Binary Chunk Support (C2PA 2.1 Section 11 / PNG Extension) ---

export function isPngBuffer(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIGNATURE);
}

function makePngChunk(type4, dataBuf) {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);
  const typeBuf = Buffer.from(type4, 'ascii');
  const crcInput = Buffer.concat([typeBuf, dataBuf]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}

function parsePngChunks(pngBuf) {
  if (!isPngBuffer(pngBuf)) throw new Error('Invalid PNG signature');
  const chunks = [];
  let offset = 8;
  while (offset + 12 <= pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset);
    const type = pngBuf.toString('ascii', offset + 4, offset + 8);
    if (offset + 12 + len > pngBuf.length) {
      throw new Error(`Truncated PNG chunk "${type}" at offset ${offset}`);
    }
    const data = Buffer.from(pngBuf.subarray(offset + 8, offset + 8 + len));
    const storedCrc = pngBuf.readUInt32BE(offset + 8 + len);
    const expectedCrc = crc32(pngBuf.subarray(offset + 4, offset + 8 + len));
    if (storedCrc !== expectedCrc) {
      throw new Error(`PNG chunk "${type}" CRC-32 mismatch`);
    }
    chunks.push({ type, data, raw: Buffer.from(pngBuf.subarray(offset, offset + 12 + len)) });
    offset += 12 + len;
    if (type === 'IEND') break;
  }
  return chunks;
}

/**
 * Strips any `caBX` chunk from a PNG so C2PA hard-binding hashes cover all image/metadata bytes
 * deterministically both before embedding and after extraction.
 */
export function stripPngCabxForHashing(pngBuf) {
  const chunks = parsePngChunks(pngBuf);
  return Buffer.concat([PNG_SIGNATURE, ...chunks.filter((c) => c.type !== 'caBX').map((c) => c.raw)]);
}

/**
 * Embeds an ISO 19566-5 JUMBF superbox inside a PNG `caBX` chunk immediately before the first `IDAT` (or `IEND`).
 */
export function embedJumbfInPng(pngBuf, jumbfBuf) {
  const chunks = parsePngChunks(pngBuf).filter((c) => c.type !== 'caBX');
  const cabxChunk = makePngChunk('caBX', Buffer.from(jumbfBuf));
  const out = [PNG_SIGNATURE];
  let inserted = false;
  for (const c of chunks) {
    if (!inserted && (c.type === 'IDAT' || c.type === 'IEND')) {
      out.push(cabxChunk);
      inserted = true;
    }
    out.push(c.raw);
  }
  if (!inserted) out.push(cabxChunk);
  return Buffer.concat(out);
}

/**
 * Extracts raw ISO 19566-5 JUMBF bytes from a PNG `caBX` chunk (or returns null if absent).
 */
export function extractJumbfFromPng(pngBuf) {
  const chunks = parsePngChunks(pngBuf);
  const cabx = chunks.find((c) => c.type === 'caBX');
  return cabx ? cabx.data : null;
}

// --- JPEG `APP11` (`0xFFEB`, ISO 19566-5 `JP`) Binary Segment Support ---

export function isJpegBuffer(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8;
}

function parseJpegSegments(jpegBuf) {
  if (!isJpegBuffer(jpegBuf)) throw new Error('Invalid JPEG SOI signature');
  const segments = [];
  let offset = 2;
  while (offset + 2 <= jpegBuf.length) {
    if (jpegBuf[offset] !== 0xff) {
      throw new Error(`Expected JPEG marker 0xFF at offset ${offset}`);
    }
    const marker = jpegBuf[offset + 1];
    // Start of Scan (SOS 0xDA) runs through EOI (0xD9) as raw entropy-coded stream
    if (marker === 0xda || marker === 0xd9) {
      segments.push({ marker, isApp11Jumbf: false, raw: Buffer.from(jpegBuf.subarray(offset)) });
      break;
    }
    if (offset + 4 > jpegBuf.length) throw new Error('Truncated JPEG segment length');
    const segLen = jpegBuf.readUInt16BE(offset + 2);
    if (segLen < 2 || offset + 2 + segLen > jpegBuf.length) {
      throw new Error(`Invalid JPEG segment length ${segLen} at offset ${offset}`);
    }
    const payload = Buffer.from(jpegBuf.subarray(offset + 4, offset + 2 + segLen));
    const isApp11Jumbf =
      marker === 0xeb && payload.length >= 8 && payload[0] === 0x4a && payload[1] === 0x50; // "JP"
    segments.push({
      marker,
      isApp11Jumbf,
      payload,
      raw: Buffer.from(jpegBuf.subarray(offset, offset + 2 + segLen)),
    });
    offset += 2 + segLen;
  }
  return segments;
}

/**
 * Strips JPEG `APP11` (`0xFFEB`, `CI="JP"`) JUMBF segments for deterministic exclusion-aware hashing.
 */
export function stripJpegApp11JumbfForHashing(jpegBuf) {
  const segs = parseJpegSegments(jpegBuf);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), ...segs.filter((s) => !s.isApp11Jumbf).map((s) => s.raw)]);
}

/**
 * Embeds an ISO 19566-5 JUMBF superbox into one or more JPEG `APP11` (`0xFFEB`) `JP` segments
 * immediately after `SOI`, transparently splitting payloads > 64 KB across packet sequence `Z = 1..N`.
 */
export function embedJumbfInJpeg(jpegBuf, jumbfBuf) {
  const segs = parseJpegSegments(jpegBuf).filter((s) => !s.isApp11Jumbf);
  const src = Buffer.from(jumbfBuf);
  const app11Segments = [];
  const totalPackets = Math.max(1, Math.ceil(src.length / JPEG_APP11_MAX_PAYLOAD));
  for (let p = 0; p < totalPackets; p += 1) {
    const chunk = src.subarray(p * JPEG_APP11_MAX_PAYLOAD, (p + 1) * JPEG_APP11_MAX_PAYLOAD);
    const header = Buffer.alloc(8);
    header[0] = 0x4a; // 'J'
    header[1] = 0x50; // 'P'
    header.writeUInt16BE(1, 2); // En = box instance 1
    header.writeUInt32BE(p + 1, 4); // Z = 1-based packet sequence number
    const body = Buffer.concat([header, chunk]);
    const markerAndLen = Buffer.alloc(4);
    markerAndLen[0] = 0xff;
    markerAndLen[1] = 0xeb; // APP11
    markerAndLen.writeUInt16BE(body.length + 2, 2);
    app11Segments.push(Buffer.concat([markerAndLen, body]));
  }
  return Buffer.concat([Buffer.from([0xff, 0xd8]), ...app11Segments, ...segs.map((s) => s.raw)]);
}

/**
 * Extracts and reassembles ISO 19566-5 JUMBF bytes from JPEG `APP11` (`0xFFEB` `JP`) segments.
 */
export function extractJumbfFromJpeg(jpegBuf) {
  const segs = parseJpegSegments(jpegBuf).filter((s) => s.isApp11Jumbf);
  if (segs.length === 0) return null;
  const packets = segs
    .map((s) => ({
      en: s.payload.readUInt16BE(2),
      z: s.payload.readUInt32BE(4),
      chunk: Buffer.from(s.payload.subarray(8)),
    }))
    .sort((a, b) => a.z - b.z);
  return Buffer.concat(packets.map((p) => p.chunk));
}

// --- Built-In Minimal Valid PNG & JPEG Generators (For Selftests & Unit Tests) ---

export function createMinimalValidPng() {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(1, 0); // width = 1
  ihdr.writeUInt32BE(1, 4); // height = 1
  ihdr[8] = 8; // bit depth = 8
  ihdr[9] = 2; // color type = RGB
  const rawScanline = Buffer.from([0x00, 0x06, 0xb6, 0xd4]); // filter 0 + cyan pixel
  const idatData = zlib.deflateSync(rawScanline);
  return Buffer.concat([
    PNG_SIGNATURE,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', idatData),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

export function createMinimalValidJpeg() {
  // Minimal valid JFIF SOI + APP0 + SOS + dummy entropy bytes + EOI
  const app0 = Buffer.from([
    0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  ]);
  const sosAndEoi = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xd2, 0xcf, 0x20, 0xff, 0xd9]);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), app0, sosAndEoi]);
}
