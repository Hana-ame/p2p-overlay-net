/**
 * @fileoverview Sans-IO 20-Byte Overlay Header + Tuned KCP ARQ + E2EE + 3-Level SCTP
 * Backpressure Valve implementation for Browser Web Workers and Node.js verification.
 *
 * Byte-for-byte wire compatible with the Go `pkg/overlay` package:
 *   - Outer 20-Byte Overlay Header: Magic(0xA5) | Ver(4)|Type(4) | TTL(8) | Flags(8) | SrcNodeID(64) | DstNodeID(64)
 *   - Strict 1200-Byte Physical MTU Ceiling (MaxOverlayPayload = 1180B, KCP Header = 24B, E2EE Tag = 16B, MSS = 1140B)
 *   - 3-Tier SCTP Backpressure Valve:
 *       * Level 0 (bufferedAmount === 0): Turbo Mode (Fast Retransmit + FEC allowed)
 *       * Level 1 (0 < bufferedAmount <= 64KB): Mild Mode (Pause FEC, scale RTO * 1.5x)
 *       * Level 2 (bufferedAmount > 64KB): Circuit-Breaker Mode (Suspend KCP retransmit timer, emit onBackpressure)
 */

export const MAGIC_BYTE = 0xa5;
export const PROTOCOL_VERSION = 0x01;
export const MAX_PHYSICAL_MTU = 1200;
export const OVERLAY_HEADER_SIZE = 20;
export const MAX_OVERLAY_PAYLOAD = 1180;
export const KCP_HEADER_SIZE = 24;
export const E2EE_TAG_SIZE = 16;
export const MAX_KCP_MSS = 1140;
export const DEFAULT_TTL = 16;

export const PacketType = Object.freeze({
  KCP_DATA: 0x1,
  UNRELIABLE_DATA: 0x2,
  SIGNALING: 0x3,
  PING_PONG: 0x4,
  ROUTE_GOSSIP: 0x5,
});

export const HeaderFlags = Object.freeze({
  ENCRYPTED: 1 << 0,
  RELAYED: 1 << 1,
  PONG: 1 << 2,
  COMPRESSED: 1 << 3,
});

export const BackpressureMode = Object.freeze({
  TURBO: 0,   // bufferedAmount === 0
  MILD: 1,    // 0 < bufferedAmount <= 64 KB
  CIRCUIT: 2, // bufferedAmount > 64 KB
});

const IKCP_CMD_PUSH = 81;
const IKCP_CMD_ACK = 82;
const IKCP_RTO_NDL = 20;
const IKCP_RTO_DEF = 100;
const IKCP_RTO_MAX = 5000;

/**
 * Encodes the 20-byte Overlay Routing Header into a Uint8Array.
 * @param {object} hdr
 * @param {bigint|string} hdr.srcNodeId 64-bit unsigned integer or 16-char hex string
 * @param {bigint|string} hdr.dstNodeId 64-bit unsigned integer or 16-char hex string
 * @param {number} hdr.type PacketType (1..5)
 * @param {number} [hdr.ttl=16]
 * @param {number} [hdr.flags=0]
 * @param {Uint8Array} [payload]
 * @returns {Uint8Array}
 */
export function encodeOverlayPacket(hdr, payload = new Uint8Array(0)) {
  if (payload.byteLength > MAX_OVERLAY_PAYLOAD) {
    throw new RangeError(`Payload (${payload.byteLength}B) exceeds 1180B Overlay MTU cap`);
  }
  const out = new Uint8Array(OVERLAY_HEADER_SIZE + payload.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const srcBig = toNodeIdBigInt(hdr.srcNodeId);
  const dstBig = toNodeIdBigInt(hdr.dstNodeId);

  out[0] = MAGIC_BYTE;
  out[1] = ((PROTOCOL_VERSION & 0x0f) << 4) | (hdr.type & 0x0f);
  out[2] = hdr.ttl !== undefined ? hdr.ttl : DEFAULT_TTL;
  out[3] = hdr.flags || 0;
  view.setBigUint64(4, srcBig, false);  // Big-Endian 64-bit Source NodeID
  view.setBigUint64(12, dstBig, false); // Big-Endian 64-bit Destination NodeID
  out.set(payload, OVERLAY_HEADER_SIZE);
  return out;
}

/**
 * Decodes a 20-byte Overlay Routing Header from a raw packet buffer.
 * @param {ArrayBuffer|Uint8Array} raw
 */
export function decodeOverlayPacket(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < OVERLAY_HEADER_SIZE) {
    throw new Error("Packet shorter than 20-byte Overlay header");
  }
  if (bytes.byteLength > MAX_PHYSICAL_MTU) {
    throw new Error("Packet exceeds 1200-byte physical MTU limit");
  }
  if (bytes[0] !== MAGIC_BYTE) {
    throw new Error(`Invalid magic byte: 0x${bytes[0].toString(16)}`);
  }
  const version = (bytes[1] >> 4) & 0x0f;
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported protocol version: ${version}`);
  }
  const type = bytes[1] & 0x0f;
  const ttl = bytes[2];
  const flags = bytes[3];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const srcBig = view.getBigUint64(4, false);
  const dstBig = view.getBigUint64(12, false);

  return {
    magic: bytes[0],
    version,
    type,
    ttl,
    flags,
    srcNodeId: formatNodeIdHex(srcBig),
    dstNodeId: formatNodeIdHex(dstBig),
    srcBig,
    dstBig,
    payload: bytes.subarray(OVERLAY_HEADER_SIZE),
  };
}

export function toNodeIdBigInt(val) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") return BigInt(val >>> 0);
  if (typeof val === "string") {
    const clean = val.startsWith("0x") ? val.slice(2) : val;
    return BigInt("0x" + clean.padStart(16, "0"));
  }
  throw new TypeError("Invalid NodeID type");
}

export function formatNodeIdHex(big) {
  return big.toString(16).padStart(16, "0");
}

/**
 * Compresses SDP strings before in-band signaling transmission by stripping redundant
 * audio/video codec attributes (since we only use an unordered RTCDataChannel).
 * Mirrors Go overlay.CompactSignalingSDP byte-for-byte (trimmed lines, skipped empty
 * lines, trailing "\n" when non-empty).
 */
export function compactSignalingSDP(sdp) {
  if (!sdp) return "";
  const kept = [];
  for (const raw of sdp.split(/\r?\n/)) {
    const l = raw.trim();
    if (l.length === 0) continue;
    if (
      l.startsWith("a=rtpmap:") ||
      l.startsWith("a=fmtp:") ||
      l.startsWith("a=rtcp-fb:") ||
      l.startsWith("a=extmap:")
    ) {
      continue;
    }
    kept.push(l);
  }
  return kept.length > 0 ? kept.join("\n") + "\n" : "";
}

// ============================================================================
// Real SHA-256 + ChaCha20-Poly1305 (RFC 8439), pure JS so the exact same cipher
// as Go's golang.org/x/crypto/chacha20poly1305 runs inside a Web Worker.
// ============================================================================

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

function rotr32(v, n) {
  return ((v >>> n) | (v << (32 - n))) >>> 0;
}

/** Synchronous SHA-256 (FIPS 180-4). */
export function sha256(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const paddedLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  const bitLenHi = Math.floor(bytes.length / 0x20000000);
  const bitLenLo = (bytes.length << 3) >>> 0;
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function chachaQuarterRound(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}

function chacha20BlockInto(key, counter, nonce, out64) {
  const kv = new DataView(key.buffer, key.byteOffset, key.byteLength);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = kv.getUint32(i * 4, true);
  s[12] = counter >>> 0;
  s[13] = nv.getUint32(0, true);
  s[14] = nv.getUint32(4, true);
  s[15] = nv.getUint32(8, true);
  const x = new Uint32Array(16);
  x.set(s);
  for (let i = 0; i < 10; i++) {
    chachaQuarterRound(x, 0, 4, 8, 12);
    chachaQuarterRound(x, 1, 5, 9, 13);
    chachaQuarterRound(x, 2, 6, 10, 14);
    chachaQuarterRound(x, 3, 7, 11, 15);
    chachaQuarterRound(x, 0, 5, 10, 15);
    chachaQuarterRound(x, 1, 6, 11, 12);
    chachaQuarterRound(x, 2, 7, 8, 13);
    chachaQuarterRound(x, 3, 4, 9, 14);
  }
  const ov = new DataView(out64.buffer, out64.byteOffset, out64.byteLength);
  for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (x[i] + s[i]) >>> 0, true);
}

function chacha20XOR(key, counterStart, nonce, input, output) {
  const block = new Uint8Array(64);
  for (let off = 0, counter = counterStart; off < input.length; off += 64, counter++) {
    chacha20BlockInto(key, counter, nonce, block);
    const n = Math.min(64, input.length - off);
    for (let i = 0; i < n; i++) output[off + i] = input[off + i] ^ block[i];
  }
}

function bytesToLEBigInt(bytes) {
  let r = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(bytes[i]);
  return r;
}

function leBigIntToBytes(value, len) {
  const out = new Uint8Array(len);
  let v = value;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function poly1305MAC(key32, msg) {
  const rBytes = new Uint8Array(key32.subarray(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = bytesToLEBigInt(rBytes);
  const s = bytesToLEBigInt(key32.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length));
    const block = new Uint8Array(chunk.length + 1);
    block.set(chunk);
    block[chunk.length] = 1;
    acc = ((acc + bytesToLEBigInt(block)) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  return leBigIntToBytes(acc, 16);
}

function writeLE64(arr, off, value) {
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    arr[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function buildAEADMacData(aad, ciphertext) {
  const padA = (16 - (aad.length % 16)) % 16;
  const padC = (16 - (ciphertext.length % 16)) % 16;
  const mac = new Uint8Array(aad.length + padA + ciphertext.length + padC + 16);
  let o = 0;
  mac.set(aad, o); o += aad.length + padA;
  mac.set(ciphertext, o); o += ciphertext.length + padC;
  writeLE64(mac, o, aad.length);
  writeLE64(mac, o + 8, ciphertext.length);
  return mac;
}

/** RFC 8439 AEAD_CHACHA20_POLY1305 seal; returns ciphertext || 16-byte tag. */
export function chacha20Poly1305Seal(key, nonce, aad, plaintext) {
  const block0 = new Uint8Array(64);
  chacha20BlockInto(key, 0, nonce, block0);
  const otk = block0.slice(0, 32);
  const ciphertext = new Uint8Array(plaintext.length);
  chacha20XOR(key, 1, nonce, plaintext, ciphertext);
  const tag = poly1305MAC(otk, buildAEADMacData(aad, ciphertext));
  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext, 0);
  out.set(tag, ciphertext.length);
  return out;
}

function constantTimeEqual16(a, b) {
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** RFC 8439 AEAD_CHACHA20_POLY1305 open; input is ciphertext || 16-byte tag. */
export function chacha20Poly1305Open(key, nonce, aad, sealed) {
  if (sealed.length < 16) throw new Error("E2EE: ciphertext shorter than Poly1305 tag");
  const ctLen = sealed.length - 16;
  const ciphertext = sealed.subarray(0, ctLen);
  const tag = sealed.subarray(ctLen);
  const block0 = new Uint8Array(64);
  chacha20BlockInto(key, 0, nonce, block0);
  const otk = block0.slice(0, 32);
  const expectedTag = poly1305MAC(otk, buildAEADMacData(aad, ciphertext));
  if (!constantTimeEqual16(tag, expectedTag)) {
    throw new Error("E2EE: ChaCha20-Poly1305 authentication failed");
  }
  const plaintext = new Uint8Array(ctLen);
  chacha20XOR(key, 1, nonce, ciphertext, plaintext);
  return plaintext;
}

function setBE64(arr, off, big) {
  const dv = new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  dv.setBigUint64(off, big & 0xffffffffffffffffn, false);
}

/**
 * 0-RTT E2EE session matching Go overlay.NewZeroRTTSession() + E2EESession.Seal/Open
 * byte-for-byte:
 *   key         = SHA-256(minID_BE8 || maxID_BE8 || UTF8(secret))
 *   nonce[0:4]  = BE32(low 32 bits of SrcNodeID)
 *   nonce[4:12] = kcpFrame[8:16] with nonce[4] ^= kcpFrame[4] (KCP cmd)
 *   aad         = SrcNodeID_BE8 || DstNodeID_BE8 || kcpFrame[0:16]
 *   ciphertext  = kcpFrame[0:16] || AEAD.Seal(kcpFrame[16:])
 *
 * Constructor is oriented like the local peer: (selfNodeId, remoteNodeId). seal() encrypts
 * self -> remote, open() decrypts remote -> self.
 */
export class ZeroRTTE2EE {
  constructor(selfNodeId, remoteNodeId, secret = "default-p2p-overlay-cluster-secret") {
    this.selfBig = toNodeIdBigInt(selfNodeId);
    this.remoteBig = toNodeIdBigInt(remoteNodeId);
    const minId = this.selfBig < this.remoteBig ? this.selfBig : this.remoteBig;
    const maxId = this.selfBig < this.remoteBig ? this.remoteBig : this.selfBig;
    const secretBytes = new TextEncoder().encode(secret);
    const material = new Uint8Array(16 + secretBytes.length);
    setBE64(material, 0, minId);
    setBE64(material, 8, maxId);
    material.set(secretBytes, 16);
    this.key = sha256(material);
  }

  _nonce(frame, srcBig) {
    const nonce = new Uint8Array(12);
    const dv = new DataView(nonce.buffer);
    dv.setUint32(0, Number(srcBig & 0xffffffffn), false);
    nonce.set(frame.subarray(8, 16), 4);
    nonce[4] ^= frame[4];
    return nonce;
  }

  _aad(frame, srcBig, dstBig) {
    const aad = new Uint8Array(32);
    setBE64(aad, 0, srcBig);
    setBE64(aad, 8, dstBig);
    aad.set(frame.subarray(0, 16), 16);
    return aad;
  }

  seal(kcpFrame) {
    if (kcpFrame.byteLength < 16) {
      throw new Error("E2EE: frame shorter than 16-byte header carrier");
    }
    const nonce = this._nonce(kcpFrame, this.selfBig);
    const aad = this._aad(kcpFrame, this.selfBig, this.remoteBig);
    const sealedTail = chacha20Poly1305Seal(this.key, nonce, aad, kcpFrame.subarray(16));
    const out = new Uint8Array(16 + sealedTail.byteLength);
    out.set(kcpFrame.subarray(0, 16), 0);
    out.set(sealedTail, 16);
    return out;
  }

  open(cipherFrame) {
    if (cipherFrame.byteLength < 16 + E2EE_TAG_SIZE) {
      throw new Error("E2EE: frame shorter than 16-byte header + 16-byte tag");
    }
    const nonce = this._nonce(cipherFrame, this.remoteBig);
    const aad = this._aad(cipherFrame, this.remoteBig, this.selfBig);
    const tail = chacha20Poly1305Open(this.key, nonce, aad, cipherFrame.subarray(16));
    const out = new Uint8Array(16 + tail.length);
    out.set(cipherFrame.subarray(0, 16), 0);
    out.set(tail, 16);
    return out;
  }
}

/** Raw-Deflate (RFC 1951) compression via Web Streams; compatible with Go compress/flate. */
export async function deflateRaw(bytes) {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  }).pipeThrough(new CompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Inflate a raw-Deflate stream produced by Go overlay.CompressSignalingSDP. */
export async function inflateRaw(bytes) {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  }).pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * Tuned KCP ARQ state machine with built-in 3-Level Browser SCTP Backpressure Valve.
 */
export class KCPConnection {
  /**
   * @param {number} conv 32-bit conversation ID
   * @param {(kcpFrame: Uint8Array) => void} outputCallback
   * @param {(paused: boolean, mode: number) => void} [onBackpressure]
   */
  constructor(conv, outputCallback, onBackpressure = null) {
    this.conv = conv >>> 0;
    this.mtu = MAX_OVERLAY_PAYLOAD - E2EE_TAG_SIZE; // 1164 bytes
    this.mss = MAX_KCP_MSS;                         // 1140 bytes
    this.sndUna = 0;
    this.sndNxt = 0;
    this.rcvNxt = 0;
    this.sndWnd = 128;
    this.rcvWnd = 256;
    this.rmtWnd = 256;
    this.rxSrtt = 0;
    this.rxRttval = 0;
    this.rxRto = IKCP_RTO_DEF;
    this.rxMinrto = IKCP_RTO_NDL;
    this.current = 0;
    this.interval = 10;
    this.tsFlush = 0;
    this.updated = false;
    this.fastResend = 2;

    this.sndQueue = [];
    this.rcvQueue = [];
    this.sndBuf = [];
    this.rcvBuf = [];
    this.acklist = [];

    this.backpressureMode = BackpressureMode.TURBO;
    this.outputCallback = outputCallback;
    this.onBackpressure = onBackpressure;
  }

  /**
   * Updates the 3-level SCTP Backpressure Valve before writing to dc.send():
   *   - bufferedAmount === 0: TURBO (Fast retransmit + normal RTO)
   *   - 0 < bufferedAmount <= 64 KB: MILD (Pause FEC, scale RTO * 1.5x)
   *   - bufferedAmount > 64 KB: CIRCUIT (Suspend retransmit timer, emit onBackpressure)
   */
  updateBackpressure(bufferedAmount) {
    const prev = this.backpressureMode;
    if (bufferedAmount <= 0) {
      this.backpressureMode = BackpressureMode.TURBO;
    } else if (bufferedAmount <= 64 * 1024) {
      this.backpressureMode = BackpressureMode.MILD;
    } else {
      this.backpressureMode = BackpressureMode.CIRCUIT;
    }
    if (prev !== this.backpressureMode && this.onBackpressure) {
      this.onBackpressure(this.backpressureMode === BackpressureMode.CIRCUIT, this.backpressureMode);
    }
    return this.backpressureMode;
  }

  send(dataBytes) {
    if (this.backpressureMode === BackpressureMode.CIRCUIT) {
      throw new Error("SCTP_BACKPRESSURE_CIRCUIT_OPEN: bufferedAmount > 64KB");
    }
    const bytes = dataBytes instanceof Uint8Array ? dataBytes : new TextEncoder().encode(String(dataBytes));
    if (bytes.byteLength === 0) return;

    const count = bytes.byteLength <= this.mss ? 1 : Math.ceil(bytes.byteLength / this.mss);
    if (count > 255) {
      throw new RangeError("Message exceeds maximum KCP fragment count (255)");
    }

    let offset = 0;
    for (let i = 0; i < count; i++) {
      const size = Math.min(this.mss, bytes.byteLength - offset);
      const frag = bytes.slice(offset, offset + size);
      this.sndQueue.push({
        conv: this.conv,
        cmd: IKCP_CMD_PUSH,
        frg: count - i - 1,
        wnd: 0,
        ts: 0,
        sn: 0,
        una: 0,
        rto: this.rxRto,
        xmit: 0,
        fastack: 0,
        resendts: 0,
        data: frag,
      });
      offset += size;
    }
  }

  recv() {
    if (this.rcvQueue.length === 0) return null;
    let peekSize = -1;
    for (let i = 0; i < this.rcvQueue.length; i++) {
      if (this.rcvQueue[i].frg === 0) {
        peekSize = i + 1;
        break;
      }
    }
    if (peekSize < 0) return null;

    let totalLength = 0;
    for (let i = 0; i < peekSize; i++) {
      totalLength += this.rcvQueue[i].data.byteLength;
    }
    const out = new Uint8Array(totalLength);
    let offset = 0;
    for (let i = 0; i < peekSize; i++) {
      const seg = this.rcvQueue[i];
      out.set(seg.data, offset);
      offset += seg.data.byteLength;
    }
    this.rcvQueue.splice(0, peekSize);
    this._moveRcvBufToQueue();
    return out;
  }

  /**
   * Feeds a decrypted KCP frame from dc.onmessage and immediately triggers a hybrid flush
   * (mitigates Chrome background tab timer throttling).
   */
  input(rawBytes, nowMs) {
    const data = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    if (data.byteLength < KCP_HEADER_SIZE) return;
    this.current = nowMs >>> 0;

    let offset = 0;
    let maxAck = 0;
    let hasAck = false;
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

    while (data.byteLength - offset >= KCP_HEADER_SIZE) {
      const conv = view.getUint32(offset + 0, true);
      if (conv !== this.conv) return;
      const cmd = data[offset + 4];
      const frg = data[offset + 5];
      const wnd = view.getUint16(offset + 6, true);
      const ts = view.getUint32(offset + 8, true);
      const sn = view.getUint32(offset + 12, true);
      const una = view.getUint32(offset + 16, true);
      const len = view.getUint32(offset + 20, true);
      offset += KCP_HEADER_SIZE;

      if (data.byteLength - offset < len) return;
      const segData = data.slice(offset, offset + len);
      offset += len;

      this.rmtWnd = wnd;
      this._parseUna(una);
      this._shrinkBuf();

      if (cmd === IKCP_CMD_ACK) {
        const rtt = (this.current - ts) | 0;
        if (rtt >= 0) this._updateAck(rtt);
        this._parseAck(sn);
        this._shrinkBuf();
        if (!hasAck || ((sn - maxAck) | 0) > 0) {
          maxAck = sn;
          hasAck = true;
        }
      } else if (cmd === IKCP_CMD_PUSH) {
        if (((sn - (this.rcvNxt + this.rcvWnd)) | 0) < 0) {
          this.acklist.push([sn, ts]);
          if (((sn - this.rcvNxt) | 0) >= 0) {
            const exists = this.rcvBuf.some((s) => s.sn === sn);
            if (!exists) {
              this.rcvBuf.push({ conv, cmd, frg, wnd, ts, sn, una, data: segData });
              this.rcvBuf.sort((a, b) => (a.sn - b.sn) | 0);
            }
          }
          this._moveRcvBufToQueue();
        }
      }
    }

    if (hasAck && this.backpressureMode === BackpressureMode.TURBO) {
      for (const seg of this.sndBuf) {
        if (((maxAck - seg.sn) | 0) > 0) {
          seg.fastack++;
        }
      }
    }

    // Hybrid event-driven update: flush immediately on incoming packet
    if (this.backpressureMode !== BackpressureMode.CIRCUIT) {
      this.flush();
    }
  }

  update(nowMs) {
    this.current = nowMs >>> 0;
    if (!this.updated) {
      this.updated = true;
      this.tsFlush = this.current;
    }
    // Circuit-breaker mode (>64KB bufferedAmount): suspend retransmit timer completely
    if (this.backpressureMode === BackpressureMode.CIRCUIT) {
      return;
    }
    let slap = (this.current - this.tsFlush) | 0;
    if (slap >= 10000 || slap < -10000) {
      this.tsFlush = this.current;
      slap = 0;
    }
    if (slap >= 0) {
      this.tsFlush = (this.tsFlush + this.interval) >>> 0;
      if (((this.current - this.tsFlush) | 0) >= 0) {
        this.tsFlush = (this.current + this.interval) >>> 0;
      }
      this.flush();
    }
  }

  flush() {
    if (this.backpressureMode === BackpressureMode.CIRCUIT) return;

    const wnd = Math.max(0, this.rcvWnd - this.rcvQueue.length);
    const current = this.current;
    const scratch = new Uint8Array(this.mtu);
    const view = new DataView(scratch.buffer);
    let offset = 0;

    const flushScratch = () => {
      if (offset > 0 && this.outputCallback) {
        this.outputCallback(scratch.slice(0, offset));
        offset = 0;
      }
    };

    // 1. Flush pending ACKs
    for (const [sn, ts] of this.acklist) {
      if (offset + KCP_HEADER_SIZE > this.mtu) flushScratch();
      this._encodeSegHeader(view, offset, {
        conv: this.conv,
        cmd: IKCP_CMD_ACK,
        frg: 0,
        wnd,
        ts,
        sn,
        una: this.rcvNxt,
        len: 0,
      });
      offset += KCP_HEADER_SIZE;
    }
    this.acklist.length = 0;

    // 2. Move segments from sndQueue into sndBuf
    const cwnd = Math.min(this.sndWnd, this.rmtWnd);
    while (((this.sndNxt - (this.sndUna + cwnd)) | 0) < 0 && this.sndQueue.length > 0) {
      const seg = this.sndQueue.shift();
      seg.conv = this.conv;
      seg.cmd = IKCP_CMD_PUSH;
      seg.wnd = wnd;
      seg.ts = current;
      seg.sn = this.sndNxt++;
      seg.una = this.rcvNxt;
      seg.resendts = current;
      seg.rto = this.rxRto;
      seg.fastack = 0;
      seg.xmit = 0;
      this.sndBuf.push(seg);
    }

    // 3. Apply 3-Level SCTP Backpressure scaling
    const rtoMultiplier = this.backpressureMode === BackpressureMode.MILD ? 1.5 : 1.0;
    const allowFastResend = this.backpressureMode === BackpressureMode.TURBO;

    // 4. Transmit segments
    for (const seg of this.sndBuf) {
      let needSend = false;
      if (seg.xmit === 0) {
        needSend = true;
        seg.xmit++;
        seg.rto = Math.floor(this.rxRto * rtoMultiplier);
        seg.resendts = (current + seg.rto) >>> 0;
      } else if (((current - seg.resendts) | 0) >= 0) {
        needSend = true;
        seg.xmit++;
        const step = Math.floor(this.rxRto * rtoMultiplier);
        seg.rto = Math.min(IKCP_RTO_MAX, seg.rto + Math.max(10, Math.floor(step / 2)));
        seg.resendts = (current + seg.rto) >>> 0;
      } else if (allowFastResend && seg.fastack >= this.fastResend) {
        needSend = true;
        seg.xmit++;
        seg.fastack = 0;
        seg.resendts = (current + seg.rto) >>> 0;
      }

      if (needSend) {
        seg.ts = current;
        seg.wnd = wnd;
        seg.una = this.rcvNxt;
        const need = KCP_HEADER_SIZE + seg.data.byteLength;
        if (offset + need > this.mtu) flushScratch();

        this._encodeSegHeader(view, offset, {
          conv: seg.conv,
          cmd: seg.cmd,
          frg: seg.frg,
          wnd: seg.wnd,
          ts: seg.ts,
          sn: seg.sn,
          una: seg.una,
          len: seg.data.byteLength,
        });
        scratch.set(seg.data, offset + KCP_HEADER_SIZE);
        offset += need;
      }
    }

    flushScratch();
  }

  _encodeSegHeader(view, offset, hdr) {
    view.setUint32(offset + 0, hdr.conv, true);
    view.setUint8(offset + 4, hdr.cmd);
    view.setUint8(offset + 5, hdr.frg);
    view.setUint16(offset + 6, hdr.wnd, true);
    view.setUint32(offset + 8, hdr.ts, true);
    view.setUint32(offset + 12, hdr.sn, true);
    view.setUint32(offset + 16, hdr.una, true);
    view.setUint32(offset + 20, hdr.len, true);
  }

  _moveRcvBufToQueue() {
    while (this.rcvBuf.length > 0) {
      const seg = this.rcvBuf[0];
      if (seg.sn === this.rcvNxt && this.rcvQueue.length < this.rcvWnd) {
        this.rcvBuf.shift();
        this.rcvQueue.push(seg);
        this.rcvNxt = (this.rcvNxt + 1) >>> 0;
      } else {
        break;
      }
    }
  }

  _parseUna(una) {
    while (this.sndBuf.length > 0 && ((una - this.sndBuf[0].sn) | 0) > 0) {
      this.sndBuf.shift();
    }
  }

  _parseAck(sn) {
    if (((sn - this.sndUna) | 0) < 0 || ((sn - this.sndNxt) | 0) >= 0) return;
    const idx = this.sndBuf.findIndex((s) => s.sn === sn);
    if (idx !== -1) this.sndBuf.splice(idx, 1);
  }

  _shrinkBuf() {
    this.sndUna = this.sndBuf.length > 0 ? this.sndBuf[0].sn : this.sndNxt;
  }

  _updateAck(rtt) {
    if (this.rxSrtt === 0) {
      this.rxSrtt = rtt;
      this.rxRttval = Math.floor(rtt / 2);
    } else {
      const delta = Math.abs(rtt - this.rxSrtt);
      this.rxRttval = Math.floor((3 * this.rxRttval + delta) / 4);
      this.rxSrtt = Math.max(1, Math.floor((7 * this.rxSrtt + rtt) / 8));
    }
    const rto = this.rxSrtt + Math.max(this.interval, 4 * this.rxRttval);
    this.rxRto = Math.min(IKCP_RTO_MAX, Math.max(this.rxMinrto, rto));
  }
}
