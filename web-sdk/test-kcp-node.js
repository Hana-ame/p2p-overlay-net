/**
 * Automated verification script for the Browser Sans-IO 20-byte Overlay Header,
 * 1200-byte MTU ceiling, 3-Level SCTP Backpressure Valve, E2EE authentication,
 * and KCP ARQ loss recovery.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  MAX_PHYSICAL_MTU,
  PacketType,
  HeaderFlags,
  BackpressureMode,
  encodeOverlayPacket,
  decodeOverlayPacket,
  compactSignalingSDP,
  sha256,
  chacha20Poly1305Seal,
  chacha20Poly1305Open,
  ZeroRTTE2EE,
  KCPConnection,
  deflateRaw,
  inflateRaw,
} from "./kcp-engine.js";

console.log("[0/5] Verifying SHA-256 + ChaCha20-Poly1305 + deflate wire compatibility...");
{
  // SHA-256 FIPS 180-4 vector
  const sha = Buffer.from(sha256(new TextEncoder().encode("abc"))).toString("hex");
  assert.equal(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  // Pure-JS RFC 8439 AEAD must match Node/OpenSSL (same cipher as Go x/crypto/chacha20poly1305)
  const key = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const aad = crypto.randomBytes(23);
  const pt = crypto.randomBytes(257);
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const expected = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]).toString("hex");
  const sealed = chacha20Poly1305Seal(new Uint8Array(key), new Uint8Array(nonce), new Uint8Array(aad), new Uint8Array(pt));
  assert.equal(Buffer.from(sealed).toString("hex"), expected);
  const opened = chacha20Poly1305Open(new Uint8Array(key), new Uint8Array(nonce), new Uint8Array(aad), sealed);
  assert.equal(Buffer.from(opened).toString("hex"), pt.toString("hex"));

  // Deterministic ZeroRTTE2EE vector — the SAME hex is asserted by
  // TestZeroRTTE2EEVectorInGo in pkg/overlay/overlay_test.go, proving the JS
  // worker and Go native peers derive identical keys/nonces/AAD/ciphertext.
  const a = new ZeroRTTE2EE("aaaa000000000001", "bbbb000000000002");
  const b = new ZeroRTTE2EE("bbbb000000000002", "aaaa000000000001");
  const frame = new Uint8Array(40);
  for (let i = 0; i < frame.length; i++) frame[i] = i * 7 + 3;
  const sealedFrame = a.seal(frame);
  assert.equal(
    Buffer.from(sealedFrame).toString("hex"),
    "030a11181f262d343b424950575e656c604aa2bcad255392f9d6b8bf06ff42d504eb6a886c40cb65729fa67899c17920109cb9cccc4c036b"
  );
  assert.deepEqual(Buffer.from(b.open(sealedFrame)), Buffer.from(frame));
  const tampered = sealedFrame.slice();
  tampered[5] ^= 0x01; // flip a byte in the authenticated KCP header (AAD)
  assert.throws(() => b.open(tampered), /authentication failed/);

  // Raw-Deflate signaling compression roundtrip (Go compress/flate <-> CompressionStream)
  const verboseSdp = [
    "v=0",
    "o=- 4611731400430051336 2 IN IP4 127.0.0.1",
    "s=-",
    "t=0 0",
    "a=group:BUNDLE 0",
    "a=rtpmap:96 VP8/90000",
    "a=fmtp:96 max-fr=30",
    "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    "c=IN IP4 0.0.0.0",
    "a=ice-ufrag:abcd",
    "a=ice-pwd:abcdefghijklmnopqrstuvwx",
    "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00",
    "a=candidate:1 1 udp 2122260223 192.168.1.10 54321 typ host generation 0",
    "a=candidate:2 1 udp 2122260223 10.0.0.5 54322 typ host generation 0",
    "a=sctp-port:5000",
    "a=max-message-size:262144",
  ].join("\r\n");
  const sdpJson = JSON.stringify({ a: "offer", sdp: compactSignalingSDP(verboseSdp) });
  const deflated = await deflateRaw(new TextEncoder().encode(sdpJson));
  assert.ok(deflated.byteLength < sdpJson.length, "deflate should shrink signaling JSON");
  assert.ok(20 + deflated.byteLength <= MAX_PHYSICAL_MTU, "compressed signaling must fit in one overlay packet");
  const inflated = new TextDecoder().decode(await inflateRaw(deflated));
  assert.equal(inflated, sdpJson);
}

console.log("[1/4] Verifying 20-byte Overlay Routing Header & 1200-byte MTU enforcement...");
const nodeA = "aaaa000000000001";
const nodeB = "bbbb000000000002";
const samplePayload = new TextEncoder().encode("overlay-test-payload");

const encoded = encodeOverlayPacket(
  {
    srcNodeId: nodeA,
    dstNodeId: nodeB,
    type: PacketType.KCP_DATA,
    flags: HeaderFlags.ENCRYPTED,
  },
  samplePayload
);
assert.equal(encoded.byteLength, 20 + samplePayload.byteLength);

const decoded = decodeOverlayPacket(encoded);
assert.equal(decoded.srcNodeId, nodeA);
assert.equal(decoded.dstNodeId, nodeB);
assert.equal(decoded.type, PacketType.KCP_DATA);
assert.equal(new TextDecoder().decode(decoded.payload), "overlay-test-payload");

console.log("[2/4] Verifying 3-Level SCTP Backpressure Valve...");
const bpEvents = [];
const bpKcp = new KCPConnection(
  42,
  () => {},
  (paused, mode) => bpEvents.push({ paused, mode })
);
assert.equal(bpKcp.updateBackpressure(0), BackpressureMode.TURBO);
assert.equal(bpKcp.updateBackpressure(32 * 1024), BackpressureMode.MILD);
assert.equal(bpKcp.updateBackpressure(128 * 1024), BackpressureMode.CIRCUIT);
assert.throws(() => bpKcp.send("blocked-while-circuit-open"), /SCTP_BACKPRESSURE_CIRCUIT_OPEN/);
assert.equal(bpKcp.updateBackpressure(0), BackpressureMode.TURBO);

console.log("[3/4] Verifying KCP Multi-Segment Fragmentation, 10% Loss Recovery & E2EE...");
const e2eeA = new ZeroRTTE2EE(nodeA, nodeB);
const e2eeB = new ZeroRTTE2EE(nodeB, nodeA);

const wireAtoB = [];
const wireBtoA = [];

const kcpA = new KCPConnection(9001, (kcpFrame) => {
  const cipher = e2eeA.seal(kcpFrame);
  const pkt = encodeOverlayPacket(
    { srcNodeId: nodeA, dstNodeId: nodeB, type: PacketType.KCP_DATA, flags: HeaderFlags.ENCRYPTED },
    cipher
  );
  assert.ok(pkt.byteLength <= MAX_PHYSICAL_MTU, `MTU exceeded: ${pkt.byteLength}`);
  wireAtoB.push(pkt);
});

const kcpB = new KCPConnection(9001, (kcpFrame) => {
  const cipher = e2eeB.seal(kcpFrame);
  const pkt = encodeOverlayPacket(
    { srcNodeId: nodeB, dstNodeId: nodeA, type: PacketType.KCP_DATA, flags: HeaderFlags.ENCRYPTED },
    cipher
  );
  assert.ok(pkt.byteLength <= MAX_PHYSICAL_MTU, `MTU exceeded: ${pkt.byteLength}`);
  wireBtoA.push(pkt);
});

const bigMsg = "P2P-OVERLAY-KCP-VERIFICATION-".repeat(160); // ~4640 bytes (5 segments of <=1140B)
kcpA.send(bigMsg);

let clock = 100;
let droppedFirst = false;
let receivedMsg = null;

for (let tick = 0; tick < 40; tick++) {
  clock += 15;
  kcpA.update(clock);
  kcpB.update(clock);

  while (wireAtoB.length > 0) {
    const raw = wireAtoB.shift();
    if (!droppedFirst) {
      droppedFirst = true; // Drop 1st segment to verify KCP fast retransmit / ARQ
      continue;
    }
    const hdr = decodeOverlayPacket(raw);
    const plain = e2eeB.open(hdr.payload);
    kcpB.input(plain, clock);
  }

  while (wireBtoA.length > 0) {
    const raw = wireBtoA.shift();
    const hdr = decodeOverlayPacket(raw);
    const plain = e2eeA.open(hdr.payload);
    kcpA.input(plain, clock);
  }

  const out = kcpB.recv();
  if (out) {
    receivedMsg = new TextDecoder().decode(out);
    break;
  }
}

assert.equal(receivedMsg, bigMsg, "Reassembled KCP payload did not match original");

console.log("[4/4] Verifying In-Band Signaling SDP Compaction...");
const verboseSdp = [
  "v=0",
  "o=- 12345 2 IN IP4 127.0.0.1",
  "a=rtpmap:96 VP8/90000",
  "a=fmtp:96 max-fr=30",
  "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
  "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
  "a=sctp-port:5000",
].join("\r\n");
const compacted = compactSignalingSDP(verboseSdp);
assert.ok(!compacted.includes("rtpmap") && compacted.includes("webrtc-datachannel"));

console.log("ALL BROWSER OVERLAY + KCP + E2EE TESTS PASSED!");
