package overlay

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

type mockLink struct {
	id       string
	remoteID NodeID
	linkType LinkType
	sent     [][]byte
	rtt      time.Duration
}

func (m *mockLink) ID() string            { return m.id }
func (m *mockLink) RemoteNodeID() NodeID  { return m.remoteID }
func (m *mockLink) Type() LinkType        { return m.linkType }
func (m *mockLink) BufferedAmount() int   { return 0 }
func (m *mockLink) RTT() time.Duration    { return m.rtt }
func (m *mockLink) Close() error          { return nil }
func (m *mockLink) SendRaw(p []byte) error {
	cp := make([]byte, len(p))
	copy(cp, p)
	m.sent = append(m.sent, cp)
	return nil
}

func TestHeaderEncodeDecodeAndZeroCopyRelay(t *testing.T) {
	idA, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	pkt := make([]byte, OverlayHeaderSize+10)
	hdr := Header{
		Magic:     MagicByte,
		Version:   ProtocolVersion,
		Type:      PacketTypeKCPData,
		TTL:       DefaultTTL,
		Flags:     FlagEncrypted,
		SrcNodeID: idA.NodeID,
		DstNodeID: idB.NodeID,
	}
	if err := hdr.Encode(pkt[:OverlayHeaderSize]); err != nil {
		t.Fatal(err)
	}
	copy(pkt[OverlayHeaderSize:], []byte("hello-p2p!"))

	decoded, err := DecodeHeader(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.SrcNodeID != idA.NodeID || decoded.DstNodeID != idB.NodeID || decoded.Type != PacketTypeKCPData {
		t.Fatalf("unexpected decoded header: %+v", decoded)
	}

	// Test in-place zero-copy TTL decrement
	src, dst, err := DecrementTTLInPlace(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if src != idA.NodeID || dst != idB.NodeID {
		t.Fatalf("unexpected src/dst after TTL decrement")
	}
	decodedAfter, _ := DecodeHeader(pkt)
	if decodedAfter.TTL != DefaultTTL-1 || (decodedAfter.Flags&FlagRelayed) == 0 {
		t.Fatalf("expected TTL=%d and FlagRelayed set, got %+v", DefaultTTL-1, decodedAfter)
	}
}

func TestKCPSessionWithLossAndE2EE(t *testing.T) {
	nodeA := NodeID(0x1111222233334444)
	nodeB := NodeID(0x5555666677778888)

	e2eeA, err := NewZeroRTTSession(nodeA, nodeB, "test-net-key")
	if err != nil {
		t.Fatal(err)
	}
	e2eeB, err := NewZeroRTTSession(nodeB, nodeA, "test-net-key")
	if err != nil {
		t.Fatal(err)
	}

	var wireAtoB [][]byte
	var wireBtoA [][]byte

	kcpA := NewKCPSession(1001, func(frame []byte) {
		cipherFrame, err := e2eeA.Seal(nodeA, nodeB, frame)
		if err != nil {
			t.Fatal(err)
		}
		if len(cipherFrame)+OverlayHeaderSize > MaxPhysicalMTU {
			t.Fatalf("MTU ceiling violated: %d > %d", len(cipherFrame)+OverlayHeaderSize, MaxPhysicalMTU)
		}
		wireAtoB = append(wireAtoB, cipherFrame)
	})

	kcpB := NewKCPSession(1001, func(frame []byte) {
		cipherFrame, err := e2eeB.Seal(nodeB, nodeA, frame)
		if err != nil {
			t.Fatal(err)
		}
		wireBtoA = append(wireBtoA, cipherFrame)
	})

	// Send a 3500-byte payload that spans 4 KCP segments (1140B MSS each)
	largePayload := bytes.Repeat([]byte("KCP-OVER-WEBRTC-"), 220)
	if err := kcpA.Send(largePayload); err != nil {
		t.Fatal(err)
	}

	now := uint32(100)
	kcpA.Update(now)

	// Drop the very first packet to verify ARQ fast retransmit / RTO recovery
	droppedFirst := false
	for step := 0; step < 30; step++ {
		now += 15
		kcpA.Update(now)
		kcpB.Update(now)

		for _, pkt := range wireAtoB {
			if !droppedFirst {
				droppedFirst = true
				continue // simulate packet loss
			}
			plain, err := e2eeB.Open(nodeA, nodeB, pkt)
			if err != nil {
				t.Fatalf("E2EE decrypt failed: %v", err)
			}
			if err := kcpB.Input(plain, now); err != nil {
				t.Fatal(err)
			}
		}
		wireAtoB = wireAtoB[:0]

		for _, pkt := range wireBtoA {
			plain, err := e2eeA.Open(nodeB, nodeA, pkt)
			if err != nil {
				t.Fatal(err)
			}
			if err := kcpA.Input(plain, now); err != nil {
				t.Fatal(err)
			}
		}
		wireBtoA = wireBtoA[:0]

		if got := kcpB.Recv(); got != nil {
			if !bytes.Equal(got, largePayload) {
				t.Fatalf("reassembled payload mismatch: got %d bytes, want %d", len(got), len(largePayload))
			}
			return
		}
	}
	t.Fatal("KCP failed to recover and reassemble payload within 30 ticks")
}

func TestSeamlessZeroRTTRelayAndHotUpgrade(t *testing.T) {
	nodeA := NodeID(0xAAAA)
	nodeB := NodeID(0xBBBB)
	nodeRelay := NodeID(0xDDDD)

	punchTriggered := make(chan NodeID, 1)
	routerA := NewRouter(nodeA, false, func(target NodeID) {
		punchTriggered <- target
	})

	relayLink := &mockLink{id: "relay-D", remoteID: nodeRelay, linkType: LinkTypeRelay}
	routerA.SetDefaultRelay(relayLink)

	// 1. First packet to B immediately picks Relay D (0ms wait) and triggers background hole punch
	link1, isRelayed, err := routerA.SelectLink(nodeB)
	if err != nil || !isRelayed || link1.ID() != "relay-D" {
		t.Fatalf("expected 0-RTT relay link, got link=%v isRelayed=%v err=%v", link1, isRelayed, err)
	}

	select {
	case target := <-punchTriggered:
		if target != nodeB {
			t.Fatalf("expected hole punch for %v, got %v", nodeB, target)
		}
	case <-time.After(time.Second):
		t.Fatal("expected background hole punch trigger")
	}

	// 2. Simulate background WebRTC DataChannel hole punch succeeding
	directLink := &mockLink{id: "direct-B", remoteID: nodeB, linkType: LinkTypeDirectRTC}
	routerA.UpgradeToDirect(nodeB, directLink)

	// 3. Subsequent packets seamlessly switch to direct link
	link2, isRelayed2, err := routerA.SelectLink(nodeB)
	if err != nil || isRelayed2 || link2.ID() != "direct-B" {
		t.Fatalf("expected upgraded direct link, got link=%v isRelayed=%v err=%v", link2, isRelayed2, err)
	}
}

// TestZeroRTTE2EEVectorInGo locks the Go ChaCha20-Poly1305 wire format to the exact
// same deterministic vector asserted by web-sdk/test-kcp-node.js (JS worker side):
// identical key derivation, nonce construction, AAD binding and ciphertext layout.
func TestZeroRTTE2EEVectorInGo(t *testing.T) {
	nodeA := NodeID(0xaaaa000000000001)
	nodeB := NodeID(0xbbbb000000000002)
	const secret = "default-p2p-overlay-cluster-secret"

	frame := make([]byte, 40)
	for i := range frame {
		frame[i] = byte(i*7 + 3)
	}
	const wantHex = "030a11181f262d343b424950575e656c604aa2bcad255392f9d6b8bf06ff42d504eb6a886c40cb65729fa67899c17920109cb9cccc4c036b"

	e2eeA, err := NewZeroRTTSession(nodeA, nodeB, secret)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := e2eeA.Seal(nodeA, nodeB, frame)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(sealed); got != wantHex {
		t.Fatalf("ZeroRTTE2EE vector mismatch:\n got %s\nwant %s", got, wantHex)
	}
	if len(sealed) != len(frame)+E2EETagSize {
		t.Fatalf("unexpected AEAD expansion: %d -> %d", len(frame), len(sealed))
	}

	e2eeB, err := NewZeroRTTSession(nodeB, nodeA, secret)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e2eeB.Open(nodeA, nodeB, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, frame) {
		t.Fatalf("Open roundtrip mismatch")
	}

	// Tampering with any byte of the authenticated 16-byte KCP header carrier must fail.
	for _, idx := range []int{0, 4, 8, 15} {
		tampered := append([]byte(nil), sealed...)
		tampered[idx] ^= 0x01
		if _, err := e2eeB.Open(nodeA, nodeB, tampered); err == nil {
			t.Fatalf("tampered header byte %d unexpectedly authenticated", idx)
		}
	}
	// Tampering with ciphertext body / tag must fail.
	bodyTampered := append([]byte(nil), sealed...)
	bodyTampered[len(bodyTampered)-1] ^= 0x80
	if _, err := e2eeB.Open(nodeA, nodeB, bodyTampered); err == nil {
		t.Fatalf("tampered tag unexpectedly authenticated")
	}
	// Wrong source/destination AAD must fail.
	if _, err := e2eeB.Open(nodeB, nodeA, sealed); err == nil {
		t.Fatalf("swapped src/dst AAD unexpectedly authenticated")
	}
}

func TestSignalingCompressRoundTrip(t *testing.T) {
	src := NodeID(0x1111)
	dst := NodeID(0x2222)
	sdp := strings.Join([]string{
		"v=0",
		"o=- 4611731400430051336 2 IN IP4 127.0.0.1",
		"a=rtpmap:96 VP8/90000",
		"a=fmtp:96 max-fr=30",
		"a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"a=candidate:1 1 udp 2122260223 192.168.1.10 54321 typ host generation 0",
	}, "\r\n")
	env := SignalingEnvelope{Action: "offer", SDP: sdp}
	pkt, err := PackSignalingPacket(src, dst, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) > MaxPhysicalMTU {
		t.Fatalf("signaling packet exceeds MTU: %d", len(pkt))
	}
	hdr, err := DecodeHeader(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Type != PacketTypeSignaling || (hdr.Flags&FlagCompressed) == 0 {
		t.Fatalf("unexpected signaling header: %+v", hdr)
	}
	got, err := UnpackSignalingPacket(pkt[OverlayHeaderSize:], hdr.Flags)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "offer" {
		t.Fatalf("unexpected action %q", got.Action)
	}
	// CompressSignalingSDP strips a=rtpmap/fmtp/extmap lines.
	if strings.Contains(got.SDP, "a=rtpmap:") || !strings.Contains(got.SDP, "webrtc-datachannel") {
		t.Fatalf("signaling SDP was not compacted: %q", got.SDP)
	}
}

func TestHeaderValidationErrors(t *testing.T) {
	if _, err := DecodeHeader(make([]byte, 19)); err != ErrPacketTooShort {
		t.Fatalf("expected ErrPacketTooShort, got %v", err)
	}
	if _, err := DecodeHeader(make([]byte, MaxPhysicalMTU+1)); err != ErrPacketTooLarge {
		t.Fatalf("expected ErrPacketTooLarge, got %v", err)
	}
	raw := make([]byte, OverlayHeaderSize)
	raw[0] = 0x00
	if _, err := DecodeHeader(raw); err != ErrInvalidMagic {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
	hdr := Header{Magic: MagicByte, Version: 0x09, Type: PacketTypeKCPData, TTL: 16}
	_ = hdr.Encode(raw)
	if _, err := DecodeHeader(raw); err != ErrInvalidVersion {
		t.Fatalf("expected ErrInvalidVersion, got %v", err)
	}
	hdr = Header{Magic: MagicByte, Version: ProtocolVersion, Type: PacketTypeKCPData, TTL: 1}
	_ = hdr.Encode(raw)
	if _, _, err := DecrementTTLInPlace(raw); err != ErrTTLExpired {
		t.Fatalf("expected ErrTTLExpired, got %v", err)
	}
	id, err := ParseNodeID("aaaa000000000001")
	if err != nil || id != NodeID(0xaaaa000000000001) {
		t.Fatalf("ParseNodeID failed: %v %v", id, err)
	}
	if _, err := ParseNodeID("zzzz"); err == nil {
		t.Fatalf("expected ParseNodeID error")
	}
}

func TestRelayRateLimiterBurstAndRefill(t *testing.T) {
	rl := NewRelayRateLimiter(1000, 2000) // 1000 B/s, burst 2000
	t0 := time.Unix(1700000000, 0)
	nodeA := NodeID(0xAA)
	nodeB := NodeID(0xBB)

	if !rl.Allow(nodeA, 1500, t0) {
		t.Fatal("first 1500B should fit in 2000B burst")
	}
	if rl.Allow(nodeA, 1000, t0) {
		t.Fatal("second 1000B should exceed remaining 500B tokens")
	}
	if !rl.Allow(nodeB, 2000, t0) {
		t.Fatal("nodeB must have an independent bucket")
	}
	// After 1 second nodeA refills 500 + 1000 = 1500 tokens.
	if !rl.Allow(nodeA, 1500, t0.Add(time.Second)) {
		t.Fatal("nodeA should have refilled to 1500 tokens after 1s")
	}
	if rl.Allow(nodeA, 1, t0.Add(time.Second)) {
		t.Fatal("bucket should be exhausted again")
	}
}

func TestRouterForwardingRateLimitAndLeafRefusal(t *testing.T) {
	dst := NodeID(0x2222)
	src := NodeID(0x1111)
	next := &mockLink{id: "next-hop", remoteID: dst, linkType: LinkTypeDirectUDP}
	arrivedFrom := &mockLink{id: "arrived-from", remoteID: NodeID(0x3333), linkType: LinkTypeDirectUDP}

	makePacket := func() []byte {
		pkt := make([]byte, OverlayHeaderSize+8)
		hdr := Header{
			Magic: MagicByte, Version: ProtocolVersion, Type: PacketTypeKCPData,
			TTL: DefaultTTL, SrcNodeID: src, DstNodeID: dst,
		}
		_ = hdr.Encode(pkt[:OverlayHeaderSize])
		copy(pkt[OverlayHeaderSize:], []byte("payload!"))
		return pkt
	}

	leaf := NewRouter(NodeID(0x9999), false, nil)
	leaf.UpgradeToDirect(dst, next)
	if _, err := leaf.ForwardOrDeliverFrom(makePacket(), nil, time.Now()); err == nil {
		t.Fatal("leaf peer must refuse relay forwarding")
	}

	super := NewRouter(NodeID(0x9999), true, nil)
	super.UpgradeToDirect(dst, next)
	pkt := makePacket()
	deliverLocal, err := super.ForwardOrDeliverFrom(pkt, arrivedFrom, time.Now())
	if err != nil || deliverLocal {
		t.Fatalf("expected relay forward, got deliverLocal=%v err=%v", deliverLocal, err)
	}
	if len(next.sent) != 1 {
		t.Fatalf("expected 1 forwarded packet, got %d", len(next.sent))
	}
	fwd := next.sent[0]
	hdr, _ := DecodeHeader(fwd)
	if hdr.TTL != DefaultTTL-1 || (hdr.Flags&FlagRelayed) == 0 {
		t.Fatalf("forwarded packet not rewritten in place: %+v", hdr)
	}

	// Refuse to bounce a packet back out of the link it arrived on.
	if _, err := super.ForwardOrDeliverFrom(makePacket(), next, time.Now()); err == nil {
		t.Fatal("router must not bounce a relayed packet back to its arrival link")
	}

	// Rate limit: burst below packet size => dropped.
	limited := NewRouter(NodeID(0x9999), true, nil)
	limited.UpgradeToDirect(dst, next)
	limited.rateLimiter = NewRelayRateLimiter(10, 5)
	if _, err := limited.ForwardOrDeliverFrom(makePacket(), nil, time.Now()); err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("expected rate limit error, got %v", err)
	}
}

func TestRouterPeekLinkDoesNotTriggerHolePunch(t *testing.T) {
	nodeA := NodeID(0xAAAA)
	nodeB := NodeID(0xBBBB)
	punchCalls := 0
	router := NewRouter(nodeA, false, func(NodeID) { punchCalls++ })
	relay := &mockLink{id: "relay", remoteID: NodeID(0xCCCC), linkType: LinkTypeRelay}
	router.SetDefaultRelay(relay)

	link, isRelayed := router.PeekLink(nodeB)
	if link == nil || !isRelayed || link.ID() != "relay" {
		t.Fatalf("unexpected PeekLink result: %v %v", link, isRelayed)
	}
	if punchCalls != 0 {
		t.Fatalf("PeekLink must not trigger hole punching, got %d calls", punchCalls)
	}
	direct := &mockLink{id: "direct", remoteID: nodeB, linkType: LinkTypeDirectRTC}
	router.UpgradeToDirect(nodeB, direct)
	if link, isRelayed = router.PeekLink(nodeB); link == nil || isRelayed || link.ID() != "direct" {
		t.Fatalf("PeekLink should prefer direct link, got %v %v", link, isRelayed)
	}
}
