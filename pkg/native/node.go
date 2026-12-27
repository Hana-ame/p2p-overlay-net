// Package native implements the Native Peer SuperNode runtime and provides an ergonomic
// net.Listener / net.Conn style API (`lc.Accept()`, `node.Connect(id)`).
//
// Optimizations included:
//   - Multi-goroutine Worker Pool (sharded by SrcNodeID) for concurrent KCP + E2EE processing
//   - sync.Pool 1200-byte packet buffer recycling for zero-allocation relay forwarding
//   - Dual-stack listeners: Raw UDP socket (Native <-> Native) + WebRTC DataChannel
//     ({ordered: false, maxRetransmits: 0}) for Browser Peers (Pion, see webrtc.go)
//   - Built-in 0-RTT Stateless Relay + in-band SIGNALING SDP forwarding + Token Bucket rate limiter
//   - Lighthouse client: seed discovery, UDP hole punching, heartbeat, cold-start WebRTC signaling
package native

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/p2p-overlay-net/overlay/pkg/overlay"
	"github.com/pion/webrtc/v4"
)

// Config configures a Native Peer node.
type Config struct {
	LighthouseURL string // e.g., "ws://127.0.0.1:8080/ws"
	UDPListenAddr string // e.g., ":9000" (Raw UDP for Native<->Native)
	WebRTCICEPort int    // Optional HTTP/WS or ICE port
	NetworkSecret string // Shared cluster key for 0-RTT E2EE derivation
	WorkerShards  int    // Number of parallel worker goroutines (defaults to runtime.NumCPU())
	IsSuperNode   bool   // True for backend Native Peers (enables stateless relay + signaling router)
}

// Conn represents an accepted or dialed reliable KCP + E2EE P2P stream (`c = lc.Accept()`).
// Implements net.Conn semantics (`Read`, `Write`, `Close`, `RemoteNodeID`).
type Conn struct {
	localID    overlay.NodeID
	remoteID   overlay.NodeID
	conv       uint32
	kcp        *overlay.KCPSession
	e2ee       *overlay.E2EESession
	router     *overlay.Router
	recvCh     chan []byte
	readBuf    []byte
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once

	readDeadline  atomic.Int64 // unix nanoseconds; 0 means no deadline
	writeDeadline atomic.Int64
}

func newConn(localID, remoteID overlay.NodeID, conv uint32, router *overlay.Router, secret string) (*Conn, error) {
	e2ee, err := overlay.NewZeroRTTSession(localID, remoteID, secret)
	if err != nil {
		return nil, err
	}
	c := &Conn{
		localID:  localID,
		remoteID: remoteID,
		conv:     conv,
		e2ee:     e2ee,
		router:   router,
		recvCh:   make(chan []byte, 256),
		closeCh:  make(chan struct{}),
	}
	c.kcp = overlay.NewKCPSession(conv, func(kcpFrame []byte) {
		c.sendEncryptedKCPFrame(kcpFrame)
	})
	return c, nil
}

func (c *Conn) sendEncryptedKCPFrame(kcpFrame []byte) {
	if c.closed.Load() {
		return
	}
	link, _, err := c.router.SelectLink(c.remoteID)
	if err != nil || link == nil {
		return
	}
	// NOTE: this callback runs while KCPSession.mu is held. Never call any
	// KCPSession method here (Go mutexes are not reentrant) — backpressure is
	// sampled in Write() and in the 10ms update ticker instead.
	cipherPayload, err := c.e2ee.Seal(c.localID, c.remoteID, kcpFrame)
	if err != nil {
		return
	}
	if overlay.OverlayHeaderSize+len(cipherPayload) > overlay.MaxPhysicalMTU {
		return
	}
	pkt := getPacketBuffer(overlay.OverlayHeaderSize + len(cipherPayload))
	defer putPacketBuffer(pkt)

	hdr := overlay.Header{
		Magic:     overlay.MagicByte,
		Version:   overlay.ProtocolVersion,
		Type:      overlay.PacketTypeKCPData,
		TTL:       overlay.DefaultTTL,
		Flags:     overlay.FlagEncrypted,
		SrcNodeID: c.localID,
		DstNodeID: c.remoteID,
	}
	_ = hdr.Encode(pkt[:overlay.OverlayHeaderSize])
	copy(pkt[overlay.OverlayHeaderSize:], cipherPayload)
	_ = link.SendRaw(pkt)
}

// RemoteNodeID returns the 64-bit cryptographic NodeID of the remote peer.
func (c *Conn) RemoteNodeID() overlay.NodeID { return c.remoteID }

// Write sends data reliably over the KCP ARQ + E2EE channel.
func (c *Conn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if d := c.writeDeadline.Load(); d > 0 && time.Now().UnixNano() > d {
		return 0, os.ErrDeadlineExceeded
	}
	// Resolve the current route first: fail fast when there is no relay/direct link,
	// and sample the transport bufferedAmount for the 3-level backpressure valve.
	link, _, err := c.router.SelectLink(c.remoteID)
	if err != nil {
		return 0, err
	}
	if link != nil {
		c.kcp.SetBackpressure(link.BufferedAmount())
	}
	// Split writes larger than 64KB into chunks that fit comfortably in KCP's window
	total := 0
	const maxChunk = overlay.MaxKCPUserPayload * 32
	for len(b) > 0 {
		chunk := b
		if len(chunk) > maxChunk {
			chunk = b[:maxChunk]
		}
		if err := c.kcp.Send(chunk); err != nil {
			return total, err
		}
		c.kcp.Flush(nowMillis())
		total += len(chunk)
		b = b[len(chunk):]
	}
	return total, nil
}

// Read reads the next reassembled message or byte stream chunk from the KCP session.
func (c *Conn) Read(b []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(b, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	if c.closed.Load() {
		return 0, io.EOF
	}
	var deadlineCh <-chan time.Time
	if d := c.readDeadline.Load(); d > 0 {
		remaining := time.Until(time.Unix(0, d))
		if remaining <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		deadlineCh = timer.C
	}
	select {
	case msg, ok := <-c.recvCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(b, msg)
		if n < len(msg) {
			c.readBuf = msg[n:]
		}
		return n, nil
	case <-c.closeCh:
		return 0, io.EOF
	case <-deadlineCh:
		return 0, os.ErrDeadlineExceeded
	}
}

// Close closes the virtual KCP connection.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr         { return overlayAddr(c.localID) }
func (c *Conn) RemoteAddr() net.Addr        { return overlayAddr(c.remoteID) }
func (c *Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *Conn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

type overlayAddr overlay.NodeID

func (a overlayAddr) Network() string { return "p2p-overlay" }
func (a overlayAddr) String() string  { return overlay.NodeID(a).String() }

// packetPool recycles 1200-byte MTU buffers across all UDP and WebRTC read loops.
var packetPool = sync.Pool{
	New: func() any {
		buf := make([]byte, overlay.MaxPhysicalMTU)
		return &buf
	},
}

func getPacketBuffer(size int) []byte {
	if size > overlay.MaxPhysicalMTU {
		size = overlay.MaxPhysicalMTU
	}
	bufPtr := packetPool.Get().(*[]byte)
	return (*bufPtr)[:size]
}

func putPacketBuffer(b []byte) {
	if cap(b) >= overlay.MaxPhysicalMTU {
		full := b[:overlay.MaxPhysicalMTU]
		packetPool.Put(&full)
	}
}

type inboundFrame struct {
	raw  []byte
	from overlay.TransportLink
}

// lighthouseSeed mirrors the SeedCandidate JSON pushed by cmd/lighthouse.
type lighthouseSeed struct {
	NodeID       string `json:"node_id"`
	Role         string `json:"role"`
	PublicIP     string `json:"public_ip"`
	UDPAddr      string `json:"udp_addr,omitempty"`
	SignalingURL string `json:"signaling_url,omitempty"`
	RTTScore     int    `json:"rtt_score_ms"`
}

// Listener is the Native Peer P2P node and stream listener (`lc = native.Listen(cfg)`).
type Listener struct {
	cfg      Config
	identity *overlay.CryptoIdentity
	router   *overlay.Router
	udpConn  *net.UDPConn
	wsConn   *websocket.Conn
	wsMu     sync.Mutex

	connsMu  sync.RWMutex
	conns    map[overlay.NodeID]*Conn
	acceptCh chan *Conn

	workerChs []chan inboundFrame
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	// Lighthouse discovery / NAT traversal state
	publicIPVal atomic.Value // string; observed public IP reported by Lighthouse
	stunMapVal  atomic.Value // string; external UDP addr learned from Lighthouse STUN
	stunRespCh  chan []byte
	stunOnce    sync.Once
	seedsMu     sync.RWMutex
	seedUDP     map[overlay.NodeID]string
	defaultRelaySet bool
	signalOut   func(targetHex string, signal any) error

	// Pion WebRTC state for Browser Peers (see webrtc.go)
	rtcAPI *webrtc.API
	rtcMu  sync.Mutex
	rtcPeers map[overlay.NodeID]*rtcPeerState
	pendingCands map[overlay.NodeID][]webrtc.ICECandidateInit
}

// Listen initializes a Native Peer node, generates its Ed25519 Crypto-ID, starts the
// Raw UDP socket + sharded multi-goroutine worker pool + KCP background ticker, and
// registers with the Lighthouse server if configured.
//
// Usage is as simple as:
//
//	lc, err := native.Listen(cfg)
//	conn, err := lc.Accept()
func Listen(cfg Config) (*Listener, error) {
	if cfg.WorkerShards <= 0 {
		cfg.WorkerShards = runtime.NumCPU()
		if cfg.WorkerShards < 2 {
			cfg.WorkerShards = 2
		}
	}
	if cfg.NetworkSecret == "" {
		cfg.NetworkSecret = "default-p2p-overlay-cluster-secret"
	}

	id, err := overlay.GenerateIdentity()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	l := &Listener{
		cfg:          cfg,
		identity:     id,
		conns:        make(map[overlay.NodeID]*Conn),
		acceptCh:     make(chan *Conn, 128),
		workerChs:    make([]chan inboundFrame, cfg.WorkerShards),
		ctx:          ctx,
		cancel:       cancel,
		stunRespCh:   make(chan []byte, 4),
		seedUDP:      make(map[overlay.NodeID]string),
		rtcPeers:     make(map[overlay.NodeID]*rtcPeerState),
		pendingCands: make(map[overlay.NodeID][]webrtc.ICECandidateInit),
	}
	l.publicIPVal.Store("")
	l.rtcAPI = newWebRTCAPI()

	l.router = overlay.NewRouter(id.NodeID, cfg.IsSuperNode, l.initiateBackgroundHolePunch)
	l.signalOut = l.writeLighthouseSignal

	for i := 0; i < cfg.WorkerShards; i++ {
		l.workerChs[i] = make(chan inboundFrame, 1024)
		l.wg.Add(1)
		go l.runWorkerShard(i, l.workerChs[i])
	}

	if cfg.UDPListenAddr != "" {
		udpAddr, err := net.ResolveUDPAddr("udp", cfg.UDPListenAddr)
		if err != nil {
			cancel()
			return nil, err
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			cancel()
			return nil, err
		}
		_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
		_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
		l.udpConn = udpConn

		l.wg.Add(1)
		go l.readUDPLoop()
	}

	// Start 10ms high-precision KCP update ticker
	l.wg.Add(1)
	go l.kcpUpdateTicker()

	// Connect to Lighthouse if URL provided
	if cfg.LighthouseURL != "" {
		l.wg.Add(1)
		go l.maintainLighthouseConnection()
	}

	return l, nil
}

// NodeID returns this Native Peer's 64-bit Crypto-ID.
func (l *Listener) NodeID() overlay.NodeID {
	return l.identity.NodeID
}

// UDPAddr returns the local Raw UDP address if listening.
func (l *Listener) UDPAddr() net.Addr {
	if l.udpConn == nil {
		return nil
	}
	return l.udpConn.LocalAddr()
}

// PeerUDPAddr returns the UDP endpoint advertised by Lighthouse for remoteID, if known.
func (l *Listener) PeerUDPAddr(remoteID overlay.NodeID) string {
	l.seedsMu.RLock()
	defer l.seedsMu.RUnlock()
	return l.seedUDP[remoteID]
}

// Accept waits for and returns the next incoming P2P KCP connection to this node (`lc.Accept()`).
func (l *Listener) Accept() (*Conn, error) {
	select {
	case c, ok := <-l.acceptCh:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Connect establishes a 0-RTT KCP stream to remoteID (`c, err := lc.Connect(remoteID)`).
// Data flows immediately via any available SuperNode relay while background hole punching
// upgrades the route to direct UDP or WebRTC.
func (l *Listener) Connect(remoteID overlay.NodeID) (*Conn, error) {
	l.connsMu.Lock()
	if existing, ok := l.conns[remoteID]; ok && !existing.closed.Load() {
		l.connsMu.Unlock()
		return existing, nil
	}
	conv := uint32(l.identity.NodeID^remoteID) & 0x7FFFFFFF
	if conv == 0 {
		conv = 1
	}
	c, err := newConn(l.identity.NodeID, remoteID, conv, l.router, l.cfg.NetworkSecret)
	if err != nil {
		l.connsMu.Unlock()
		return nil, err
	}
	l.conns[remoteID] = c
	l.connsMu.Unlock()

	// If Lighthouse already told us this peer's UDP endpoint (seeds list), install it
	// as a direct UDP link so the very first packet can go out without waiting.
	if l.udpConn != nil {
		if udpAddr := l.PeerUDPAddr(remoteID); udpAddr != "" {
			_ = l.AddDirectUDPLink(remoteID, udpAddr)
		}
	}
	return c, nil
}

// AddDirectUDPLink registers a known Native Peer's Raw UDP endpoint for direct Native<->Native routing.
func (l *Listener) AddDirectUDPLink(remoteID overlay.NodeID, remoteUDPAddr string) error {
	if l.udpConn == nil {
		return errors.New("native: local UDP listener not enabled")
	}
	raddr, err := net.ResolveUDPAddr("udp", remoteUDPAddr)
	if err != nil {
		return err
	}
	link := &udpTransportLink{
		conn:     l.udpConn,
		raddr:    raddr,
		remoteID: remoteID,
	}
	l.router.UpgradeToDirect(remoteID, link)
	if l.cfg.IsSuperNode {
		l.router.RegisterRelayRoute(remoteID, link)
	}
	return nil
}

// SetDefaultUDPRelay configures a Native Peer SuperNode UDP address as the 0-RTT default relay.
func (l *Listener) SetDefaultUDPRelay(superNodeID overlay.NodeID, superNodeUDPAddr string) error {
	if l.udpConn == nil {
		return errors.New("native: local UDP listener not enabled")
	}
	raddr, err := net.ResolveUDPAddr("udp", superNodeUDPAddr)
	if err != nil {
		return err
	}
	link := &udpTransportLink{
		conn:     l.udpConn,
		raddr:    raddr,
		remoteID: superNodeID,
	}
	l.router.SetDefaultRelay(link)
	return nil
}

// AttachWebRTCDataChannel binds a browser or peer's unreliable WebRTC DataChannel
// (`ordered: false, maxRetransmits: 0`) into the Overlay Router and sharded Worker Pool.
func (l *Listener) AttachWebRTCDataChannel(remoteID overlay.NodeID, dc WebRTCDataChannelAdapter) {
	link := &rtcTransportLink{
		remoteID: remoteID,
		dc:       dc,
	}
	l.attachRTCLink(remoteID, link)
}

func (l *Listener) attachRTCLink(remoteID overlay.NodeID, link *rtcTransportLink) {
	l.router.UpgradeToDirect(remoteID, link)
	if l.cfg.IsSuperNode {
		l.router.RegisterRelayRoute(remoteID, link)
	}
}

// IngestRawPacket feeds a raw <=1200-byte packet from any transport (WebRTC DataChannel or UDP)
// into the sharded worker pool.
func (l *Listener) IngestRawPacket(raw []byte, link overlay.TransportLink) {
	if len(raw) < overlay.OverlayHeaderSize || len(raw) > overlay.MaxPhysicalMTU {
		return
	}
	srcID := overlay.NodeID(binary.BigEndian.Uint64(raw[4:12]))
	cp := getPacketBuffer(len(raw))
	copy(cp, raw)
	shard := int(uint64(srcID) % uint64(len(l.workerChs)))
	select {
	case l.workerChs[shard] <- inboundFrame{raw: cp, from: link}:
	default:
		putPacketBuffer(cp)
	}
}

// Close shuts down the Native Peer listener and all active sessions.
func (l *Listener) Close() error {
	l.cancel()
	if l.udpConn != nil {
		_ = l.udpConn.Close()
	}
	l.wsMu.Lock()
	if l.wsConn != nil {
		_ = l.wsConn.Close()
	}
	l.wsMu.Unlock()
	l.connsMu.Lock()
	for _, c := range l.conns {
		_ = c.Close()
	}
	l.connsMu.Unlock()
	l.closeWebRTCPeers()
	l.wg.Wait()
	return nil
}

func (l *Listener) readUDPLoop() {
	defer l.wg.Done()
	for {
		buf := getPacketBuffer(overlay.MaxPhysicalMTU)
		n, raddr, err := l.udpConn.ReadFromUDP(buf)
		if err != nil {
			putPacketBuffer(buf)
			select {
			case <-l.ctx.Done():
				return
			default:
				continue
			}
		}
		if n < overlay.OverlayHeaderSize {
			putPacketBuffer(buf)
			continue
		}
		// Route STUN Binding Success responses (from Lighthouse STUN) to the
		// NAT-mapping discovery goroutine instead of the overlay worker pool.
		if n >= 20 && buf[0] == 0x01 && buf[1] == 0x01 && binary.BigEndian.Uint32(buf[4:8]) == 0x2112A442 {
			cp := append([]byte(nil), buf[:n]...)
			select {
			case l.stunRespCh <- cp:
			default:
			}
			putPacketBuffer(buf)
			continue
		}
		pkt := buf[:n]
		srcID := overlay.NodeID(binary.BigEndian.Uint64(pkt[4:12]))
		link := &udpTransportLink{
			conn:     l.udpConn,
			raddr:    raddr,
			remoteID: srcID,
		}
		shard := int(uint64(srcID) % uint64(len(l.workerChs)))
		select {
		case l.workerChs[shard] <- inboundFrame{raw: pkt, from: link}:
		default:
			putPacketBuffer(buf)
		}
	}
}

func (l *Listener) runWorkerShard(_ int, ch <-chan inboundFrame) {
	defer l.wg.Done()
	for {
		select {
		case frame := <-ch:
			l.processInboundFrame(frame)
			putPacketBuffer(frame.raw)
		case <-l.ctx.Done():
			return
		}
	}
}

func (l *Listener) processInboundFrame(frame inboundFrame) {
	hdr, err := overlay.DecodeHeader(frame.raw)
	if err != nil {
		return
	}

	// Learn reverse route from direct sender if not relayed
	if (hdr.Flags & overlay.FlagRelayed) == 0 && frame.from != nil {
		l.router.UpgradeToDirect(hdr.SrcNodeID, frame.from)
	} else if frame.from != nil {
		l.router.RegisterRelayRoute(hdr.SrcNodeID, frame.from)
	}

	// Zero-copy stateless relay check if destination is another peer
	deliverLocal, err := l.router.ForwardOrDeliverFrom(frame.raw, frame.from, time.Now())
	if err != nil || !deliverLocal {
		return
	}

	payload := frame.raw[overlay.OverlayHeaderSize:]

	switch hdr.Type {
	case overlay.PacketTypeKCPData:
		conn, isNew := l.getOrCreateConn(hdr.SrcNodeID)
		if conn == nil {
			return
		}
		plainKCP, err := conn.e2ee.Open(hdr.SrcNodeID, l.identity.NodeID, payload)
		if err != nil {
			return
		}
		if err := conn.kcp.Input(plainKCP, nowMillis()); err != nil {
			return
		}
		for {
			msg := conn.kcp.Recv()
			if msg == nil {
				break
			}
			select {
			case conn.recvCh <- msg:
			default:
			}
		}
		if isNew {
			select {
			case l.acceptCh <- conn:
			default:
			}
		}

	case overlay.PacketTypeSignaling:
		env, err := overlay.UnpackSignalingPacket(payload, hdr.Flags)
		if err != nil {
			return
		}
		switch env.Action {
		case "offer":
			// Browser Peer offered via in-band SIGNALING (through the relay mesh): answer
			// in-band as well so hole punching still completes if Lighthouse is offline.
			srcID := hdr.SrcNodeID
			go l.handleWebRTCOffer(srcID, env.SDP, func(action, sdp string) error {
				return l.sendInbandSignaling(srcID, overlay.SignalingEnvelope{Action: action, SDP: sdp})
			})
		case "udp_probe":
			if env.UDPAddr != "" {
				if err := l.AddDirectUDPLink(hdr.SrcNodeID, env.UDPAddr); err == nil {
					// Tell the initiator our own advertised UDP endpoint so both sides
					// hold a direct link after the symmetric probe.
					l.sendHolePunchAck(hdr.SrcNodeID)
				}
			}
		case "udp_probe_ack":
			if env.UDPAddr != "" {
				_ = l.AddDirectUDPLink(hdr.SrcNodeID, env.UDPAddr)
			}
		}

	case overlay.PacketTypePingPong:
		if (hdr.Flags & overlay.FlagPong) == 0 && frame.from != nil {
			// Echo back PONG
			reply := getPacketBuffer(len(frame.raw))
			defer putPacketBuffer(reply)
			replyHdr := overlay.Header{
				Magic:     overlay.MagicByte,
				Version:   overlay.ProtocolVersion,
				Type:      overlay.PacketTypePingPong,
				TTL:       overlay.DefaultTTL,
				Flags:     overlay.FlagPong,
				SrcNodeID: l.identity.NodeID,
				DstNodeID: hdr.SrcNodeID,
			}
			_ = replyHdr.Encode(reply[:overlay.OverlayHeaderSize])
			copy(reply[overlay.OverlayHeaderSize:], payload)
			_ = frame.from.SendRaw(reply)
		}
	}
}

func (l *Listener) getOrCreateConn(remoteID overlay.NodeID) (*Conn, bool) {
	l.connsMu.RLock()
	c, ok := l.conns[remoteID]
	l.connsMu.RUnlock()
	if ok && !c.closed.Load() {
		return c, false
	}

	l.connsMu.Lock()
	defer l.connsMu.Unlock()
	if c, ok = l.conns[remoteID]; ok && !c.closed.Load() {
		return c, false
	}
	conv := uint32(l.identity.NodeID^remoteID) & 0x7FFFFFFF
	if conv == 0 {
		conv = 1
	}
	c, err := newConn(l.identity.NodeID, remoteID, conv, l.router, l.cfg.NetworkSecret)
	if err != nil {
		return nil, false
	}
	l.conns[remoteID] = c
	return c, true
}

func (l *Listener) kcpUpdateTicker() {
	defer l.wg.Done()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := nowMillis()
			l.connsMu.Lock()
			for id, c := range l.conns {
				if c.closed.Load() {
					delete(l.conns, id)
					continue
				}
				// Sample transport backpressure outside of KCPSession.mu.
				if link, _ := l.router.PeekLink(c.remoteID); link != nil {
					c.kcp.SetBackpressure(link.BufferedAmount())
				}
				c.kcp.Update(now)
			}
			l.connsMu.Unlock()
		case <-l.ctx.Done():
			return
		}
	}
}

func (l *Listener) initiateBackgroundHolePunch(targetID overlay.NodeID) {
	if l.udpConn == nil {
		return
	}
	env := overlay.SignalingEnvelope{
		Action:  "udp_probe",
		UDPAddr: l.advertisedUDPAddr(),
	}
	pkt, err := overlay.PackSignalingPacket(l.identity.NodeID, targetID, env)
	if err != nil {
		return
	}
	link, _, err := l.router.SelectLink(targetID)
	if err == nil && link != nil {
		_ = link.SendRaw(pkt)
	}
}

func (l *Listener) sendHolePunchAck(targetID overlay.NodeID) {
	if l.udpConn == nil {
		return
	}
	env := overlay.SignalingEnvelope{
		Action:  "udp_probe_ack",
		UDPAddr: l.advertisedUDPAddr(),
	}
	pkt, err := overlay.PackSignalingPacket(l.identity.NodeID, targetID, env)
	if err != nil {
		return
	}
	link, _, err := l.router.SelectLink(targetID)
	if err == nil && link != nil {
		_ = link.SendRaw(pkt)
	}
}

func (l *Listener) sendInbandSignaling(targetID overlay.NodeID, env overlay.SignalingEnvelope) error {
	pkt, err := overlay.PackSignalingPacket(l.identity.NodeID, targetID, env)
	if err != nil {
		return err
	}
	link, _, err := l.router.SelectLink(targetID)
	if err != nil {
		return err
	}
	if link == nil {
		return errors.New("native: no link available for in-band signaling")
	}
	return link.SendRaw(pkt)
}

// advertisedUDPAddr returns the externally reachable UDP endpoint we advertise in
// signaling: the STUN-reflected mapping when known, else publicIP:localPort.
func (l *Listener) advertisedUDPAddr() string {
	if l.udpConn == nil {
		return ""
	}
	if v := l.stunMapVal.Load(); v != nil {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	local := l.udpConn.LocalAddr().(*net.UDPAddr)
	host := ""
	if v := l.publicIPVal.Load(); v != nil {
		host, _ = v.(string)
	}
	if host == "" {
		if local.IP != nil && !local.IP.IsUnspecified() {
			host = local.IP.String()
		} else {
			host = "127.0.0.1"
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(local.Port))
}

func (l *Listener) maintainLighthouseConnection() {
	defer l.wg.Done()
	for {
		if l.ctx.Err() != nil {
			return
		}
		conn, _, err := websocket.DefaultDialer.Dial(l.cfg.LighthouseURL, http.Header{})
		if err != nil {
			if !l.sleepCtx(2 * time.Second) {
				return
			}
			continue
		}
		l.wsMu.Lock()
		l.wsConn = conn
		l.wsMu.Unlock()

		udpAddr := ""
		if l.udpConn != nil {
			udpAddr = l.udpConn.LocalAddr().String()
		}
		role := "native"
		if l.cfg.IsSuperNode {
			role = "supernode"
		}
		_ = l.writeLighthouseRaw(map[string]any{
			"type":     "register",
			"node_id":  l.identity.NodeID.String(),
			"role":     role,
			"udp_addr": udpAddr,
		})

		done := make(chan struct{})
		go l.lighthouseHeartbeatLoop(conn, done)

		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				break
			}
			l.handleLighthouseMessage(msg)
		}
		close(done)
		_ = conn.Close()
		l.wsMu.Lock()
		if l.wsConn == conn {
			l.wsConn = nil
		}
		l.wsMu.Unlock()
		if !l.sleepCtx(2 * time.Second) {
			return
		}
	}
}

func (l *Listener) sleepCtx(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-l.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (l *Listener) lighthouseHeartbeatLoop(conn *websocket.Conn, done <-chan struct{}) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			l.wsMu.Lock()
			if l.wsConn == conn {
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_ = conn.WriteJSON(map[string]any{"type": "heartbeat"})
			}
			l.wsMu.Unlock()
		}
	}
}

func (l *Listener) writeLighthouseRaw(v any) error {
	l.wsMu.Lock()
	defer l.wsMu.Unlock()
	if l.wsConn == nil {
		return errors.New("native: lighthouse not connected")
	}
	_ = l.wsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return l.wsConn.WriteJSON(v)
}

func (l *Listener) writeLighthouseSignal(targetHex string, signal any) error {
	return l.writeLighthouseRaw(map[string]any{
		"type":      "signal",
		"target_id": targetHex,
		"signal":    signal,
	})
}

func (l *Listener) handleLighthouseMessage(raw []byte) {
	var evt struct {
		Type     string           `json:"type"`
		PublicIP string           `json:"public_ip"`
		StunUDP  string           `json:"stun_udp"`
		Seeds    []lighthouseSeed `json:"seeds"`
		FromID   string           `json:"from_id"`
		Signal   json.RawMessage  `json:"signal"`
	}
	if err := json.Unmarshal(raw, &evt); err != nil {
		return
	}
	switch evt.Type {
	case "welcome", "seeds":
		if evt.PublicIP != "" {
			l.publicIPVal.Store(evt.PublicIP)
		}
		if evt.StunUDP != "" && l.udpConn != nil {
			l.stunOnce.Do(func() {
				go l.discoverExternalUDP(evt.StunUDP)
			})
		}
		if len(evt.Seeds) > 0 {
			l.applySeeds(evt.Seeds)
		}
	case "signal":
		if evt.FromID != "" && len(evt.Signal) > 0 {
			go l.handleLighthouseSignal(evt.FromID, evt.Signal)
		}
	}
}

// applySeeds consumes Lighthouse seed candidates: every native endpoint with an
// advertised UDP address is installed as a direct UDP link, and the first SuperNode
// becomes the 0-RTT default relay for destinations that are not yet known.
func (l *Listener) applySeeds(seeds []lighthouseSeed) {
	if l.udpConn == nil {
		return
	}
	for _, s := range seeds {
		id, err := overlay.ParseNodeID(s.NodeID)
		if err != nil || id == l.identity.NodeID || s.UDPAddr == "" {
			continue
		}
		l.seedsMu.Lock()
		l.seedUDP[id] = s.UDPAddr
		l.seedsMu.Unlock()

		_ = l.AddDirectUDPLink(id, s.UDPAddr)
		if s.Role == "supernode" {
			l.seedsMu.Lock()
			if !l.defaultRelaySet {
				l.defaultRelaySet = true
				l.seedsMu.Unlock()
				_ = l.SetDefaultUDPRelay(id, s.UDPAddr)
			} else {
				l.seedsMu.Unlock()
			}
		}
	}
	log.Printf("[NativePeer %s] Applied %d Lighthouse seed(s)", l.identity.NodeID, len(seeds))
}

// WebRTCDataChannelAdapter abstracts a Pion or Browser WebRTC DataChannel configured with
// ordered=false and maxRetransmits=0.
type WebRTCDataChannelAdapter interface {
	Send(data []byte) error
	BufferedAmount() uint64
	Close() error
}

type udpTransportLink struct {
	conn     *net.UDPConn
	raddr    *net.UDPAddr
	remoteID overlay.NodeID
}

func (u *udpTransportLink) ID() string                   { return fmt.Sprintf("udp://%s", u.raddr.String()) }
func (u *udpTransportLink) RemoteNodeID() overlay.NodeID { return u.remoteID }
func (u *udpTransportLink) Type() overlay.LinkType       { return overlay.LinkTypeDirectUDP }
func (u *udpTransportLink) BufferedAmount() int          { return 0 }
func (u *udpTransportLink) RTT() time.Duration           { return 5 * time.Millisecond }
func (u *udpTransportLink) Close() error                 { return nil }
func (u *udpTransportLink) SendRaw(pkt []byte) error {
	_, err := u.conn.WriteToUDP(pkt, u.raddr)
	return err
}

type rtcTransportLink struct {
	remoteID overlay.NodeID
	dc       WebRTCDataChannelAdapter
}

func (r *rtcTransportLink) ID() string                   { return fmt.Sprintf("rtc://%s", r.remoteID.String()) }
func (r *rtcTransportLink) RemoteNodeID() overlay.NodeID { return r.remoteID }
func (r *rtcTransportLink) Type() overlay.LinkType       { return overlay.LinkTypeDirectRTC }
func (r *rtcTransportLink) BufferedAmount() int          { return int(r.dc.BufferedAmount()) }
func (r *rtcTransportLink) RTT() time.Duration           { return 10 * time.Millisecond }
func (r *rtcTransportLink) Close() error                 { return r.dc.Close() }
func (r *rtcTransportLink) SendRaw(pkt []byte) error     { return r.dc.Send(pkt) }

var processStart = time.Now()

func nowMillis() uint32 {
	return uint32(time.Since(processStart).Milliseconds())
}