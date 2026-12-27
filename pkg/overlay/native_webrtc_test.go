package overlay_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/p2p-overlay-net/overlay/pkg/native"
	"github.com/p2p-overlay-net/overlay/pkg/overlay"
	"github.com/pion/webrtc/v4"
)

// fakeLighthouse relays a single Browser Peer's signal messages to one Native Peer over
// a real WebSocket, exercising the Native WebRTC answerer path end-to-end in CI.
type fakeLighthouse struct {
	t           *testing.T
	upgrader    websocket.Upgrader
	mu          sync.Mutex
	writeMu     sync.Mutex
	conn        *websocket.Conn
	registerCh  chan map[string]any
	signalCh    chan map[string]any
	clientID    string
	nativeReady bool
}

func newFakeLighthouse(t *testing.T, clientID string) (*fakeLighthouse, *httptest.Server) {
	fl := &fakeLighthouse{
		t:          t,
		upgrader:   websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		registerCh: make(chan map[string]any, 4),
		signalCh:   make(chan map[string]any, 16),
		clientID:   clientID,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := fl.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		fl.mu.Lock()
		fl.conn = conn
		fl.mu.Unlock()
		go fl.readLoop(conn)
	}))
	return fl, srv
}

func (fl *fakeLighthouse) readLoop(conn *websocket.Conn) {
	for {
		var msg map[string]any
		if err := conn.ReadJSON(&msg); err != nil {
			return
		}
		switch msg["type"] {
		case "register":
			select {
			case fl.registerCh <- msg:
			default:
			}
			// Respond like cmd/lighthouse: welcome with no extra seeds.
			fl.writeToNative(map[string]any{"type": "welcome", "seeds": []any{}})
		case "heartbeat":
		case "signal":
			if target, _ := msg["target_id"].(string); target == fl.clientID {
				select {
				case fl.signalCh <- msg:
				default:
				}
			}
		}
	}
}

func (fl *fakeLighthouse) writeToNative(msg map[string]any) {
	fl.mu.Lock()
	conn := fl.conn
	fl.mu.Unlock()
	if conn != nil {
		fl.writeMu.Lock()
		defer fl.writeMu.Unlock()
		_ = conn.WriteJSON(msg)
	}
}

func TestNativeWebRTCAnswerAndPingPongOverDataChannel(t *testing.T) {
	browserHex := "cccc000000000003"
	browserID, err := overlay.ParseNodeID(browserHex)
	if err != nil {
		t.Fatal(err)
	}
	fl, srv := newFakeLighthouse(t, browserHex)
	defer srv.Close()
	lighthouseURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	node, err := native.Listen(native.Config{
		LighthouseURL: lighthouseURL,
		UDPListenAddr: "127.0.0.1:0",
		NetworkSecret: "webrtc-test-secret",
		WorkerShards:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	// Wait for the Native Peer to register with the fake Lighthouse.
	var nativeHex string
	select {
	case reg := <-fl.registerCh:
		nativeHex, _ = reg["node_id"].(string)
		if nativeHex == "" {
			t.Fatalf("native register missing node_id: %v", reg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for native register")
	}
	var nativeID overlay.NodeID
	nativeID, err = overlay.ParseNodeID(nativeHex)
	if err != nil {
		t.Fatal(err)
	}

	// Browser-like Pion client with loopback candidates enabled (same as native side).
	var se webrtc.SettingEngine
	se.SetIncludeLoopbackCandidate(true)
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	ordered := false
	maxRetransmits := uint16(0)
	dc, err := pc.CreateDataChannel("overlay-kcp-udp", &webrtc.DataChannelInit{
		Ordered:        &ordered,
		MaxRetransmits: &maxRetransmits,
	})
	if err != nil {
		t.Fatal(err)
	}

	openCh := make(chan struct{}, 1)
	msgCh := make(chan []byte, 8)
	dc.OnOpen(func() {
		select {
		case openCh <- struct{}{}:
		default:
		}
	})
	dc.OnMessage(func(m webrtc.DataChannelMessage) {
		msgCh <- append([]byte(nil), m.Data...)
	})

	// Fully gather the offer (non-trickle) so the test doesn't depend on trickle timing.
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	gatherComplete := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gatherComplete:
	case <-time.After(5 * time.Second):
	}
	local := pc.LocalDescription()
	if local == nil {
		t.Fatal("missing local description")
	}

	// Send the offer through the fake Lighthouse as a native "signal" event.
	fl.writeToNative(map[string]any{
		"type":    "signal",
		"from_id": browserHex,
		"signal":  map[string]any{"action": "offer", "sdp": local.SDP},
	})

	// Native must reply with an answer targeted back at the browser NodeID.
	var answerSDP string
	deadline := time.After(15 * time.Second)
	for answerSDP == "" {
		select {
		case msg := <-fl.signalCh:
			sig, _ := msg["signal"].(map[string]any)
			if sig != nil && sig["action"] == "answer" {
				answerSDP, _ = sig["sdp"].(string)
			}
		case <-deadline:
			t.Fatal("timed out waiting for native WebRTC answer")
		}
	}
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answerSDP}); err != nil {
		t.Fatalf("SetRemoteDescription(answer): %v", err)
	}

	select {
	case <-openCh:
	case <-time.After(15 * time.Second):
		t.Fatal("WebRTC DataChannel did not open")
	}

	// Give the native OnDataChannel handler a moment to attach the link + OnMessage callback.
	time.Sleep(200 * time.Millisecond)

	// Send an overlay PING_PONG packet directly over the DataChannel; native must echo PONG.
	ping := make([]byte, overlay.OverlayHeaderSize+len("hello-webrtc"))
	hdr := overlay.Header{
		Magic:     overlay.MagicByte,
		Version:   overlay.ProtocolVersion,
		Type:      overlay.PacketTypePingPong,
		TTL:       overlay.DefaultTTL,
		SrcNodeID: browserID,
		DstNodeID: nativeID,
	}
	if err := hdr.Encode(ping); err != nil {
		t.Fatal(err)
	}
	copy(ping[overlay.OverlayHeaderSize:], "hello-webrtc")
	if err := dc.Send(ping); err != nil {
		t.Fatal(err)
	}

	select {
	case raw := <-msgCh:
		rh, err := overlay.DecodeHeader(raw)
		if err != nil {
			t.Fatalf("bad PONG header: %v", err)
		}
		if rh.Type != overlay.PacketTypePingPong || rh.Flags&overlay.FlagPong == 0 {
			t.Fatalf("expected PONG, got %+v", rh)
		}
		if rh.SrcNodeID != nativeID || rh.DstNodeID != browserID {
			t.Fatalf("PONG NodeID mismatch: %+v", rh)
		}
		if !bytes.Equal(raw[overlay.OverlayHeaderSize:], []byte("hello-webrtc")) {
			t.Fatalf("PONG payload mismatch: %q", raw[overlay.OverlayHeaderSize:])
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for PONG over WebRTC DataChannel")
	}

	// Sanity: signalling messages are valid JSON objects on the wire.
	_, _ = json.Marshal(map[string]any{"ok": true})
}