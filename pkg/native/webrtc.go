package native

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/p2p-overlay-net/overlay/pkg/overlay"
	"github.com/pion/webrtc/v4"
)

// rtcPeerState tracks one Browser Peer's WebRTC PeerConnection on the Native side.
type rtcPeerState struct {
	pc         *webrtc.PeerConnection
	remoteSet  bool
	candidates []webrtc.ICECandidateInit
}

func newWebRTCAPI() *webrtc.API {
	var se webrtc.SettingEngine
	// Allow host candidates on loopback so local demos and CI tests can connect
	// without any external STUN server.
	se.SetIncludeLoopbackCandidate(true)
	return webrtc.NewAPI(webrtc.WithSettingEngine(se))
}

// lighthouseSignal is the cold-start signal envelope relayed by Lighthouse between a
// Browser Peer and a Native Peer (or two browser peers).
type lighthouseSignal struct {
	Action    string          `json:"action"`
	SDP       string          `json:"sdp,omitempty"`
	Candidate json.RawMessage `json:"candidate,omitempty"`
}

// handleLighthouseSignal dispatches one `{type:"signal", from_id, signal}` message from
// the Lighthouse WebSocket. Called in its own goroutine per signal.
func (l *Listener) handleLighthouseSignal(fromHex string, raw json.RawMessage) {
	var sig lighthouseSignal
	if err := json.Unmarshal(raw, &sig); err != nil {
		return
	}
	fromID, err := overlay.ParseNodeID(fromHex)
	if err != nil {
		return
	}
	switch sig.Action {
	case "offer":
		l.handleWebRTCOffer(fromID, sig.SDP, nil)
	case "candidate":
		if cand := parseCandidateString(sig.Candidate); cand != "" {
			l.addWebRTCCandidate(fromID, webrtc.ICECandidateInit{Candidate: cand})
		}
	}
}

func parseCandidateString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Candidate string `json:"candidate"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Candidate
	}
	return ""
}

// handleWebRTCOffer answers a Browser Peer's cold-start SDP offer with Pion WebRTC.
// The answer is sent with all ICE candidates gathered (non-trickle) so a single
// answer message is enough; browser candidates keep trickling in via "candidate".
// signalReply sends an answer/candidate back to the offering peer. reply == nil means
// "use the Lighthouse WebSocket" (cold-start path); the in-band path supplies an
// overlay SIGNALING packet reply so hot-path hole punching also works with Lighthouse down.
type signalReply func(action, sdp string) error

func (l *Listener) handleWebRTCOffer(fromID overlay.NodeID, sdp string, reply signalReply) {
	if sdp == "" || l.rtcAPI == nil {
		return
	}
	pc, err := l.rtcAPI.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return
	}

	state := &rtcPeerState{pc: pc}
	l.rtcMu.Lock()
	if old, ok := l.rtcPeers[fromID]; ok && old.pc != nil {
		_ = old.pc.Close()
	}
	if pending, ok := l.pendingCands[fromID]; ok {
		state.candidates = append(state.candidates, pending...)
		delete(l.pendingCands, fromID)
	}
	l.rtcPeers[fromID] = state
	l.rtcMu.Unlock()

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		adapter := &pionDataChannelAdapter{dc: dc}
		link := &rtcTransportLink{remoteID: fromID, dc: adapter}
		l.attachRTCLink(fromID, link)
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			l.IngestRawPacket(msg.Data, link)
		})
	})
	pc.OnConnectionStateChange(func(st webrtc.PeerConnectionState) {
		if st == webrtc.PeerConnectionStateFailed ||
			st == webrtc.PeerConnectionStateClosed ||
			st == webrtc.PeerConnectionStateDisconnected {
			l.rtcMu.Lock()
			if cur, ok := l.rtcPeers[fromID]; ok && cur == state {
				delete(l.rtcPeers, fromID)
			}
			l.rtcMu.Unlock()
		}
	})

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: sdp}); err != nil {
		_ = pc.Close()
		return
	}
	l.rtcMu.Lock()
	state.remoteSet = true
	cands := append([]webrtc.ICECandidateInit(nil), state.candidates...)
	state.candidates = nil
	l.rtcMu.Unlock()
	for _, c := range cands {
		_ = pc.AddICECandidate(c)
	}

	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return
	}
	gatherComplete := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(answer); err != nil {
		return
	}
	select {
	case <-gatherComplete:
	case <-time.After(3 * time.Second):
	}
	local := pc.LocalDescription()
	if local == nil {
		return
	}
	if reply == nil {
		reply = func(action, s string) error {
			return l.sendSignalTo(fromID.String(), map[string]any{
				"action": action,
				"sdp":    s,
			})
		}
	}
	_ = reply("answer", local.SDP)
}

func (l *Listener) addWebRTCCandidate(fromID overlay.NodeID, init webrtc.ICECandidateInit) {
	l.rtcMu.Lock()
	state, ok := l.rtcPeers[fromID]
	if !ok {
		// Candidate arrived before the offer: buffer it until the PC exists.
		l.pendingCands[fromID] = append(l.pendingCands[fromID], init)
		l.rtcMu.Unlock()
		return
	}
	if !state.remoteSet {
		state.candidates = append(state.candidates, init)
		l.rtcMu.Unlock()
		return
	}
	pc := state.pc
	l.rtcMu.Unlock()
	_ = pc.AddICECandidate(init)
}

func (l *Listener) sendSignalTo(targetHex string, signal any) error {
	if l.signalOut == nil {
		return errors.New("native: no lighthouse signal transport configured")
	}
	return l.signalOut(targetHex, signal)
}

func (l *Listener) closeWebRTCPeers() {
	l.rtcMu.Lock()
	peers := l.rtcPeers
	l.rtcPeers = make(map[overlay.NodeID]*rtcPeerState)
	l.pendingCands = make(map[overlay.NodeID][]webrtc.ICECandidateInit)
	l.rtcMu.Unlock()
	for _, st := range peers {
		if st.pc != nil {
			_ = st.pc.Close()
		}
	}
}

// pionDataChannelAdapter adapts a Pion DataChannel to the transport-neutral
// WebRTCDataChannelAdapter interface used by rtcTransportLink.
type pionDataChannelAdapter struct {
	dc *webrtc.DataChannel
}

func (p *pionDataChannelAdapter) Send(data []byte) error { return p.dc.Send(data) }
func (p *pionDataChannelAdapter) BufferedAmount() uint64 { return p.dc.BufferedAmount() }
func (p *pionDataChannelAdapter) Close() error           { return p.dc.Close() }