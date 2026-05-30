// Package transport provides P2P communication transports for veil.
//
// Two transports are supported:
//
//   - WebRTC (default): Uses Pion WebRTC with STUN/TURN for NAT traversal.
//     See [PeerConn] and [Config].
//   - Tor: Creates ephemeral hidden services for .onion P2P communication.
//     See [TorTransport] and [TorConfig].
//
// Both transports support SOCKS5 proxy for routing through Tor.
//
// # WebRTC Flow
//
//	pc, _ := transport.New(transport.Config{})
//	pc.OnMessage(func(data []byte) { /* handle */ })
//	pc.OnICECandidate(func(c string) { /* send to peer */ })
//
//	// Sender side:
//	offer, _ := pc.CreateOffer(ctx)
//	pc.SetRemoteDescription("answer", answerSDP)
//
//	// Receiver side:
//	pc.SetRemoteDescription("offer", offerSDP)
//	answer, _ := pc.CreateAnswer(ctx)
//
//	pc.WaitConnected(ctx)
//	pc.Send([]byte("hello"))
package transport

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
	"golang.org/x/net/proxy"
)

// PeerConn wraps a pion WebRTC peer connection with a single data channel.
// It provides a simplified API for SDP offer/answer exchange, ICE candidate
// management, and message passing over an ordered, reliable data channel.
//
// The data channel is named "veil" and is created by the sender side.
// The receiver side automatically handles incoming data channels.
type PeerConn struct {
	pc        *webrtc.PeerConnection
	dc        *webrtc.DataChannel
	mu        sync.Mutex
	onMsg     func([]byte)
	onICE     func(string)
	candidates []string // queued remote candidates before remote desc is set
	remoteSet bool

	// ICE connection state tracking
	iceConnected    chan struct{}
	iceFailed        bool
	iceStateMu       sync.Mutex

	// dataChannelReady is closed when the data channel reaches open state.
	// Both sender (created) and receiver (received) channels use this.
	dataChannelReady chan struct{}
}

// Config holds WebRTC configuration for the peer connection.
type Config struct {
	STUNServers []string // STUN server URLs (e.g. ["stun:stun.l.google.com:19302"]).
	             // Defaults to Google STUN servers if empty.
	TorProxy   string   // SOCKS5 proxy address for Tor (e.g. "127.0.0.1:9050").
	             // When set, all ICE traffic is routed through the proxy.
}

// defaultSTUNServers is used when no STUN servers are configured.
var defaultSTUNServers = []string{
	"stun:stun.l.google.com:19302",
	"stun:stun1.l.google.com:19302",
}

// New creates a new PeerConn with the given config. It initializes the WebRTC
// peer connection, creates the "veil" data channel (sender side), and registers
// handlers for incoming data channels (receiver side), ICE candidates, and
// connection state changes.
//
// Call [PeerConn.OnMessage] and [PeerConn.OnICECandidate] to register callbacks
// before initiating or receiving SDP offers.
func New(cfg Config) (*PeerConn, error) {
	servers := cfg.STUNServers
	if len(servers) == 0 {
		servers = defaultSTUNServers
	}

	var iceServers []webrtc.ICEServer
	for _, url := range servers {
		iceServers = append(iceServers, webrtc.ICEServer{URLs: []string{url}})
	}

	m := &webrtc.MediaEngine{}
	if err := m.RegisterDefaultCodecs(); err != nil {
		return nil, fmt.Errorf("register codecs: %w", err)
	}

	se := webrtc.SettingEngine{}
	if cfg.TorProxy != "" {
		dialer, err := proxy.SOCKS5("tcp", cfg.TorProxy, nil, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("tor proxy dialer: %w", err)
		}
		se.SetICEProxyDialer(dialer)
	}

	api := webrtc.NewAPI(webrtc.WithMediaEngine(m), webrtc.WithSettingEngine(se))

	pc, err := api.NewPeerConnection(webrtc.Configuration{
		ICEServers: iceServers,
	})
	if err != nil {
		return nil, fmt.Errorf("create peer connection: %w", err)
	}

	p := &PeerConn{
		pc:               pc,
		iceConnected:     make(chan struct{}),
		dataChannelReady: make(chan struct{}),
	}

	// Handle incoming data channels (receiver side).
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		p.mu.Lock()
		p.dc = dc
		p.mu.Unlock()

		// Register message handler on the received channel.
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			p.mu.Lock()
			cb := p.onMsg
			p.mu.Unlock()
			if cb != nil {
				cb(msg.Data)
			}
		})

		// Wait for the data channel to open before allowing Send.
		dc.OnOpen(func() {
			p.mu.Lock()
			closed := p.dataChannelReady
			p.mu.Unlock()
			select {
			case <-closed:
			default:
				close(p.dataChannelReady)
			}
		})
	})

	// Create the "veil" data channel (sender side creates it).
	dc, err := pc.CreateDataChannel("veil", &webrtc.DataChannelInit{
		Ordered:    func(b bool) *bool { return &b }(true),
		Negotiated: func(b bool) *bool { return &b }(false),
	})
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("create data channel: %w", err)
	}
	p.dc = dc

	// Register data channel message handler.
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		p.mu.Lock()
		cb := p.onMsg
		p.mu.Unlock()
		if cb != nil {
			cb(msg.Data)
		}
	})

	// Wait for the data channel to open on the sender side.
	dc.OnOpen(func() {
		p.mu.Lock()
		closed := p.dataChannelReady
		p.mu.Unlock()
		select {
		case <-closed:
		default:
			close(p.dataChannelReady)
		}
	})

	// Register ICE connection state handler.
	pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState) {
		p.iceStateMu.Lock()
		defer p.iceStateMu.Unlock()
		switch state {
		case webrtc.ICEConnectionStateConnected:
			select {
			case <-p.iceConnected:
			default:
				close(p.iceConnected)
			}
		case webrtc.ICEConnectionStateFailed:
			p.iceFailed = true
			select {
			case <-p.iceConnected:
			default:
				close(p.iceConnected)
			}
		}
	})

	// Register ICE candidate handler.
	pc.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		if candidate == nil {
			return
		}
		p.mu.Lock()
		cb := p.onICE
		p.mu.Unlock()
		if cb != nil {
			cb(candidate.ToJSON().Candidate)
		}
	})

	return p, nil
}

// CreateOffer generates an SDP offer (sender side).
func (p *PeerConn) CreateOffer(ctx context.Context) (string, error) {
	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		return "", fmt.Errorf("create offer: %w", err)
	}

	if err := p.pc.SetLocalDescription(offer); err != nil {
		return "", fmt.Errorf("set local description: %w", err)
	}

	// Wait for ICE gathering to complete.
	gatherComplete := make(chan struct{})
	p.pc.OnICEGatheringStateChange(func(state webrtc.ICEGatheringState) {
		if state == webrtc.ICEGatheringStateComplete {
			close(gatherComplete)
		}
	})

	select {
	case <-gatherComplete:
	case <-ctx.Done():
		return "", ctx.Err()
	}

	return p.pc.LocalDescription().SDP, nil
}

// SetRemoteDescription sets the remote SDP and processes queued ICE candidates.
func (p *PeerConn) SetRemoteDescription(sdpType string, sdp string) error {
	var sdpTyped webrtc.SDPType
	switch sdpType {
	case "offer":
		sdpTyped = webrtc.SDPTypeOffer
	case "answer":
		sdpTyped = webrtc.SDPTypeAnswer
	default:
		return fmt.Errorf("unknown SDP type: %s", sdpType)
	}

	desc := webrtc.SessionDescription{
		Type: sdpTyped,
		SDP:  sdp,
	}

	if err := p.pc.SetRemoteDescription(desc); err != nil {
		return fmt.Errorf("set remote description: %w", err)
	}

	p.mu.Lock()
	p.remoteSet = true
	candidates := p.candidates
	p.candidates = nil
	p.mu.Unlock()

	// Process queued candidates.
	for _, candidate := range candidates {
		if err := p.addICECandidateInternal(candidate); err != nil {
			return fmt.Errorf("add queued candidate: %w", err)
		}
	}

	return nil
}

// addICECandidateInternal adds an ICE candidate without the queueing logic.
func (p *PeerConn) addICECandidateInternal(candidate string) error {
	err := p.pc.AddICECandidate(webrtc.ICECandidateInit{
		Candidate: candidate,
	})
	if err != nil {
		return fmt.Errorf("add ICE candidate: %w", err)
	}
	return nil
}

// CreateAnswer generates an SDP answer (receiver side).
func (p *PeerConn) CreateAnswer(ctx context.Context) (string, error) {
	answer, err := p.pc.CreateAnswer(nil)
	if err != nil {
		return "", fmt.Errorf("create answer: %w", err)
	}

	if err := p.pc.SetLocalDescription(answer); err != nil {
		return "", fmt.Errorf("set local description: %w", err)
	}

	// Wait for ICE gathering to complete.
	gatherComplete := make(chan struct{})
	p.pc.OnICEGatheringStateChange(func(state webrtc.ICEGatheringState) {
		if state == webrtc.ICEGatheringStateComplete {
			close(gatherComplete)
		}
	})

	select {
	case <-gatherComplete:
	case <-ctx.Done():
		return "", ctx.Err()
	}

	return p.pc.LocalDescription().SDP, nil
}

// AddICECandidate adds a remote ICE candidate (can be called before or after SetRemoteDescription).
func (p *PeerConn) AddICECandidate(candidate string) error {
	p.mu.Lock()
	remoteSet := p.remoteSet
	p.mu.Unlock()

	if !remoteSet {
		p.mu.Lock()
		p.candidates = append(p.candidates, candidate)
		p.mu.Unlock()
		return nil
	}

	return p.addICECandidateInternal(candidate)
}

// OnICECandidate registers a callback for local ICE candidates.
func (p *PeerConn) OnICECandidate(cb func(candidate string)) {
	p.mu.Lock()
	p.onICE = cb
	p.mu.Unlock()
}

// OnMessage registers a callback for data channel messages.
func (p *PeerConn) OnMessage(cb func(data []byte)) {
	p.mu.Lock()
	p.onMsg = cb
	p.mu.Unlock()
}

// Send sends data over the data channel. Returns error if not connected.
// It waits for the data channel to be open (with a 30s timeout) before sending.
func (p *PeerConn) Send(data []byte) error {
	p.mu.Lock()
	dc := p.dc
	ready := p.dataChannelReady
	p.mu.Unlock()

	if dc == nil {
		return fmt.Errorf("not connected")
	}

	// Wait for data channel to be open, with a 30s timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	select {
	case <-ready:
	case <-ctx.Done():
		return fmt.Errorf("data channel did not open within 30s")
	}

	p.mu.Lock()
	dc = p.dc
	p.mu.Unlock()

	if dc == nil {
		return fmt.Errorf("not connected")
	}

	if err := dc.Send(data); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	return nil
}

// WaitConnected blocks until the ICE connection state is connected or failed.
func (p *PeerConn) WaitConnected(ctx context.Context) error {
	select {
	case <-p.iceConnected:
	case <-ctx.Done():
		return ctx.Err()
	}

	p.iceStateMu.Lock()
	failed := p.iceFailed
	p.iceStateMu.Unlock()

	if failed {
		return fmt.Errorf("ICE connection failed")
	}

	return nil
}

// Close closes the peer connection.
func (p *PeerConn) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.dc != nil {
		p.dc.Close()
	}

	return p.pc.Close()
}