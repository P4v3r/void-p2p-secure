package transport

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/nao1215/tornago"
)

// TorConfig configures the Tor hidden service transport.
type TorConfig struct {
	SocksPort      int    // Tor SOCKS5 port (default 9050)
	ControlPort    int    // Tor control port (default 9051)
	DataDir        string // Tor data directory (optional)
	StartupTimeout time.Duration
}

// TorTransport implements P2P communication over Tor hidden services.
type TorTransport struct {
	mu          sync.Mutex
	cfg         TorConfig
	torProcess  *tornago.TorProcess
	client      *tornago.Client
	control     *tornago.ControlClient
	listener    *tornago.TorListener
	hiddenSvc   tornago.HiddenService
	onionAddr   string
	onMsg       func([]byte)
	onConn      func(net.Conn)
	ctx         context.Context
	cancel      context.CancelFunc
}

// NewTorTransport creates a new Tor-based transport.
// It launches an ephemeral Tor daemon and creates a hidden service.
func NewTorTransport(cfg TorConfig) (*TorTransport, error) {
	ctx, cancel := context.WithCancel(context.Background())

	startupTimeout := cfg.StartupTimeout
	if startupTimeout == 0 {
		startupTimeout = 120 * time.Second
	}

	// Launch Tor daemon
	launchCfg, err := tornago.NewTorLaunchConfig(
		tornago.WithTorSocksAddr(":0"),   // Random port
		tornago.WithTorControlAddr(":0"),  // Random port
		tornago.WithTorStartupTimeout(startupTimeout),
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tor launch config: %w", err)
	}

	torProcess, err := tornago.StartTorDaemon(launchCfg)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("start tor daemon: %w", err)
	}

	// Get control authentication
	controlAuth, _, err := tornago.ControlAuthFromTor(torProcess.ControlAddr(), 30*time.Second)
	if err != nil {
		torProcess.Stop()
		cancel()
		return nil, fmt.Errorf("control auth: %w", err)
	}

	// Create client with control access for hidden services
	clientCfg, err := tornago.NewClientConfig(
		tornago.WithClientSocksAddr(torProcess.SocksAddr()),
		tornago.WithClientControlAddr(torProcess.ControlAddr()),
		tornago.WithClientControlCookieBytes(controlAuth.CookieBytes()),
		tornago.WithClientDialTimeout(60*time.Second),
		tornago.WithClientRequestTimeout(120*time.Second),
	)
	if err != nil {
		torProcess.Stop()
		cancel()
		return nil, fmt.Errorf("client config: %w", err)
	}

	client, err := tornago.NewClient(clientCfg)
	if err != nil {
		torProcess.Stop()
		cancel()
		return nil, fmt.Errorf("new client: %w", err)
	}

	t := &TorTransport{
		cfg:        cfg,
		torProcess: torProcess,
		client:     client,
		ctx:        ctx,
		cancel:     cancel,
	}

	return t, nil
}

// Listen creates a hidden service listener.
// The virtualPort is the port advertised on the .onion address (typically 80).
// The localPort is the actual port the listener binds to (0 for random).
func (t *TorTransport) Listen(virtualPort, localPort int) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.listener != nil {
		return fmt.Errorf("already listening")
	}

	// Create the hidden service and listener
	listener, err := t.client.Listen(t.ctx, virtualPort, localPort)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	t.listener = listener
	t.hiddenSvc = listener.HiddenService()
	t.onionAddr = listener.OnionAddress()

	return nil
}

// OnionAddress returns the .onion address.
func (t *TorTransport) OnionAddress() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.onionAddr
}

// Accept waits for and returns the next connection to the listener.
func (t *TorTransport) Accept() (net.Conn, error) {
	t.mu.Lock()
	listener := t.listener
	t.mu.Unlock()

	if listener == nil {
		return nil, fmt.Errorf("not listening")
	}

	return listener.Accept()
}

// Dial connects to a .onion address.
// The address should be in the format "host:port" (e.g., "abc123.onion:80").
func (t *TorTransport) Dial(address string) (net.Conn, error) {
	t.mu.Lock()
	client := t.client
	t.mu.Unlock()

	if client == nil {
		return nil, fmt.Errorf("transport not initialized")
	}

	conn, err := client.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}

	return conn, nil
}

// OnMessage registers a callback for incoming messages.
func (t *TorTransport) OnMessage(cb func([]byte)) {
	t.mu.Lock()
	t.onMsg = cb
	t.mu.Unlock()
}

// OnConnection registers a callback for incoming connections.
func (t *TorTransport) OnConnection(cb func(net.Conn)) {
	t.mu.Lock()
	t.onConn = cb
	t.mu.Unlock()
}

// SocksAddr returns the SOCKS5 proxy address for routing traffic through Tor.
func (t *TorTransport) SocksAddr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.torProcess == nil {
		return ""
	}
	return t.torProcess.SocksAddr()
}

// Close stops the Tor process and cleans up resources.
func (t *TorTransport) Close() error {
	t.cancel()

	t.mu.Lock()
	defer t.mu.Unlock()

	var errs []error

	if t.listener != nil {
		if err := t.listener.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close listener: %w", err))
		}
	}

	if t.hiddenSvc != nil {
		if err := t.hiddenSvc.Remove(context.Background()); err != nil {
			errs = append(errs, fmt.Errorf("remove hidden service: %w", err))
		}
	}

	if t.torProcess != nil {
		t.torProcess.Stop()
	}

	if len(errs) > 0 {
		return fmt.Errorf("close errors: %v", errs)
	}

	return nil
}

// WaitForOnionAddress waits until the .onion address is available.
func (t *TorTransport) WaitForOnionAddress(ctx context.Context) (string, error) {
	for {
		t.mu.Lock()
		addr := t.onionAddr
		t.mu.Unlock()

		if addr != "" {
			return addr, nil
		}

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
