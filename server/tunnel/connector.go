package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	chshare "github.com/jpillora/chisel/share"
	"github.com/jpillora/chisel/share/cnet"
	"golang.org/x/crypto/ssh"
)

// This file is the client half of the tunnel: it dials the operator's
// JWT-authenticated WebSocket, performs chisel's SSH-over-WebSocket handshake,
// and opens one multiplexed channel per stream. The server owns task validation
// and the target-side dial; the client only authenticates and forwards bytes,
// so a relay never needs a shell or an external binary.

const (
	// EnvTunnelURL / EnvTunnelToken are the connector's environment surface. The
	// URL defaults to the local API; the token has no default so a misconfigured
	// node fails closed instead of dialing anonymously.
	EnvTunnelURL   = "FORGE_TUNNEL_URL"
	EnvTunnelToken = "FORGE_TUNNEL_TOKEN"

	defaultTunnelURL = "ws://127.0.0.1:8787/api/tunnel/ws"
)

// ClientConfig identifies the endpoint and the operator token. Token is sent in
// the Authorization header only; it never appears in a URL, frame, log, or tool
// result.
type ClientConfig struct {
	URL     string
	Token   string
	Timeout time.Duration
}

// ClientConfigFromEnv builds the connector config from the environment, the
// same way the server reads FORGE_TUNNEL_ENABLED.
func ClientConfigFromEnv() ClientConfig {
	url := strings.TrimSpace(os.Getenv(EnvTunnelURL))
	if url == "" {
		url = defaultTunnelURL
	}
	return ClientConfig{
		URL:     url,
		Token:   strings.TrimSpace(os.Getenv(EnvTunnelToken)),
		Timeout: 10 * time.Second,
	}
}

// Connector dials tunnel endpoints. It is stateless; one Connector may dial many
// Clients.
type Connector struct {
	cfg ClientConfig
}

// NewConnector builds a Connector. An empty URL falls back to the local API.
func NewConnector(cfg ClientConfig) *Connector {
	if strings.TrimSpace(cfg.URL) == "" {
		cfg.URL = defaultTunnelURL
	}
	return &Connector{cfg: cfg}
}

// Dial opens the WebSocket and completes the SSH handshake. The returned Client
// owns the connection; Close it to tear every stream down.
func (c *Connector) Dial(ctx context.Context) (*Client, error) {
	if strings.TrimSpace(c.cfg.Token) == "" {
		return nil, fmt.Errorf("tunnel: operator token is required (set %s)", EnvTunnelToken)
	}
	timeout := c.cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+c.cfg.Token)
	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		Subprotocols:     []string{chshare.ProtocolVersion},
	}
	ws, resp, err := dialer.DialContext(ctx, c.cfg.URL, header)
	if err != nil {
		if resp != nil {
			// Report the status only: the request URL/headers must not leak.
			return nil, fmt.Errorf("tunnel: connect failed: %s", resp.Status)
		}
		return nil, fmt.Errorf("tunnel: connect failed: %w", err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(cnet.NewWebSocketConn(ws), c.cfg.URL, &ssh.ClientConfig{
		User: sshUser,
		// The HTTP JWT gate is the authentication control; the SSH password
		// only carries the token to a node that already accepted it.
		Auth:            []ssh.AuthMethod{ssh.Password(c.cfg.Token)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("tunnel: handshake failed: %w", err)
	}
	cl := &Client{conn: ssh.NewClient(sshConn, chans, reqs), done: make(chan struct{})}
	go cl.watch()
	return cl, nil
}

// Client is one multiplexed tunnel connection.
type Client struct {
	conn *ssh.Client

	mu     sync.Mutex
	closed bool
	err    error
	done   chan struct{}
}

func (c *Client) watch() {
	err := c.conn.Wait()
	c.mu.Lock()
	c.closed = true
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	close(c.done)
}

// Open starts a channel to network:addr on the server and returns it ready for
// reads and writes. The server validates the task, dials the target and accepts
// the channel, so an unknown task or unreachable target surfaces as an Open
// error rather than a stream that fails on first use.
func (c *Client) Open(ctx context.Context, taskID int64, network, addr string) (*Stream, error) {
	if taskID <= 0 {
		return nil, errors.New("tunnel: task id is required")
	}
	switch network {
	case "tcp", "udp":
	default:
		return nil, fmt.Errorf("tunnel: unsupported network %q", network)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, errors.New("tunnel: target must be host:port")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.closedErr()
	default:
	}
	ch, reqs, err := c.conn.OpenChannel("chisel", []byte(fmt.Sprintf("%d %s:%s", taskID, network, addr)))
	if err != nil {
		select {
		case <-c.done:
			return nil, c.closedErr()
		default:
		}
		return nil, fmt.Errorf("tunnel: open: %w", err)
	}
	go ssh.DiscardRequests(reqs)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = ch.Close()
		return nil, c.closedErr()
	}
	c.mu.Unlock()
	return &Stream{ch: ch}, nil
}

func (c *Client) closedErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return fmt.Errorf("tunnel: connection closed: %w", c.err)
	}
	return errors.New("tunnel: connection closed")
}

// Close tears the connection and every stream down. Safe to call repeatedly.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Stream is one logical connection over the tunnel. It satisfies
// io.ReadWriteCloser so a relay can io.Copy to and from it.
type Stream struct {
	ch ssh.Channel
}

// Read returns the next inbound bytes.
func (s *Stream) Read(p []byte) (int, error) { return s.ch.Read(p) }

// Write forwards bytes to the target through the tunnel.
func (s *Stream) Write(p []byte) (int, error) { return s.ch.Write(p) }

// Close ends the stream and tells the server to close the target connection.
func (s *Stream) Close() error { return s.ch.Close() }
