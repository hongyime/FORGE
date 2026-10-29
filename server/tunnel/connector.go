package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// This file is the client half of the tunnel protocol declared in tunnel.go. A
// Connector dials the operator's authenticated WebSocket and multiplexes streams
// over it; the server owns task validation and the target-side dial. The client
// only authenticates and forwards bytes, so a relay never needs a shell or an
// external binary.

const (
	// clientMaxPayload keeps one JSON frame under the server's 64 KiB read limit
	// after base64 encoding (32 KiB payload -> ~44 KiB message).
	clientMaxPayload = 32 << 10
	clientWriteLimit = 10 * time.Second
	clientBufFrames  = 16
)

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
// same way the server reads FORGE_TUNNEL_ENABLED. Todo 32 formalises the wider
// config surface; this keeps the tool self-contained until then.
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

// Dial opens the WebSocket and starts the frame reader. The returned Client owns
// the connection; Close it to tear every stream down.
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
	dialer := websocket.Dialer{HandshakeTimeout: timeout}
	ws, resp, err := dialer.DialContext(ctx, c.cfg.URL, header)
	if err != nil {
		if resp != nil {
			// Report the status only: the request URL/headers must not leak.
			return nil, fmt.Errorf("tunnel: connect failed: %s", resp.Status)
		}
		return nil, fmt.Errorf("tunnel: connect failed: %w", err)
	}
	cl := &Client{
		ws:      ws,
		streams: map[uint32]*Stream{},
		done:    make(chan struct{}),
	}
	go cl.readLoop()
	return cl, nil
}

// Client is one multiplexed tunnel connection.
type Client struct {
	ws *websocket.Conn

	wmu sync.Mutex // serialises writes to the WebSocket
	mu  sync.Mutex // guards streams/closed/err

	streams map[uint32]*Stream
	next    atomic.Uint32
	closed  bool
	err     error

	done      chan struct{}
	closeOnce sync.Once
}

// Open starts a stream to network:addr on the server and returns it ready for
// reads and writes. The server dials asynchronously, so an unreachable target
// surfaces as the stream ending with an error rather than an Open error.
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
	id := c.next.Add(1)
	st := &Stream{
		client: c,
		id:     id,
		in:     make(chan []byte, clientBufFrames),
		done:   make(chan struct{}),
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, c.closedErr()
	}
	c.streams[id] = st
	c.mu.Unlock()

	if err := c.write(Frame{Stream: id, Kind: KindOpen, Task: taskID, Target: network + ":" + addr}); err != nil {
		c.drop(id)
		return nil, err
	}
	return st, nil
}

// Close tears the connection and every stream down. Safe to call repeatedly.
func (c *Client) Close() error {
	c.shutdown(errors.New("tunnel: client closed"))
	return nil
}

func (c *Client) write(f Frame) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(clientWriteLimit))
	if err := c.ws.WriteJSON(f); err != nil {
		_ = c.ws.Close() // unblock readLoop; it owns the full teardown
		return fmt.Errorf("tunnel: write: %w", err)
	}
	return nil
}

func (c *Client) readLoop() {
	for {
		var f Frame
		if err := c.ws.ReadJSON(&f); err != nil {
			c.shutdown(err)
			return
		}
		switch f.Kind {
		case KindData:
			if len(f.Payload) == 0 {
				continue
			}
			if st := c.stream(f.Stream); st != nil {
				st.deliver(f.Payload)
			}
		case KindClose:
			if st := c.take(f.Stream); st != nil {
				st.remoteClose(f.Payload)
			}
		}
	}
}

func (c *Client) stream(id uint32) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

// take removes and returns a stream so a close frame is applied once.
func (c *Client) take(id uint32) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.streams[id]
	delete(c.streams, id)
	return st
}

func (c *Client) drop(id uint32) {
	c.mu.Lock()
	delete(c.streams, id)
	c.mu.Unlock()
}

func (c *Client) closedErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return errors.New("tunnel: connection closed")
}

func (c *Client) shutdown(cause error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.err == nil {
			c.err = cause
		}
		streams := make([]*Stream, 0, len(c.streams))
		for id, st := range c.streams {
			streams = append(streams, st)
			delete(c.streams, id)
		}
		c.mu.Unlock()
		close(c.done)
		for _, st := range streams {
			st.remoteClose([]byte(cause.Error()))
		}
	})
	_ = c.ws.Close()
}

// Stream is one logical connection over the tunnel. Reads return inbound bytes;
// Close sends the protocol close frame and ends the stream. It satisfies
// io.ReadWriteCloser so a relay can io.Copy to and from it.
type Stream struct {
	client *Client
	id     uint32

	in   chan []byte
	cur  []byte
	done chan struct{}

	once sync.Once
	err  error
}

// Read returns the next inbound bytes. It reports the server's close reason (or
// io.EOF for a clean close) after buffered data is drained.
func (s *Stream) Read(p []byte) (int, error) {
	for len(s.cur) == 0 {
		select {
		case b := <-s.in:
			s.cur = b
		case <-s.done:
			select {
			case b := <-s.in:
				s.cur = b
				continue
			default:
			}
			if s.err != nil {
				return 0, s.err
			}
			return 0, io.EOF
		}
	}
	n := copy(p, s.cur)
	s.cur = s.cur[n:]
	return n, nil
}

// Write forwards bytes in frame-sized chunks. A short write is reported only
// when the stream or connection has already failed.
func (s *Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		select {
		case <-s.done:
			if s.err != nil {
				return total, s.err
			}
			return total, io.EOF
		default:
		}
		n := len(p)
		if n > clientMaxPayload {
			n = clientMaxPayload
		}
		if err := s.client.write(Frame{Stream: s.id, Kind: KindData, Payload: p[:n]}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close ends the stream and tells the server to close the target connection.
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.err = io.EOF
		close(s.done)
		_ = s.client.write(Frame{Stream: s.id, Kind: KindClose})
		s.client.drop(s.id)
	})
	return nil
}

func (s *Stream) deliver(p []byte) {
	b := append([]byte(nil), p...)
	select {
	case s.in <- b:
	case <-s.done:
	default:
		// A stalled local reader must not grow memory without bound or block the
		// single WebSocket reader: drop the stream and let the relay close it.
		s.client.drop(s.id)
		s.remoteClose([]byte("local reader stalled"))
		_ = s.client.write(Frame{Stream: s.id, Kind: KindClose})
	}
}

// remoteClose ends the stream from the reader side without echoing a close
// frame. The caller has already removed it from the client map (or is shutdown).
func (s *Stream) remoteClose(reason []byte) {
	s.once.Do(func() {
		if len(reason) > 0 {
			s.err = fmt.Errorf("tunnel: stream closed: %s", reason)
		} else {
			s.err = io.EOF
		}
		close(s.done)
	})
}
