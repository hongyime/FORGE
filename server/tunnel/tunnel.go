// Package tunnel implements the FORGE side of the operator tunnel: a
// JWT-authenticated WebSocket endpoint that multiplexes TCP and UDP streams to
// pre-authorized targets. Authentication is the only gate — there is no
// approval lookup before a dial. That is deliberate: the operator decided
// tunnels never require approval, so the only controls are authentication, the
// per-task stream cap and the activity record. Do not add an approval lookup,
// table or kind here. The package is inert unless FORGE_TUNNEL_ENABLED is set,
// and it reuses the existing HTTP server (no extra listen port).
package tunnel

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// Frame kinds carried on the multiplexed WebSocket.
const (
	KindOpen  = "open"
	KindData  = "data"
	KindClose = "close"
)

const writeTimeout = 10 * time.Second

// Frame is one protocol message. Task and Target are mandatory on open; Stream
// identifies the logical connection for every kind.
type Frame struct {
	Stream  uint32 `json:"stream"`
	Kind    string `json:"kind"`
	Task    int64  `json:"task,omitempty"`
	Target  string `json:"target,omitempty"`
	Payload []byte `json:"payload,omitempty"`
}

// Store is the persistence the tunnel needs. Implementations must not leak
// payloads or credentials through RecordActivity.
type Store interface {
	// TaskRunnable reports whether id exists and is not in a terminal state.
	TaskRunnable(id int64) (bool, error)
	// RecordActivity appends a tunnel audit row.
	RecordActivity(taskID int64, summary string) error
}

// Config bounds one tunnel endpoint. Zero values fall back to the defaults.
type Config struct {
	Enabled           bool
	MaxStreamsPerConn int
	MaxFrameBytes     int64
	StreamIdleTimeout time.Duration
	ConnIdleTimeout   time.Duration
	MaxConns          int
	MaxStreamsPerTask int
	DialTimeout       time.Duration
}

// DefaultConfig returns the production bounds.
func DefaultConfig() Config {
	return Config{
		MaxStreamsPerConn: 16,
		MaxFrameBytes:     64 << 10,
		StreamIdleTimeout: 5 * time.Minute,
		ConnIdleTimeout:   10 * time.Minute,
		MaxConns:          32,
		MaxStreamsPerTask: 4,
		DialTimeout:       15 * time.Second,
	}
}

// ConfigFromEnv reads the feature gate. Todo 32 formalises configuration; for
// now only FORGE_TUNNEL_ENABLED is consulted here.
func ConfigFromEnv() Config {
	cfg := DefaultConfig()
	switch strings.ToLower(strings.TrimSpace(os.Getenv("FORGE_TUNNEL_ENABLED"))) {
	case "1", "true", "yes", "on":
		cfg.Enabled = true
	}
	return cfg
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.MaxStreamsPerConn <= 0 {
		c.MaxStreamsPerConn = d.MaxStreamsPerConn
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = d.MaxFrameBytes
	}
	if c.StreamIdleTimeout <= 0 {
		c.StreamIdleTimeout = d.StreamIdleTimeout
	}
	if c.ConnIdleTimeout <= 0 {
		c.ConnIdleTimeout = d.ConnIdleTimeout
	}
	if c.MaxConns <= 0 {
		c.MaxConns = d.MaxConns
	}
	if c.MaxStreamsPerTask <= 0 {
		c.MaxStreamsPerTask = d.MaxStreamsPerTask
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = d.DialTimeout
	}
	return c
}

// Server serves GET /api/tunnel/ws. Mount it behind the existing auth middleware.
type Server struct {
	cfg   Config
	store Store
	up    websocket.Upgrader
	dial  func(ctx context.Context, network, address string) (net.Conn, error)

	mu       sync.Mutex
	active   int           // live WebSocket connections
	taskOpen map[int64]int // open streams per task, across connections
}

// New builds a tunnel server. A nil store rejects every open (task validation
// is impossible), which keeps the endpoint safe on misconfigured nodes.
func New(cfg Config, store Store) *Server {
	cfg = cfg.withDefaults()
	s := &Server{
		cfg:      cfg,
		store:    store,
		taskOpen: map[int64]int{},
		up: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			// Authentication is the Authorization: Bearer JWT, not the Origin
			// header, so cross-origin browsers get no additional authority.
			CheckOrigin: func(*http.Request) bool { return true },
		},
	}
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: cfg.DialTimeout}
		return d.DialContext(ctx, network, address)
	}
	return s
}

// ServeHTTP upgrades an authenticated request. Disabled deployments return 404
// and never attempt an upgrade.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Enabled {
		http.NotFound(w, r)
		return
	}
	if !s.acquire() {
		http.Error(w, "tunnel: too many connections", http.StatusServiceUnavailable)
		return
	}
	ws, err := s.up.Upgrade(w, r, nil)
	if err != nil {
		s.release()
		return
	}
	s.serve(ws, r)
}

func (s *Server) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.cfg.MaxConns {
		return false
	}
	s.active++
	return true
}

func (s *Server) release() {
	s.mu.Lock()
	if s.active > 0 {
		s.active--
	}
	s.mu.Unlock()
}

func (s *Server) reserveTask(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taskOpen[id] >= s.cfg.MaxStreamsPerTask {
		return false
	}
	s.taskOpen[id]++
	return true
}

func (s *Server) releaseTask(id int64) {
	s.mu.Lock()
	if n := s.taskOpen[id]; n > 1 {
		s.taskOpen[id] = n - 1
	} else {
		delete(s.taskOpen, id)
	}
	s.mu.Unlock()
}

func (s *Server) record(taskID int64, summary string) {
	if s.store == nil {
		return
	}
	if err := s.store.RecordActivity(taskID, summary); err != nil {
		log.Printf("[tunnel] activity: %v", err)
	}
}

func (s *Server) serve(ws *websocket.Conn, r *http.Request) {
	defer s.release()
	defer ws.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	c := &conn{
		srv:     s,
		ws:      ws,
		ctx:     ctx,
		streams: map[uint32]*stream{},
		pending: map[uint32]*pendingDial{},
	}
	ws.SetReadLimit(s.cfg.MaxFrameBytes)
	_ = ws.SetReadDeadline(time.Now().Add(s.cfg.ConnIdleTimeout))

	stop := make(chan struct{})
	go c.janitor(stop)
	defer close(stop)
	defer c.closeAll()

	for {
		var f Frame
		if err := ws.ReadJSON(&f); err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(s.cfg.ConnIdleTimeout))
		switch f.Kind {
		case KindOpen:
			c.open(f)
		case KindData:
			c.data(f)
		case KindClose:
			c.closeStream(f.Stream, false)
		default:
			c.send(Frame{Stream: f.Stream, Kind: KindClose, Payload: []byte("unknown frame kind")})
		}
	}
}

type conn struct {
	srv *Server
	ws  *websocket.Conn
	ctx context.Context

	wmu sync.Mutex
	mu  sync.Mutex

	streams map[uint32]*stream
	pending map[uint32]*pendingDial
	closed  bool
}

// pendingDial owns a task slot until the dial resolves or is cancelled. Data
// frames arriving while the dial is in flight are buffered so a client can
// pipeline open+data without losing the first bytes.
type pendingDial struct {
	task     int64
	cancel   context.CancelFunc
	buf      [][]byte
	bufBytes int64
}

type stream struct {
	id     uint32
	task   int64
	target string
	nc     net.Conn

	in   atomic.Int64 // bytes target -> client
	out  atomic.Int64 // bytes client -> target
	last atomic.Int64 // unix nano of last activity
}

func (c *conn) send(f Frame) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := c.ws.WriteJSON(f); err != nil {
		_ = c.ws.Close() // unblock the reader; serve() tears everything down
		return
	}
	// Any outbound frame proves the connection is alive, so server->client
	// traffic keeps long downloads inside the connection deadline too.
	_ = c.ws.SetReadDeadline(time.Now().Add(c.srv.cfg.ConnIdleTimeout))
}

func (c *conn) open(f Frame) {
	fail := func(msg string) {
		c.send(Frame{Stream: f.Stream, Kind: KindClose, Payload: []byte(msg)})
	}
	if f.Task <= 0 {
		fail("task is required on open")
		return
	}
	network, addr, err := parseTarget(f.Target)
	if err != nil {
		fail(err.Error())
		return
	}
	// Task validation comes before any cap or dial.
	if c.srv.store == nil {
		fail("task store unavailable")
		return
	}
	ok, err := c.srv.store.TaskRunnable(f.Task)
	if err != nil {
		fail("task lookup failed")
		return
	}
	if !ok {
		fail("unknown or terminal task")
		return
	}
	c.mu.Lock()
	if _, dup := c.streams[f.Stream]; dup {
		c.mu.Unlock()
		fail("stream already open")
		return
	}
	if _, dup := c.pending[f.Stream]; dup {
		c.mu.Unlock()
		fail("stream already open")
		return
	}
	if len(c.streams)+len(c.pending) >= c.srv.cfg.MaxStreamsPerConn {
		c.mu.Unlock()
		fail("connection stream limit reached")
		return
	}
	c.mu.Unlock()
	if !c.srv.reserveTask(f.Task) {
		fail("task stream limit reached")
		return
	}
	dctx, dcancel := context.WithTimeout(c.ctx, c.srv.cfg.DialTimeout)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		dcancel()
		c.srv.releaseTask(f.Task)
		return
	}
	c.pending[f.Stream] = &pendingDial{task: f.Task, cancel: dcancel}
	c.mu.Unlock()
	// Dial asynchronously so a disconnect can cancel it and the reader stays
	// responsive to close frames while a target is slow to answer.
	go c.finishOpen(f, network, addr, dctx, dcancel)
}

func (c *conn) finishOpen(f Frame, network, addr string, dctx context.Context, dcancel context.CancelFunc) {
	defer dcancel()
	nc, err := c.srv.dial(dctx, network, addr)
	if err != nil {
		if task, ok := c.removePending(f.Stream); ok {
			c.srv.releaseTask(task)
		}
		c.send(Frame{Stream: f.Stream, Kind: KindClose, Payload: []byte("dial failed")})
		return
	}
	st := &stream{id: f.Stream, task: f.Task, target: f.Target, nc: nc}
	st.last.Store(time.Now().UnixNano())
	c.mu.Lock()
	p, stillPending := c.pending[f.Stream]
	if !stillPending || c.closed {
		c.mu.Unlock()
		_ = nc.Close()
		if stillPending { // closeAll cancelled the dial but left ownership here
			c.srv.releaseTask(f.Task)
		}
		return
	}
	delete(c.pending, f.Stream)
	c.streams[f.Stream] = st
	// Flush pipelined bytes before releasing the lock: data() cannot reorder a
	// later frame ahead of these.
	for _, b := range p.buf {
		if _, err := nc.Write(b); err != nil {
			break
		}
		st.out.Add(int64(len(b)))
	}
	c.mu.Unlock()
	c.srv.record(f.Task, fmt.Sprintf("tunnel open task=%d target=%s", f.Task, f.Target))
	go c.pump(st)
}

// removePending deletes a dial in flight. It returns false when the entry was
// already removed (connection teardown or a client close), so the task slot is
// released exactly once.
func (c *conn) removePending(id uint32) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.pending[id]
	if !ok {
		return 0, false
	}
	delete(c.pending, id)
	p.cancel()
	return p.task, true
}

func (c *conn) data(f Frame) {
	if len(f.Payload) == 0 {
		return
	}
	c.mu.Lock()
	st := c.streams[f.Stream]
	if st == nil {
		if p := c.pending[f.Stream]; p != nil && p.bufBytes+int64(len(f.Payload)) <= c.srv.cfg.MaxFrameBytes {
			p.buf = append(p.buf, f.Payload)
			p.bufBytes += int64(len(f.Payload))
		}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	if _, err := st.nc.Write(f.Payload); err != nil {
		c.closeStream(f.Stream, true)
		return
	}
	st.out.Add(int64(len(f.Payload)))
	st.last.Store(time.Now().UnixNano())
}

func (c *conn) pump(st *stream) {
	buf := make([]byte, 32<<10)
	for {
		n, err := st.nc.Read(buf)
		if n > 0 {
			st.in.Add(int64(n))
			st.last.Store(time.Now().UnixNano())
			c.send(Frame{Stream: st.id, Kind: KindData, Payload: buf[:n]})
		}
		if err != nil {
			c.closeStream(st.id, true)
			return
		}
	}
}

// closeStream removes a stream and records its close once. notify tells the
// client the stream ended (target EOF, idle timeout); client-initiated closes
// do not echo a frame back.
func (c *conn) closeStream(id uint32, notify bool) {
	c.mu.Lock()
	st := c.streams[id]
	var cancelled *pendingDial
	if st != nil {
		delete(c.streams, id)
	} else if p, ok := c.pending[id]; ok {
		delete(c.pending, id)
		cancelled = p
	}
	c.mu.Unlock()
	if st == nil {
		if cancelled != nil {
			cancelled.cancel()
			c.srv.releaseTask(cancelled.task)
			if notify {
				c.send(Frame{Stream: id, Kind: KindClose, Payload: []byte("cancelled")})
			}
		}
		return
	}
	_ = st.nc.Close()
	c.srv.releaseTask(st.task)
	c.srv.record(st.task, fmt.Sprintf("tunnel close task=%d target=%s bytes_in=%d bytes_out=%d",
		st.task, st.target, st.in.Load(), st.out.Load()))
	if notify {
		c.send(Frame{Stream: id, Kind: KindClose, Payload: []byte("closed")})
	}
}

func (c *conn) closeAll() {
	c.mu.Lock()
	c.closed = true
	ids := make([]uint32, 0, len(c.streams))
	for id := range c.streams {
		ids = append(ids, id)
	}
	cancels := make([]context.CancelFunc, 0, len(c.pending))
	for _, p := range c.pending {
		cancels = append(cancels, p.cancel)
	}
	c.mu.Unlock()
	for _, cancel := range cancels {
		cancel() // finishOpen observes the canceled ctx and releases the slot
	}
	for _, id := range ids {
		c.closeStream(id, false)
	}
}

func (c *conn) janitor(stop <-chan struct{}) {
	interval := c.srv.cfg.StreamIdleTimeout / 4
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-c.ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-c.srv.cfg.StreamIdleTimeout).UnixNano()
			c.mu.Lock()
			var ids []uint32
			for id, st := range c.streams {
				if st.last.Load() < cutoff {
					ids = append(ids, id)
				}
			}
			c.mu.Unlock()
			for _, id := range ids {
				c.closeStream(id, true)
			}
		}
	}
}

// parseTarget accepts exactly tcp:host:port or udp:host:port so the audit
// summary can never carry arbitrary credentials or payload-derived text.
func parseTarget(target string) (network, addr string, err error) {
	scheme, rest, ok := strings.Cut(target, ":")
	if !ok {
		return "", "", fmt.Errorf("target must be tcp:host:port or udp:host:port")
	}
	switch scheme {
	case "tcp":
		network = "tcp"
	case "udp":
		network = "udp"
	default:
		return "", "", fmt.Errorf("unsupported target scheme %q", scheme)
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return "", "", fmt.Errorf("invalid target address")
	}
	return network, rest, nil
}
