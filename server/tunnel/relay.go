package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// This file is the in-process relay: it binds a local listener and bridges each
// local connection (or UDP source) to a named remote stream on the tunnel. It
// replaces the recipe's netcat pipeline with a managed, bounded, cancellable
// implementation. Teardown is driven by ctx: the listener, every stream, and
// every local connection are closed before Run returns.

// RelayConfig describes one relay. Network selects both the local listener and
// the remote stream protocol (tcp or udp); Target is the remote host:port.
type RelayConfig struct {
	Network     string
	Listen      string
	Target      string
	TaskID      int64
	MaxSessions int
	IdleTimeout time.Duration
}

func (c RelayConfig) withDefaults() RelayConfig {
	if c.Network == "" {
		c.Network = "tcp"
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 1
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = time.Minute
	}
	return c
}

// RelayStats is the bounded summary returned when a relay stops. Counters are
// byte totals, never payloads.
type RelayStats struct {
	Network    string `json:"network"`
	Local      string `json:"local"`
	Target     string `json:"target"`
	Sessions   int    `json:"sessions"`
	BytesUp    int64  `json:"bytes_up"`
	BytesDown  int64  `json:"bytes_down"`
	DurationMS int64  `json:"duration_ms"`
}

// Relay binds one local listener and serves it until ctx is cancelled (or, for
// TCP, until MaxSessions have been accepted and completed).
type Relay struct {
	client *Client
	cfg    RelayConfig

	mu   sync.Mutex
	ln   net.Listener
	pc   net.PacketConn
	addr string

	wg       sync.WaitGroup
	sessions atomic.Int64
	up       atomic.Int64
	down     atomic.Int64
}

// NewRelay builds a relay over an established tunnel client.
func NewRelay(client *Client, cfg RelayConfig) *Relay {
	return &Relay{client: client, cfg: cfg.withDefaults()}
}

// Listen binds the local socket and returns its address. Run calls it too, so a
// caller that needs the port (::0) may pre-bind without racing the accept loop.
func (r *Relay) Listen() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.addr != "" {
		return r.addr, nil
	}
	if r.cfg.TaskID <= 0 {
		return "", errors.New("tunnel relay: task id is required")
	}
	if _, _, err := net.SplitHostPort(r.cfg.Target); err != nil {
		return "", errors.New("tunnel relay: target must be host:port")
	}
	listen := r.cfg.Listen
	if strings.TrimSpace(listen) == "" {
		return "", errors.New("tunnel relay: local listen address is required")
	}
	switch r.cfg.Network {
	case "tcp":
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			return "", fmt.Errorf("tunnel relay: listen %s: %w", r.cfg.Network, err)
		}
		r.ln = ln
		r.addr = ln.Addr().String()
	case "udp":
		pc, err := net.ListenPacket("udp", listen)
		if err != nil {
			return "", fmt.Errorf("tunnel relay: listen %s: %w", r.cfg.Network, err)
		}
		r.pc = pc
		r.addr = pc.LocalAddr().String()
	default:
		return "", fmt.Errorf("tunnel relay: unsupported network %q", r.cfg.Network)
	}
	return r.addr, nil
}

// Addr returns the bound local address after Listen.
func (r *Relay) Addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addr
}

// Run serves until ctx ends, the session limit is reached, or the listener
// fails. Normal cancellation is not an error; the stats are still returned.
func (r *Relay) Run(ctx context.Context) (RelayStats, error) {
	start := time.Now()
	if _, err := r.Listen(); err != nil {
		return RelayStats{}, err
	}
	var err error
	if r.cfg.Network == "tcp" {
		err = r.serveTCP(ctx)
	} else {
		err = r.serveUDP(ctx)
	}
	// A cancelled context closes the listener; handlers observe it and unwind.
	if err == nil {
		err = ctx.Err()
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			err = nil
		}
	}
	r.wg.Wait()
	return RelayStats{
		Network:    r.cfg.Network,
		Local:      r.Addr(),
		Target:     r.cfg.Target,
		Sessions:   int(r.sessions.Load()),
		BytesUp:    r.up.Load(),
		BytesDown:  r.down.Load(),
		DurationMS: time.Since(start).Milliseconds(),
	}, err
}

func (r *Relay) serveTCP(ctx context.Context) error {
	ln := r.ln
	defer ln.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stop:
		}
	}()

	accepted := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		accepted++
		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			r.serveTCPConn(ctx, c)
		}(conn)
		if accepted >= r.cfg.MaxSessions {
			_ = ln.Close()
			return nil
		}
	}
}

func (r *Relay) serveTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	if ctx.Err() != nil {
		return
	}
	st, err := r.client.Open(ctx, r.cfg.TaskID, "tcp", r.cfg.Target)
	if err != nil {
		return
	}
	defer st.Close()
	r.sessions.Add(1)

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = conn.Close()
			_ = st.Close()
		})
	}
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-finished:
		}
	}()

	var inner sync.WaitGroup
	inner.Add(2)
	go func() {
		defer inner.Done()
		n, _ := io.Copy(st, conn)
		r.up.Add(n)
		closeBoth()
	}()
	go func() {
		defer inner.Done()
		n, _ := io.Copy(conn, st)
		r.down.Add(n)
		closeBoth()
	}()
	inner.Wait()
	close(finished)
}

type udpSession struct {
	stream *Stream
	addr   net.Addr
	last   atomic.Int64
}

func (r *Relay) serveUDP(ctx context.Context) error {
	pc := r.pc
	defer pc.Close()
	var mu sync.Mutex
	sessions := map[string]*udpSession{}
	remove := func(key string, s *udpSession) {
		mu.Lock()
		if sessions[key] == s {
			delete(sessions, key)
		}
		mu.Unlock()
		_ = s.stream.Close()
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-stop:
		}
	}()

	// Drop sessions that have seen no datagram for IdleTimeout, so a silent UDP
	// client does not pin a tunnel stream open forever.
	go func() {
		interval := r.cfg.IdleTimeout / 4
		if interval < 100*time.Millisecond {
			interval = 100 * time.Millisecond
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				cutoff := time.Now().Add(-r.cfg.IdleTimeout).UnixNano()
				mu.Lock()
				var stale []string
				var owned []*udpSession
				for k, s := range sessions {
					if s.last.Load() < cutoff {
						stale = append(stale, k)
						owned = append(owned, s)
					}
				}
				mu.Unlock()
				for i, k := range stale {
					remove(k, owned[i])
				}
			}
		}
	}()

	defer func() {
		mu.Lock()
		open := make([]*udpSession, 0, len(sessions))
		for k, s := range sessions {
			open = append(open, s)
			delete(sessions, k)
		}
		mu.Unlock()
		for _, s := range open {
			_ = s.stream.Close()
		}
	}()

	buf := make([]byte, 64<<10)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if n == 0 {
			continue
		}
		key := addr.String()
		mu.Lock()
		s := sessions[key]
		if s == nil {
			if len(sessions) >= r.cfg.MaxSessions {
				mu.Unlock()
				continue
			}
			st, oerr := r.client.Open(ctx, r.cfg.TaskID, "udp", r.cfg.Target)
			if oerr != nil {
				mu.Unlock()
				continue
			}
			s = &udpSession{stream: st, addr: addr}
			s.last.Store(time.Now().UnixNano())
			sessions[key] = s
			r.sessions.Add(1)
			r.wg.Add(1)
			go func(s *udpSession, key string) {
				defer r.wg.Done()
				r.pumpUDP(pc, s)
				remove(key, s)
			}(s, key)
		}
		s.last.Store(time.Now().UnixNano())
		st := s.stream
		mu.Unlock()

		if _, werr := st.Write(buf[:n]); werr != nil {
			remove(key, s)
			continue
		}
		r.up.Add(int64(n))
	}
}

func (r *Relay) pumpUDP(pc net.PacketConn, s *udpSession) {
	buf := make([]byte, 64<<10)
	for {
		n, err := s.stream.Read(buf)
		if n > 0 {
			if _, werr := pc.WriteTo(buf[:n], s.addr); werr != nil {
				return
			}
			r.down.Add(int64(n))
		}
		if err != nil {
			return
		}
	}
}
