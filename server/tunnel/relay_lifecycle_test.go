package tunnel

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type failingListener struct{ closed atomic.Bool }

func (l *failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }
func (l *failingListener) Close() error              { l.closed.Store(true); return nil }
func (l *failingListener) Addr() net.Addr            { return &net.TCPAddr{} }

type failingPacketConn struct{ closed atomic.Bool }

func (p *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, &net.UDPAddr{}, errors.New("read failed")
}
func (p *failingPacketConn) WriteTo([]byte, net.Addr) (int, error) { return 0, nil }
func (p *failingPacketConn) Close() error                          { p.closed.Store(true); return nil }
func (p *failingPacketConn) LocalAddr() net.Addr                   { return &net.UDPAddr{} }
func (p *failingPacketConn) SetDeadline(time.Time) error           { return nil }
func (p *failingPacketConn) SetReadDeadline(time.Time) error       { return nil }
func (p *failingPacketConn) SetWriteDeadline(time.Time) error      { return nil }

func TestRelayClosesListenersAfterNetworkErrors(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		ln := &failingListener{}
		r := &Relay{cfg: RelayConfig{}.withDefaults(), ln: ln}
		if err := r.serveTCP(context.Background()); err == nil {
			t.Fatal("serveTCP returned nil after accept failure")
		}
		if !ln.closed.Load() {
			t.Fatal("TCP listener was not closed after accept failure")
		}
	})
	t.Run("udp", func(t *testing.T) {
		pc := &failingPacketConn{}
		r := &Relay{cfg: RelayConfig{IdleTimeout: time.Second}.withDefaults(), pc: pc}
		if err := r.serveUDP(context.Background()); err == nil {
			t.Fatal("serveUDP returned nil after read failure")
		}
		if !pc.closed.Load() {
			t.Fatal("UDP socket was not closed after read failure")
		}
	})
}
