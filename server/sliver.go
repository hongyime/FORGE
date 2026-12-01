// Package server provides Sliver C2 integration via gRPC.
//
// Sliver is an open-source C2 framework (GPL-3.0). FORGE connects as a gRPC
// client to an operator-managed Sliver server. FORGE does not redistribute
// Sliver binaries or server components.
//
// Configuration:
//   - FORGE_SLIVER_SERVER: gRPC address (e.g., "localhost:31337")
//   - FORGE_SLIVER_CERT: Path to client certificate (mTLS)
//   - FORGE_SLIVER_KEY: Path to client private key
//   - FORGE_SLIVER_CA: Path to CA certificate
//
// The operator is responsible for:
//   - Running the Sliver server
//   - Generating and managing certificates
//   - Configuring implants and listeners
//   - Ensuring license compliance (GPL-3.0)
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// SliverConfig holds the connection parameters for a Sliver server.
type SliverConfig struct {
	Server string // gRPC address (host:port)
	Cert   string // Path to client certificate
	Key    string // Path to client private key
	CA     string // Path to CA certificate
}

// SliverClient manages the gRPC connection to a Sliver server.
type SliverClient struct {
	mu       sync.RWMutex
	conn     *grpc.ClientConn
	config   SliverConfig
	ready    bool
	lastErr  error
	lastPing time.Time
}

// NewSliverClient creates a client from environment configuration.
func NewSliverClient() *SliverClient {
	return &SliverClient{
		config: SliverConfig{
			Server: os.Getenv("FORGE_SLIVER_SERVER"),
			Cert:   os.Getenv("FORGE_SLIVER_CERT"),
			Key:    os.Getenv("FORGE_SLIVER_KEY"),
			CA:     os.Getenv("FORGE_SLIVER_CA"),
		},
	}
}

// Connect establishes the gRPC connection with mTLS.
func (c *SliverClient) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.config.Server == "" {
		return fmt.Errorf("FORGE_SLIVER_SERVER not configured")
	}

	// Load client certificate.
	cert, err := tls.LoadX509KeyPair(c.config.Cert, c.config.Key)
	if err != nil {
		return fmt.Errorf("load client cert: %w", err)
	}

	// Load CA certificate.
	caData, err := os.ReadFile(c.config.CA)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caData) {
		return fmt.Errorf("parse CA cert: invalid PEM")
	}

	// Create TLS config.
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS12,
	}

	// Dial with TLS credentials.
	conn, err := grpc.DialContext(ctx, c.config.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithBlock(),
		grpc.WithTimeout(10*time.Second),
	)
	if err != nil {
		c.lastErr = err
		return fmt.Errorf("dial sliver: %w", err)
	}

	c.conn = conn
	c.ready = true
	c.lastErr = nil
	c.lastPing = time.Now()
	return nil
}

// Close closes the gRPC connection.
func (c *SliverClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// Ready returns whether the client is connected.
func (c *SliverClient) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ready
}

// Status returns the current connection status.
func (c *SliverClient) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"configured": c.config.Server != "",
		"ready":      c.ready,
		"last_error": errorString(c.lastErr),
		"last_ping":  c.lastPing.Format(time.RFC3339),
	}
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Conn returns the underlying gRPC connection for use with generated client stubs.
// Returns nil if not connected.
func (c *SliverClient) Conn() *grpc.ClientConn {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.conn
}

// Ping verifies the connection is still alive.
func (c *SliverClient) Ping(ctx context.Context) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()

	if conn == nil {
		return fmt.Errorf("not connected")
	}

	// Attempt a simple connection state check.
	state := conn.GetState()
	if state.String() == "SHUTDOWN" {
		return fmt.Errorf("connection shutdown")
	}

	c.mu.Lock()
	c.lastPing = time.Now()
	c.mu.Unlock()

	return nil
}
