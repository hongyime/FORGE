// Package server provides Ligolo-ng TUN tunnel integration.
//
// Ligolo-ng is a tunneling tool that creates a TUN interface for routing
// traffic through a pivot. FORGE manages the Ligolo proxy and TUN interface.
//
// Requirements:
//   - CAP_NET_ADMIN capability on the FORGE host
//   - ligolo-ng binary (proxy) installed on the host
//   - Operator-managed agent running on the pivot point
//
// Security note: Ligolo routes traffic at the IP layer. All traffic is allowed
// and authorized scope. The target list is auditable but does not gate traffic.
// When routing through Ligolo, nmap must use --unprivileged mode.
package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"
)

// LigoloConfig holds the configuration for a Ligolo-ng tunnel.
type LigoloConfig struct {
	Binary       string // Path to ligolo-ng proxy binary (default: "proxy")
	ListenAddr   string // Address for agent connections (default: "0.0.0.0:11601")
	TUNInterface string // TUN interface name (default: "lag0")
}

// LigoloTunnel manages a Ligolo-ng proxy process and TUN interface.
type LigoloTunnel struct {
	mu      sync.RWMutex
	config  LigoloConfig
	cmd     *exec.Cmd
	running bool
	lastErr error
	started time.Time
}

// NewLigoloTunnel creates a tunnel manager with default configuration.
func NewLigoloTunnel() *LigoloTunnel {
	binary := "proxy"
	if path := os.Getenv("FORGE_LIGOLO_BINARY"); path != "" {
		binary = path
	}
	listen := "0.0.0.0:11601"
	if addr := os.Getenv("FORGE_LIGOLO_LISTEN"); addr != "" {
		listen = addr
	}
	tun := "lag0"
	if name := os.Getenv("FORGE_LIGOLO_TUN"); name != "" {
		tun = name
	}

	return &LigoloTunnel{
		config: LigoloConfig{
			Binary:       binary,
			ListenAddr:   listen,
			TUNInterface: tun,
		},
	}
}

// Start launches the Ligolo proxy process.
func (t *LigoloTunnel) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.running {
		return fmt.Errorf("tunnel already running")
	}

	// Verify CAP_NET_ADMIN is available (Linux only).
	if !hasNetAdmin() {
		return fmt.Errorf("CAP_NET_ADMIN capability required for TUN interface")
	}

	// Build command arguments.
	args := []string{
		"-selfcert",
		"-listen", t.config.ListenAddr,
		"-tun", t.config.TUNInterface,
	}

	cmd := exec.CommandContext(ctx, t.config.Binary, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		t.lastErr = err
		return fmt.Errorf("start ligolo proxy: %w", err)
	}

	t.cmd = cmd
	t.running = true
	t.started = time.Now()
	t.lastErr = nil

	// Monitor for exit in background.
	go func() {
		err := cmd.Wait()
		t.mu.Lock()
		t.running = false
		t.lastErr = err
		t.mu.Unlock()
	}()

	return nil
}

// Stop terminates the Ligolo proxy process.
func (t *LigoloTunnel) Stop() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.running || t.cmd == nil {
		return nil
	}

	if err := t.cmd.Process.Signal(os.Interrupt); err != nil {
		// Force kill if signal fails.
		_ = t.cmd.Process.Kill()
	}

	t.running = false
	return nil
}

// Running returns whether the tunnel is active.
func (t *LigoloTunnel) Running() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.running
}

// Status returns the current tunnel status.
func (t *LigoloTunnel) Status() map[string]any {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return map[string]any{
		"running":    t.running,
		"last_error": errorString(t.lastErr),
		"started":    t.started.Format(time.RFC3339),
		"config": map[string]any{
			"binary":        t.config.Binary,
			"listen":        t.config.ListenAddr,
			"tun_interface": t.config.TUNInterface,
		},
	}
}

// AddRoute adds a network route through the TUN interface.
func (t *LigoloTunnel) AddRoute(cidr string) error {
	t.mu.RLock()
	running := t.running
	t.mu.RUnlock()

	if !running {
		return fmt.Errorf("tunnel not running")
	}

	// Validate CIDR.
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return fmt.Errorf("invalid cidr: %w", err)
	}

	// Use ip route command to add route through TUN.
	cmd := exec.Command("ip", "route", "add", cidr, "dev", t.config.TUNInterface)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("add route: %w", err)
	}

	return nil
}

// RemoveRoute removes a network route from the TUN interface.
func (t *LigoloTunnel) RemoveRoute(cidr string) error {
	// Use ip route command to remove route.
	cmd := exec.Command("ip", "route", "del", cidr, "dev", t.config.TUNInterface)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("remove route: %w", err)
	}

	return nil
}

// hasNetAdmin checks if the process has CAP_NET_ADMIN capability.
func hasNetAdmin() bool {
	// On Linux, check /proc/self/status for CapEff.
	// For now, assume we have it if running as root.
	return os.Geteuid() == 0 || os.Getenv("FORGE_LIGOLO_SKIP_CAP_CHECK") == "1"
}
