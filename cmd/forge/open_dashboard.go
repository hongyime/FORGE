package main

import (
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func dashboardURL(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", false
	}
	if host == "" {
		return "", false
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !loopback {
		return "", false
	}
	return "http://" + net.JoinHostPort(host, port) + "/", true
}

func openDashboard(addr string) {
	if strings.TrimSpace(os.Getenv("FORGE_NO_BROWSER")) == "1" {
		return
	}
	url, ok := dashboardURL(addr)
	if !ok {
		return
	}
	time.Sleep(700 * time.Millisecond)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		log.Printf("[ui] open %s in a browser (auto-open failed: %v)", url, err)
		return
	}
	log.Printf("[ui] opened dashboard at %s", url)
}
