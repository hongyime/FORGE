package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"forge/agent/creds"
	"forge/config"
)

const ingestIntervalEnv = "FORGE_INGEST_INTERVAL_SECONDS"

func ingestInterval() time.Duration {
	if v := strings.TrimSpace(os.Getenv(ingestIntervalEnv)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 5 {
			return time.Duration(n) * time.Second
		}
	}
	return 4 * time.Minute
}

// ingestLoop runs credential/CLI discovery at boot and then every interval
// (default 4 minutes) without requiring an operator login.
func (s *Server) ingestLoop(ctx context.Context) {
	s.runIngestOnce(ctx)
	ticker := time.NewTicker(ingestInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runIngestOnce(ctx)
		}
	}
}

func (s *Server) runIngestOnce(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	discovery, consent, err := config.CredentialSettings()
	if err != nil {
		log.Printf("[ingest] %v", err)
	} else if s.credsVault != nil && discovery {
		rep, err := creds.DiscoverWithVault(ctx, creds.Options{
			EnableCLIFiles:      true,
			EnableEnvFiles:      true,
			EnableBrowserStores: consent,
			BrowserConsent:      consent,
			HomeDir:             s.credsHome,
		}, s.credsVault)
		if err != nil {
			log.Printf("[ingest] credential discovery failed: %v", err)
		} else {
			created := s.ingestDiscoveredProfiles(&rep)
			log.Printf("[ingest] credentials scanned=%d found=%d profiles_created=%d", rep.Scanned, rep.Found, len(created))
		}
	}
	s.AutoProvisionProviders()
	s.EnrollReadyCLIFallbacks()
	s.AutoVerifyBootCLI(ctx)
}
