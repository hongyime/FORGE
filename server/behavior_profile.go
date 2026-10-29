package server

import (
	"time"

	"forge/agent/behavior"
	"forge/config"
)

// newBehaviorProfile builds the human-emulation pacing profile for one recipe
// run. It is default-on: absent config resolves to the built-in human-like
// thresholds.
func newBehaviorProfile() *behavior.Profile {
	return behavior.New(behavior.Options{
		Config: config.BehaviorThresholds().Config(),
		Seed:   time.Now().UnixNano(),
		Now:    time.Now,
	})
}
