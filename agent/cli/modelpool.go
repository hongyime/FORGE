package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"forge/agent/providererr"
)

// ModelLease is the fencing handle one worker holds on a pool model. Token
// increases on every acquire, so a stale holder's release is a no-op.
type ModelLease struct {
	InstanceKey string
	Model       string
	Owner       string
	Token       int64
	// Failures is the model's consecutive-failure count at acquire time.
	Failures int
}

// ModelPool is the persisted free-model pool the adapter rotates over. The db
// layer implements it; InstanceKey is provider.InstanceKey's canonical string.
type ModelPool interface {
	AcquireModel(ctx context.Context, instanceKey, owner string, lease time.Duration) (ModelLease, bool, error)
	ReleaseModel(ctx context.Context, lease ModelLease, errorClass string, cooldown time.Duration) error
}

// ErrModelPoolExhausted means the pool has models but none is eligible now.
var ErrModelPoolExhausted = errors.New("every pooled model is leased or cooling down")

const (
	ModelCooldownBase = 30 * time.Second
	ModelCooldownMax  = 30 * time.Minute
	modelLeaseTTL     = 3 * time.Minute
)

// ModelCooldown returns the wait before a failed model is eligible again:
// Retry-After when the provider gave one, else exponential backoff.
func ModelCooldown(consecutiveFailures int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > ModelCooldownMax {
			return ModelCooldownMax
		}
		return retryAfter
	}
	switch {
	case consecutiveFailures < 0:
		consecutiveFailures = 0
	case consecutiveFailures > 6:
		consecutiveFailures = 6
	}
	if d := ModelCooldownBase << consecutiveFailures; d < ModelCooldownMax {
		return d
	}
	return ModelCooldownMax
}

// newLeaseOwner returns an unguessable per-acquire owner id.
func newLeaseOwner() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "forge-worker"
	}
	return "forge-" + hex.EncodeToString(raw)
}

// acquirePoolModel leases the next healthy free model when the pool is wired.
// An exhausted pool is terminal (quota-like) instead of silently running a
// cooling model; a pool error (DB down) keeps dispatch available.
func (p *Text) acquirePoolModel(ctx context.Context) (string, *ModelLease, error) {
	if p.opts.ModelPool == nil || p.opts.InstanceKey == "" {
		return p.opts.Model, nil, nil
	}
	lease, ok, err := p.opts.ModelPool.AcquireModel(ctx, p.opts.InstanceKey, newLeaseOwner(), modelLeaseTTL)
	switch {
	case errors.Is(err, ErrModelPoolExhausted):
		return "", nil, fmt.Errorf("%w: every pooled free model is leased or cooling down", ErrQuotaExhausted)
	case err != nil:
		return p.opts.Model, nil, nil
	case !ok:
		return p.opts.Model, nil, nil
	}
	return lease.Model, &lease, nil
}

// releasePoolModel records the turn outcome: a quota failure cools the model
// down, any other failure just counts, success resets the counter.
func (p *Text) releasePoolModel(lease *ModelLease, turnErr error) {
	if lease == nil {
		return
	}
	class, cooldown := "", time.Duration(0)
	if turnErr != nil {
		class = "failed"
		if errors.Is(turnErr, ErrQuotaExhausted) {
			class = "quota"
			retryAfter := time.Duration(0)
			var perr *providererr.Error
			if errors.As(turnErr, &perr) {
				retryAfter = perr.RetryAfter
			}
			cooldown = ModelCooldown(lease.Failures, retryAfter)
		}
	}
	_ = p.opts.ModelPool.ReleaseModel(context.Background(), *lease, class, cooldown)
}
