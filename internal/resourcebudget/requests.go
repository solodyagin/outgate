package resourcebudget

import (
	"strings"
	"sync"
)

// RequestLimits bound owned exchanges, independently of connection/byte pools.
// PerTarget can exceed Total; both ceilings always apply.
type RequestLimits struct{ Total, PerTarget int }
type RequestStats struct{ Requests, Targets int }

// RequestBudget admits without queues or workers. Target keys are opaque trusted
// identifiers of at most 64 bytes, not unauthenticated request headers. Entries
// exist only while an accepted lease is owned and are bounded by Total.
// Share the same pointer across participants; do not copy after first use.
type RequestBudget struct {
	mu       sync.Mutex
	limits   RequestLimits
	requests int
	targets  map[string]int
}

func NewRequests(limits RequestLimits) (*RequestBudget, error) {
	if limits.Total < 1 || limits.Total > 1000000 || limits.PerTarget < 1 || int64(limits.PerTarget) > 2147483647 {
		return nil, ErrConfig
	}
	return &RequestBudget{limits: limits, targets: make(map[string]int)}, nil
}

// Limits returns immutable configuration; a nil/zero budget has zero limits.
func (b *RequestBudget) Limits() RequestLimits {
	if b == nil {
		return RequestLimits{}
	}
	return b.limits
}

func (b *RequestBudget) Acquire(target string) (*RequestLease, error) {
	if b == nil || b.limits.Total == 0 || len(target) == 0 || len(target) > 64 {
		return nil, ErrConfig
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.requests >= b.limits.Total || b.targets[target] >= b.limits.PerTarget {
		return nil, ErrFull
	}
	target = strings.Clone(target)
	b.requests++
	b.targets[target]++
	return &RequestLease{budget: b, target: target}, nil
}

// RequestLease is retained through actual operation cleanup, not merely until
// cancellation or a client disconnect. Release is idempotent; do not copy it.
type RequestLease struct {
	budget *RequestBudget
	target string
	once   sync.Once
}

func (l *RequestLease) Release() {
	if l == nil || l.budget == nil {
		return
	}
	l.once.Do(func() {
		b := l.budget
		b.mu.Lock()
		defer b.mu.Unlock()
		b.requests--
		b.targets[l.target]--
		if b.targets[l.target] == 0 {
			delete(b.targets, l.target)
		}
	})
}
func (b *RequestBudget) Stats() RequestStats {
	if b == nil {
		return RequestStats{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return RequestStats{Requests: b.requests, Targets: len(b.targets)}
}
