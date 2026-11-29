package resourcebudget

import (
	"strings"
	"sync"
)

// StreamLimits apply independently of ordinary request/connection reservations.
// PerSession can exceed Total; both ceilings always apply.
type StreamLimits struct{ Total, PerSession int }
type StreamStats struct{ Streams, Sessions int }

// UserSession is an exact trusted issuer+sid pair, never raw identity headers.
// The zero pair denotes an authorized background stream without user context.
type UserSession struct{ Issuer, SID string }

// StreamBudget admits open application streams without queues or workers.
// Session entries exist only while leases are owned, bounded by Total. Share the
// pointer across listeners; do not copy after first use.
type StreamBudget struct {
	mu       sync.Mutex
	limits   StreamLimits
	streams  int
	sessions map[UserSession]int
}

func NewStreams(limits StreamLimits) (*StreamBudget, error) {
	if limits.Total < 1 || int64(limits.Total) > 2147483647 || limits.PerSession < 1 || int64(limits.PerSession) > 2147483647 {
		return nil, ErrConfig
	}
	return &StreamBudget{limits: limits, sessions: make(map[UserSession]int)}, nil
}

func (b *StreamBudget) Limits() StreamLimits {
	if b == nil {
		return StreamLimits{}
	}
	return b.limits
}

func (b *StreamBudget) Acquire(user UserSession) (*StreamLease, error) {
	if b == nil || b.limits.Total == 0 || (user.Issuer == "") != (user.SID == "") || len(user.Issuer) > 2048 || len(user.SID) > 128 {
		return nil, ErrConfig
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.streams >= b.limits.Total || user != (UserSession{}) && b.sessions[user] >= b.limits.PerSession {
		return nil, ErrFull
	}
	// Clone only accepted keys so substrings cannot retain JWT/header storage.
	user = UserSession{Issuer: strings.Clone(user.Issuer), SID: strings.Clone(user.SID)}
	b.streams++
	if user != (UserSession{}) {
		b.sessions[user]++
	}
	return &StreamLease{budget: b, user: user}, nil
}

// StreamLease remains owned through actual cleanup, including active body I/O.
// Release is idempotent and concurrent safe; do not copy the lease.
type StreamLease struct {
	budget *StreamBudget
	user   UserSession
	once   sync.Once
}

func (l *StreamLease) Release() {
	if l == nil || l.budget == nil {
		return
	}
	l.once.Do(func() {
		b := l.budget
		b.mu.Lock()
		defer b.mu.Unlock()
		b.streams--
		if l.user != (UserSession{}) {
			b.sessions[l.user]--
			if b.sessions[l.user] == 0 {
				delete(b.sessions, l.user)
			}
		}
	})
}

func (b *StreamBudget) Stats() StreamStats {
	if b == nil {
		return StreamStats{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return StreamStats{Streams: b.streams, Sessions: len(b.sessions)}
}
