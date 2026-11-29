package servicecall

import (
	"context"
	"errors"
	"sync"
	"time"
)

var errSecurityLease = errors.New("outgate: signed exchange security lease unavailable")

// RenewalOptions bounds active renewable exchanges and their cooperative checks.
// Zero interval/timeout select one second; explicit values can only tighten them.
type RenewalOptions struct {
	MaxActive         int
	Interval, Timeout time.Duration
}

// SecurityRenewal is an explicitly shared, nonblocking pool. It is independent
// of request/stream quotas. Each accepted exchange runs at most one checker;
// no queue or replacement worker is created for a blocked callback.
type SecurityRenewal struct {
	mu      sync.Mutex
	options RenewalOptions
	active  int
}

func NewSecurityRenewal(options RenewalOptions) (*SecurityRenewal, error) {
	if options.Interval == 0 {
		options.Interval = time.Second
	}
	if options.Timeout == 0 {
		options.Timeout = time.Second
	}
	if options.MaxActive < 1 || options.MaxActive > 1000000 || options.Interval <= 0 || options.Interval > time.Second || options.Timeout <= 0 || options.Timeout > time.Second {
		return nil, ErrConfig
	}
	return &SecurityRenewal{options: options}, nil
}

func (p *SecurityRenewal) Active() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

func (p *SecurityRenewal) acquire() (*renewalSlot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active >= p.options.MaxActive {
		return nil, ErrRateLimited
	}
	p.active++
	return &renewalSlot{pool: p}, nil
}

type renewalSlot struct {
	pool *SecurityRenewal
	once sync.Once
}

func (s *renewalSlot) Release() {
	if s == nil {
		return
	}
	s.once.Do(func() { s.pool.mu.Lock(); s.pool.active--; s.pool.mu.Unlock() })
}

// exchangeSecurity keeps expiry independent of a potentially blocked checker.
// Stop waits for that checker: runtime shutdown must not close its backing stores
// while it is still running. The exchange owner retains the pool slot separately.
type exchangeSecurity struct {
	mu       sync.Mutex
	deadline time.Time
	terminal bool
	expiry   *time.Timer
	cancel   context.CancelCauseFunc
	stop     context.CancelFunc
	done     chan struct{}
}

func startExchangeSecurity(ctx context.Context, initial time.Time, options RenewalOptions, cancel context.CancelCauseFunc, check func(context.Context) (time.Time, error)) *exchangeSecurity {
	ctx, stop := context.WithCancel(ctx)
	s := &exchangeSecurity{deadline: initial, cancel: cancel, stop: stop, done: make(chan struct{})}
	s.expiry = time.AfterFunc(max(time.Nanosecond, time.Until(initial)), s.expire)
	if !time.Now().Before(initial) {
		s.expire()
	}
	go s.loop(ctx, options, check)
	return s
}

func (s *exchangeSecurity) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return
	}
	if remaining := time.Until(s.deadline); remaining > 0 {
		s.expiry.Reset(remaining)
		return
	}
	s.terminal = true
	s.cancel(errSecurityLease)
	s.stop()
}

func (s *exchangeSecurity) fail() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return
	}
	s.terminal = true
	s.expiry.Stop()
	s.cancel(errSecurityLease)
	s.stop()
}

func (s *exchangeSecurity) replace(deadline time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.terminal || !now.Before(s.deadline) || !now.Before(deadline) || deadline.After(now.Add(5*time.Second)) {
		s.terminal = true
		s.cancel(errSecurityLease)
		s.stop()
		return false
	}
	s.deadline = deadline
	s.expiry.Reset(max(time.Nanosecond, time.Until(deadline)))
	return true
}

func (s *exchangeSecurity) loop(ctx context.Context, options RenewalOptions, check func(context.Context) (time.Time, error)) {
	defer close(s.done)
	for {
		s.mu.Lock()
		deadline := s.deadline
		terminal := s.terminal
		s.mu.Unlock()
		if terminal || ctx.Err() != nil {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			s.expire()
			return
		}
		timer := time.NewTimer(min(options.Interval, max(time.Nanosecond, remaining/2)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		probe, stop := context.WithTimeout(ctx, min(options.Timeout, max(time.Nanosecond, time.Until(deadline))))
		timeoutDone := make(chan struct{})
		stopTimeout := context.AfterFunc(probe, func() {
			defer close(timeoutDone)
			if ctx.Err() == nil {
				s.fail()
			}
		})
		next, err := check(probe)
		if !stopTimeout() {
			<-timeoutDone
		}
		failed := probe.Err() != nil || ctx.Err() != nil
		stop()
		if err != nil || failed {
			if ctx.Err() == nil {
				s.fail()
			}
			return
		}
		if !s.replace(next) {
			return
		}
	}
}

func (s *exchangeSecurity) Stop() {
	s.mu.Lock()
	s.terminal = true
	s.expiry.Stop()
	s.mu.Unlock()
	s.stop()
	<-s.done
}
