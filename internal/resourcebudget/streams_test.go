package resourcebudget

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestStreamBudgetSessionIsolationAndCleanup(t *testing.T) {
	b, err := NewStreams(StreamLimits{Total: 4, PerSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	a := UserSession{"issuer-a", "sid"}
	first, err := b.Acquire(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Acquire(a); !errors.Is(err, ErrFull) {
		t.Fatal("session ceiling", err)
	}
	// Same sid in another issuer is an independent authority; background streams
	// share the total ceiling but must not become a fabricated user session.
	second, err := b.Acquire(UserSession{"issuer-b", "sid"})
	if err != nil {
		t.Fatal(err)
	}
	third, err := b.Acquire(UserSession{})
	if err != nil {
		t.Fatal(err)
	}
	fourth, err := b.Acquire(UserSession{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if _, err := b.Acquire(UserSession{"issuer", fmt.Sprint(i)}); !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}
	if b.Stats() != (StreamStats{Streams: 4, Sessions: 2}) {
		t.Fatal("rejected session state", b.Stats())
	}
	first.Release()
	first.Release()
	again, err := b.Acquire(a)
	if err != nil {
		t.Fatal("reuse", err)
	}
	second.Release()
	third.Release()
	fourth.Release()
	again.Release()
	if b.Stats() != (StreamStats{}) {
		t.Fatal("leak", b.Stats())
	}
}

func TestStreamBudgetConcurrentAdmission(t *testing.T) {
	for _, distinct := range []bool{false, true} {
		t.Run(fmt.Sprint(distinct), func(t *testing.T) {
			b, err := NewStreams(StreamLimits{Total: 12, PerSession: 4})
			if err != nil {
				t.Fatal(err)
			}
			var accepted atomic.Int32
			var arrived, finished sync.WaitGroup
			arrived.Add(64)
			finished.Add(64)
			release := make(chan struct{})
			for i := 0; i < 64; i++ {
				go func() {
					defer finished.Done()
					user := UserSession{"issuer", "sid"}
					if distinct {
						user.SID = fmt.Sprint(i)
					}
					lease, err := b.Acquire(user)
					if err == nil {
						accepted.Add(1)
					} else if !errors.Is(err, ErrFull) {
						t.Error(err)
					}
					arrived.Done()
					<-release
					var closers sync.WaitGroup
					for j := 0; j < 2; j++ {
						closers.Go(func() { lease.Release() })
					}
					closers.Wait()
				}()
			}
			arrived.Wait()
			want := int32(4)
			if distinct {
				want = 12
			}
			if accepted.Load() != want {
				t.Error("ceiling", accepted.Load(), want)
			}
			close(release)
			finished.Wait()
			if b.Stats() != (StreamStats{}) {
				t.Fatal("leak", b.Stats())
			}
		})
	}
}

func TestStreamBudgetInvalid(t *testing.T) {
	for _, limits := range []StreamLimits{{}, {Total: -1, PerSession: 1}, {Total: 1, PerSession: -1}} {
		if _, err := NewStreams(limits); !errors.Is(err, ErrConfig) {
			t.Fatal(limits, err)
		}
	}
	b, err := NewStreams(StreamLimits{Total: 2147483647, PerSession: 2147483647})
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []UserSession{{Issuer: "issuer"}, {SID: "sid"}, {Issuer: strings.Repeat("x", 2049), SID: "sid"}, {Issuer: "issuer", SID: strings.Repeat("x", 129)}} {
		if _, err := b.Acquire(user); !errors.Is(err, ErrConfig) {
			t.Fatal("unbounded key", err)
		}
	}
	for _, zero := range []*StreamBudget{nil, {}} {
		if _, err := zero.Acquire(UserSession{}); !errors.Is(err, ErrConfig) || zero.Limits() != (StreamLimits{}) {
			t.Fatal("zero budget", err)
		}
	}
	var zero StreamLease
	zero.Release()
	(*StreamLease)(nil).Release()
	if b.Stats() != (StreamStats{}) {
		t.Fatal(b.Stats())
	}
}
