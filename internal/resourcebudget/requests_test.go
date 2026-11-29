package resourcebudget

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRequestBudgetIsolationAndCleanup(t *testing.T) {
	b, err := NewRequests(RequestLimits{Total: 3, PerTarget: 2})
	if err != nil {
		t.Fatal(err)
	}
	a, err := b.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	aa, err := b.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Acquire("a"); !errors.Is(err, ErrFull) {
		t.Fatal("target bypass", err)
	}
	other, err := b.Acquire("b")
	if err != nil {
		t.Fatal("target isolation", err)
	}
	for i := 0; i < 100; i++ {
		if _, err := b.Acquire(fmt.Sprint(i)); !errors.Is(err, ErrFull) {
			t.Fatal("total bypass", err)
		}
	}
	if got := b.Stats(); got != (RequestStats{Requests: 3, Targets: 2}) {
		t.Fatal("rejected target state", got)
	}
	a.Release()
	a.Release()
	again, err := b.Acquire("a")
	if err != nil {
		t.Fatal("reuse", err)
	}
	aa.Release()
	other.Release()
	again.Release()
	if got := b.Stats(); got != (RequestStats{}) {
		t.Fatal("leak", got)
	}
}
func TestRequestBudgetConcurrentAdmission(t *testing.T) {
	for _, distinct := range []bool{false, true} {
		t.Run(fmt.Sprint(distinct), func(t *testing.T) {
			b, err := NewRequests(RequestLimits{Total: 12, PerTarget: 4})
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
					target := "one"
					if distinct {
						target = fmt.Sprint(i)
					}
					lease, err := b.Acquire(target)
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
				t.Error("concurrent ceiling", accepted.Load(), want)
			}
			close(release)
			finished.Wait()
			if b.Stats() != (RequestStats{}) {
				t.Fatal("concurrent release leak", b.Stats())
			}
		})
	}
}
func TestRequestBudgetInvalid(t *testing.T) {
	for _, limits := range []RequestLimits{{}, {Total: -1, PerTarget: 1}, {Total: 1000001, PerTarget: 1}, {Total: 1, PerTarget: -1}} {
		if _, err := NewRequests(limits); !errors.Is(err, ErrConfig) {
			t.Fatal(limits, err)
		}
	}
	b, err := NewRequests(RequestLimits{Total: 1, PerTarget: 2147483647})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"", strings.Repeat("x", 65)} {
		if _, err := b.Acquire(target); !errors.Is(err, ErrConfig) {
			t.Fatal("unbounded key", err)
		}
	}
	for _, zero := range []*RequestBudget{nil, {}} {
		if _, err := zero.Acquire("a"); !errors.Is(err, ErrConfig) || zero.Limits() != (RequestLimits{}) {
			t.Fatal("zero budget", err)
		}
	}
	var zero RequestLease
	zero.Release()
	(*RequestLease)(nil).Release()
	if b.Stats() != (RequestStats{}) {
		t.Fatal(b.Stats())
	}
}
