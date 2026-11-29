package servicecall

import (
	"io"
	"net/http"
	"sync"

	"github.com/solodyagin/outgate/internal/resourcebudget"
)

// A RoundTripper may close its upload asynchronously after returning. Keep the
// lease through handler completion AND all tracked body closes/in-flight reads.
// Cancellation never drops a reference; no worker waits for broken transports.
type requestOwner struct {
	mu      sync.Mutex
	refs    int
	lease   *resourcebudget.RequestLease
	stream  *resourcebudget.StreamLease
	renewal *renewalSlot
}

func (o *requestOwner) retain() { o.mu.Lock(); o.refs++; o.mu.Unlock() }
func (o *requestOwner) release() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.refs--
	done := o.refs == 0
	o.mu.Unlock()
	if done {
		o.lease.Release()
		o.stream.Release()
		o.renewal.Release()
	}
}
func (o *requestOwner) track(body io.ReadCloser) io.ReadCloser {
	if o == nil || body == nil || body == http.NoBody {
		return body
	}
	o.retain()
	return &ownedBody{body: body, owner: o}
}

type ownedBody struct {
	body     io.ReadCloser
	owner    *requestOwner
	mu       sync.Mutex
	closed   bool
	once     sync.Once
	closeErr error
}

func (b *ownedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	b.owner.retain()
	b.mu.Unlock()
	defer b.owner.release()
	return b.body.Read(p)
}
func (b *ownedBody) Close() error {
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		defer b.owner.release()
		b.closeErr = b.body.Close()
	})
	return b.closeErr
}
