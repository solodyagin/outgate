package servicecall

import (
	"context"
	"sync"
)

// HTTP/2 can close/reset a stream before its handler exits. HTTP Server.Shutdown
// alone therefore cannot establish that renewal callbacks stopped using stores.
type handlerOwners struct {
	mu      sync.Mutex
	closing bool
	active  int
	done    chan struct{}
}

func newHandlerOwners() *handlerOwners {
	done := make(chan struct{})
	close(done)
	return &handlerOwners{done: done}
}
func (h *handlerOwners) begin() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return false
	}
	if h.active == 0 {
		h.done = make(chan struct{})
	}
	h.active++
	return true
}
func (h *handlerOwners) end() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.active--
	if h.active == 0 {
		close(h.done)
	}
}
func (h *handlerOwners) close() { h.mu.Lock(); h.closing = true; h.mu.Unlock() }
func (h *handlerOwners) wait(ctx context.Context) error {
	h.mu.Lock()
	done := h.done
	h.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
