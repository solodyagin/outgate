package servicecall

import (
	"context"
	"io"
)

// limitedBody never exposes bytes beyond the budget. At the boundary a one-byte
// probe distinguishes exact EOF from overflow without buffering the body. The
// wrapped reader retains its idle timer, cancellation, and Close ownership.
type limitedBody struct {
	io.ReadCloser
	remaining int64
	cancel    context.CancelCauseFunc
	cause     error
	failed    bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.failed {
		return 0, b.cause
	}
	if b.remaining == 0 {
		var probe [1]byte
		n, err := b.ReadCloser.Read(probe[:])
		if n > 0 {
			b.failed = true
			b.cancel(b.cause)
			return 0, b.cause
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}
